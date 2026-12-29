//! Admin management of every inference API key.
//!
//! Operators can inspect metadata, rename, disable/reactivate, change expiry,
//! configure a per-key spending cap and permanently revoke keys. The secret is
//! never accepted in requests or returned by any endpoint: only the public
//! prefix, last four characters and lifecycle fields are handled here.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;
use uuid::Uuid;

use crate::admin::audit::{self, AdminAudit};
use crate::admin::session::{
    admin_mutation_allowed, require_admin_read, require_admin_write, require_recent_reauth,
};
use crate::admin::{normalize_reason, resolve_client_ip, user_agent};
use crate::api_keys::{usage_limit_window, valid_usage_limit_period};
use crate::error::{ApiError, ApiResult};
use crate::credits::pricing::MAX_LIMIT_CREDIT_MICROS;
use crate::logging::RequestId;
use crate::state::AppState;

const KEY_SELECT: &str = "SELECT k.id, k.user_id, k.name, k.key_prefix, k.last_four, k.scopes,
        k.created_at, k.last_used_at, k.expires_at, k.revoked_at,
        k.admin_disabled_at, k.admin_disabled_reason,
        k.usage_limit_credits_micros, k.usage_limit_period,
        u.status AS user_status, u.email_enc,
        COALESCE(key_usage.spent, 0)::BIGINT AS usage_spent_micro_credits,
        COALESCE(key_usage.requests, 0)::BIGINT AS usage_requests
   FROM api_keys k
   JOIN users u ON u.id = k.user_id
   LEFT JOIN LATERAL (
       SELECT SUM(ur.cost_credits_micros) AS spent,
              COUNT(*) AS requests
         FROM usage_records ur
        WHERE ur.api_key_id = k.id
          AND (
              k.usage_limit_period = 'total'
              OR (k.usage_limit_period = 'daily'
                  AND ur.created_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')
              OR (k.usage_limit_period = 'monthly'
                  AND ur.created_at >= date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')
          )
   ) key_usage ON TRUE";

const KEY_FILTER: &str = "
  WHERE ($1::text IS NULL
         OR ($1 = 'active' AND k.revoked_at IS NULL AND k.admin_disabled_at IS NULL
             AND (k.expires_at IS NULL OR k.expires_at > now()))
         OR ($1 = 'disabled' AND k.revoked_at IS NULL AND k.admin_disabled_at IS NOT NULL
             AND (k.expires_at IS NULL OR k.expires_at > now()))
         OR ($1 = 'expired' AND k.revoked_at IS NULL AND k.expires_at IS NOT NULL
             AND k.expires_at <= now())
         OR ($1 = 'revoked' AND k.revoked_at IS NOT NULL))
    AND ($2::uuid IS NULL OR k.user_id = $2)
    AND ($3::text IS NULL
         OR k.name ILIKE '%' || $3 || '%' ESCAPE '\\'
         OR k.key_prefix ILIKE '%' || $3 || '%' ESCAPE '\\'
         OR k.last_four ILIKE '%' || $3 || '%' ESCAPE '\\')
    AND ($4::uuid IS NULL OR k.id = $4 OR k.user_id = $4)
    AND ($5::text IS NULL OR u.email_hash = $5)";

fn db_error(error: sqlx::Error) -> ApiError {
    ApiError::internal(format!("db: {error}"))
}

fn mask_email(email: &str) -> String {
    let Some((local, domain)) = email.split_once('@') else {
        return "***".to_string();
    };
    let first = local
        .chars()
        .next()
        .map(|character| character.to_string())
        .unwrap_or_default();
    format!("{first}***@{domain}")
}

fn escape_like(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for character in raw.chars() {
        if matches!(character, '%' | '_' | '\\') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

fn key_json(state: &AppState, row: &PgRow, now: DateTime<Utc>) -> Value {
    let id: Uuid = row.get("id");
    let user_id: Uuid = row.get("user_id");
    let user_status: String = row.get("user_status");
    let email_enc: Option<String> = row.get("email_enc");
    let user_email_masked = if user_status == "deleted" {
        None
    } else {
        email_enc
            .as_deref()
            .and_then(|enc| state.config.crypto.decrypt_user_email(user_id, enc).ok())
            .map(|email| mask_email(&email))
    };
    let revoked_at: Option<DateTime<Utc>> = row.get("revoked_at");
    let expires_at: Option<DateTime<Utc>> = row.get("expires_at");
    let admin_disabled_at: Option<DateTime<Utc>> = row.get("admin_disabled_at");
    let status = if revoked_at.is_some() {
        "revoked"
    } else if expires_at.is_some_and(|expires| expires <= now) {
        "expired"
    } else if admin_disabled_at.is_some() {
        "disabled"
    } else {
        "active"
    };
    let usage_limit_credits_micros: Option<i64> = row.get("usage_limit_credits_micros");
    let usage_spent_micro_credits: i64 = row.get("usage_spent_micro_credits");
    let usage_remaining_micro_credits = usage_limit_credits_micros
        .map(|limit| limit.saturating_sub(usage_spent_micro_credits).max(0));
    let limit_exceeded =
        usage_limit_credits_micros.is_some_and(|limit| usage_spent_micro_credits >= limit);
    json!({
        "id": id,
        "userId": user_id,
        "userEmailMasked": user_email_masked,
        "userStatus": user_status,
        "name": row.get::<String, _>("name"),
        "keyPrefix": row.get::<String, _>("key_prefix"),
        "lastFour": row.get::<String, _>("last_four"),
        "scopes": row.get::<Vec<String>, _>("scopes"),
        "status": status,
        "effectiveActive": status == "active" && user_status == "active",
        "adminDisabledAt": admin_disabled_at,
        "adminDisabledReason": row.get::<Option<String>, _>("admin_disabled_reason"),
        "usageLimitMicroCredits": usage_limit_credits_micros,
        "usageLimitPeriod": row.get::<String, _>("usage_limit_period"),
        "usageSpentMicroCredits": usage_spent_micro_credits,
        "usageRequests": row.get::<i64, _>("usage_requests"),
        "usageRemainingMicroCredits": usage_remaining_micro_credits,
        "limitExceeded": limit_exceeded,
        "createdAt": row.get::<DateTime<Utc>, _>("created_at"),
        "lastUsedAt": row.get::<Option<DateTime<Utc>>, _>("last_used_at"),
        "expiresAt": expires_at,
        "revokedAt": revoked_at,
    })
}

/// Metadata-only key listing used inside the user detail view.
pub async fn keys_for_user(state: &AppState, user_id: Uuid, limit: i64) -> ApiResult<Vec<Value>> {
    let sql =
        format!("{KEY_SELECT} WHERE k.user_id = $1 ORDER BY k.created_at DESC, k.id DESC LIMIT $2");
    let rows = sqlx::query(&sql)
        .bind(user_id)
        .bind(limit.clamp(1, 200))
        .fetch_all(&state.pool)
        .await
        .map_err(db_error)?;
    let now = Utc::now();
    Ok(rows.iter().map(|row| key_json(state, row, now)).collect())
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeysQuery {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub user_id: Option<Uuid>,
    #[serde(default)]
    pub page: Option<i64>,
    #[serde(default)]
    pub per_page: Option<i64>,
}

async fn key_counts(state: &AppState) -> ApiResult<Value> {
    let row = sqlx::query(
        "SELECT
            COUNT(*) FILTER (
                WHERE revoked_at IS NULL AND admin_disabled_at IS NULL
                  AND (expires_at IS NULL OR expires_at > now())
            )::BIGINT AS active,
            COUNT(*) FILTER (
                WHERE revoked_at IS NULL AND admin_disabled_at IS NOT NULL
                  AND (expires_at IS NULL OR expires_at > now())
            )::BIGINT AS disabled,
            COUNT(*) FILTER (
                WHERE revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at <= now()
            )::BIGINT AS expired,
            COUNT(*) FILTER (WHERE revoked_at IS NOT NULL)::BIGINT AS revoked
           FROM api_keys",
    )
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;
    Ok(json!({
        "active": row.get::<i64, _>("active"),
        "disabled": row.get::<i64, _>("disabled"),
        "expired": row.get::<i64, _>("expired"),
        "revoked": row.get::<i64, _>("revoked"),
    }))
}

/// `GET /v1/admin/api-keys` — paginated directory across every user.
pub async fn list_api_keys(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ApiKeysQuery>,
) -> ApiResult<Json<Value>> {
    require_admin_read(&state, &headers).await?;

    let status_filter = match query.status.as_deref().map(str::trim).unwrap_or_default() {
        "" | "all" => None,
        value @ ("active" | "disabled" | "expired" | "revoked") => Some(value.to_string()),
        _ => {
            return Err(ApiError::bad_request(
                "invalid_filter",
                "Status de API key inválido. Use active, disabled, expired ou revoked.",
            ));
        }
    };

    let raw_query = query.query.as_deref().map(str::trim).unwrap_or_default();
    if raw_query.chars().count() > 200 {
        return Err(ApiError::bad_request(
            "invalid_filter",
            "A busca deve ter até 200 caracteres.",
        ));
    }
    let (search_pattern, search_uuid, search_email_hash) = if raw_query.is_empty() {
        (None, None, None)
    } else if let Ok(id) = Uuid::parse_str(raw_query) {
        (None, Some(id), None)
    } else if raw_query.contains('@') {
        (None, None, Some(state.config.crypto.email_hash(raw_query)))
    } else {
        (Some(escape_like(raw_query)), None, None)
    };

    let page = query.page.unwrap_or(1).clamp(1, 1_000_000);
    let per_page = query.per_page.unwrap_or(25).clamp(1, 100);
    let offset = (page - 1).saturating_mul(per_page);

    let count_sql = format!(
        "SELECT COUNT(*)::BIGINT FROM api_keys k JOIN users u ON u.id = k.user_id {KEY_FILTER}"
    );
    let total: i64 = sqlx::query_scalar(&count_sql)
        .bind(status_filter.as_deref())
        .bind(query.user_id)
        .bind(search_pattern.as_deref())
        .bind(search_uuid)
        .bind(search_email_hash.as_deref())
        .fetch_one(&state.pool)
        .await
        .map_err(db_error)?;

    let list_sql = format!(
        "{KEY_SELECT} {KEY_FILTER} ORDER BY k.created_at DESC, k.id DESC LIMIT $6 OFFSET $7"
    );
    let rows = sqlx::query(&list_sql)
        .bind(status_filter.as_deref())
        .bind(query.user_id)
        .bind(search_pattern.as_deref())
        .bind(search_uuid)
        .bind(search_email_hash.as_deref())
        .bind(per_page)
        .bind(offset)
        .fetch_all(&state.pool)
        .await
        .map_err(db_error)?;
    let now = Utc::now();
    let items: Vec<Value> = rows.iter().map(|row| key_json(&state, row, now)).collect();
    let counts = key_counts(&state).await?;

    Ok(Json(json!({
        "items": items,
        "page": page,
        "perPage": per_page,
        "total": total,
        "counts": counts,
        "generatedAt": now,
    })))
}

async fn build_key_detail(state: &AppState, key_id: Uuid) -> ApiResult<Value> {
    let now = Utc::now();
    let sql = format!("{KEY_SELECT} WHERE k.id = $1");
    let row = sqlx::query(&sql)
        .bind(key_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(db_error)?;
    let Some(row) = row else {
        return Err(ApiError::not_found(
            "api_key_not_found",
            "API key não encontrada.",
        ));
    };
    let key = key_json(state, &row, now);
    let usage = sqlx::query(
        "SELECT COALESCE(SUM(cost_credits_micros), 0)::BIGINT AS spent,
                COUNT(*)::BIGINT AS requests,
                COALESCE(SUM(input_tokens), 0)::BIGINT AS input_tokens,
                COALESCE(SUM(output_tokens), 0)::BIGINT AS output_tokens
           FROM usage_records
          WHERE api_key_id = $1 AND created_at >= now() - interval '30 days'",
    )
    .bind(key_id)
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;
    let period = key["usageLimitPeriod"].as_str().unwrap_or("monthly");
    let reset_at = usage_limit_window(period, now).and_then(|window| window.reset_at());
    Ok(json!({
        "key": key,
        "usage": {
            "currentPeriodMicroCredits": key["usageSpentMicroCredits"],
            "currentPeriodRequests": key["usageRequests"],
            "limitResetAt": reset_at,
            "last30d": {
                "spentMicroCredits": usage.get::<i64, _>("spent"),
                "requests": usage.get::<i64, _>("requests"),
                "inputTokens": usage.get::<i64, _>("input_tokens"),
                "outputTokens": usage.get::<i64, _>("output_tokens"),
            },
        },
    }))
}

/// `GET /v1/admin/api-keys/{id}` — metadata, owner summary and usage stats.
pub async fn get_api_key(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(key_id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_read(&state, &headers).await?;
    let detail = build_key_detail(&state, key_id).await?;
    let ip = resolve_client_ip(&state, &headers, peer);
    let target = key_id.to_string();
    let user_id = detail["key"]["userId"].clone();
    audit::record(
        &state,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action: "admin.api_key.viewed",
            target_type: Some("api_key"),
            target_id: Some(&target),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: user_agent(&headers),
            metadata: json!({ "userId": user_id }),
        },
    )
    .await;
    Ok(Json(detail))
}

fn deserialize_double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpdateApiKeyRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub expires_at: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub usage_limit_micro_credits: Option<Option<i64>>,
    #[serde(default)]
    pub usage_limit_period: Option<String>,
    #[serde(default)]
    pub reason: String,
}

fn normalize_key_name(raw: &str) -> ApiResult<String> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if !(1..=64).contains(&count) || trimmed.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "invalid_name",
            "Informe um nome de 1 a 64 caracteres, sem caracteres de controle.",
        ));
    }
    Ok(trimmed.to_string())
}

fn parse_expiry(raw: &str) -> ApiResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw.trim())
        .map(|value| value.with_timezone(&Utc))
        .map_err(|_| {
            ApiError::bad_request(
                "invalid_expiry",
                "Informe uma data de expiração válida em formato ISO 8601.",
            )
        })
}

fn normalize_period(raw: &str) -> ApiResult<String> {
    let period = raw.trim().to_ascii_lowercase();
    if valid_usage_limit_period(&period) {
        Ok(period)
    } else {
        Err(ApiError::bad_request(
            "invalid_usage_limit",
            "Período de limite inválido. Use daily, monthly ou total.",
        ))
    }
}

fn validate_usage_limit(value: i64) -> ApiResult<i64> {
    if (0..=MAX_LIMIT_CREDIT_MICROS).contains(&value) {
        Ok(value)
    } else {
        Err(ApiError::bad_request(
            "invalid_usage_limit",
            "O limite de uso deve estar entre zero e o máximo permitido.",
        ))
    }
}

/// `PATCH /v1/admin/api-keys/{id}` — rename, disable/reactivate, change expiry
/// and/or configure a per-key spending cap. Revoked keys are immutable.
pub async fn update_api_key(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(key_id): Path<Uuid>,
    Json(request): Json<UpdateApiKeyRequest>,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_write(&state, &headers).await?;
    require_recent_reauth(&state, &auth)?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    let reason = normalize_reason(&request.reason)?;

    let has_change = request.name.is_some()
        || request.enabled.is_some()
        || request.expires_at.is_some()
        || request.usage_limit_micro_credits.is_some()
        || request.usage_limit_period.is_some();
    if !has_change {
        return Err(ApiError::bad_request(
            "invalid_update",
            "Informe ao menos uma alteração para salvar.",
        ));
    }

    let name_patch = match request.name.as_deref() {
        Some(raw) => Some(normalize_key_name(raw)?),
        None => None,
    };
    let expires_at_patch = match request.expires_at {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) => Some(Some(parse_expiry(&raw)?)),
    };
    let limit_patch = match request.usage_limit_micro_credits {
        None => None,
        Some(None) => Some(None),
        Some(Some(value)) => Some(Some(validate_usage_limit(value)?)),
    };
    let period_patch = match request.usage_limit_period.as_deref() {
        Some(raw) => Some(normalize_period(raw)?),
        None => None,
    };
    let now = Utc::now();
    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    let row = sqlx::query(
        "SELECT user_id, name, expires_at, admin_disabled_at, admin_disabled_reason,
                usage_limit_credits_micros, usage_limit_period, revoked_at
           FROM api_keys
          WHERE id = $1
          FOR UPDATE",
    )
    .bind(key_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Err(ApiError::not_found(
            "api_key_not_found",
            "API key não encontrada.",
        ));
    };
    if row.get::<Option<DateTime<Utc>>, _>("revoked_at").is_some() {
        return Err(ApiError::conflict(
            "api_key_revoked",
            "API key revogada não pode ser modificada.",
        ));
    }

    let user_id: Uuid = row.get("user_id");
    let old_name: String = row.get("name");
    let old_expires_at: Option<DateTime<Utc>> = row.get("expires_at");
    let old_disabled_at: Option<DateTime<Utc>> = row.get("admin_disabled_at");
    let old_disabled_reason: Option<String> = row.get("admin_disabled_reason");
    let old_limit: Option<i64> = row.get("usage_limit_credits_micros");
    let old_period: String = row.get("usage_limit_period");

    let new_name = name_patch.unwrap_or(old_name);
    let new_expires_at = expires_at_patch.unwrap_or(old_expires_at);
    let new_limit = limit_patch.unwrap_or(old_limit);
    let new_period = period_patch.unwrap_or(old_period);
    let new_disabled_at = match request.enabled {
        Some(true) => None,
        Some(false) => Some(now),
        None => old_disabled_at,
    };
    let new_disabled_reason = match (request.enabled, new_disabled_at) {
        (Some(false), Some(_)) => Some(reason.clone()),
        (Some(true), None) => None,
        _ => old_disabled_reason,
    };
    let action = match (old_disabled_at.is_some(), new_disabled_at.is_some()) {
        (false, true) => "admin.api_key.disabled",
        (true, false) => "admin.api_key.enabled",
        _ => "admin.api_key.updated",
    };

    sqlx::query(
        "UPDATE api_keys
            SET name = $2,
                expires_at = $3,
                admin_disabled_at = $4,
                admin_disabled_reason = $5,
                usage_limit_credits_micros = $6,
                usage_limit_period = $7
          WHERE id = $1",
    )
    .bind(key_id)
    .bind(&new_name)
    .bind(new_expires_at)
    .bind(new_disabled_at)
    .bind(new_disabled_reason.as_deref())
    .bind(new_limit)
    .bind(&new_period)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;

    let target = key_id.to_string();
    audit::record_tx(
        &state,
        &mut tx,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action,
            target_type: Some("api_key"),
            target_id: Some(&target),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: ua,
            metadata: json!({
                "userId": user_id,
                "name": new_name,
                "enabled": new_disabled_at.is_none(),
                "expiresAt": new_expires_at,
                "usageLimitMicroCredits": new_limit,
                "usageLimitPeriod": new_period,
                "reason": reason,
            }),
        },
    )
    .await
    .map_err(|error| ApiError::internal(format!("audit: {error}")))?;
    tx.commit().await.map_err(db_error)?;

    Ok(Json(build_key_detail(&state, key_id).await?))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RevokeApiKeyRequest {
    #[serde(default)]
    pub reason: String,
}

/// `POST /v1/admin/api-keys/{id}/revoke` — irreversible revocation.
pub async fn revoke_api_key(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(key_id): Path<Uuid>,
    Json(request): Json<RevokeApiKeyRequest>,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_write(&state, &headers).await?;
    require_recent_reauth(&state, &auth)?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    let reason = normalize_reason(&request.reason)?;
    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    let row = sqlx::query("SELECT user_id, revoked_at FROM api_keys WHERE id = $1 FOR UPDATE")
        .bind(key_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?;
    let Some(row) = row else {
        return Err(ApiError::not_found(
            "api_key_not_found",
            "API key não encontrada.",
        ));
    };
    if row.get::<Option<DateTime<Utc>>, _>("revoked_at").is_some() {
        return Err(ApiError::conflict(
            "api_key_revoked",
            "Esta API key já foi revogada.",
        ));
    }
    let user_id: Uuid = row.get("user_id");
    sqlx::query("UPDATE api_keys SET revoked_at = now() WHERE id = $1")
        .bind(key_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;

    let target = key_id.to_string();
    audit::record_tx(
        &state,
        &mut tx,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action: "admin.api_key.revoked",
            target_type: Some("api_key"),
            target_id: Some(&target),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: ua,
            metadata: json!({
                "userId": user_id,
                "reason": reason,
            }),
        },
    )
    .await
    .map_err(|error| ApiError::internal(format!("audit: {error}")))?;
    tx.commit().await.map_err(db_error)?;

    Ok(Json(json!({ "revoked": true, "id": key_id })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn like_escaping_neutralizes_wildcards() {
        assert_eq!(escape_like("abc"), "abc");
        assert_eq!(escape_like("a%_b\\c"), "a\\%\\_b\\\\c");
    }
}
