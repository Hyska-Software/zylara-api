//! Admin user directory, detail view and account lifecycle actions.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::account::deletion::delete_user_account_tx;
use crate::admin::audit::{self, AdminAudit};
use crate::admin::session::{
    admin_mutation_allowed, require_admin_read, require_admin_write, require_recent_reauth,
};
use crate::admin::{normalize_reason, resolve_client_ip, user_agent};
use crate::credits::quota::load_wallet_snapshot;
use crate::error::{ApiError, ApiResult};
use crate::logging::RequestId;
use crate::state::AppState;

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UsersQuery {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub verified: Option<bool>,
    #[serde(default)]
    pub page: Option<i64>,
    #[serde(default)]
    pub per_page: Option<i64>,
}

fn mask_email(email: &str) -> String {
    let Some((local, domain)) = email.split_once('@') else {
        return "***".to_string();
    };
    let first = local
        .chars()
        .next()
        .map(|c| c.to_string())
        .unwrap_or_default();
    format!("{first}***@{domain}")
}

fn decrypt_optional_email(state: &AppState, user_id: Uuid, enc: Option<&str>) -> Option<String> {
    let enc = enc?;
    state.config.crypto.decrypt_user_email(user_id, enc).ok()
}

fn decrypt_optional_name(state: &AppState, user_id: Uuid, enc: Option<&str>) -> String {
    enc.and_then(|value| state.config.crypto.decrypt_user_name(user_id, value).ok())
        .unwrap_or_default()
}

fn db_error(error: sqlx::Error) -> ApiError {
    ApiError::internal(format!("db: {error}"))
}

/// `GET /v1/admin/users` — exact e-mail or UUID search; no fuzzy name search
/// because names are encrypted at rest.
pub async fn list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<UsersQuery>,
) -> ApiResult<Json<Value>> {
    require_admin_read(&state, &headers).await?;

    let status_filter = match query.status.as_deref().map(str::trim).unwrap_or("all") {
        "" | "all" => None,
        "active" => Some("active"),
        "suspended" => Some("suspended"),
        "deleted" => Some("deleted"),
        _ => {
            return Err(ApiError::bad_request(
                "invalid_filter",
                "Filtro de status inválido.",
            ));
        }
    };
    let mut search_id: Option<Uuid> = None;
    let mut search_hash: Option<String> = None;
    if let Some(raw) = query
        .query
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        if raw.len() > 320 {
            return Err(ApiError::bad_request(
                "invalid_filter",
                "Busque por um e-mail completo ou ID de usuário.",
            ));
        }
        if let Ok(id) = Uuid::parse_str(raw) {
            search_id = Some(id);
        } else if raw.contains('@') {
            search_hash = Some(state.config.crypto.email_hash(raw));
        } else {
            return Err(ApiError::bad_request(
                "invalid_filter",
                "Busque por um e-mail completo ou ID de usuário.",
            ));
        }
    }
    let page = query.page.unwrap_or(1).clamp(1, 1_000_000);
    let per_page = query.per_page.unwrap_or(25).clamp(1, 100);
    let offset = (page - 1).saturating_mul(per_page);

    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT
           FROM users u
          WHERE ($1::text IS NULL OR u.status = $1)
            AND ($2::uuid IS NULL OR u.id = $2)
            AND ($3::text IS NULL OR u.email_hash = $3)
            AND ($4::boolean IS NULL
                 OR ($4 = TRUE AND u.email_verified_at IS NOT NULL)
                 OR ($4 = FALSE AND u.email_verified_at IS NULL))",
    )
    .bind(status_filter)
    .bind(search_id)
    .bind(search_hash.as_deref())
    .bind(query.verified)
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;

    let rows = sqlx::query(
        "SELECT u.id, u.email_enc, u.name_enc, u.status, u.email_verified_at, u.created_at,
                COALESCE(w.balance_micro_usd, 0)::BIGINT AS balance_micros,
                COALESCE((
                    SELECT SUM(h.amount_micro_usd)
                      FROM credit_holds h
                     WHERE h.user_id = u.id AND h.status = 'held' AND h.expires_at > now()
                ), 0)::BIGINT AS held_micros,
                (
                    SELECT COUNT(*)::BIGINT
                      FROM api_keys k
                     WHERE k.user_id = u.id AND k.revoked_at IS NULL
                       AND (k.expires_at IS NULL OR k.expires_at > now())
                ) AS active_api_keys
           FROM users u
           LEFT JOIN wallets w ON w.user_id = u.id
          WHERE ($1::text IS NULL OR u.status = $1)
            AND ($2::uuid IS NULL OR u.id = $2)
            AND ($3::text IS NULL OR u.email_hash = $3)
            AND ($4::boolean IS NULL
                 OR ($4 = TRUE AND u.email_verified_at IS NOT NULL)
                 OR ($4 = FALSE AND u.email_verified_at IS NULL))
          ORDER BY u.created_at DESC, u.id DESC
          LIMIT $5 OFFSET $6",
    )
    .bind(status_filter)
    .bind(search_id)
    .bind(search_hash.as_deref())
    .bind(query.verified)
    .bind(per_page)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;

    let items: Vec<Value> = rows
        .iter()
        .map(|row| {
            let id: Uuid = row.get("id");
            let status: String = row.get("status");
            let deleted = status == "deleted";
            let email_enc: Option<String> = row.get("email_enc");
            let name_enc: Option<String> = row.get("name_enc");
            let email_masked = if deleted {
                None
            } else {
                decrypt_optional_email(&state, id, email_enc.as_deref()).map(|email| mask_email(&email))
            };
            let name = if deleted {
                String::new()
            } else {
                decrypt_optional_name(&state, id, name_enc.as_deref())
            };
            let balance: i64 = row.get("balance_micros");
            let held: i64 = row.get("held_micros");
            json!({
                "id": id,
                "emailMasked": email_masked,
                "name": name,
                "status": status,
                "emailVerified": row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("email_verified_at").is_some(),
                "createdAt": row.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                "balanceMicros": balance,
                "availableMicros": balance.saturating_sub(held),
                "activeApiKeys": row.get::<i64, _>("active_api_keys"),
            })
        })
        .collect();

    Ok(Json(json!({
        "items": items,
        "page": page,
        "perPage": per_page,
        "total": total,
    })))
}

async fn load_api_keys(state: &AppState, user_id: Uuid) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT id, name, key_prefix, last_four, scopes, created_at, last_used_at,
                expires_at, revoked_at
           FROM api_keys
          WHERE user_id = $1
          ORDER BY created_at DESC
          LIMIT 50",
    )
    .bind(user_id)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    Ok(rows
        .iter()
        .map(|row| {
            json!({
                "id": row.get::<Uuid, _>("id"),
                "name": row.get::<String, _>("name"),
                "keyPrefix": row.get::<String, _>("key_prefix"),
                "lastFour": row.get::<String, _>("last_four"),
                "scopes": row.get::<Vec<String>, _>("scopes"),
                "createdAt": row.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                "lastUsedAt": row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("last_used_at"),
                "expiresAt": row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("expires_at"),
                "revokedAt": row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("revoked_at"),
            })
        })
        .collect())
}

async fn load_sessions(state: &AppState, user_id: Uuid) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT id, user_agent, created_at, last_seen_at, expires_at
           FROM browser_sessions
          WHERE user_id = $1
            AND revoked_at IS NULL
            AND expires_at > now()
            AND last_seen_at > now() - interval '7 days'
          ORDER BY last_seen_at DESC
          LIMIT 20",
    )
    .bind(user_id)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    Ok(rows
        .iter()
        .map(|row| {
            json!({
                "id": row.get::<Uuid, _>("id"),
                "userAgent": row.get::<Option<String>, _>("user_agent").map(|value| value.chars().take(240).collect::<String>()),
                "createdAt": row.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                "lastSeenAt": row.get::<chrono::DateTime<chrono::Utc>, _>("last_seen_at"),
                "expiresAt": row.get::<chrono::DateTime<chrono::Utc>, _>("expires_at"),
            })
        })
        .collect())
}

async fn load_user_detail(state: &AppState, user_id: Uuid) -> ApiResult<Value> {
    let row = sqlx::query(
        "SELECT id, email_enc, name_enc, email_verified_at, created_at, updated_at,
                password_hash, pending_email_enc, pending_email_requested_at, status
           FROM users
          WHERE id = $1",
    )
    .bind(user_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Err(ApiError::not_found(
            "user_not_found",
            "Usuário não encontrado.",
        ));
    };
    let status: String = row.get("status");
    if status == "deleted" {
        return Err(ApiError::conflict(
            "user_deleted",
            "Esta conta foi excluída e os dados pessoais foram removidos.",
        ));
    }
    let email_enc: Option<String> = row.get("email_enc");
    let Some(email_enc) = email_enc else {
        return Err(ApiError::internal(format!(
            "usuário {user_id} sem e-mail cifrado"
        )));
    };
    let email = state
        .config
        .crypto
        .decrypt_user_email(user_id, &email_enc)
        .map_err(|error| ApiError::internal(format!("decrypt email: {error}")))?;
    let name_enc: Option<String> = row.get("name_enc");
    let name = name_enc
        .as_deref()
        .map(|value| {
            state
                .config
                .crypto
                .decrypt_user_name(user_id, value)
                .map_err(|error| ApiError::internal(format!("decrypt name: {error}")))
        })
        .transpose()?
        .unwrap_or_default();
    let pending_email = row
        .get::<Option<String>, _>("pending_email_enc")
        .as_deref()
        .map(|value| {
            state
                .config
                .crypto
                .decrypt_user_pending_email(user_id, value)
                .map_err(|error| ApiError::internal(format!("decrypt pending email: {error}")))
        })
        .transpose()?;

    let has_password = row.get::<Option<String>, _>("password_hash").is_some();
    let providers: Vec<String> = sqlx::query_scalar(
        "SELECT provider FROM user_identities WHERE user_id = $1 ORDER BY provider",
    )
    .bind(user_id)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    let mut auth_methods = Vec::new();
    if has_password {
        auth_methods.push("password".to_string());
    }
    auth_methods.extend(providers);

    let snapshot = load_wallet_snapshot(&state.pool, user_id)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let active_sessions: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT
           FROM browser_sessions
          WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()
            AND last_seen_at > now() - interval '7 days'",
    )
    .bind(user_id)
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;
    let usage = sqlx::query(
        "SELECT COUNT(*)::BIGINT AS requests,
                COUNT(*) FILTER (WHERE status <> 'completed')::BIGINT AS failed_requests,
                COALESCE(SUM(input_tokens), 0)::BIGINT AS input_tokens,
                COALESCE(SUM(output_tokens), 0)::BIGINT AS output_tokens,
                COALESCE(SUM(cost_micro_usd), 0)::BIGINT AS cost_micros
           FROM usage_records
          WHERE user_id = $1 AND created_at >= now() - interval '30 days'",
    )
    .bind(user_id)
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;

    let api_keys = load_api_keys(state, user_id).await?;
    let sessions = load_sessions(state, user_id).await?;
    Ok(json!({
        "user": {
            "id": user_id,
            "email": email,
            "name": name,
            "status": status,
            "emailVerified": row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("email_verified_at").is_some(),
            "createdAt": row.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
            "updatedAt": row.get::<chrono::DateTime<chrono::Utc>, _>("updated_at"),
            "hasPassword": has_password,
            "authMethods": auth_methods,
            "pendingEmail": pending_email,
            "pendingEmailRequestedAt": row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("pending_email_requested_at"),
        },
        "credits": {
            "balanceMicros": snapshot.balance_micro_usd,
            "heldMicros": snapshot.held_micro_usd,
            "availableMicros": snapshot.available_micro_usd,
            "currency": state.config.credit_currency,
            "lowBalance": snapshot.low_balance,
            "lowBalanceThresholdMicros": snapshot.low_balance_threshold_micro_usd,
        },
        "quota": {
            "monthlyLimitMicros": snapshot.monthly_limit_micro_usd,
            "monthlySpentMicros": snapshot.monthly_spent_micro_usd,
            "monthlyHeldMicros": snapshot.monthly_held_micro_usd,
            "monthlyRemainingMicros": snapshot.monthly_remaining_micro_usd,
            "periodStart": snapshot.period.start,
            "periodEnd": snapshot.period.end,
        },
        "usage30d": {
            "requests": usage.get::<i64, _>("requests"),
            "failedRequests": usage.get::<i64, _>("failed_requests"),
            "inputTokens": usage.get::<i64, _>("input_tokens"),
            "outputTokens": usage.get::<i64, _>("output_tokens"),
            "costMicros": usage.get::<i64, _>("cost_micros"),
        },
        "counts": {
            "activeSessions": active_sessions,
            "apiKeys": api_keys.len(),
        },
        "apiKeys": api_keys,
        "sessions": sessions,
    }))
}

/// `GET /v1/admin/users/{id}`.
pub async fn get_user(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_read(&state, &headers).await?;
    let detail = load_user_detail(&state, user_id).await?;
    let ip = resolve_client_ip(&state, &headers, peer);
    let target = user_id.to_string();
    audit::record(
        &state,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action: "admin.user.viewed",
            target_type: Some("user"),
            target_id: Some(&target),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: user_agent(&headers),
            metadata: json!({}),
        },
    )
    .await;
    Ok(Json(detail))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct StatusPatch {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub reason: String,
}

async fn lock_active_user_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
) -> ApiResult<String> {
    let row = sqlx::query("SELECT status FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_error)?;
    let Some(row) = row else {
        return Err(ApiError::not_found(
            "user_not_found",
            "Usuário não encontrado.",
        ));
    };
    let status: String = row.get("status");
    if status == "deleted" {
        return Err(ApiError::conflict(
            "user_deleted",
            "Esta conta foi excluída.",
        ));
    }
    Ok(status)
}

/// `PATCH /v1/admin/users/{id}/status` — suspend or reactivate an account.
pub async fn update_status(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    Json(patch): Json<StatusPatch>,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_write(&state, &headers).await?;
    require_recent_reauth(&state, &auth)?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    let target_status = patch.status.trim();
    if !matches!(target_status, "active" | "suspended") {
        return Err(ApiError::bad_request(
            "invalid_filter",
            "Status administrativo inválido.",
        ));
    }
    let reason = normalize_reason(&patch.reason)?;
    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    let previous = lock_active_user_tx(&mut tx, user_id).await?;
    sqlx::query("UPDATE users SET status = $2, updated_at = now() WHERE id = $1")
        .bind(user_id)
        .bind(target_status)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    if target_status == "suspended" {
        sqlx::query(
            "UPDATE browser_sessions SET revoked_at = now()
              WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        sqlx::query(
            "UPDATE oauth_access_tokens SET revoked_at = now()
              WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        sqlx::query(
            "UPDATE oauth_refresh_tokens SET revoked_at = now()
              WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    }
    let target = user_id.to_string();
    audit::record_tx(
        &state,
        &mut tx,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action: "admin.user.status_changed",
            target_type: Some("user"),
            target_id: Some(&target),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: ua,
            metadata: json!({
                "from": previous,
                "to": target_status,
                "reason": reason,
            }),
        },
    )
    .await
    .map_err(|error| ApiError::internal(format!("audit: {error}")))?;
    tx.commit().await.map_err(db_error)?;

    Ok(Json(json!({
        "user": { "id": user_id, "status": target_status },
        "changed": previous != target_status,
    })))
}

/// `POST /v1/admin/users/{id}/revoke-sessions`.
pub async fn revoke_sessions(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_write(&state, &headers).await?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    let _ = lock_active_user_tx(&mut tx, user_id).await?;
    let browser = sqlx::query(
        "UPDATE browser_sessions SET revoked_at = now()
          WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?
    .rows_affected();
    let access = sqlx::query(
        "UPDATE oauth_access_tokens SET revoked_at = now()
          WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?
    .rows_affected();
    let refresh = sqlx::query(
        "UPDATE oauth_refresh_tokens SET revoked_at = now()
          WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?
    .rows_affected();
    let target = user_id.to_string();
    audit::record_tx(
        &state,
        &mut tx,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action: "admin.user.sessions_revoked",
            target_type: Some("user"),
            target_id: Some(&target),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: ua,
            metadata: json!({
                "browserSessions": browser,
                "oauthAccessTokens": access,
                "oauthRefreshTokens": refresh,
            }),
        },
    )
    .await
    .map_err(|error| ApiError::internal(format!("audit: {error}")))?;
    tx.commit().await.map_err(db_error)?;

    Ok(Json(json!({
        "revokedBrowserSessions": browser,
        "revokedAccessTokens": access,
        "revokedRefreshTokens": refresh,
    })))
}

/// `POST /v1/admin/users/{id}/revoke-api-keys`.
pub async fn revoke_api_keys(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_write(&state, &headers).await?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    let _ = lock_active_user_tx(&mut tx, user_id).await?;
    let revoked = sqlx::query(
        "UPDATE api_keys SET revoked_at = now()
          WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?
    .rows_affected();
    let target = user_id.to_string();
    audit::record_tx(
        &state,
        &mut tx,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action: "admin.user.api_keys_revoked",
            target_type: Some("user"),
            target_id: Some(&target),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: ua,
            metadata: json!({ "revoked": revoked }),
        },
    )
    .await
    .map_err(|error| ApiError::internal(format!("audit: {error}")))?;
    tx.commit().await.map_err(db_error)?;
    Ok(Json(json!({ "revoked": revoked })))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DeleteUserRequest {
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub confirm_email: String,
}

/// `DELETE /v1/admin/users/{id}` — scrubs PII after e-mail confirmation and a
/// recent two-key reauthentication.
pub async fn delete_user(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    Json(request): Json<DeleteUserRequest>,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_write(&state, &headers).await?;
    require_recent_reauth(&state, &auth)?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    let reason = normalize_reason(&request.reason)?;

    let row = sqlx::query("SELECT status, email_enc FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(db_error)?;
    let Some(row) = row else {
        return Err(ApiError::not_found(
            "user_not_found",
            "Usuário não encontrado.",
        ));
    };
    if row.get::<String, _>("status") == "deleted" {
        return Err(ApiError::conflict(
            "user_deleted",
            "Esta conta já foi excluída.",
        ));
    }
    let email_enc: Option<String> = row.get("email_enc");
    let Some(email_enc) = email_enc else {
        return Err(ApiError::internal(format!(
            "usuário {user_id} sem e-mail cifrado"
        )));
    };
    let email = state
        .config
        .crypto
        .decrypt_user_email(user_id, &email_enc)
        .map_err(|error| ApiError::internal(format!("decrypt email: {error}")))?;
    if request.confirm_email.trim().to_ascii_lowercase() != email.to_ascii_lowercase() {
        return Err(ApiError::bad_request(
            "invalid_confirmation",
            "O e-mail de confirmação não corresponde ao da conta.",
        ));
    }

    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);
    let mut tx = state.pool.begin().await.map_err(db_error)?;
    let _ = lock_active_user_tx(&mut tx, user_id).await?;
    delete_user_account_tx(&mut tx, user_id)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let target = user_id.to_string();
    audit::record_tx(
        &state,
        &mut tx,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action: "admin.user.deleted",
            target_type: Some("user"),
            target_id: Some(&target),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: ua,
            metadata: json!({ "reason": reason }),
        },
    )
    .await
    .map_err(|error| ApiError::internal(format!("audit: {error}")))?;
    tx.commit().await.map_err(db_error)?;

    crate::audit::record(
        &state,
        Some(user_id),
        "account.deleted",
        Some(&ip),
        ua,
        json!({ "method": "admin", "adminId": auth.admin.id }),
    )
    .await;
    Ok(Json(json!({ "deleted": true })))
}
