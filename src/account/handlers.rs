//! Account JSON endpoints consumed by the desktop app today and by the site
//! console later: profile, credits overview, quota, credit ledger and API keys.

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::auth::session::{
    clear_csrf_cookie, clear_session_cookie, legacy_csrf_cookie_expired,
    legacy_session_cookie_expired, resolve_browser_session,
};
use crate::auth::tokens::generate_api_key;
use crate::auth::{require_account_read, require_account_write};
use crate::credits::ledger::list_ledger;
use crate::credits::pricing::MAX_LIMIT_CREDIT_MICROS;
use crate::credits::quota::{load_wallet_snapshot_for_scope, update_limits};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountProfile {
    pub id: Uuid,
    pub email: String,
    pub name: String,
    pub email_verified: bool,
    pub created_at: DateTime<Utc>,
    pub has_password: bool,
    pub auth_methods: Vec<String>,
    pub pending_email: Option<String>,
}

pub async fn load_profile(state: &AppState, user_id: Uuid) -> ApiResult<AccountProfile> {
    let row = sqlx::query(
        "SELECT id, email_enc, name_enc, email_verified_at, created_at, password_hash, pending_email_enc
           FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?
    .ok_or_else(|| ApiError::not_found("account_not_found", "Conta não encontrada."))?;
    let id: Uuid = row.get("id");
    let email_enc: Option<String> = row.get("email_enc");
    let name_enc: Option<String> = row.get("name_enc");
    let email = match email_enc {
        Some(value) => state
            .config
            .crypto
            .decrypt_user_email(id, &value)
            .map_err(|error| ApiError::internal(format!("decrypt email: {error}")))?,
        None => {
            return Err(ApiError::internal(format!(
                "usuário {id} sem e-mail cifrado; execute backfill-encryption"
            )));
        }
    };
    let name = match name_enc {
        Some(value) => state
            .config
            .crypto
            .decrypt_user_name(id, &value)
            .map_err(|error| ApiError::internal(format!("decrypt name: {error}")))?,
        None => String::new(),
    };
    let pending_email = match row.get::<Option<String>, _>("pending_email_enc") {
        Some(value) => Some(
            state
                .config
                .crypto
                .decrypt_user_pending_email(id, &value)
                .map_err(|error| ApiError::internal(format!("decrypt pending email: {error}")))?,
        ),
        None => None,
    };
    let has_password = row.get::<Option<String>, _>("password_hash").is_some();
    let identity_providers: Vec<String> = sqlx::query_scalar(
        "SELECT provider FROM user_identities WHERE user_id = $1 ORDER BY provider",
    )
    .bind(user_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let mut auth_methods = Vec::new();
    if has_password {
        auth_methods.push("password".to_string());
    }
    auth_methods.extend(identity_providers);
    Ok(AccountProfile {
        id,
        email,
        name,
        email_verified: row
            .get::<Option<DateTime<Utc>>, _>("email_verified_at")
            .is_some(),
        created_at: row.get("created_at"),
        has_password,
        auth_methods,
        pending_email,
    })
}

/// Builds the aggregate `overview` payload from the wallet snapshot.
pub async fn build_overview(state: &AppState, user_id: Uuid) -> ApiResult<Value> {
    let profile = load_profile(state, user_id).await?;
    let billing = crate::team::resolve_billing_context(&state.pool, &state.config, user_id).await?;
    let snapshot = load_wallet_snapshot_for_scope(&state.pool, billing.scope())
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let team = crate::team::team_overview_block(state, user_id).await?;
    let active_keys: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::BIGINT FROM api_keys
          WHERE user_id = $1 AND revoked_at IS NULL
            AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(user_id)
    .fetch_one(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let subscription = if billing.is_active_member() {
        None
    } else {
        load_subscription_summary(state, user_id).await?
    };
    let (monthly_limit, monthly_spent, monthly_held, monthly_remaining) =
        if billing.is_active_member() {
            (
                snapshot.member_limit_credit_micros,
                snapshot.member_spent_credit_micros,
                snapshot.member_held_credit_micros,
                snapshot.member_remaining_credit_micros,
            )
        } else {
            (
                snapshot.monthly_limit_credit_micros,
                snapshot.monthly_spent_credit_micros,
                snapshot.monthly_held_credit_micros,
                snapshot.monthly_remaining_credit_micros,
            )
        };
    Ok(json!({
        "account": profile,
        "credits": {
            "balanceMicroCredits": snapshot.balance_credit_micros,
            "heldMicroCredits": snapshot.held_credit_micros,
            "availableMicroCredits": snapshot.available_credit_micros,
            "lowBalance": snapshot.low_balance,
            "lowBalanceThresholdMicroCredits": snapshot.low_balance_threshold_credit_micros,
            "creditValueMicroUsd": state.config.credit_value_micro_usd,
        },
        "quota": {
            "monthlyLimitMicroCredits": monthly_limit,
            "monthlySpentMicroCredits": monthly_spent,
            "monthlyHeldMicroCredits": monthly_held,
            "monthlyRemainingMicroCredits": monthly_remaining,
            "periodStart": snapshot.period.start,
            "periodEnd": snapshot.period.end,
        },
        "team": team,
        "subscription": subscription,
        "apiKeyConfigured": active_keys.0 > 0,
        "billingConfigured": state.config.stripe_configured(),
    }))
}

/// Latest open subscription summary for the account overview (no Stripe IDs).
async fn load_subscription_summary(state: &AppState, user_id: Uuid) -> ApiResult<Option<Value>> {
    let row = sqlx::query(
        "SELECT plan_id, status, current_period_end, cancel_at_period_end
           FROM subscriptions
          WHERE user_id = $1
            AND status NOT IN ('canceled', 'incomplete_expired', 'expired')
          ORDER BY created_at DESC
          LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    Ok(row.map(|row| {
        json!({
            "planId": row.get::<String, _>("plan_id"),
            "status": row.get::<String, _>("status"),
            "currentPeriodEnd": row.get::<Option<DateTime<Utc>>, _>("current_period_end"),
            "cancelAtPeriodEnd": row.get::<bool, _>("cancel_at_period_end"),
        })
    }))
}

/// `GET /v1/account/me`.
pub async fn me(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<AccountProfile>> {
    let auth = require_account_read(&state, &headers, "account:read").await?;
    Ok(Json(load_profile(&state, auth.user_id).await?))
}

/// `GET /v1/account/overview`.
pub async fn overview(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let auth = require_account_read(&state, &headers, "account:read").await?;
    Ok(Json(build_overview(&state, auth.user_id).await?))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuotaPatch {
    #[serde(default)]
    pub monthly_limit_micro_credits: Option<i64>,
    #[serde(default)]
    pub low_balance_threshold_micro_credits: Option<i64>,
}

pub(crate) fn validate_limit(name: &str, value: Option<i64>) -> ApiResult<Option<i64>> {
    match value {
        None => Ok(None),
        Some(amount) if (0..=MAX_LIMIT_CREDIT_MICROS).contains(&amount) => Ok(Some(amount)),
        Some(_) => Err(ApiError::bad_request(
            "invalid_quota",
            format!("{name} fora do intervalo permitido."),
        )),
    }
}

pub(crate) async fn mutation_allowed(
    state: &AppState,
    user_id: Uuid,
    action: &str,
) -> ApiResult<()> {
    let allowed = crate::rate_limit::check_shared(
        &state.pool,
        &state.config.crypto,
        &format!("mutation:{action}:{user_id}"),
        state.config.mutation_rpm,
        std::time::Duration::from_secs(300),
    )
    .await
    .map_err(|error| ApiError::internal(format!("rate limit: {error}")))?;
    if allowed {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Muitas alterações em pouco tempo. Aguarde alguns minutos.",
        ))
    }
}

/// `PATCH /v1/account/quota`.
pub async fn patch_quota(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(patch): Json<QuotaPatch>,
) -> ApiResult<Json<Value>> {
    let auth = require_account_write(&state, &headers, "account:write").await?;
    let billing = crate::team::resolve_billing_context(&state.pool, &state.config, auth.user_id).await?;
    if billing.is_active_member() {
        return Err(ApiError::forbidden(
            "member_quota_managed",
            "A cota mensal do membro é definida pelo owner do time.",
        ));
    }
    mutation_allowed(&state, auth.user_id, "quota").await?;
    let monthly_limit =
        validate_limit("monthlyLimitMicroCredits", patch.monthly_limit_micro_credits)?;
    let low_balance = validate_limit(
        "lowBalanceThresholdMicroCredits",
        patch.low_balance_threshold_micro_credits,
    )?;
    update_limits(&state.pool, auth.user_id, monthly_limit, low_balance)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    crate::audit::record(
        &state,
        Some(auth.user_id),
        "account.quota_updated",
        None,
        None,
        json!({
            "monthlyLimitMicroCredits": monthly_limit,
            "lowBalanceThresholdMicroCredits": low_balance,
        }),
    )
    .await;
    Ok(Json(build_overview(&state, auth.user_id).await?))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LedgerQuery {
    #[serde(default)]
    pub before_id: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
}

/// `GET /v1/account/credits/ledger`.
pub async fn ledger(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<LedgerQuery>,
) -> ApiResult<Json<Value>> {
    let auth = require_account_read(&state, &headers, "account:read").await?;
    let limit = query.limit.unwrap_or(30).clamp(1, 100);
    let items = list_ledger(&state.pool, auth.user_id, query.before_id, limit)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let next_cursor = if items.len() as i64 == limit {
        items.last().map(|entry| entry.id.to_string())
    } else {
        None
    };
    Ok(Json(json!({ "items": items, "nextCursor": next_cursor })))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeyView {
    pub id: Uuid,
    pub name: String,
    pub key_prefix: String,
    pub last_four: String,
    pub scopes: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

fn key_view(row: &sqlx::postgres::PgRow) -> ApiKeyView {
    ApiKeyView {
        id: row.get("id"),
        name: row.get("name"),
        key_prefix: row.get("key_prefix"),
        last_four: row.get("last_four"),
        scopes: row.get("scopes"),
        created_at: row.get("created_at"),
        last_used_at: row.get("last_used_at"),
        expires_at: row.get("expires_at"),
        revoked_at: row.get("revoked_at"),
    }
}

/// `GET /v1/account/api-keys`.
pub async fn list_api_keys(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_account_read(&state, &headers, "keys:read").await?;
    let rows = sqlx::query(
        "SELECT id, name, key_prefix, last_four, scopes, created_at, last_used_at, expires_at, revoked_at
           FROM api_keys
          WHERE user_id = $1 AND revoked_at IS NULL
            AND (expires_at IS NULL OR expires_at > now())
          ORDER BY created_at DESC",
    )
    .bind(auth.user_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let items: Vec<ApiKeyView> = rows.iter().map(key_view).collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
pub struct CreateApiKeyRequest {
    #[serde(default)]
    pub name: String,
}

/// `POST /v1/account/api-keys` — returns the secret exactly once.
pub async fn create_api_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreateApiKeyRequest>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let auth = require_account_write(&state, &headers, "keys:write").await?;
    mutation_allowed(&state, auth.user_id, "api-key-create").await?;
    let profile = load_profile(&state, auth.user_id).await?;
    if !profile.email_verified {
        return Err(ApiError::forbidden(
            "email_unverified",
            "Verifique seu e-mail antes de criar uma API key.",
        ));
    }
    let name = request.name.trim().chars().take(64).collect::<String>();
    if name.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_name",
            "Dê um nome para a API key.",
        ));
    }
    let generated =
        generate_api_key().map_err(|error| ApiError::internal(format!("key: {error}")))?;
    let id = Uuid::new_v4();
    // Lock the user row so concurrent requests cannot both pass the 20-key cap.
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(auth.user_id)
        .execute(&mut *tx)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::BIGINT FROM api_keys
          WHERE user_id = $1 AND revoked_at IS NULL
            AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(auth.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    if count.0 >= 20 {
        return Err(ApiError::conflict(
            "too_many_api_keys",
            "Limite de 20 API keys ativas atingido. Revogue uma antes de criar outra.",
        ));
    }
    let inserted = sqlx::query(
        "INSERT INTO api_keys (id, user_id, name, key_prefix, key_hash, last_four, scopes, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, ARRAY['inference']::TEXT[], now() + interval '365 days')
         RETURNING id, name, key_prefix, last_four, scopes, created_at, last_used_at, expires_at, revoked_at",
    )
    .bind(id)
    .bind(auth.user_id)
    .bind(&name)
    .bind(&generated.prefix)
    .bind(&generated.hash)
    .bind(&generated.last_four)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    tx.commit()
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let view = key_view(&inserted);
    crate::audit::record(
        &state,
        Some(auth.user_id),
        "api_key.created",
        None,
        None,
        json!({ "apiKeyId": id }),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "key": view, "secret": generated.plain })),
    ))
}

/// `DELETE /v1/account/api-keys/{id}`.
pub async fn revoke_api_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(key_id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let auth = require_account_write(&state, &headers, "keys:write").await?;
    mutation_allowed(&state, auth.user_id, "api-key-revoke").await?;
    let result = sqlx::query(
        "UPDATE api_keys SET revoked_at = now()
          WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(key_id)
    .bind(auth.user_id)
    .execute(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found(
            "api_key_not_found",
            "API key não encontrada ou já revogada.",
        ));
    }
    crate::audit::record(
        &state,
        Some(auth.user_id),
        "api_key.revoked",
        None,
        None,
        json!({ "apiKeyId": key_id }),
    )
    .await;
    Ok(Json(json!({ "revoked": true })))
}

/// `POST /v1/auth/logout` — revokes the browser session used by the site
/// console and clears its cookies. Requires the same Origin + CSRF header as
/// every cookie-authenticated mutation; idempotent when already signed out.
pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    if !crate::auth::web_write_allowed(&state, &headers) {
        return Err(ApiError::forbidden(
            "invalid_csrf",
            "Origem ou token CSRF inválido.",
        ));
    }
    let mut user_id = None;
    if let Some((resolved_user_id, token)) = resolve_browser_session(&state, &headers).await? {
        user_id = Some(resolved_user_id);
        crate::auth::session::revoke_browser_session(&state, &token)
            .await
            .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    }
    if let Some(user_id) = user_id {
        crate::audit::record(
            &state,
            Some(user_id),
            "auth.logout",
            None,
            None,
            json!({ "method": "web" }),
        )
        .await;
    }
    let mut response = Json(json!({ "ok": true })).into_response();
    for cookie in [
        clear_session_cookie(&state.config.public_api_url),
        clear_csrf_cookie(&state.config.public_api_url),
        legacy_session_cookie_expired(),
        legacy_csrf_cookie_expired(),
    ] {
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response.headers_mut().insert(
        HeaderName::from_static("clear-site-data"),
        HeaderValue::from_static("\"cache\", \"cookies\", \"storage\""),
    );
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_validation_bounds() {
        assert_eq!(validate_limit("x", None).unwrap(), None);
        assert_eq!(validate_limit("x", Some(0)).unwrap(), Some(0));
        assert_eq!(
            validate_limit("x", Some(MAX_LIMIT_CREDIT_MICROS)).unwrap(),
            Some(MAX_LIMIT_CREDIT_MICROS)
        );
        assert!(validate_limit("x", Some(MAX_LIMIT_CREDIT_MICROS + 1)).is_err());
        assert!(validate_limit("x", Some(-1)).is_err());
    }
}
