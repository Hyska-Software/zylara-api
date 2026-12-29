//! Account JSON endpoints consumed by the desktop app today and by the site
//! console later: profile, credits overview, quota, credit ledger and API keys.

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Deserializer, Serialize};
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

const DEFAULT_API_KEY_LIFETIME_DAYS: i64 = 365;
const MIN_API_KEY_EXPIRY_LEAD_SECS: i64 = 300;

fn deserialize_double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

fn normalize_api_key_name(raw: &str) -> ApiResult<String> {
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

fn parse_api_key_expiry(raw: &str, now: DateTime<Utc>) -> ApiResult<DateTime<Utc>> {
    let expires_at = DateTime::parse_from_rfc3339(raw.trim())
        .map(|value| value.with_timezone(&Utc))
        .map_err(|_| {
            ApiError::bad_request(
                "invalid_expiry",
                "Informe uma data de expiração válida em formato ISO 8601.",
            )
        })?;
    if expires_at < now + Duration::seconds(MIN_API_KEY_EXPIRY_LEAD_SECS) {
        return Err(ApiError::bad_request(
            "invalid_expiry",
            "A expiração precisa estar pelo menos 5 minutos no futuro.",
        ));
    }
    Ok(expires_at)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeyView {
    pub id: Uuid,
    pub name: String,
    pub key_prefix: String,
    pub last_four: String,
    pub scopes: Vec<String>,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

fn key_view(row: &sqlx::postgres::PgRow, now: DateTime<Utc>) -> ApiKeyView {
    let expires_at: Option<DateTime<Utc>> = row.get("expires_at");
    let admin_disabled_at: Option<DateTime<Utc>> = row.get("admin_disabled_at");
    let status = if expires_at.is_some_and(|expires| expires <= now) {
        "expired"
    } else if admin_disabled_at.is_some() {
        "disabled"
    } else {
        "active"
    };
    ApiKeyView {
        id: row.get("id"),
        name: row.get("name"),
        key_prefix: row.get("key_prefix"),
        last_four: row.get("last_four"),
        scopes: row.get("scopes"),
        status: status.to_string(),
        created_at: row.get("created_at"),
        last_used_at: row.get("last_used_at"),
        expires_at,
        revoked_at: row.get("revoked_at"),
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeysQuery {
    #[serde(default)]
    pub include_expired: bool,
}

/// `GET /v1/account/api-keys`.
pub async fn list_api_keys(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ApiKeysQuery>,
) -> ApiResult<Json<Value>> {
    let auth = require_account_read(&state, &headers, "keys:read").await?;
    let now = Utc::now();
    let rows = sqlx::query(
        "SELECT id, name, key_prefix, last_four, scopes, created_at, last_used_at,
                expires_at, revoked_at, admin_disabled_at
           FROM api_keys
          WHERE user_id = $1 AND revoked_at IS NULL
            AND ($2 OR expires_at IS NULL OR expires_at > now())
          ORDER BY (expires_at IS NOT NULL AND expires_at <= now()) ASC, created_at DESC",
    )
    .bind(auth.user_id)
    .bind(query.include_expired)
    .fetch_all(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let items: Vec<ApiKeyView> = rows.iter().map(|row| key_view(row, now)).collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateApiKeyRequest {
    #[serde(default)]
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub expires_at: Option<Option<String>>,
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
    let now = Utc::now();
    let name = normalize_api_key_name(&request.name)?;
    let expires_at = match request.expires_at {
        None => Some(now + Duration::days(DEFAULT_API_KEY_LIFETIME_DAYS)),
        Some(None) => None,
        Some(Some(raw)) => Some(parse_api_key_expiry(&raw, now)?),
    };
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
         VALUES ($1, $2, $3, $4, $5, $6, ARRAY['inference']::TEXT[], $7)
         RETURNING id, name, key_prefix, last_four, scopes, created_at, last_used_at,
                   expires_at, revoked_at, admin_disabled_at",
    )
    .bind(id)
    .bind(auth.user_id)
    .bind(&name)
    .bind(&generated.prefix)
    .bind(&generated.hash)
    .bind(&generated.last_four)
    .bind(expires_at)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    tx.commit()
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let view = key_view(&inserted, now);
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

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpdateApiKeyRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub expires_at: Option<Option<String>>,
}

/// `PATCH /v1/account/api-keys/{id}` — rename and/or change expiry.
pub async fn update_api_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(key_id): Path<Uuid>,
    Json(request): Json<UpdateApiKeyRequest>,
) -> ApiResult<Json<Value>> {
    let auth = require_account_write(&state, &headers, "keys:write").await?;
    mutation_allowed(&state, auth.user_id, "api-key-update").await?;
    if request.name.is_none() && request.expires_at.is_none() {
        return Err(ApiError::bad_request(
            "invalid_update",
            "Informe ao menos uma alteração para salvar.",
        ));
    }
    let now = Utc::now();
    let name_patch = match request.name.as_deref() {
        Some(raw) => Some(normalize_api_key_name(raw)?),
        None => None,
    };
    let expires_at_patch = match request.expires_at {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) => Some(Some(parse_api_key_expiry(&raw, now)?)),
    };

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let row = sqlx::query(
        "SELECT name, expires_at, admin_disabled_at, revoked_at
           FROM api_keys
          WHERE id = $1 AND user_id = $2
          FOR UPDATE",
    )
    .bind(key_id)
    .bind(auth.user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let Some(row) = row else {
        return Err(ApiError::not_found(
            "api_key_not_found",
            "API key não encontrada ou já revogada.",
        ));
    };
    if row.get::<Option<DateTime<Utc>>, _>("revoked_at").is_some() {
        return Err(ApiError::not_found(
            "api_key_not_found",
            "API key não encontrada ou já revogada.",
        ));
    }
    let old_expires_at: Option<DateTime<Utc>> = row.get("expires_at");
    if old_expires_at.is_some_and(|expires| expires <= now) {
        return Err(ApiError::conflict(
            "api_key_expired",
            "API key expirada não pode ser reativada. Crie uma nova.",
        ));
    }
    if row
        .get::<Option<DateTime<Utc>>, _>("admin_disabled_at")
        .is_some()
    {
        return Err(ApiError::forbidden(
            "api_key_disabled",
            "Esta API key foi desativada por um administrador.",
        ));
    }
    let old_name: String = row.get("name");
    let new_name = name_patch.unwrap_or(old_name);
    let new_expires_at = expires_at_patch.unwrap_or(old_expires_at);
    let updated = sqlx::query(
        "UPDATE api_keys
            SET name = $2, expires_at = $3
          WHERE id = $1
          RETURNING id, name, key_prefix, last_four, scopes, created_at, last_used_at,
                    expires_at, revoked_at, admin_disabled_at",
    )
    .bind(key_id)
    .bind(&new_name)
    .bind(new_expires_at)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    tx.commit()
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let view = key_view(&updated, Utc::now());
    crate::audit::record(
        &state,
        Some(auth.user_id),
        "api_key.updated",
        None,
        None,
        json!({
            "apiKeyId": key_id,
            "name": view.name,
            "expiresAt": view.expires_at,
        }),
    )
    .await;
    Ok(Json(json!({ "key": view })))
}

/// `POST /v1/account/api-keys/{id}/rotate` — replaces the secret in place.
pub async fn rotate_api_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(key_id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let auth = require_account_write(&state, &headers, "keys:write").await?;
    mutation_allowed(&state, auth.user_id, "api-key-rotate").await?;
    let generated =
        generate_api_key().map_err(|error| ApiError::internal(format!("key: {error}")))?;
    let now = Utc::now();
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let row = sqlx::query(
        "SELECT expires_at, admin_disabled_at, revoked_at
           FROM api_keys
          WHERE id = $1 AND user_id = $2
          FOR UPDATE",
    )
    .bind(key_id)
    .bind(auth.user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let Some(row) = row else {
        return Err(ApiError::not_found(
            "api_key_not_found",
            "API key não encontrada ou já revogada.",
        ));
    };
    if row.get::<Option<DateTime<Utc>>, _>("revoked_at").is_some() {
        return Err(ApiError::not_found(
            "api_key_not_found",
            "API key não encontrada ou já revogada.",
        ));
    }
    if row
        .get::<Option<DateTime<Utc>>, _>("expires_at")
        .is_some_and(|expires| expires <= now)
    {
        return Err(ApiError::conflict(
            "api_key_expired",
            "API key expirada não pode ser rotacionada. Crie uma nova.",
        ));
    }
    if row
        .get::<Option<DateTime<Utc>>, _>("admin_disabled_at")
        .is_some()
    {
        return Err(ApiError::forbidden(
            "api_key_disabled",
            "Esta API key foi desativada por um administrador.",
        ));
    }
    let updated = sqlx::query(
        "UPDATE api_keys
            SET key_prefix = $2, key_hash = $3, last_four = $4, last_used_at = NULL
          WHERE id = $1
          RETURNING id, name, key_prefix, last_four, scopes, created_at, last_used_at,
                    expires_at, revoked_at, admin_disabled_at",
    )
    .bind(key_id)
    .bind(&generated.prefix)
    .bind(&generated.hash)
    .bind(&generated.last_four)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    tx.commit()
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let view = key_view(&updated, Utc::now());
    crate::audit::record(
        &state,
        Some(auth.user_id),
        "api_key.rotated",
        None,
        None,
        json!({ "apiKeyId": key_id }),
    )
    .await;
    Ok(Json(json!({
        "key": view,
        "secret": generated.plain,
    })))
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

    #[test]
    fn api_key_create_distinguishes_omitted_null_and_explicit_expiry() {
        let omitted: CreateApiKeyRequest =
            serde_json::from_value(json!({ "name": "Padrão" })).unwrap();
        assert!(omitted.expires_at.is_none());

        let never: CreateApiKeyRequest =
            serde_json::from_value(json!({ "name": "Eterna", "expiresAt": null })).unwrap();
        assert_eq!(never.expires_at, Some(None));

        let explicit: CreateApiKeyRequest = serde_json::from_value(json!({
            "name": "Curta",
            "expiresAt": "2030-01-02T03:04:05Z"
        }))
        .unwrap();
        assert_eq!(
            explicit.expires_at,
            Some(Some("2030-01-02T03:04:05Z".to_string()))
        );
    }

    #[test]
    fn api_key_name_and_expiry_are_validated() {
        assert_eq!(
            normalize_api_key_name("  Notebook do trabalho  ").unwrap(),
            "Notebook do trabalho"
        );
        assert!(normalize_api_key_name("   ").is_err());
        assert!(normalize_api_key_name(&"a".repeat(65)).is_err());
        assert!(normalize_api_key_name("nome\u{0007}inválido").is_err());

        let now = DateTime::parse_from_rfc3339("2026-12-29T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let exact_minimum = (now + Duration::minutes(5)).to_rfc3339();
        assert_eq!(
            parse_api_key_expiry(&exact_minimum, now).unwrap(),
            now + Duration::minutes(5)
        );
        let too_soon = (now + Duration::minutes(4)).to_rfc3339();
        let error = parse_api_key_expiry(&too_soon, now).unwrap_err();
        assert_eq!(error.code, "invalid_expiry");
        assert!(parse_api_key_expiry("not-a-date", now).is_err());
    }
}
