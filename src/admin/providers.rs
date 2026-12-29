//! Admin management of upstream provider API keys.
//!
//! Route handlers never return or log raw secrets: creation accepts the secret
//! once, encrypts it with AES-256-GCM (per-row AAD) and stores only a masked
//! hint (`keyPrefix`/`lastFour`) plus an HMAC fingerprint. Mutations require a
//! recent admin reauthentication, per-admin mutation rate limit and transaction
//! audit, and invalidate the local key-pool cache immediately.

use std::collections::HashMap;
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::admin::audit::{self, AdminAudit};
use crate::admin::models::load_overrides;
use crate::admin::session::{
    admin_mutation_allowed, require_admin_read, require_admin_write_owner, require_recent_reauth,
};
use crate::admin::{resolve_client_ip, user_agent};
use crate::error::{ApiError, ApiResult};
use crate::logging::RequestId;
use crate::state::AppState;
use crate::upstream_keys::{
    import_env_keys, key_hint, normalize_key_label, normalize_key_secret, MAX_KEYS_PER_UPSTREAM,
};

const KEY_SELECT: &str = "SELECT k.id, k.upstream, k.label, k.source, k.key_prefix,
        k.key_last_four, k.status, k.created_at, k.updated_at, k.disabled_at,
        k.last_used_at, k.last_success_at, k.last_error_at, k.last_error_code,
        k.consecutive_failures, k.cooldown_until, a.label AS created_by_label
   FROM upstream_api_keys k
   LEFT JOIN admin_users a ON a.id = k.created_by";

fn db_error(error: sqlx::Error) -> ApiError {
    ApiError::internal(format!("db: {error}"))
}

fn key_json(row: &PgRow, now: DateTime<Utc>) -> Value {
    let status: String = row.get("status");
    let cooldown_until: Option<DateTime<Utc>> = row.get("cooldown_until");
    let cooling_down = status == "active" && cooldown_until.is_some_and(|until| until > now);
    json!({
        "id": row.get::<Uuid, _>("id"),
        "upstream": row.get::<String, _>("upstream"),
        "label": row.get::<String, _>("label"),
        "source": row.get::<String, _>("source"),
        "keyPrefix": row.get::<String, _>("key_prefix"),
        "lastFour": row.get::<String, _>("key_last_four"),
        "status": status,
        "createdAt": row.get::<DateTime<Utc>, _>("created_at"),
        "createdByLabel": row.get::<Option<String>, _>("created_by_label"),
        "lastUsedAt": row.get::<Option<DateTime<Utc>>, _>("last_used_at"),
        "lastSuccessAt": row.get::<Option<DateTime<Utc>>, _>("last_success_at"),
        "lastErrorAt": row.get::<Option<DateTime<Utc>>, _>("last_error_at"),
        "lastErrorCode": row.get::<Option<String>, _>("last_error_code"),
        "consecutiveFailures": row.get::<i32, _>("consecutive_failures"),
        "cooldownUntil": cooldown_until,
        "coolingDown": cooling_down,
    })
}

async fn load_key_json(pool: &PgPool, upstream: &str, key_id: Uuid) -> ApiResult<Value> {
    let sql = format!("{KEY_SELECT} WHERE k.id = $1 AND k.upstream = $2");
    let row = sqlx::query(&sql)
        .bind(key_id)
        .bind(upstream)
        .fetch_optional(pool)
        .await
        .map_err(db_error)?
        .ok_or_else(|| {
            ApiError::not_found(
                "provider_key_not_found",
                "Chave de provedor não encontrada.",
            )
        })?;
    Ok(key_json(&row, Utc::now()))
}

fn provider_for<'a>(
    state: &'a AppState,
    upstream_id: &str,
) -> ApiResult<&'a crate::config::UpstreamConfig> {
    state.config.upstream(upstream_id.trim()).ok_or_else(|| {
        ApiError::not_found(
            "provider_not_configured",
            "Provedor não configurado no servidor.",
        )
    })
}

/// `GET /v1/admin/providers` — providers, key metadata, pool limits.
pub async fn list_providers(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    require_admin_read(&state, &headers).await?;
    if let Err(error) = import_env_keys(&state.pool, &state.config).await {
        tracing::warn!(error = %error, "admin providers: falha ao importar chaves de ambiente");
    }
    let overrides = load_overrides(&state).await?;
    let sql =
        format!("{KEY_SELECT} WHERE k.status <> 'revoked' ORDER BY k.upstream, k.created_at, k.id");
    let rows = sqlx::query(&sql)
        .fetch_all(&state.pool)
        .await
        .map_err(db_error)?;
    let now = Utc::now();
    let mut by_upstream: HashMap<String, Vec<Value>> = HashMap::new();
    for row in &rows {
        let upstream: String = row.get("upstream");
        by_upstream
            .entry(upstream)
            .or_default()
            .push(key_json(row, now));
    }

    let mut providers = Vec::with_capacity(state.config.upstreams.len());
    for upstream in &state.config.upstreams {
        let admin_enabled = overrides.get(&upstream.id).copied().unwrap_or(true);
        let keys = by_upstream.remove(&upstream.id).unwrap_or_default();
        let active = keys.iter().filter(|key| key["status"] == "active").count();
        let cooling = keys.iter().filter(|key| key["coolingDown"] == true).count();
        let disabled = keys
            .iter()
            .filter(|key| key["status"] == "disabled")
            .count();
        let ready = active.saturating_sub(cooling);
        providers.push(json!({
            "id": upstream.id,
            "protocol": upstream.protocol,
            "configuredEnabled": upstream.enabled,
            "adminEnabled": admin_enabled,
            "effectiveEnabled": upstream.enabled && admin_enabled,
            "envKeyVar": upstream.api_key_env,
            "keys": keys,
            "counts": {
                "active": active,
                "ready": ready,
                "coolingDown": cooling,
                "disabled": disabled,
            },
        }));
    }

    Ok(Json(json!({
        "generatedAt": now,
        "limits": {
            "inferenceConcurrency": state.config.inference_concurrency,
            "inferenceRpmPerKey": state.config.inference_rpm,
            "dbPoolMaxConnections": state.config.db_pool_max_connections,
            "maxKeysPerUpstream": MAX_KEYS_PER_UPSTREAM,
        },
        "providers": providers,
    })))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CreateProviderKeyRequest {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub secret: String,
}

/// `POST /v1/admin/providers/{upstream}/keys` — validates, encrypts and stores
/// one provider key. The response only contains masked metadata.
pub async fn create_provider_key(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    Path(upstream_id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<CreateProviderKeyRequest>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let auth = require_admin_write_owner(&state, &headers).await?;
    require_recent_reauth(&state, &auth)?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    let upstream = provider_for(&state, &upstream_id)?;
    let label = normalize_key_label(&payload.label)
        .map_err(|message| ApiError::bad_request("invalid_provider_key", message))?;
    let secret = normalize_key_secret(&payload.secret)
        .map_err(|message| ApiError::bad_request("invalid_provider_key", message))?;
    let fingerprint = state
        .config
        .crypto
        .upstream_key_fingerprint(&upstream.id, &secret);
    let (key_prefix, key_last_four) = key_hint(&secret);
    let key_id = Uuid::new_v4();
    let secret_enc = state
        .config
        .crypto
        .encrypt_upstream_key(key_id, &secret)
        .map_err(|error| ApiError::internal(format!("crypto: {error}")))?;
    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);
    let target = key_id.to_string();

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("upstream_api_keys:{}", upstream.id))
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM upstream_api_keys
          WHERE upstream = $1 AND status <> 'revoked'",
    )
    .bind(&upstream.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_error)?;
    if count >= MAX_KEYS_PER_UPSTREAM as i64 {
        return Err(ApiError::conflict(
            "provider_key_limit_reached",
            format!("O provedor já tem o máximo de {MAX_KEYS_PER_UPSTREAM} chaves cadastradas."),
        ));
    }
    let duplicate: bool = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM upstream_api_keys
              WHERE upstream = $1 AND fingerprint = $2
         )",
    )
    .bind(&upstream.id)
    .bind(&fingerprint)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_error)?;
    if duplicate {
        return Err(ApiError::conflict(
            "provider_key_duplicate",
            "Esta chave já foi cadastrada ou revogada para este provedor.",
        ));
    }
    sqlx::query(
        "INSERT INTO upstream_api_keys
            (id, upstream, label, source, key_prefix, key_last_four, secret_enc,
             fingerprint, status, created_by)
         VALUES ($1, $2, $3, 'admin', $4, $5, $6, $7, 'active', $8)",
    )
    .bind(key_id)
    .bind(&upstream.id)
    .bind(&label)
    .bind(&key_prefix)
    .bind(&key_last_four)
    .bind(&secret_enc)
    .bind(&fingerprint)
    .bind(auth.admin.id)
    .execute(&mut *tx)
    .await
    .map_err(|error| {
        let database_error = error.as_database_error();
        if database_error.is_some_and(|db| db.code().as_deref() == Some("23505")) {
            ApiError::conflict(
                "provider_key_duplicate",
                "Esta chave já foi cadastrada ou revogada para este provedor.",
            )
        } else {
            db_error(error)
        }
    })?;
    audit::record_tx(
        &state,
        &mut tx,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action: "admin.provider_key.created",
            target_type: Some("provider_key"),
            target_id: Some(&target),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: ua,
            metadata: json!({
                "upstream": upstream.id,
                "label": label,
                "source": "admin",
            }),
        },
    )
    .await
    .map_err(|error| ApiError::internal(format!("audit: {error}")))?;
    tx.commit().await.map_err(db_error)?;
    state.provider_keys.invalidate().await;

    let key = load_key_json(&state.pool, &upstream.id, key_id).await?;
    Ok((StatusCode::CREATED, Json(json!({ "key": key }))))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProviderKeyRequest {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// `PATCH /v1/admin/providers/{upstream}/keys/{id}` — label and/or enable state.
pub async fn update_provider_key(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    Path((upstream_id, key_id)): Path<(String, Uuid)>,
    headers: HeaderMap,
    Json(payload): Json<UpdateProviderKeyRequest>,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_write_owner(&state, &headers).await?;
    require_recent_reauth(&state, &auth)?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    let upstream = provider_for(&state, &upstream_id)?;
    if payload.label.is_none() && payload.enabled.is_none() {
        return Err(ApiError::bad_request(
            "invalid_update",
            "Informe label e/ou enabled para atualizar a chave.",
        ));
    }
    let new_label = match payload.label.as_deref() {
        Some(raw) => Some(
            normalize_key_label(raw)
                .map_err(|message| ApiError::bad_request("invalid_provider_key", message))?,
        ),
        None => None,
    };
    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);
    let target = key_id.to_string();

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    let row = sqlx::query(
        "SELECT label, status
           FROM upstream_api_keys
          WHERE id = $1 AND upstream = $2
          FOR UPDATE",
    )
    .bind(key_id)
    .bind(&upstream.id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?
    .ok_or_else(|| {
        ApiError::not_found(
            "provider_key_not_found",
            "Chave de provedor não encontrada.",
        )
    })?;
    let old_status: String = row.get("status");
    if old_status == "revoked" {
        return Err(ApiError::not_found(
            "provider_key_not_found",
            "Chave de provedor não encontrada.",
        ));
    }
    let old_label: String = row.get("label");
    let old_enabled = old_status == "active";
    let label = new_label.unwrap_or(old_label);
    let new_enabled = payload.enabled.unwrap_or(old_enabled);
    let action = match (old_enabled, new_enabled) {
        (true, false) => "admin.provider_key.disabled",
        (false, true) => "admin.provider_key.enabled",
        _ => "admin.provider_key.updated",
    };
    sqlx::query(
        "UPDATE upstream_api_keys
            SET label = $3,
                status = CASE WHEN $4::boolean THEN 'active' ELSE 'disabled' END,
                disabled_at = CASE WHEN $4::boolean THEN NULL
                                   ELSE COALESCE(disabled_at, now()) END,
                cooldown_until = NULL,
                consecutive_failures = CASE WHEN $4::boolean THEN 0 ELSE consecutive_failures END,
                last_error_code = CASE WHEN $4::boolean THEN NULL ELSE last_error_code END,
                last_error_at = CASE WHEN $4::boolean THEN NULL ELSE last_error_at END,
                updated_at = now()
          WHERE id = $1 AND upstream = $2",
    )
    .bind(key_id)
    .bind(&upstream.id)
    .bind(&label)
    .bind(new_enabled)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    audit::record_tx(
        &state,
        &mut tx,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action,
            target_type: Some("provider_key"),
            target_id: Some(&target),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: ua,
            metadata: json!({
                "upstream": upstream.id,
                "label": label,
                "enabled": new_enabled,
                "previousEnabled": old_enabled,
            }),
        },
    )
    .await
    .map_err(|error| ApiError::internal(format!("audit: {error}")))?;
    tx.commit().await.map_err(db_error)?;
    state.provider_keys.invalidate().await;

    let key = load_key_json(&state.pool, &upstream.id, key_id).await?;
    Ok(Json(json!({ "key": key })))
}

/// `DELETE /v1/admin/providers/{upstream}/keys/{id}` — permanently revokes a
/// key (clears the encrypted secret, keeps fingerprint/metadata for audit and
/// to prevent re-import of a revoked environment key).
pub async fn revoke_provider_key(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    Path((upstream_id, key_id)): Path<(String, Uuid)>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_write_owner(&state, &headers).await?;
    require_recent_reauth(&state, &auth)?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    let upstream = provider_for(&state, &upstream_id)?;
    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);
    let target = key_id.to_string();

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    let row = sqlx::query(
        "SELECT label, source, status
           FROM upstream_api_keys
          WHERE id = $1 AND upstream = $2
          FOR UPDATE",
    )
    .bind(key_id)
    .bind(&upstream.id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?
    .ok_or_else(|| {
        ApiError::not_found(
            "provider_key_not_found",
            "Chave de provedor não encontrada.",
        )
    })?;
    let status: String = row.get("status");
    let label: String = row.get("label");
    let source: String = row.get("source");
    if status == "revoked" {
        tx.commit().await.map_err(db_error)?;
        return Ok(Json(json!({
            "revoked": true,
            "alreadyRevoked": true,
            "keyId": key_id,
        })));
    }
    sqlx::query(
        "UPDATE upstream_api_keys
            SET status = 'revoked',
                revoked_at = now(),
                disabled_at = COALESCE(disabled_at, now()),
                secret_enc = NULL,
                cooldown_until = NULL,
                updated_at = now()
          WHERE id = $1 AND upstream = $2",
    )
    .bind(key_id)
    .bind(&upstream.id)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    audit::record_tx(
        &state,
        &mut tx,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action: "admin.provider_key.revoked",
            target_type: Some("provider_key"),
            target_id: Some(&target),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: ua,
            metadata: json!({
                "upstream": upstream.id,
                "label": label,
                "source": source,
            }),
        },
    )
    .await
    .map_err(|error| ApiError::internal(format!("audit: {error}")))?;
    tx.commit().await.map_err(db_error)?;
    state.provider_keys.invalidate().await;

    Ok(Json(json!({
        "revoked": true,
        "alreadyRevoked": false,
        "keyId": key_id,
    })))
}
