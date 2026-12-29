//! Admin model/provider catalog and persistent availability switches.
//!
//! `upstream_models.enabled` belongs to the daily catalog sync; the console
//! toggles `admin_enabled`, so a sync never overwrites an operator decision.
//! Providers combine `config/upstreams.toml` with `upstream_admin_state`.

use std::collections::HashMap;
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, State};
use axum::http::HeaderMap;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::admin::audit::{self, AdminAudit};
use crate::admin::session::{admin_mutation_allowed, require_admin_read, require_admin_write};
use crate::admin::{normalize_optional_reason, resolve_client_ip, user_agent};
use crate::error::{ApiError, ApiResult};
use crate::logging::RequestId;
use crate::state::AppState;

fn db_error(error: sqlx::Error) -> ApiError {
    ApiError::internal(format!("db: {error}"))
}

pub(crate) async fn load_overrides(state: &AppState) -> ApiResult<HashMap<String, bool>> {
    let rows: Vec<(String, bool)> =
        sqlx::query_as("SELECT upstream, enabled FROM upstream_admin_state")
            .fetch_all(&state.pool)
            .await
            .map_err(db_error)?;
    Ok(rows.into_iter().collect())
}

/// Builds the payload shared by `GET /v1/admin/models` and the overview.
pub async fn build_models_payload(state: &AppState) -> ApiResult<Value> {
    let overrides = load_overrides(state).await?;
    let rows = sqlx::query(
        "SELECT m.public_id, m.display_name, m.upstream, m.protocols, m.context_window,
                m.max_output, m.status, m.enabled AS catalog_enabled, m.admin_enabled,
                m.synced_at, (p.public_id IS NOT NULL) AS priced, p.cost,
                p.fetched_at AS price_fetched_at
           FROM upstream_models m
           LEFT JOIN model_prices p ON p.public_id = m.public_id
          ORDER BY m.upstream, m.display_name, m.public_id",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;

    let mut counts: HashMap<String, (i64, i64)> = HashMap::new();
    let mut models = Vec::with_capacity(rows.len());
    for row in &rows {
        let upstream: String = row.get("upstream");
        let catalog_enabled: bool = row.get("catalog_enabled");
        let admin_enabled: bool = row.get("admin_enabled");
        let priced: bool = row.get("priced");
        let configured = state
            .config
            .upstream(&upstream)
            .map(|upstream| upstream.enabled)
            .unwrap_or(false);
        let provider_admin = overrides.get(&upstream).copied().unwrap_or(true);
        let provider_effective = configured && provider_admin;
        let effective_enabled = catalog_enabled && admin_enabled && priced && provider_effective;
        let entry = counts.entry(upstream.clone()).or_insert((0, 0));
        entry.0 += 1;
        if effective_enabled {
            entry.1 += 1;
        }
        models.push(json!({
            "publicId": row.get::<String, _>("public_id"),
            "name": row.get::<String, _>("display_name"),
            "upstream": upstream,
            "protocols": row.get::<Vec<String>, _>("protocols"),
            "contextWindow": row.get::<i32, _>("context_window"),
            "maxOutput": row.get::<i32, _>("max_output"),
            "status": row.get::<String, _>("status"),
            "catalogEnabled": catalog_enabled,
            "adminEnabled": admin_enabled,
            "priced": priced,
            "effectiveEnabled": effective_enabled,
            "cost": row.get::<Option<Value>, _>("cost"),
            "syncedAt": row.get::<DateTime<Utc>, _>("synced_at"),
            "priceFetchedAt": row.get::<Option<DateTime<Utc>>, _>("price_fetched_at"),
        }));
    }

    let providers: Vec<Value> = state
        .config
        .upstreams
        .iter()
        .map(|upstream| {
            let admin_enabled = overrides.get(&upstream.id).copied().unwrap_or(true);
            let effective_enabled = upstream.enabled && admin_enabled;
            let (models_total, models_enabled) =
                counts.get(&upstream.id).copied().unwrap_or((0, 0));
            json!({
                "id": upstream.id,
                "configuredEnabled": upstream.enabled,
                "adminEnabled": admin_enabled,
                "effectiveEnabled": effective_enabled,
                "modelsTotal": models_total,
                "modelsEnabled": models_enabled,
            })
        })
        .collect();

    let runs = sqlx::query(
        "SELECT DISTINCT ON (kind) kind, status, finished_at
           FROM model_sync_runs
          WHERE kind IN ('catalog', 'prices')
          ORDER BY kind, finished_at DESC NULLS LAST, id DESC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    let successes = sqlx::query(
        "SELECT kind, MAX(finished_at) AS last_success
           FROM model_sync_runs
          WHERE kind IN ('catalog', 'prices') AND status = 'ok'
          GROUP BY kind",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    let mut last_run: HashMap<String, (Option<String>, Option<DateTime<Utc>>)> = HashMap::new();
    for row in runs {
        last_run.insert(row.get("kind"), (row.get("status"), row.get("finished_at")));
    }
    let mut last_success: HashMap<String, Option<DateTime<Utc>>> = HashMap::new();
    for row in successes {
        last_success.insert(row.get("kind"), row.get("last_success"));
    }
    let sync_job = |kind: &str| -> Value {
        let (status, finished_at) = last_run.get(kind).cloned().unwrap_or((None, None));
        json!({
            "status": status,
            "lastFinishedAt": finished_at,
            "lastSuccessAt": last_success.get(kind).copied().flatten(),
        })
    };

    Ok(json!({
        "providers": providers,
        "models": models,
        "sync": {
            "catalog": sync_job("catalog"),
            "prices": sync_job("prices"),
        },
        "generatedAt": Utc::now(),
    }))
}

/// `GET /v1/admin/models`.
pub async fn list_models(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    require_admin_read(&state, &headers).await?;
    Ok(Json(build_models_payload(&state).await?))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModelAvailabilityPatch {
    #[serde(default)]
    pub public_id: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

/// `PATCH /v1/admin/models/availability`.
pub async fn update_model_availability(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Json(patch): Json<ModelAvailabilityPatch>,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_write(&state, &headers).await?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    let public_id = patch.public_id.trim();
    if public_id.is_empty() || public_id.chars().count() > 200 {
        return Err(ApiError::bad_request("model_not_found", "Modelo inválido."));
    }
    let reason = normalize_optional_reason(patch.reason.as_deref())?;
    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    let updated = sqlx::query(
        "UPDATE upstream_models SET admin_enabled = $2
          WHERE public_id = $1
          RETURNING public_id",
    )
    .bind(public_id)
    .bind(patch.enabled)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?;
    if updated.is_none() {
        return Err(ApiError::not_found(
            "model_not_found",
            "Modelo não encontrado no catálogo.",
        ));
    }
    let target = public_id.to_string();
    audit::record_tx(
        &state,
        &mut tx,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action: "admin.model.availability_changed",
            target_type: Some("model"),
            target_id: Some(&target),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: ua,
            metadata: json!({
                "enabled": patch.enabled,
                "reason": reason,
            }),
        },
    )
    .await
    .map_err(|error| ApiError::internal(format!("audit: {error}")))?;
    tx.commit().await.map_err(db_error)?;

    Ok(Json(json!({
        "updated": true,
        "publicId": public_id,
        "adminEnabled": patch.enabled,
    })))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProviderAvailabilityPatch {
    #[serde(default)]
    pub upstream: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

/// `PATCH /v1/admin/providers/availability`.
pub async fn update_provider_availability(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Json(patch): Json<ProviderAvailabilityPatch>,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_write(&state, &headers).await?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    let upstream_id = patch.upstream.trim();
    let Some(upstream) = state.config.upstream(upstream_id) else {
        return Err(ApiError::not_found(
            "provider_not_configured",
            "Provedor não configurado no servidor.",
        ));
    };
    if patch.enabled && !upstream.enabled {
        return Err(ApiError::conflict(
            "provider_disabled_in_config",
            "O provedor está desativado na configuração do servidor; reative-o em config/upstreams.toml e reinicie a API.",
        ));
    }
    let reason = normalize_optional_reason(patch.reason.as_deref())?;
    let configured_enabled = upstream.enabled;
    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    sqlx::query(
        "INSERT INTO upstream_admin_state (upstream, enabled, updated_by, updated_at)
         VALUES ($1, $2, $3, now())
         ON CONFLICT (upstream) DO UPDATE SET
             enabled = EXCLUDED.enabled,
             updated_by = EXCLUDED.updated_by,
             updated_at = now()",
    )
    .bind(upstream_id)
    .bind(patch.enabled)
    .bind(auth.admin.id)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    audit::record_tx(
        &state,
        &mut tx,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action: "admin.provider.availability_changed",
            target_type: Some("provider"),
            target_id: Some(upstream_id),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: ua,
            metadata: json!({
                "enabled": patch.enabled,
                "configuredEnabled": configured_enabled,
                "reason": reason,
            }),
        },
    )
    .await
    .map_err(|error| ApiError::internal(format!("audit: {error}")))?;
    tx.commit().await.map_err(db_error)?;

    Ok(Json(json!({
        "updated": true,
        "upstream": upstream_id,
        "adminEnabled": patch.enabled,
        "effectiveEnabled": configured_enabled && patch.enabled,
    })))
}
