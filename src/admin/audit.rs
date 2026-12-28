//! Admin audit trail and audit listing.
//!
//! Mutating handlers call `record_tx` inside the same database transaction as
//! the change, so a successful mutation always has a matching audit row. The
//! metadata is sanitized before storage and never contains credentials, TOTP
//! codes or raw e-mail addresses.

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::logging::sanitize::finalize_metadata;
use crate::state::AppState;

pub struct AdminAudit<'a> {
    pub admin_id: Option<Uuid>,
    pub action: &'a str,
    pub target_type: Option<&'a str>,
    pub target_id: Option<&'a str>,
    pub request_id: Option<&'a str>,
    pub ip: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub metadata: Value,
}

fn hashed_identity<'a>(
    state: &AppState,
    ip: Option<&str>,
    user_agent: Option<&'a str>,
) -> (Option<String>, Option<String>) {
    let ip_hash = ip
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| state.config.crypto.ip_hash(value));
    let user_agent_hash = user_agent
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            let truncated: String = value.chars().take(512).collect();
            state
                .config
                .crypto
                .blind_index("admin-audit-ua", &truncated)
        });
    (ip_hash, user_agent_hash)
}

fn safe_metadata(metadata: Value) -> Value {
    match metadata {
        Value::Object(map) => finalize_metadata(map),
        _ => finalize_metadata(Map::new()),
    }
}

pub async fn record_tx(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    entry: AdminAudit<'_>,
) -> anyhow::Result<()> {
    let (ip_hash, user_agent_hash) = hashed_identity(state, entry.ip, entry.user_agent);
    let metadata = safe_metadata(entry.metadata);
    sqlx::query(
        "INSERT INTO admin_audit_log
            (admin_id, action, target_type, target_id, request_id, ip_hash, user_agent_hash, metadata)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(entry.admin_id)
    .bind(entry.action)
    .bind(entry.target_type)
    .bind(entry.target_id)
    .bind(entry.request_id)
    .bind(ip_hash)
    .bind(user_agent_hash)
    .bind(metadata)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn record(state: &AppState, entry: AdminAudit<'_>) {
    let (ip_hash, user_agent_hash) = hashed_identity(state, entry.ip, entry.user_agent);
    let metadata = safe_metadata(entry.metadata);
    let result = sqlx::query(
        "INSERT INTO admin_audit_log
            (admin_id, action, target_type, target_id, request_id, ip_hash, user_agent_hash, metadata)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(entry.admin_id)
    .bind(entry.action)
    .bind(entry.target_type)
    .bind(entry.target_id)
    .bind(entry.request_id)
    .bind(ip_hash)
    .bind(user_agent_hash)
    .bind(metadata)
    .execute(&state.pool)
    .await;
    if let Err(error) = result {
        tracing::warn!(error = %error, action = entry.action, "falha ao gravar auditoria administrativa");
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AuditQuery {
    #[serde(default)]
    pub page: Option<i64>,
    #[serde(default)]
    pub per_page: Option<i64>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub admin_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminAuditItem {
    pub id: i64,
    pub admin_id: Option<Uuid>,
    pub admin_label: Option<String>,
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub request_id: Option<String>,
    pub metadata: Value,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// `GET /v1/admin/audit`.
pub async fn list_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> ApiResult<Json<Value>> {
    crate::admin::session::require_admin_read(&state, &headers).await?;
    let page = query.page.unwrap_or(1).clamp(1, 1_000_000);
    let per_page = query.per_page.unwrap_or(25).clamp(1, 100);
    let offset = (page - 1).saturating_mul(per_page);
    let action = query
        .action
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    if action.as_deref().is_some_and(|value| value.len() > 128) {
        return Err(ApiError::bad_request(
            "invalid_filter",
            "Filtro de ação inválido.",
        ));
    }

    let total: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::BIGINT
           FROM admin_audit_log
          WHERE ($1::text IS NULL OR action = $1)
            AND ($2::uuid IS NULL OR admin_id = $2)",
    )
    .bind(action.as_deref())
    .bind(query.admin_id)
    .fetch_one(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;

    let rows = sqlx::query(
        "SELECT a.id, a.admin_id, u.label AS admin_label, a.action, a.target_type,
                a.target_id, a.request_id, a.metadata, a.created_at
           FROM admin_audit_log a
           LEFT JOIN admin_users u ON u.id = a.admin_id
          WHERE ($1::text IS NULL OR a.action = $1)
            AND ($2::uuid IS NULL OR a.admin_id = $2)
          ORDER BY a.id DESC
          LIMIT $3 OFFSET $4",
    )
    .bind(action.as_deref())
    .bind(query.admin_id)
    .bind(per_page)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;

    let items: Vec<AdminAuditItem> = rows
        .iter()
        .map(|row| AdminAuditItem {
            id: row.get("id"),
            admin_id: row.get("admin_id"),
            admin_label: row.get("admin_label"),
            action: row.get("action"),
            target_type: row.get("target_type"),
            target_id: row.get("target_id"),
            request_id: row.get("request_id"),
            metadata: row.get("metadata"),
            created_at: row.get("created_at"),
        })
        .collect();

    Ok(Json(serde_json::json!({
        "items": items,
        "page": page,
        "perPage": per_page,
        "total": total.0,
    })))
}
