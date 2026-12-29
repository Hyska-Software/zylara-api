//! Owner-only management of administrative operators and their roles.
//!
//! Mutations require a recent two-key reauthentication, Origin/CSRF, mutation
//! rate limit and are audited in the same transaction. Secrets in the creation
//! response are shown once, never logged/audited, and sent with `no-store`.

use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::{ConnectInfo, Extension, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::admin::audit::{self, AdminAudit};
use crate::admin::keys::generate_admin_bundle;
use crate::admin::roles::{
    has_other_active_owner, lock_actor_as_owner, lock_owner_mutations, normalize_operator_label,
    AdminRole,
};
use crate::admin::session::{
    admin_mutation_allowed, require_admin_read_owner, require_admin_write_owner,
    require_recent_reauth,
};
use crate::admin::{normalize_optional_reason, resolve_client_ip, user_agent};
use crate::error::{ApiError, ApiResult};
use crate::logging::RequestId;
use crate::state::AppState;

const OPERATOR_CREATE_LIMIT: u32 = 5;
const OPERATOR_CREATE_WINDOW_SECS: u64 = 15 * 60;

const OPERATOR_SELECT: &str = "SELECT a.id, a.label, a.role, a.status, a.created_at,
        a.updated_at, a.last_login_at, a.locked_until,
        (SELECT COUNT(*)::BIGINT
           FROM admin_sessions s
          WHERE s.admin_id = a.id
            AND s.revoked_at IS NULL
            AND s.idle_expires_at > now()
            AND s.absolute_expires_at > now()) AS active_sessions
   FROM admin_users a";

fn db_error(error: sqlx::Error) -> ApiError {
    ApiError::internal(format!("db: {error}"))
}

fn forbidden_role() -> ApiError {
    ApiError::forbidden(
        "admin_role_forbidden",
        "Seu papel administrativo não permite esta ação.",
    )
}

fn operator_json(row: &PgRow, current_admin_id: Uuid) -> ApiResult<Value> {
    let id: Uuid = row.get("id");
    let role_raw: String = row.get("role");
    let role = AdminRole::parse(&role_raw)
        .ok_or_else(|| ApiError::internal("papel administrativo inválido no banco"))?;
    Ok(json!({
        "id": id,
        "label": row.get::<String, _>("label"),
        "role": role,
        "status": row.get::<String, _>("status"),
        "createdAt": row.get::<DateTime<Utc>, _>("created_at"),
        "updatedAt": row.get::<DateTime<Utc>, _>("updated_at"),
        "lastLoginAt": row.get::<Option<DateTime<Utc>>, _>("last_login_at"),
        "lockedUntil": row.get::<Option<DateTime<Utc>>, _>("locked_until"),
        "activeSessions": row.get::<i64, _>("active_sessions"),
        "current": id == current_admin_id,
    }))
}

async fn load_operator_json(
    pool: &PgPool,
    operator_id: Uuid,
    current_admin_id: Uuid,
) -> ApiResult<Value> {
    let sql = format!("{OPERATOR_SELECT} WHERE a.id = $1");
    let row = sqlx::query(&sql)
        .bind(operator_id)
        .fetch_optional(pool)
        .await
        .map_err(db_error)?
        .ok_or_else(|| ApiError::not_found("operator_not_found", "Operador não encontrado."))?;
    operator_json(&row, current_admin_id)
}

fn parse_role(raw: &str) -> ApiResult<AdminRole> {
    AdminRole::parse(raw).ok_or_else(|| {
        ApiError::bad_request(
            "invalid_role",
            "Papel inválido. Use owner, operator ou read_only.",
        )
    })
}

async fn operator_create_rate_allowed(state: &AppState, admin_id: Uuid) -> ApiResult<()> {
    let allowed = crate::rate_limit::check_shared(
        &state.pool,
        &state.config.crypto,
        &format!("admin-operator-create:{admin_id}"),
        OPERATOR_CREATE_LIMIT,
        Duration::from_secs(OPERATOR_CREATE_WINDOW_SECS),
    )
    .await
    .map_err(|error| ApiError::internal(format!("rate limit: {error}")))?;
    if allowed {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Muitas criações de operadores em pouco tempo. Aguarde alguns minutos.",
        ))
    }
}

/// `GET /v1/admin/operators` — owner-only list with metadata (never secrets).
pub async fn list_operators(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_read_owner(&state, &headers).await?;
    let sql = format!(
        "{OPERATOR_SELECT}
         ORDER BY (a.status = 'active') DESC, a.created_at, a.id"
    );
    let rows = sqlx::query(&sql)
        .fetch_all(&state.pool)
        .await
        .map_err(db_error)?;
    let items = rows
        .iter()
        .map(|row| operator_json(row, auth.admin.id))
        .collect::<ApiResult<Vec<_>>>()?;
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CreateOperatorRequest {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub role: String,
}

/// `POST /v1/admin/operators` — creates an operator and returns its K1/TOTP
/// enrollment bundle exactly once (`no-store`).
pub async fn create_operator(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Json(payload): Json<CreateOperatorRequest>,
) -> ApiResult<Response> {
    let auth = require_admin_write_owner(&state, &headers).await?;
    require_recent_reauth(&state, &auth)?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    operator_create_rate_allowed(&state, auth.admin.id).await?;
    let label = normalize_operator_label(&payload.label)
        .map_err(|message| ApiError::bad_request("invalid_operator_label", message))?;
    let role = parse_role(payload.role.trim())?;
    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);

    let mut created_bundle = None;
    for _ in 0..3 {
        let label_for_hash = label.clone();
        let _permit = state
            .password_semaphore
            .acquire()
            .await
            .map_err(|_| ApiError::internal("limitador de senha indisponível"))?;
        let bundle = tokio::task::spawn_blocking(move || generate_admin_bundle(&label_for_hash))
            .await
            .map_err(|error| ApiError::internal(format!("bundle administrativo: {error}")))?
            .map_err(|error| ApiError::internal(format!("bundle administrativo: {error}")))?;
        drop(_permit);
        let totp_enc = state
            .config
            .crypto
            .encrypt_admin_totp(bundle.admin_id, &bundle.totp_secret)
            .map_err(|error| ApiError::internal(format!("crypto: {error}")))?;

        let mut tx = state.pool.begin().await.map_err(db_error)?;
        lock_owner_mutations(&mut tx).await.map_err(db_error)?;
        if !lock_actor_as_owner(&mut tx, auth.admin.id)
            .await
            .map_err(db_error)?
        {
            return Err(forbidden_role());
        }
        let inserted = sqlx::query(
            "INSERT INTO admin_users
                (id, label, role, access_key_prefix, access_key_hash, totp_secret_enc, status)
             VALUES ($1, $2, $3, $4, $5, $6, 'active')
             ON CONFLICT (access_key_prefix) DO NOTHING",
        )
        .bind(bundle.admin_id)
        .bind(&label)
        .bind(role.as_str())
        .bind(&bundle.prefix)
        .bind(&bundle.access_key_hash)
        .bind(&totp_enc)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        if inserted.rows_affected() == 0 {
            let _ = tx.rollback().await;
            continue;
        }
        let target = bundle.admin_id.to_string();
        audit::record_tx(
            &state,
            &mut tx,
            AdminAudit {
                admin_id: Some(auth.admin.id),
                action: "admin.operator.created",
                target_type: Some("admin_user"),
                target_id: Some(&target),
                request_id: Some(&request_id.0),
                ip: Some(&ip),
                user_agent: ua,
                metadata: json!({
                    "label": label,
                    "role": role.as_str(),
                }),
            },
        )
        .await
        .map_err(|error| ApiError::internal(format!("audit: {error}")))?;
        tx.commit().await.map_err(db_error)?;
        created_bundle = Some(bundle);
        break;
    }
    let Some(bundle) = created_bundle else {
        return Err(ApiError::internal(
            "não foi possível gerar um prefixo de credencial único",
        ));
    };
    let operator = load_operator_json(&state.pool, bundle.admin_id, auth.admin.id).await?;
    let mut response = (
        StatusCode::CREATED,
        Json(json!({
            "operator": operator,
            "credentials": {
                "accessKey": &bundle.access_key,
                "totpSecret": &bundle.totp_secret,
                "otpauthUri": &bundle.otpauth_uri,
            },
        })),
    )
        .into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(response)
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpdateOperatorRequest {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
}

/// `PATCH /v1/admin/operators/{id}` — label and/or role changes.
pub async fn update_operator(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    Path(operator_id): Path<Uuid>,
    headers: HeaderMap,
    Json(payload): Json<UpdateOperatorRequest>,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_write_owner(&state, &headers).await?;
    require_recent_reauth(&state, &auth)?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    if payload.label.is_none() && payload.role.is_none() {
        return Err(ApiError::bad_request(
            "invalid_update",
            "Informe label e/ou role para atualizar o operador.",
        ));
    }
    let requested_label = match payload.label.as_deref() {
        Some(raw) => Some(
            normalize_operator_label(raw)
                .map_err(|message| ApiError::bad_request("invalid_operator_label", message))?,
        ),
        None => None,
    };
    let requested_role = match payload.role.as_deref() {
        Some(raw) => Some(parse_role(raw.trim())?),
        None => None,
    };
    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);
    let target_id = operator_id.to_string();

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    lock_owner_mutations(&mut tx).await.map_err(db_error)?;
    if !lock_actor_as_owner(&mut tx, auth.admin.id)
        .await
        .map_err(db_error)?
    {
        return Err(forbidden_role());
    }
    let row = sqlx::query(
        "SELECT label, role, status
           FROM admin_users
          WHERE id = $1
          FOR UPDATE",
    )
    .bind(operator_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?
    .ok_or_else(|| ApiError::not_found("operator_not_found", "Operador não encontrado."))?;
    let status: String = row.get("status");
    if status == "revoked" {
        return Err(ApiError::conflict(
            "operator_revoked",
            "Este operador foi revogado e não pode ser modificado.",
        ));
    }
    let previous_label: String = row.get("label");
    let previous_role_raw: String = row.get("role");
    let previous_role = AdminRole::parse(&previous_role_raw)
        .ok_or_else(|| ApiError::internal("papel administrativo inválido no banco"))?;
    let label = requested_label.unwrap_or_else(|| previous_label.clone());
    let role = requested_role.unwrap_or(previous_role);
    let role_changed = role != previous_role;
    let label_changed = label != previous_label;

    if !role_changed && !label_changed {
        tx.rollback().await.map_err(db_error)?;
        let operator = load_operator_json(&state.pool, operator_id, auth.admin.id).await?;
        return Ok(Json(json!({ "operator": operator, "sessionsRevoked": 0 })));
    }

    let mut sessions_revoked = 0_u64;
    if role_changed {
        if previous_role == AdminRole::Owner && role != AdminRole::Owner {
            let another_owner = has_other_active_owner(&mut tx, operator_id)
                .await
                .map_err(db_error)?;
            if !another_owner {
                return Err(ApiError::conflict(
                    "last_owner_required",
                    "É necessário manter ao menos um owner ativo.",
                ));
            }
        }
        let result = if operator_id == auth.admin.id {
            // Self-demotion keeps the current session valid (the new role is
            // read from the database on every request); other sessions end.
            sqlx::query(
                "UPDATE admin_sessions SET revoked_at = now()
                  WHERE admin_id = $1 AND id <> $2 AND revoked_at IS NULL",
            )
            .bind(operator_id)
            .bind(auth.session_id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?
        } else {
            sqlx::query(
                "UPDATE admin_sessions SET revoked_at = now()
                  WHERE admin_id = $1 AND revoked_at IS NULL",
            )
            .bind(operator_id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?
        };
        sessions_revoked = result.rows_affected();
    }

    sqlx::query(
        "UPDATE admin_users
            SET label = $2, role = $3, updated_at = now()
          WHERE id = $1",
    )
    .bind(operator_id)
    .bind(&label)
    .bind(role.as_str())
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;

    let (action, metadata) = if role_changed {
        (
            "admin.operator.role_changed",
            json!({
                "label": label,
                "previousRole": previous_role.as_str(),
                "newRole": role.as_str(),
                "sessionsRevoked": sessions_revoked,
            }),
        )
    } else {
        (
            "admin.operator.updated",
            json!({
                "label": label,
                "previousLabel": previous_label,
            }),
        )
    };
    audit::record_tx(
        &state,
        &mut tx,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action,
            target_type: Some("admin_user"),
            target_id: Some(&target_id),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: ua,
            metadata,
        },
    )
    .await
    .map_err(|error| ApiError::internal(format!("audit: {error}")))?;
    tx.commit().await.map_err(db_error)?;

    let operator = load_operator_json(&state.pool, operator_id, auth.admin.id).await?;
    Ok(Json(json!({
        "operator": operator,
        "sessionsRevoked": sessions_revoked,
    })))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RevokeOperatorRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

/// `POST /v1/admin/operators/{id}/revoke` — revokes an operator and all of its
/// active sessions. Self-revocation and removing the last owner are blocked.
pub async fn revoke_operator(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    Path(operator_id): Path<Uuid>,
    headers: HeaderMap,
    Json(payload): Json<RevokeOperatorRequest>,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_write_owner(&state, &headers).await?;
    require_recent_reauth(&state, &auth)?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    let reason = normalize_optional_reason(payload.reason.as_deref())?;
    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);
    let target_id = operator_id.to_string();

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    lock_owner_mutations(&mut tx).await.map_err(db_error)?;
    if !lock_actor_as_owner(&mut tx, auth.admin.id)
        .await
        .map_err(db_error)?
    {
        return Err(forbidden_role());
    }
    let row = sqlx::query(
        "SELECT label, role, status
           FROM admin_users
          WHERE id = $1
          FOR UPDATE",
    )
    .bind(operator_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?
    .ok_or_else(|| ApiError::not_found("operator_not_found", "Operador não encontrado."))?;
    let status: String = row.get("status");
    if status == "revoked" {
        return Err(ApiError::conflict(
            "operator_revoked",
            "Este operador já foi revogado.",
        ));
    }
    if operator_id == auth.admin.id {
        return Err(ApiError::conflict(
            "cannot_modify_self",
            "Você não pode revogar seu próprio acesso.",
        ));
    }
    let label: String = row.get("label");
    let role_raw: String = row.get("role");
    let role = AdminRole::parse(&role_raw)
        .ok_or_else(|| ApiError::internal("papel administrativo inválido no banco"))?;
    if role == AdminRole::Owner {
        let another_owner = has_other_active_owner(&mut tx, operator_id)
            .await
            .map_err(db_error)?;
        if !another_owner {
            return Err(ApiError::conflict(
                "last_owner_required",
                "É necessário manter ao menos um owner ativo.",
            ));
        }
    }
    let sessions_revoked = sqlx::query(
        "UPDATE admin_sessions SET revoked_at = now()
          WHERE admin_id = $1 AND revoked_at IS NULL",
    )
    .bind(operator_id)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?
    .rows_affected();
    sqlx::query(
        "UPDATE admin_users
            SET status = 'revoked', failed_attempts = 0, locked_until = NULL, updated_at = now()
          WHERE id = $1",
    )
    .bind(operator_id)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    audit::record_tx(
        &state,
        &mut tx,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action: "admin.operator.revoked",
            target_type: Some("admin_user"),
            target_id: Some(&target_id),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: ua,
            metadata: json!({
                "label": label,
                "role": role.as_str(),
                "reason": reason,
                "sessionsRevoked": sessions_revoked,
            }),
        },
    )
    .await
    .map_err(|error| ApiError::internal(format!("audit: {error}")))?;
    tx.commit().await.map_err(db_error)?;

    Ok(Json(json!({
        "revoked": true,
        "sessionsRevoked": sessions_revoked,
    })))
}

/// `POST /v1/admin/operators/{id}/revoke-sessions` — ends every active session
/// of another operator.
pub async fn revoke_operator_sessions(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    Path(operator_id): Path<Uuid>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_write_owner(&state, &headers).await?;
    require_recent_reauth(&state, &auth)?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);
    let target_id = operator_id.to_string();

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    lock_owner_mutations(&mut tx).await.map_err(db_error)?;
    if !lock_actor_as_owner(&mut tx, auth.admin.id)
        .await
        .map_err(db_error)?
    {
        return Err(forbidden_role());
    }
    let row = sqlx::query(
        "SELECT role, status
           FROM admin_users
          WHERE id = $1
          FOR UPDATE",
    )
    .bind(operator_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?
    .ok_or_else(|| ApiError::not_found("operator_not_found", "Operador não encontrado."))?;
    let status: String = row.get("status");
    if status == "revoked" {
        return Err(ApiError::conflict(
            "operator_revoked",
            "Este operador foi revogado.",
        ));
    }
    if operator_id == auth.admin.id {
        return Err(ApiError::conflict(
            "cannot_modify_self",
            "Use a aba Segurança para revogar suas próprias sessões.",
        ));
    }
    let role_raw: String = row.get("role");
    let role = AdminRole::parse(&role_raw)
        .ok_or_else(|| ApiError::internal("papel administrativo inválido no banco"))?;
    let sessions_revoked = sqlx::query(
        "UPDATE admin_sessions SET revoked_at = now()
          WHERE admin_id = $1 AND revoked_at IS NULL",
    )
    .bind(operator_id)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?
    .rows_affected();
    audit::record_tx(
        &state,
        &mut tx,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action: "admin.operator.sessions_revoked",
            target_type: Some("admin_user"),
            target_id: Some(&target_id),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: ua,
            metadata: json!({
                "role": role.as_str(),
                "sessionsRevoked": sessions_revoked,
            }),
        },
    )
    .await
    .map_err(|error| ApiError::internal(format!("audit: {error}")))?;
    tx.commit().await.map_err(db_error)?;

    Ok(Json(json!({ "revoked": sessions_revoked })))
}
