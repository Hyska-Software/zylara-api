//! Admin authentication endpoints: two-key login, session inspection,
//! recent reauthentication, logout and session revocation.

use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::{ConnectInfo, Extension, Path, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::admin::audit::{self, AdminAudit};
use crate::admin::keys::{self, parse_access_key};
use crate::admin::roles::AdminRole;
use crate::admin::session::{
    self, admin_mutation_allowed, admin_origin_allowed, admin_session_cookie,
    clear_admin_session_cookie, create_admin_session, legacy_admin_cookie_expired, refresh_reauth,
    require_admin_read, require_admin_write_with_token, resolve_admin_session, AdminAuth,
    AdminSessionPayload, AdminView,
};
use crate::admin::totp::verify_totp;
use crate::admin::{resolve_client_ip, user_agent};
use crate::auth::password::dummy_hash;
use crate::error::{ApiError, ApiResult};
use crate::logging::RequestId;
use crate::state::AppState;

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AdminLoginRequest {
    #[serde(default)]
    pub access_key: String,
    #[serde(default)]
    pub totp_code: String,
}

fn invalid_credentials() -> ApiError {
    ApiError::unauthorized(
        "invalid_admin_credentials",
        "Chave de acesso ou código TOTP inválidos.",
    )
}

fn login_rate_limited() -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        "Muitas tentativas de acesso administrativo. Aguarde e tente novamente.",
    )
}

async fn verify_key_limited(state: &AppState, hash: &str, access_key: &str) -> bool {
    let Ok(_permit) = state.password_semaphore.acquire().await else {
        return false;
    };
    let hash = hash.to_string();
    let access_key = access_key.to_string();
    tokio::task::spawn_blocking(move || keys::verify_access_key(&hash, &access_key))
        .await
        .unwrap_or(false)
}

async fn increment_failure(state: &AppState, admin_id: Uuid) -> ApiResult<()> {
    sqlx::query(
        "UPDATE admin_users
            SET failed_attempts = failed_attempts + 1,
                locked_until = CASE
                    WHEN failed_attempts + 1 >= $2
                        THEN now() + ($3::bigint * interval '1 second')
                    ELSE locked_until
                END,
                updated_at = now()
          WHERE id = $1",
    )
    .bind(admin_id)
    .bind(state.config.admin_login_max_attempts.min(i32::MAX as u32) as i32)
    .bind(state.config.admin_lockout_secs)
    .execute(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    Ok(())
}

async fn login_rate_limit(state: &AppState, ip: &str, prefix: Option<&str>) -> ApiResult<()> {
    let limit = state.config.admin_login_max_attempts;
    let window = Duration::from_secs(state.config.admin_login_window_secs.max(1) as u64);
    let ip_ok = crate::rate_limit::check_shared(
        &state.pool,
        &state.config.crypto,
        &format!("admin-login:ip:{ip}"),
        limit,
        window,
    )
    .await
    .map_err(|error| ApiError::internal(format!("rate limit: {error}")))?;
    let prefix_ok = match prefix {
        Some(prefix) => {
            let bucket = state
                .config
                .crypto
                .blind_index("admin-login-prefix", prefix);
            crate::rate_limit::check_shared(
                &state.pool,
                &state.config.crypto,
                &format!("admin-login:key:{bucket}"),
                limit,
                window,
            )
            .await
            .map_err(|error| ApiError::internal(format!("rate limit: {error}")))?
        }
        None => true,
    };
    if ip_ok && prefix_ok {
        Ok(())
    } else {
        Err(login_rate_limited())
    }
}

#[allow(clippy::too_many_arguments)]
async fn audit_failure(
    state: &AppState,
    admin_id: Option<Uuid>,
    action: &str,
    request_id: &str,
    ip: &str,
    ua: Option<&str>,
    reason: &str,
) {
    audit::record(
        state,
        AdminAudit {
            admin_id,
            action,
            target_type: Some("admin_user"),
            target_id: admin_id.map(|id| id.to_string()).as_deref(),
            request_id: Some(request_id),
            ip: Some(ip),
            user_agent: ua,
            metadata: json!({ "reason": reason }),
        },
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn verify_admin_credentials(
    state: &AppState,
    headers: &HeaderMap,
    peer: SocketAddr,
    access_key: &str,
    totp_code: &str,
    expected_admin_id: Option<Uuid>,
    request_id: &str,
    failure_action: &str,
    touch_login: bool,
) -> ApiResult<Uuid> {
    let ip = resolve_client_ip(state, headers, peer);
    let ua = user_agent(headers);
    let parsed = parse_access_key(access_key);
    login_rate_limit(
        state,
        &ip,
        parsed.as_ref().map(|(prefix, _)| prefix.as_str()),
    )
    .await?;

    let Some((prefix, full_key)) = parsed else {
        let _ = verify_key_limited(state, dummy_hash(), access_key).await;
        audit_failure(
            state,
            None,
            failure_action,
            request_id,
            &ip,
            ua,
            "invalid_credentials",
        )
        .await;
        return Err(invalid_credentials());
    };

    let row = sqlx::query(
        "SELECT id, access_key_hash, totp_secret_enc, totp_last_step, status,
                failed_attempts, locked_until
           FROM admin_users
          WHERE access_key_prefix = $1",
    )
    .bind(&prefix)
    .fetch_optional(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;

    let Some(row) = row else {
        let _ = verify_key_limited(state, dummy_hash(), &full_key).await;
        audit_failure(
            state,
            None,
            failure_action,
            request_id,
            &ip,
            ua,
            "invalid_credentials",
        )
        .await;
        return Err(invalid_credentials());
    };

    let admin_id: Uuid = row.get("id");
    let status: String = row.get("status");
    if status != "active" {
        let _ = verify_key_limited(state, dummy_hash(), &full_key).await;
        audit_failure(
            state,
            Some(admin_id),
            failure_action,
            request_id,
            &ip,
            ua,
            "admin_revoked",
        )
        .await;
        return Err(invalid_credentials());
    }
    if let Some(locked_until) = row.get::<Option<DateTime<Utc>>, _>("locked_until") {
        if locked_until > Utc::now() {
            return Err(login_rate_limited());
        }
    }
    if expected_admin_id.is_some_and(|expected| expected != admin_id) {
        let _ = verify_key_limited(state, dummy_hash(), &full_key).await;
        audit_failure(
            state,
            Some(admin_id),
            failure_action,
            request_id,
            &ip,
            ua,
            "admin_mismatch",
        )
        .await;
        return Err(invalid_credentials());
    }

    let stored_hash: String = row.get("access_key_hash");
    if !verify_key_limited(state, &stored_hash, &full_key).await {
        increment_failure(state, admin_id).await?;
        audit_failure(
            state,
            Some(admin_id),
            failure_action,
            request_id,
            &ip,
            ua,
            "invalid_credentials",
        )
        .await;
        return Err(invalid_credentials());
    }

    let totp_secret_enc: String = row.get("totp_secret_enc");
    let totp_secret = state
        .config
        .crypto
        .decrypt_admin_totp(admin_id, &totp_secret_enc)
        .map_err(|error| ApiError::internal(format!("decrypt admin totp: {error}")))?;
    let last_step: i64 = row.get("totp_last_step");
    let Some(accepted_step) = verify_totp(&totp_secret, totp_code, Utc::now(), last_step) else {
        increment_failure(state, admin_id).await?;
        audit_failure(
            state,
            Some(admin_id),
            failure_action,
            request_id,
            &ip,
            ua,
            "invalid_credentials",
        )
        .await;
        return Err(invalid_credentials());
    };

    let updated = sqlx::query(
        "UPDATE admin_users
            SET totp_last_step = $2,
                failed_attempts = 0,
                locked_until = NULL,
                last_login_at = CASE WHEN $3 THEN now() ELSE last_login_at END,
                updated_at = now()
          WHERE id = $1 AND status = 'active' AND totp_last_step < $2",
    )
    .bind(admin_id)
    .bind(accepted_step)
    .bind(touch_login)
    .execute(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    if updated.rows_affected() == 0 {
        audit_failure(
            state,
            Some(admin_id),
            failure_action,
            request_id,
            &ip,
            ua,
            "totp_replayed",
        )
        .await;
        return Err(invalid_credentials());
    }
    Ok(admin_id)
}

fn append_cookie(response: &mut Response, cookie: String) {
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

fn clear_admin_browser_state(response: &mut Response, state: &AppState) {
    for cookie in [
        clear_admin_session_cookie(&state.config.public_api_url),
        legacy_admin_cookie_expired(),
    ] {
        append_cookie(response, cookie);
    }
}

async fn load_admin_view(state: &AppState, admin_id: Uuid) -> ApiResult<AdminView> {
    let row = sqlx::query(
        "SELECT id, label, role, created_at, last_login_at FROM admin_users WHERE id = $1",
    )
    .bind(admin_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?
    .ok_or_else(|| ApiError::internal("admin autenticado não encontrado"))?;
    let role_raw: String = row.get("role");
    let role = AdminRole::parse(&role_raw).ok_or_else(|| {
        ApiError::forbidden(
            "admin_role_forbidden",
            "Papel administrativo inválido; acesso recusado.",
        )
    })?;
    Ok(AdminView {
        id: row.get("id"),
        label: row.get("label"),
        role,
        created_at: row.get("created_at"),
        last_login_at: row.get("last_login_at"),
    })
}

/// `POST /v1/admin/auth/login` — requires K1 + current TOTP in the same call.
pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Json(request): Json<AdminLoginRequest>,
) -> ApiResult<Response> {
    if !admin_origin_allowed(&state, &headers) {
        return Err(ApiError::forbidden(
            "admin_origin_forbidden",
            "Origem não autorizada para o console administrativo.",
        ));
    }
    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);
    let admin_id = verify_admin_credentials(
        &state,
        &headers,
        peer,
        &request.access_key,
        &request.totp_code,
        None,
        &request_id.0,
        "admin.auth.login_failed",
        true,
    )
    .await?;

    // A fresh login always replaces any previous admin browser session.
    if let Some((_, old_token)) = resolve_admin_session(&state, &headers).await? {
        let old_hash = crate::auth::sha256_hex(&old_token);
        let _ = sqlx::query(
            "UPDATE admin_sessions SET revoked_at = now()
              WHERE token_hash = $1 AND revoked_at IS NULL",
        )
        .bind(old_hash)
        .execute(&state.pool)
        .await;
    }

    let admin = load_admin_view(&state, admin_id).await?;
    let ip_hash = state.config.crypto.ip_hash(&ip);
    let created = create_admin_session(&state, admin_id, ua, Some(&ip_hash)).await?;
    let auth = AdminAuth {
        admin,
        session_id: created.id,
        csrf_token: created.csrf_token.clone(),
        reauth_at: created.reauth_at,
        created_at: created.created_at,
        last_seen_at: created.last_seen_at,
        idle_expires_at: created.idle_expires_at,
        absolute_expires_at: created.absolute_expires_at,
    };
    let payload = AdminSessionPayload::from_auth(&state, &auth);
    audit::record(
        &state,
        AdminAudit {
            admin_id: Some(admin_id),
            action: "admin.auth.login",
            target_type: Some("admin_session"),
            target_id: None,
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: ua,
            metadata: json!({ "sessionId": created.id }),
        },
    )
    .await;

    let mut response = Json(payload).into_response();
    append_cookie(
        &mut response,
        admin_session_cookie(
            &state.config.public_api_url,
            &created.token,
            state.config.admin_session_absolute_secs,
        ),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    Ok(response)
}

/// `GET /v1/admin/auth/session`.
pub async fn session(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<AdminSessionPayload>> {
    let auth = require_admin_read(&state, &headers).await?;
    Ok(Json(AdminSessionPayload::from_auth(&state, &auth)))
}

/// `POST /v1/admin/auth/reauth` — re-verifies both keys and refreshes
/// `reauth_at` for critical actions. The TOTP step must be newer than the last
/// successful step; after the five-minute reauth window a fresh code is natural.
pub async fn reauth(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Json(request): Json<AdminLoginRequest>,
) -> ApiResult<Json<AdminSessionPayload>> {
    let (mut auth, _) = require_admin_write_with_token(&state, &headers).await?;
    let admin_id = verify_admin_credentials(
        &state,
        &headers,
        peer,
        &request.access_key,
        &request.totp_code,
        Some(auth.admin.id),
        &request_id.0,
        "admin.auth.reauth_failed",
        false,
    )
    .await?;
    if admin_id != auth.admin.id {
        return Err(invalid_credentials());
    }
    refresh_reauth(&state, &mut auth).await?;
    let ip = resolve_client_ip(&state, &headers, peer);
    audit::record(
        &state,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action: "admin.auth.reauth",
            target_type: Some("admin_session"),
            target_id: None,
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: user_agent(&headers),
            metadata: json!({ "sessionId": auth.session_id }),
        },
    )
    .await;
    Ok(Json(AdminSessionPayload::from_auth(&state, &auth)))
}

/// `POST /v1/admin/auth/logout`.
pub async fn logout(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> ApiResult<Response> {
    let (auth, token) = require_admin_write_with_token(&state, &headers).await?;
    let token_hash = crate::auth::sha256_hex(&token);
    sqlx::query(
        "UPDATE admin_sessions SET revoked_at = now()
          WHERE token_hash = $1 AND revoked_at IS NULL",
    )
    .bind(token_hash)
    .execute(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let ip = resolve_client_ip(&state, &headers, peer);
    let session_id = auth.session_id.to_string();
    audit::record(
        &state,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action: "admin.auth.logout",
            target_type: Some("admin_session"),
            target_id: Some(&session_id),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: user_agent(&headers),
            metadata: json!({}),
        },
    )
    .await;
    let mut response = Json(json!({ "ok": true })).into_response();
    clear_admin_browser_state(&mut response, &state);
    response.headers_mut().insert(
        HeaderName::from_static("clear-site-data"),
        HeaderValue::from_static("\"cache\", \"cookies\", \"storage\""),
    );
    Ok(response)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AdminSessionItem {
    id: Uuid,
    current: bool,
    user_agent: Option<String>,
    created_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
    idle_expires_at: DateTime<Utc>,
    absolute_expires_at: DateTime<Utc>,
    reauth_at: DateTime<Utc>,
}

/// `GET /v1/admin/auth/sessions`.
pub async fn list_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_read(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT id, user_agent, created_at, last_seen_at, idle_expires_at,
                absolute_expires_at, reauth_at
           FROM admin_sessions
          WHERE admin_id = $1
            AND revoked_at IS NULL
            AND idle_expires_at > now()
            AND absolute_expires_at > now()
          ORDER BY last_seen_at DESC
          LIMIT 50",
    )
    .bind(auth.admin.id)
    .fetch_all(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let items: Vec<AdminSessionItem> = rows
        .iter()
        .map(|row| {
            let id: Uuid = row.get("id");
            AdminSessionItem {
                id,
                current: id == auth.session_id,
                user_agent: row.get("user_agent"),
                created_at: row.get("created_at"),
                last_seen_at: row.get("last_seen_at"),
                idle_expires_at: row.get("idle_expires_at"),
                absolute_expires_at: row.get("absolute_expires_at"),
                reauth_at: row.get("reauth_at"),
            }
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

/// `DELETE /v1/admin/auth/sessions/{id}`.
pub async fn revoke_session(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(session_id): Path<Uuid>,
) -> ApiResult<Response> {
    let (auth, _) = require_admin_write_with_token(&state, &headers).await?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    let row = sqlx::query(
        "UPDATE admin_sessions SET revoked_at = now()
          WHERE id = $1 AND admin_id = $2 AND revoked_at IS NULL
          RETURNING id",
    )
    .bind(session_id)
    .bind(auth.admin.id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    if row.is_none() {
        return Err(ApiError::not_found(
            "session_not_found",
            "Sessão administrativa não encontrada ou já encerrada.",
        ));
    }
    let current = session_id == auth.session_id;
    let ip = resolve_client_ip(&state, &headers, peer);
    let target = session_id.to_string();
    audit::record(
        &state,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action: "admin.auth.session_revoked",
            target_type: Some("admin_session"),
            target_id: Some(&target),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: user_agent(&headers),
            metadata: json!({ "current": current }),
        },
    )
    .await;
    let mut response = Json(json!({ "revoked": true, "current": current })).into_response();
    if current {
        clear_admin_browser_state(&mut response, &state);
    }
    Ok(response)
}

#[allow(dead_code)]
fn _assert_session_module_used() {
    let _ = session::admin_session_cookie_name("http://localhost:8080");
}
