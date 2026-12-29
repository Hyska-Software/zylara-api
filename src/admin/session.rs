//! Admin browser sessions, origin/CSRF checks and recent-reauth enforcement.
//!
//! Admin cookies are host-only (`__Host-zyl_admin` under HTTPS), `HttpOnly`,
//! `SameSite=Strict` and completely separate from `zyl_session`. The CSRF token
//! is derived from the raw session token and never stored server-side.

use axum::http::header::{self, HeaderMap};
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use crate::admin::roles::AdminRole;
use crate::auth::session::cookie_from_headers;
use crate::auth::tokens::random_token;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub const ADMIN_SESSION_COOKIE: &str = "zyl_admin";
pub const HOST_ADMIN_SESSION_COOKIE: &str = "__Host-zyl_admin";
const ADMIN_SESSION_TOKEN_PREFIX: &str = "zyl_adm_s_";
const ADMIN_CSRF_CONTEXT: &str = "zylara-admin-csrf-v1";

fn is_https(public_api_url: &str) -> bool {
    url::Url::parse(public_api_url)
        .map(|url| url.scheme() == "https")
        .unwrap_or(false)
}

pub fn admin_session_cookie_name(public_api_url: &str) -> &'static str {
    if is_https(public_api_url) {
        HOST_ADMIN_SESSION_COOKIE
    } else {
        ADMIN_SESSION_COOKIE
    }
}

pub fn admin_session_cookie(public_api_url: &str, token: &str, max_age_secs: i64) -> String {
    let secure = if is_https(public_api_url) {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age_secs}{secure}",
        admin_session_cookie_name(public_api_url)
    )
}

pub fn clear_admin_session_cookie(public_api_url: &str) -> String {
    let secure = if is_https(public_api_url) {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}",
        admin_session_cookie_name(public_api_url)
    )
}

/// Expires the non-`__Host-` legacy name too, so a browser that saw an older
/// dev cookie does not keep sending it after a logout.
pub fn legacy_admin_cookie_expired() -> String {
    format!("{ADMIN_SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
}

fn admin_token_from_headers(public_api_url: &str, headers: &HeaderMap) -> Option<String> {
    cookie_from_headers(headers, admin_session_cookie_name(public_api_url)).or_else(|| {
        if is_https(public_api_url) {
            None
        } else {
            cookie_from_headers(headers, ADMIN_SESSION_COOKIE)
        }
    })
}

pub fn csrf_token_for_session(session_token: &str) -> String {
    hex::encode(Sha256::digest(format!(
        "{ADMIN_CSRF_CONTEXT}:{session_token}"
    )))
}

pub fn verify_admin_csrf(session_token: &str, provided: &str) -> bool {
    crate::auth::constant_time_eq(&csrf_token_for_session(session_token), provided.trim())
}

/// The admin console is served by the site, so browser requests must carry the
/// canonical site Origin, never the API origin or `null`. Same-site covers the
/// production `www.zylara.dev` → `api.zylara.dev` and dev localhost pair.
pub fn admin_origin_allowed(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(web_origin) = state.config.public_web_origin() else {
        return false;
    };
    if let Some(site) = headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
    {
        if !matches!(site, "same-site" | "same-origin") {
            return false;
        }
    }
    let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
    else {
        return false;
    };
    if origin.is_empty() || origin.eq_ignore_ascii_case("null") {
        return false;
    }
    let Ok(parsed) = url::Url::parse(origin) else {
        return false;
    };
    parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.path() == "/"
        && parsed.query().is_none()
        && parsed.fragment().is_none()
        && parsed.origin().ascii_serialization() == web_origin
}

pub fn admin_write_allowed(state: &AppState, headers: &HeaderMap, session_token: &str) -> bool {
    if !admin_origin_allowed(state, headers) {
        return false;
    }
    let Some(provided) = headers
        .get("x-zylara-admin-csrf")
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    verify_admin_csrf(session_token, provided)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminView {
    pub id: Uuid,
    pub label: String,
    pub role: AdminRole,
    pub created_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct AdminAuth {
    pub admin: AdminView,
    pub session_id: Uuid,
    pub csrf_token: String,
    pub reauth_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub idle_expires_at: DateTime<Utc>,
    pub absolute_expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminSessionPayload {
    pub admin: AdminView,
    pub csrf_token: String,
    pub session_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub idle_expires_at: DateTime<Utc>,
    pub absolute_expires_at: DateTime<Utc>,
    pub reauth_at: DateTime<Utc>,
    pub reauth_valid_until: DateTime<Utc>,
    pub server_time: DateTime<Utc>,
    pub session_idle_secs: i64,
    pub session_absolute_secs: i64,
    pub session_reauth_secs: i64,
}

impl AdminSessionPayload {
    pub fn from_auth(state: &AppState, auth: &AdminAuth) -> Self {
        let now = Utc::now();
        Self {
            admin: auth.admin.clone(),
            csrf_token: auth.csrf_token.clone(),
            session_id: auth.session_id,
            created_at: auth.created_at,
            last_seen_at: auth.last_seen_at,
            idle_expires_at: auth.idle_expires_at,
            absolute_expires_at: auth.absolute_expires_at,
            reauth_at: auth.reauth_at,
            reauth_valid_until: auth.reauth_at + Duration::seconds(state.config.admin_reauth_secs),
            server_time: now,
            session_idle_secs: state.config.admin_session_idle_secs,
            session_absolute_secs: state.config.admin_session_absolute_secs,
            session_reauth_secs: state.config.admin_reauth_secs,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CreatedAdminSession {
    pub id: Uuid,
    pub token: String,
    pub csrf_token: String,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub idle_expires_at: DateTime<Utc>,
    pub absolute_expires_at: DateTime<Utc>,
    pub reauth_at: DateTime<Utc>,
}

pub async fn create_admin_session(
    state: &AppState,
    admin_id: Uuid,
    user_agent: Option<&str>,
    ip_hash: Option<&str>,
) -> ApiResult<CreatedAdminSession> {
    let token = random_token(ADMIN_SESSION_TOKEN_PREFIX, 32)
        .map_err(|error| ApiError::internal(format!("token: {error}")))?;
    let token_hash = crate::auth::sha256_hex(&token);
    let session_id = Uuid::new_v4();
    let user_agent = user_agent.map(|value| value.chars().take(240).collect::<String>());
    let row = sqlx::query(
        "INSERT INTO admin_sessions
            (id, admin_id, token_hash, user_agent, ip_hash, created_at, last_seen_at,
             idle_expires_at, absolute_expires_at, reauth_at)
         VALUES ($1, $2, $3, $4, $5, now(), now(),
                 now() + ($6::bigint * interval '1 second'),
                 now() + ($7::bigint * interval '1 second'), now())
         RETURNING created_at, last_seen_at, idle_expires_at, absolute_expires_at, reauth_at",
    )
    .bind(session_id)
    .bind(admin_id)
    .bind(&token_hash)
    .bind(user_agent)
    .bind(ip_hash)
    .bind(state.config.admin_session_idle_secs)
    .bind(state.config.admin_session_absolute_secs)
    .fetch_one(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    Ok(CreatedAdminSession {
        id: session_id,
        csrf_token: csrf_token_for_session(&token),
        token,
        created_at: row.get("created_at"),
        last_seen_at: row.get("last_seen_at"),
        idle_expires_at: row.get("idle_expires_at"),
        absolute_expires_at: row.get("absolute_expires_at"),
        reauth_at: row.get("reauth_at"),
    })
}

/// Resolves the admin cookie and slides the idle expiry (capped by the
/// absolute expiry). Returns `Ok(None)` for absent/expired/revoked sessions.
pub async fn resolve_admin_session(
    state: &AppState,
    headers: &HeaderMap,
) -> ApiResult<Option<(AdminAuth, String)>> {
    let Some(token) = admin_token_from_headers(&state.config.public_api_url, headers) else {
        return Ok(None);
    };
    if !token.starts_with(ADMIN_SESSION_TOKEN_PREFIX) {
        return Ok(None);
    }
    let hash = crate::auth::sha256_hex(&token);
    let row = sqlx::query(
        "WITH updated AS (
            UPDATE admin_sessions s
               SET last_seen_at = now(),
                   idle_expires_at = LEAST(
                       s.absolute_expires_at,
                       now() + ($2::bigint * interval '1 second')
                   )
             WHERE s.token_hash = $1
               AND s.revoked_at IS NULL
               AND s.idle_expires_at > now()
               AND s.absolute_expires_at > now()
               AND EXISTS (
                   SELECT 1 FROM admin_users a
                    WHERE a.id = s.admin_id AND a.status = 'active'
               )
            RETURNING s.id, s.admin_id, s.reauth_at, s.created_at, s.last_seen_at,
                      s.idle_expires_at, s.absolute_expires_at
         )
         SELECT u.id, u.admin_id, u.reauth_at, u.created_at, u.last_seen_at,
                u.idle_expires_at, u.absolute_expires_at,
                a.label, a.role, a.created_at AS admin_created_at, a.last_login_at
           FROM updated u
           JOIN admin_users a ON a.id = u.admin_id",
    )
    .bind(&hash)
    .bind(state.config.admin_session_idle_secs)
    .fetch_optional(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let Some(row) = row else {
        return Ok(None);
    };
    let role_raw: String = row.get("role");
    let role = AdminRole::parse(&role_raw).ok_or_else(admin_role_forbidden)?;
    let auth = AdminAuth {
        admin: AdminView {
            id: row.get("admin_id"),
            label: row.get("label"),
            role,
            created_at: row.get("admin_created_at"),
            last_login_at: row.get("last_login_at"),
        },
        session_id: row.get("id"),
        csrf_token: csrf_token_for_session(&token),
        reauth_at: row.get("reauth_at"),
        created_at: row.get("created_at"),
        last_seen_at: row.get("last_seen_at"),
        idle_expires_at: row.get("idle_expires_at"),
        absolute_expires_at: row.get("absolute_expires_at"),
    };
    Ok(Some((auth, token)))
}

fn admin_session_invalid() -> ApiError {
    ApiError::unauthorized(
        "admin_session_invalid",
        "Sessão administrativa ausente ou expirada.",
    )
}

fn admin_role_forbidden() -> ApiError {
    ApiError::forbidden(
        "admin_role_forbidden",
        "Seu papel administrativo não permite esta ação.",
    )
}

pub async fn require_admin_read(state: &AppState, headers: &HeaderMap) -> ApiResult<AdminAuth> {
    resolve_admin_session(state, headers)
        .await?
        .map(|(auth, _)| auth)
        .ok_or_else(admin_session_invalid)
}

/// Verifies cookie + Origin/CSRF only. Self-service auth endpoints
/// (`reauth`, `logout`, revoking one's own session) must remain usable by every
/// authenticated role, including `read_only`.
pub async fn require_admin_write_with_token(
    state: &AppState,
    headers: &HeaderMap,
) -> ApiResult<(AdminAuth, String)> {
    let (auth, token) = resolve_admin_session(state, headers)
        .await?
        .ok_or_else(admin_session_invalid)?;
    if !admin_write_allowed(state, headers, &token) {
        return Err(ApiError::forbidden(
            "invalid_admin_csrf",
            "Origem ou token CSRF administrativo inválido.",
        ));
    }
    Ok((auth, token))
}

pub async fn require_admin_write(state: &AppState, headers: &HeaderMap) -> ApiResult<AdminAuth> {
    let auth = require_admin_write_with_token(state, headers)
        .await
        .map(|(auth, _)| auth)?;
    if !auth.admin.role.can_write() {
        return Err(admin_role_forbidden());
    }
    Ok(auth)
}

/// Owner-only read routes (operator management).
pub async fn require_admin_read_owner(
    state: &AppState,
    headers: &HeaderMap,
) -> ApiResult<AdminAuth> {
    let auth = require_admin_read(state, headers).await?;
    if !auth.admin.role.is_owner() {
        return Err(admin_role_forbidden());
    }
    Ok(auth)
}

/// Owner-only mutations (operator management, provider keys, credits, quota,
/// user deletion). Enforces cookie + Origin/CSRF + live `owner` role.
pub async fn require_admin_write_owner(
    state: &AppState,
    headers: &HeaderMap,
) -> ApiResult<AdminAuth> {
    let auth = require_admin_write(state, headers).await?;
    if !auth.admin.role.is_owner() {
        return Err(admin_role_forbidden());
    }
    Ok(auth)
}

pub fn require_recent_reauth(state: &AppState, auth: &AdminAuth) -> ApiResult<()> {
    let valid_until = auth.reauth_at + Duration::seconds(state.config.admin_reauth_secs);
    if Utc::now() < valid_until {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "admin_reauth_required",
            "Confirme suas duas chaves administrativas para continuar.",
        ))
    }
}

pub async fn refresh_reauth(state: &AppState, auth: &mut AdminAuth) -> ApiResult<()> {
    let row = sqlx::query(
        "UPDATE admin_sessions
            SET reauth_at = now(), last_seen_at = now(),
                idle_expires_at = LEAST(
                    absolute_expires_at,
                    now() + ($2::bigint * interval '1 second')
                )
          WHERE id = $1 AND revoked_at IS NULL
            AND idle_expires_at > now() AND absolute_expires_at > now()
         RETURNING reauth_at, last_seen_at, idle_expires_at",
    )
    .bind(auth.session_id)
    .bind(state.config.admin_session_idle_secs)
    .fetch_optional(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?
    .ok_or_else(admin_session_invalid)?;
    auth.reauth_at = row.get("reauth_at");
    auth.last_seen_at = row.get("last_seen_at");
    auth.idle_expires_at = row.get("idle_expires_at");
    Ok(())
}

pub async fn admin_mutation_allowed(state: &AppState, admin_id: Uuid) -> ApiResult<()> {
    let allowed = crate::rate_limit::check_shared(
        &state.pool,
        &state.config.crypto,
        &format!("admin-mutation:{admin_id}"),
        state.config.mutation_rpm,
        std::time::Duration::from_secs(300),
    )
    .await
    .map_err(|error| ApiError::internal(format!("rate limit: {error}")))?;
    if allowed {
        Ok(())
    } else {
        Err(ApiError::new(
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Muitas alterações administrativas em pouco tempo. Aguarde alguns minutos.",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn state() -> AppState {
        let config = crate::config::Config::for_tests(
            "https://api.zylara.test",
            "postgres://user:pass@localhost:5432/db",
            Vec::new(),
            std::collections::HashMap::new(),
        );
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy(&config.database_url)
            .expect("lazy pool");
        AppState::new(
            pool,
            config,
            std::sync::Arc::new(crate::mailer::MemoryMailer::new()),
        )
    }

    #[test]
    fn cookie_is_host_scoped_and_strict_under_https() {
        let cookie = admin_session_cookie("https://api.zylara.test", "zyl_adm_s_x", 3600);
        assert!(cookie.starts_with("__Host-zyl_admin=zyl_adm_s_x;"));
        assert!(cookie.contains("Path=/;"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(cookie.contains("Secure"));
        assert!(!cookie.contains("Domain="));
        let dev = admin_session_cookie("http://localhost:8080", "zyl_adm_s_x", 3600);
        assert!(dev.starts_with("zyl_admin=zyl_adm_s_x;"));
        assert!(!dev.contains("; Secure"));
    }

    #[test]
    fn csrf_token_is_derived_and_verified_constant_time() {
        let first = csrf_token_for_session("zyl_adm_s_token");
        let second = csrf_token_for_session("zyl_adm_s_token");
        assert_eq!(first, second);
        assert_ne!(first, csrf_token_for_session("zyl_adm_s_other"));
        assert!(verify_admin_csrf("zyl_adm_s_token", &first));
        assert!(!verify_admin_csrf("zyl_adm_s_token", "wrong"));
    }

    #[tokio::test]
    async fn origin_must_be_the_site_origin() {
        let state = state();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://localhost:3000"),
        );
        headers.insert("sec-fetch-site", HeaderValue::from_static("same-site"));
        assert!(admin_origin_allowed(&state, &headers));

        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://api.zylara.test"),
        );
        assert!(!admin_origin_allowed(&state, &headers));

        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://localhost:3000"),
        );
        headers.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(!admin_origin_allowed(&state, &headers));

        let mut missing = HeaderMap::new();
        assert!(!admin_origin_allowed(&state, &missing));
        missing.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(!admin_origin_allowed(&state, &missing));
    }
}
