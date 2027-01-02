//! Minimal server-rendered browser pages required for account login, OAuth
//! consent, e-mail verification/password reset and Checkout return. The full
//! site console lives elsewhere and consumes the JSON API.

pub mod templates;

pub use templates::{
    consent_scope_view, BillingResultTemplate, ConfirmEmailTemplate, ConsentTemplate,
    ForgotTemplate, LoginTemplate, MessageTemplate, ResetTemplate, SignupTemplate,
};

use std::net::SocketAddr;
use std::time::Duration;

use askama::Template;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Form;
use chrono::{Duration as ChronoDuration, Utc};
use serde::Deserialize;
use sqlx::Row;
use uuid::Uuid;

use crate::auth::google::safe_return_to_for_web;
use crate::auth::password::{
    dummy_hash, hash_password, validate_password, verify_password, MAX_PASSWORD_LEN,
};
use crate::auth::session::{
    clear_csrf_cookie, clear_session_cookie, create_browser_session, csrf_cookie,
    csrf_cookie_from_headers, legacy_csrf_cookie_expired, legacy_session_cookie_expired,
    resolve_browser_session, revoke_browser_session, session_cookie, verify_csrf_double_submit,
};
use crate::auth::tokens::random_token;
use crate::auth::{sha256_hex, tokens::new_pkce};
use crate::client_ip::resolve_client_ip;
use crate::state::AppState;

pub const BASE_CSS: &str = include_str!("templates/base.css");
pub const MARK_SVG: &str = include_str!("assets/zylara-mark.svg");
pub const GOOGLE_G_SVG: &str = include_str!("assets/google-g.svg");
/// Cenário e sprites em pixel art das páginas de acesso.
pub const PIXEL_SCENE_SVG: &str = include_str!("assets/pixel-scene.svg");
pub const AGENT_GUARDIAN_SVG: &str = include_str!("assets/guardian.svg");
pub const AGENT_CODER_SVG: &str = include_str!("assets/coder.svg");
pub const AGENT_ASSISTANT_SVG: &str = include_str!("assets/assistant.svg");

fn encode(value: &str) -> String {
    percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC).to_string()
}

fn redirect_with_cookies(location: &str, cookies: Vec<String>) -> Response {
    let mut response = Redirect::to(location).into_response();
    for cookie in cookies {
        if let Ok(value) = header::HeaderValue::from_str(&cookie) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

fn attach_cookie(mut response: Response, cookie: Option<String>) -> Response {
    if let Some(cookie) = cookie {
        if let Ok(value) = header::HeaderValue::from_str(&cookie) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

fn render<T: Template>(template: &T) -> Response {
    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(error) => {
            tracing::error!(error = %error, "falha ao renderizar página");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Erro interno. Tente novamente.",
            )
                .into_response()
        }
    }
}

fn render_status<T: Template>(status: StatusCode, template: &T) -> Response {
    match template.render() {
        Ok(html) => (status, Html(html)).into_response(),
        Err(error) => {
            tracing::error!(error = %error, "falha ao renderizar página");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Erro interno. Tente novamente.",
            )
                .into_response()
        }
    }
}

fn message_page(status: StatusCode, title: &str, message: &str) -> Response {
    render_status(status, &MessageTemplate::new(title, message))
}

fn message_page_link(
    status: StatusCode,
    title: &str,
    message: &str,
    href: &str,
    label: &str,
) -> Response {
    render_status(
        status,
        &MessageTemplate::new(title, message).with_link(href, label),
    )
}

fn keep_return_to(state: &AppState, raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        String::new()
    } else {
        safe_return_to_for_web(trimmed, &state.config.public_web_url)
    }
}

fn google_start(return_to: &str) -> String {
    if return_to.is_empty() {
        "/auth/google/start".to_string()
    } else {
        format!("/auth/google/start?return_to={}", encode(return_to))
    }
}

fn notice_text(code: &str) -> String {
    match code {
        "verify" => {
            "Se os dados estiverem corretos, enviamos um link de verificação para o seu e-mail."
                .into()
        }
        "verified" => "E-mail verificado com sucesso. Agora você pode entrar.".into(),
        "reset" => "Senha redefinida com sucesso. Entre com a nova senha.".into(),
        "welcome" => "Login concluído. Sua conta ZylaraAI está conectada.".into(),
        _ => String::new(),
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct ReturnToQuery {
    #[serde(default)]
    pub return_to: String,
    #[serde(default)]
    pub notice: String,
    #[serde(default)]
    pub token: String,
}

fn csrf_for_page(state: &AppState, headers: &HeaderMap) -> (String, Option<String>) {
    if let Some(existing) = csrf_cookie_from_headers(&state.config.public_api_url, headers) {
        if !existing.is_empty() {
            return (existing, None);
        }
    }
    match random_token("", 32) {
        Ok(token) => {
            let cookie = csrf_cookie(&state.config.public_api_url, &token);
            (token, Some(cookie))
        }
        Err(error) => {
            tracing::error!(error = %error, "falha ao gerar CSRF token");
            (String::new(), None)
        }
    }
}

/// Strict same-origin check for browser form/logout POSTs.
///
/// Requires either an `Origin` equal to `PUBLIC_API_URL` or an explicit
/// `Sec-Fetch-Site: same-origin|none`. A request with both headers missing is
/// rejected instead of silently accepted. `Origin: null` is accepted only with
/// Fetch Metadata `same-origin|none`: Chrome emits it on same-origin form POSTs
/// from pages served with `Referrer-Policy: no-referrer` (all API HTML pages).
pub(crate) fn origin_allowed(state: &AppState, headers: &HeaderMap) -> bool {
    origin_allowed_for(&state.config.public_api_url, headers)
}

fn origin_allowed_for(public_api_url: &str, headers: &HeaderMap) -> bool {
    let sec_fetch = headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok())
        .map(str::trim);
    if let Some(site) = sec_fetch {
        if !matches!(site, "same-origin" | "none") {
            return false;
        }
    }
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::trim);
    match origin {
        Some(value) if !value.is_empty() && !value.eq_ignore_ascii_case("null") => {
            let (Ok(origin_url), Ok(base_url)) =
                (url::Url::parse(value), url::Url::parse(public_api_url))
            else {
                return false;
            };
            origin_url.scheme() == base_url.scheme()
                && origin_url.host_str() == base_url.host_str()
                && origin_url.port_or_known_default() == base_url.port_or_known_default()
                && origin_url.username().is_empty()
                && origin_url.password().is_none()
        }
        // Opaque/missing Origin: only Fetch Metadata proves the browser context.
        // The caller still validates the CSRF token derived from the session.
        _ => matches!(sec_fetch, Some("same-origin" | "none")),
    }
}

fn csrf_valid(state: &AppState, headers: &HeaderMap, provided: &str) -> bool {
    origin_allowed(state, headers)
        && verify_csrf_double_submit(&state.config.public_api_url, headers, provided)
}

fn csrf_failure() -> Response {
    message_page_link(
        StatusCode::BAD_REQUEST,
        "Sessão expirada",
        "Recarregue a página e tente novamente.",
        "/login",
        "Voltar ao login",
    )
}

fn too_many_requests() -> Response {
    let mut response = message_page(
        StatusCode::TOO_MANY_REQUESTS,
        "Muitas tentativas",
        "Aguarde alguns minutos antes de tentar novamente.",
    );
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("300"));
    response
}

async fn rate_limit_ok(
    state: &AppState,
    key: &str,
    limit: u32,
    window: Duration,
) -> Result<bool, ()> {
    crate::rate_limit::check_shared(&state.pool, &state.config.crypto, key, limit, window)
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "falha no rate limit");
        })
}

async fn hash_password_limited(state: &AppState, password: &str) -> Result<String, ()> {
    let _permit = state.password_semaphore.acquire().await.map_err(|_| ())?;
    let password = password.to_string();
    match tokio::task::spawn_blocking(move || hash_password(&password)).await {
        Ok(Ok(hash)) => Ok(hash),
        _ => Err(()),
    }
}

async fn verify_password_limited(state: &AppState, hash: &str, password: &str) -> bool {
    let Ok(_permit) = state.password_semaphore.acquire().await else {
        return false;
    };
    let hash = hash.to_string();
    let password = password.to_string();
    tokio::task::spawn_blocking(move || verify_password(&hash, &password))
        .await
        .unwrap_or(false)
}

fn login_page_data(
    state: &AppState,
    return_to: &str,
    notice: &str,
    error: &str,
    email: &str,
    csrf: &str,
) -> LoginTemplate {
    let suffix = if return_to.is_empty() {
        String::new()
    } else {
        format!("?return_to={}", encode(return_to))
    };
    LoginTemplate {
        email: email.to_string(),
        notice: notice_text(notice),
        error: error.to_string(),
        return_to: return_to.to_string(),
        csrf: csrf.to_string(),
        google_enabled: state.config.google_configured(),
        google_start_url: google_start(return_to),
        signup_url: format!("/signup{suffix}"),
        forgot_url: "/forgot-password".to_string(),
    }
}

fn signup_page_data(
    state: &AppState,
    return_to: &str,
    name: &str,
    email: &str,
    error: &str,
    csrf: &str,
) -> SignupTemplate {
    let suffix = if return_to.is_empty() {
        String::new()
    } else {
        format!("?return_to={}", encode(return_to))
    };
    SignupTemplate {
        name: name.to_string(),
        email: email.to_string(),
        error: error.to_string(),
        return_to: return_to.to_string(),
        csrf: csrf.to_string(),
        google_enabled: state.config.google_configured(),
        google_start_url: google_start(return_to),
        login_url: format!("/login{suffix}"),
    }
}

/// `GET /assets/web.css` — static stylesheet so CSP can forbid inline styles.
pub async fn web_css() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        BASE_CSS,
    )
        .into_response()
}

/// `GET /assets/zylara-mark.svg` — marca oficial sem estilos inline (CSP-safe).
pub async fn web_mark_svg() -> Response {
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        MARK_SVG,
    )
        .into_response()
}

/// `GET /assets/google-g.svg` — marca "G" do Google usada no botão de login.
pub async fn web_google_g_svg() -> Response {
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        GOOGLE_G_SVG,
    )
        .into_response()
}

fn svg_asset(body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        body,
    )
        .into_response()
}

pub async fn web_pixel_scene_svg() -> Response {
    svg_asset(PIXEL_SCENE_SVG)
}

pub async fn web_agent_guardian_svg() -> Response {
    svg_asset(AGENT_GUARDIAN_SVG)
}

pub async fn web_agent_coder_svg() -> Response {
    svg_asset(AGENT_CODER_SVG)
}

pub async fn web_agent_assistant_svg() -> Response {
    svg_asset(AGENT_ASSISTANT_SVG)
}

/// Site console page where a signed-in browser lands when no `return_to` asks
/// for somewhere else.
fn console_url(public_web_url: &str) -> String {
    format!("{}/pt-BR/billing", public_web_url.trim_end_matches('/'))
}

/// `GET /` — sends signed-in browsers to the site console, others to login.
pub async fn root(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match resolve_browser_session(&state, &headers).await {
        Ok(Some(_)) => Redirect::to(&console_url(&state.config.public_web_url)).into_response(),
        _ => Redirect::to("/login").into_response(),
    }
}

/// `GET /login`.
pub async fn login_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ReturnToQuery>,
) -> Response {
    let return_to = keep_return_to(&state, &query.return_to);
    let (csrf, cookie) = csrf_for_page(&state, &headers);
    attach_cookie(
        render(&login_page_data(
            &state,
            &return_to,
            &query.notice,
            "",
            "",
            &csrf,
        )),
        cookie,
    )
}

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub return_to: String,
    #[serde(default)]
    pub csrf: String,
}

fn valid_email(email: &str) -> bool {
    if email.is_empty() || email.len() > 320 || email.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
}

struct UserLoginRow {
    id: Uuid,
    password_hash: Option<String>,
    email_verified: bool,
    active: bool,
}

async fn find_user_for_login(state: &AppState, email: &str) -> Option<UserLoginRow> {
    let email_hash = state.config.crypto.email_hash(email);
    let row = sqlx::query(
        "SELECT id, password_hash, email_verified_at, status
           FROM users
          WHERE email_hash = $1
          LIMIT 1",
    )
    .bind(&email_hash)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten()?;
    Some(UserLoginRow {
        id: row.get("id"),
        password_hash: row.get("password_hash"),
        email_verified: row
            .get::<Option<chrono::DateTime<Utc>>, _>("email_verified_at")
            .is_some(),
        active: row.get::<String, _>("status") == "active",
    })
}

/// `POST /login`.
pub async fn login_submit(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    if !csrf_valid(&state, &headers, &form.csrf) {
        return csrf_failure();
    }
    let return_to = keep_return_to(&state, &form.return_to);
    let email = form.email.trim().to_ascii_lowercase();
    let (csrf, cookie) = csrf_for_page(&state, &headers);
    let ip = resolve_client_ip(&headers, peer, &state.config.trusted_proxy_cidrs);
    let email_bucket = state.config.crypto.blind_index("login-email", &email);
    let window = Duration::from_secs(300);
    for (key, limit) in [
        (format!("login:ip:{ip}"), state.config.login_rpm),
        (
            format!("login:email:{email_bucket}"),
            state.config.login_rpm,
        ),
    ] {
        match rate_limit_ok(&state, &key, limit, window).await {
            Ok(true) => {}
            Ok(false) => return attach_cookie(too_many_requests(), cookie),
            Err(()) => {
                return attach_cookie(
                    message_page(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Indisponível",
                        "Tente novamente em instantes.",
                    ),
                    cookie,
                );
            }
        }
    }

    let user = find_user_for_login(&state, &email).await;
    let password_too_long = form.password.len() > MAX_PASSWORD_LEN;
    let verify_hash = user
        .as_ref()
        .and_then(|row| row.password_hash.as_deref())
        .map(str::to_string)
        .unwrap_or_else(|| dummy_hash().to_string());
    let password_ok = if password_too_long {
        let _ = verify_password_limited(&state, dummy_hash(), "invalid").await;
        false
    } else {
        verify_password_limited(&state, &verify_hash, &form.password).await
    };
    let account_ok = user
        .as_ref()
        .is_some_and(|row| row.active && row.email_verified && row.password_hash.is_some());
    let Some(user) = user else {
        // Equalize the response with a real hash verification above.
        return attach_cookie(
            render_status(
                StatusCode::UNAUTHORIZED,
                &login_page_data(
                    &state,
                    &return_to,
                    "",
                    "E-mail ou senha inválidos.",
                    &email,
                    &csrf,
                ),
            ),
            cookie,
        );
    };
    if !(password_ok && account_ok) {
        return attach_cookie(
            render_status(
                StatusCode::UNAUTHORIZED,
                &login_page_data(
                    &state,
                    &return_to,
                    "",
                    "E-mail ou senha inválidos.",
                    &email,
                    &csrf,
                ),
            ),
            cookie,
        );
    }
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok());
    // Rotate any browser session already present on this request before
    // minting the new cookie (prevents stale/shared-device sessions).
    if let Ok(Some((_, old_token))) = resolve_browser_session(&state, &headers).await {
        let _ = revoke_browser_session(&state, &old_token).await;
    }
    let token = match create_browser_session(&state, user.id, user_agent).await {
        Ok(token) => token,
        Err(_) => {
            return attach_cookie(
                message_page(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Erro",
                    "Não foi possível iniciar a sessão agora.",
                ),
                cookie,
            );
        }
    };
    let destination = if return_to.is_empty() {
        console_url(&state.config.public_web_url)
    } else {
        return_to
    };
    crate::audit::record(
        &state,
        Some(user.id),
        "auth.login",
        Some(&ip),
        user_agent,
        serde_json::json!({ "method": "password" }),
    )
    .await;
    let session = session_cookie(&state.config.public_api_url, &token);
    redirect_with_cookies(
        &destination,
        vec![session, csrf_cookie(&state.config.public_api_url, &csrf)],
    )
}

/// `GET /signup`.
pub async fn signup_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ReturnToQuery>,
) -> Response {
    let return_to = keep_return_to(&state, &query.return_to);
    let (csrf, cookie) = csrf_for_page(&state, &headers);
    attach_cookie(
        render(&signup_page_data(&state, &return_to, "", "", "", &csrf)),
        cookie,
    )
}

#[derive(Debug, Deserialize)]
pub struct SignupForm {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub return_to: String,
    #[serde(default)]
    pub csrf: String,
}

async fn create_email_token(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    kind: &str,
    ttl: ChronoDuration,
) -> anyhow::Result<String> {
    let token = random_token("zyl_tok_", 32)?;
    let expires = Utc::now() + ttl;
    sqlx::query(
        "INSERT INTO email_tokens (id, user_id, kind, token_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(kind)
    .bind(sha256_hex(&token))
    .bind(expires)
    .execute(pool)
    .await?;
    Ok(token)
}

/// `POST /signup`.
pub async fn signup_submit(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<SignupForm>,
) -> Response {
    if !csrf_valid(&state, &headers, &form.csrf) {
        return csrf_failure();
    }
    let return_to = keep_return_to(&state, &form.return_to);
    let name = form.name.trim().chars().take(120).collect::<String>();
    let email = form.email.trim().to_ascii_lowercase();
    let (csrf, cookie) = csrf_for_page(&state, &headers);
    let ip = resolve_client_ip(&headers, peer, &state.config.trusted_proxy_cidrs);
    match rate_limit_ok(
        &state,
        &format!("signup:ip:{ip}"),
        state.config.login_rpm,
        Duration::from_secs(300),
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => return attach_cookie(too_many_requests(), cookie),
        Err(()) => {
            return attach_cookie(
                message_page(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Indisponível",
                    "Tente novamente em instantes.",
                ),
                cookie,
            );
        }
    }
    if !valid_email(&email) {
        return attach_cookie(
            render_status(
                StatusCode::BAD_REQUEST,
                &signup_page_data(
                    &state,
                    &return_to,
                    &name,
                    &email,
                    "Informe um e-mail válido.",
                    &csrf,
                ),
            ),
            cookie,
        );
    }
    if let Err(message) = validate_password(&form.password) {
        return attach_cookie(
            render_status(
                StatusCode::BAD_REQUEST,
                &signup_page_data(&state, &return_to, &name, &email, message, &csrf),
            ),
            cookie,
        );
    }
    let email_hash = state.config.crypto.email_hash(&email);
    let exists: Option<(Uuid,)> =
        sqlx::query_as("SELECT id FROM users WHERE email_hash = $1 LIMIT 1")
            .bind(&email_hash)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();
    if exists.is_some() {
        // Do not reveal whether the e-mail already exists. The legitimate owner
        // receives the recovery flow; this response is intentionally identical.
        return Redirect::to("/login?notice=verify").into_response();
    }
    let password_hash = match hash_password_limited(&state, &form.password).await {
        Ok(hash) => hash,
        Err(()) => {
            return attach_cookie(
                message_page(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Erro",
                    "Não foi possível criar a conta agora.",
                ),
                cookie,
            );
        }
    };
    let user_id = Uuid::new_v4();
    let email_enc = match state.config.crypto.encrypt_user_email(user_id, &email) {
        Ok(value) => value,
        Err(error) => {
            tracing::error!(error = %error, "falha ao cifrar e-mail no cadastro");
            return message_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Erro",
                "Não foi possível criar a conta agora.",
            );
        }
    };
    let name_enc = match state.config.crypto.encrypt_user_name(user_id, &name) {
        Ok(value) => value,
        Err(error) => {
            tracing::error!(error = %error, "falha ao cifrar nome no cadastro");
            return message_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Erro",
                "Não foi possível criar a conta agora.",
            );
        }
    };
    let created: Result<(), sqlx::Error> = async {
        let mut tx = state.pool.begin().await?;
        sqlx::query(
            "INSERT INTO users (id, email_enc, email_hash, name_enc, password_hash)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(user_id)
        .bind(&email_enc)
        .bind(&email_hash)
        .bind(&name_enc)
        .bind(&password_hash)
        .execute(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO wallets (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
    .await;
    if let Err(error) = created {
        let message = error.to_string();
        if message.contains("duplicate key") {
            return Redirect::to("/login?notice=verify").into_response();
        }
        tracing::error!(error = %message, "falha ao criar conta");
        return message_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Erro",
            "Não foi possível criar a conta agora.",
        );
    }

    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok());
    crate::audit::record(
        &state,
        Some(user_id),
        "auth.signup",
        Some(&ip),
        user_agent,
        serde_json::json!({}),
    )
    .await;
    match create_email_token(&state.pool, user_id, "verify", ChronoDuration::hours(24)).await {
        Ok(token) => {
            let link = format!(
                "{}/verify-email?token={}",
                state.config.public_api_url,
                encode(&token)
            );
            let body = format!(
                "Olá,\n\nConfirme seu e-mail para ativar sua conta ZylaraAI:\n{link}\n\nO link expira em 24 horas.\nSe você não criou esta conta, ignore este e-mail.\n"
            );
            if let Err(error) = state
                .mailer
                .send(&email, "Verifique seu e-mail — ZylaraAI", body)
                .await
            {
                tracing::error!(error = %error, "falha ao enviar e-mail de verificação");
                return message_page_link(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Conta criada",
                    "Sua conta foi criada, mas não foi possível enviar o e-mail de verificação agora. Tente novamente em instantes.",
                    "/login",
                    "Ir para o login",
                );
            }
        }
        Err(error) => {
            tracing::error!(error = %error, "falha ao gerar token de verificação");
            return message_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Erro",
                "Conta criada, mas não foi possível gerar o link de verificação.",
            );
        }
    }
    Redirect::to("/login?notice=verify").into_response()
}

#[derive(Debug, Deserialize, Default)]
pub struct TokenQuery {
    #[serde(default)]
    pub token: String,
}

/// `GET /verify-email?token=…` — renders a POST confirmation form. The token is
/// not consumed by GET, so mail scanners and link prefetchers cannot use it.
pub async fn verify_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Response {
    let token = query.token.trim().to_string();
    if token.is_empty() {
        return message_page(
            StatusCode::BAD_REQUEST,
            "Link inválido",
            "Token de verificação ausente.",
        );
    }
    let (csrf, cookie) = csrf_for_page(&state, &headers);
    attach_cookie(
        render(&ConfirmEmailTemplate {
            token,
            error: String::new(),
            csrf,
        }),
        cookie,
    )
}

#[derive(Debug, Deserialize)]
pub struct VerifyForm {
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub csrf: String,
}

/// `POST /verify-email` — consumes the one-time token.
pub async fn verify_submit(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<VerifyForm>,
) -> Response {
    if !csrf_valid(&state, &headers, &form.csrf) {
        return csrf_failure();
    }
    let token = form.token.trim().to_string();
    if token.is_empty() {
        return message_page(
            StatusCode::BAD_REQUEST,
            "Link inválido",
            "Token de verificação ausente.",
        );
    }
    let ip = resolve_client_ip(&headers, peer, &state.config.trusted_proxy_cidrs);
    let token_bucket = state.config.crypto.blind_index("verify-token", &token);
    for (key, limit) in [
        (format!("verify:ip:{ip}"), state.config.login_rpm),
        (format!("verify:token:{token_bucket}"), 10),
    ] {
        match rate_limit_ok(&state, &key, limit, Duration::from_secs(300)).await {
            Ok(true) => {}
            Ok(false) => return too_many_requests(),
            Err(()) => {
                return message_page(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Indisponível",
                    "Tente novamente em instantes.",
                );
            }
        }
    }
    let hash = sha256_hex(&token);
    let result: Result<Option<Uuid>, sqlx::Error> = async {
        let mut tx = state.pool.begin().await?;
        let row = sqlx::query(
            "SELECT id, user_id FROM email_tokens
              WHERE token_hash = $1 AND kind = 'verify' AND used_at IS NULL AND expires_at > now()
              FOR UPDATE",
        )
        .bind(&hash)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let token_id: Uuid = row.get("id");
        let user_id: Uuid = row.get("user_id");
        sqlx::query("UPDATE email_tokens SET used_at = now() WHERE id = $1")
            .bind(token_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE users SET email_verified_at = COALESCE(email_verified_at, now()), updated_at = now() WHERE id = $1",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(user_id))
    }
    .await;
    match result {
        Ok(Some(user_id)) => {
            let user_agent = headers
                .get(header::USER_AGENT)
                .and_then(|value| value.to_str().ok());
            crate::audit::record(
                &state,
                Some(user_id),
                "auth.email_verified",
                None,
                user_agent,
                serde_json::json!({}),
            )
            .await;
            Redirect::to("/login?notice=verified").into_response()
        }
        Ok(None) => message_page_link(
            StatusCode::BAD_REQUEST,
            "Link inválido ou expirado",
            "Solicite um novo link criando a conta novamente ou fale com o suporte.",
            "/login",
            "Ir para o login",
        ),
        Err(error) => {
            tracing::error!(error = %error, "falha ao verificar e-mail");
            message_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Erro",
                "Não foi possível verificar o e-mail agora.",
            )
        }
    }
}

/// `POST /logout` — revokes the browser session and clears all cookie names.
pub async fn logout(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !crate::auth::web_write_allowed(&state, &headers) {
        return message_page(
            StatusCode::FORBIDDEN,
            "Requisição inválida",
            "Origem ou token CSRF inválido.",
        );
    }
    let ip = resolve_client_ip(&headers, peer, &state.config.trusted_proxy_cidrs);
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok());
    let mut user_id = None;
    if let Ok(Some((resolved_user_id, token))) = resolve_browser_session(&state, &headers).await {
        user_id = Some(resolved_user_id);
        let _ = revoke_browser_session(&state, &token).await;
    }
    if let Some(user_id) = user_id {
        crate::audit::record(
            &state,
            Some(user_id),
            "auth.logout",
            Some(&ip),
            user_agent,
            serde_json::json!({ "method": "password" }),
        )
        .await;
    }
    let mut response = redirect_with_cookies(
        "/login",
        vec![
            clear_session_cookie(&state.config.public_api_url),
            clear_csrf_cookie(&state.config.public_api_url),
            legacy_session_cookie_expired(),
            legacy_csrf_cookie_expired(),
        ],
    );
    response.headers_mut().insert(
        HeaderName::from_static("clear-site-data"),
        HeaderValue::from_static("\"cache\", \"cookies\", \"storage\""),
    );
    response
}

/// `GET /forgot-password`.
pub async fn forgot_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let (csrf, cookie) = csrf_for_page(&state, &headers);
    attach_cookie(
        render(&ForgotTemplate {
            error: String::new(),
            csrf,
        }),
        cookie,
    )
}

#[derive(Debug, Deserialize)]
pub struct ForgotForm {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub csrf: String,
}

/// `POST /forgot-password` — never reveals whether the e-mail exists.
pub async fn forgot_submit(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<ForgotForm>,
) -> Response {
    if !csrf_valid(&state, &headers, &form.csrf) {
        return csrf_failure();
    }
    let email = form.email.trim().to_ascii_lowercase();
    let ip = resolve_client_ip(&headers, peer, &state.config.trusted_proxy_cidrs);
    let email_bucket = state.config.crypto.blind_index("forgot-email", &email);
    let window = Duration::from_secs(300);
    for (key, limit) in [
        (format!("forgot:ip:{ip}"), state.config.login_rpm.max(10)),
        (format!("forgot:email:{email_bucket}"), 5),
    ] {
        match rate_limit_ok(&state, &key, limit, window).await {
            Ok(true) => {}
            Ok(false) => return too_many_requests(),
            Err(()) => {
                return message_page(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Indisponível",
                    "Tente novamente em instantes.",
                );
            }
        }
    }
    let email_hash = state.config.crypto.email_hash(&email);
    if let Ok(Some(row)) = sqlx::query(
        "SELECT id FROM users
          WHERE email_hash = $1 AND status = 'active'
          LIMIT 1",
    )
    .bind(&email_hash)
    .fetch_optional(&state.pool)
    .await
    {
        let user_id: Uuid = row.get("id");
        // Invalidate older reset tokens so a leaked link from an earlier
        // request cannot outlive the most recent one.
        let _ = sqlx::query(
            "UPDATE email_tokens SET used_at = now()
              WHERE user_id = $1 AND kind = 'reset' AND used_at IS NULL",
        )
        .bind(user_id)
        .execute(&state.pool)
        .await;
        if let Ok(token) =
            create_email_token(&state.pool, user_id, "reset", ChronoDuration::hours(1)).await
        {
            let link = format!(
                "{}/reset-password?token={}",
                state.config.public_api_url,
                encode(&token)
            );
            let body = format!(
                "Olá,\n\nRecebemos um pedido para redefinir sua senha ZylaraAI:\n{link}\n\nO link expira em 1 hora. Se não foi você, ignore este e-mail.\n"
            );
            // SMTP is slow and can fail independently; sending asynchronously
            // avoids turning response time into an account-existence oracle.
            let mailer = state.mailer.clone();
            let recipient = email.clone();
            tokio::spawn(async move {
                if let Err(error) = mailer
                    .send(&recipient, "Redefinir senha — ZylaraAI", body)
                    .await
                {
                    tracing::error!(error = %error, "falha ao enviar e-mail de reset");
                }
            });
        }
    }
    message_page_link(
        StatusCode::OK,
        "Verifique seu e-mail",
        "Se existir uma conta com esse e-mail, enviaremos um link para redefinir a senha.",
        "/login",
        "Voltar ao login",
    )
}

/// `GET /reset-password?token=…`.
pub async fn reset_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Response {
    let (csrf, cookie) = csrf_for_page(&state, &headers);
    attach_cookie(
        render(&ResetTemplate {
            token: query.token,
            error: String::new(),
            csrf,
        }),
        cookie,
    )
}

#[derive(Debug, Deserialize)]
pub struct ResetForm {
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub confirm: String,
    #[serde(default)]
    pub csrf: String,
}

/// `POST /reset-password`.
pub async fn reset_submit(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<ResetForm>,
) -> Response {
    if !csrf_valid(&state, &headers, &form.csrf) {
        return csrf_failure();
    }
    let token = form.token.trim().to_string();
    let (csrf, _) = csrf_for_page(&state, &headers);
    let render_error = |message: &str, status: StatusCode| {
        render_status(
            status,
            &ResetTemplate {
                token: token.clone(),
                error: message.to_string(),
                csrf: csrf.clone(),
            },
        )
    };
    let ip = resolve_client_ip(&headers, peer, &state.config.trusted_proxy_cidrs);
    let token_bucket = state.config.crypto.blind_index("reset-token", &token);
    for (key, limit) in [
        (format!("reset:ip:{ip}"), state.config.login_rpm),
        (format!("reset:token:{token_bucket}"), 10),
    ] {
        match rate_limit_ok(&state, &key, limit, Duration::from_secs(300)).await {
            Ok(true) => {}
            Ok(false) => return too_many_requests(),
            Err(()) => {
                return message_page(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Indisponível",
                    "Tente novamente em instantes.",
                );
            }
        }
    }
    if form.password != form.confirm {
        return render_error("As senhas não conferem.", StatusCode::BAD_REQUEST);
    }
    if let Err(message) = validate_password(&form.password) {
        return render_error(message, StatusCode::BAD_REQUEST);
    }
    let hash = sha256_hex(&token);
    // Reject invalid/expired tokens before paying the Argon2 cost, so a flood
    // of bogus reset tokens cannot pin the password hashing semaphore.
    match sqlx::query_as::<_, (Uuid,)>(
        "SELECT user_id FROM email_tokens
          WHERE token_hash = $1 AND kind = 'reset' AND used_at IS NULL AND expires_at > now()
          LIMIT 1",
    )
    .bind(&hash)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(_)) => {}
        Ok(None) => return render_error("Link inválido ou expirado.", StatusCode::BAD_REQUEST),
        Err(error) => {
            tracing::error!(error = %error, "falha ao validar token de reset");
            return message_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Erro",
                "Não foi possível redefinir a senha agora.",
            );
        }
    }
    let password_hash = match hash_password_limited(&state, &form.password).await {
        Ok(hash) => hash,
        Err(()) => {
            return message_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Erro",
                "Falha ao redefinir.",
            );
        }
    };
    let result: Result<Option<Uuid>, sqlx::Error> = async {
        let mut tx = state.pool.begin().await?;
        let row = sqlx::query(
            "SELECT id, user_id FROM email_tokens
              WHERE token_hash = $1 AND kind = 'reset' AND used_at IS NULL AND expires_at > now()
              FOR UPDATE",
        )
        .bind(&hash)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let token_id: Uuid = row.get("id");
        let user_id: Uuid = row.get("user_id");
        sqlx::query(
            "UPDATE users SET password_hash = $1, password_changed_at = now(), updated_at = now() WHERE id = $2",
        )
        .bind(&password_hash)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE email_tokens SET used_at = now() WHERE id = $1")
            .bind(token_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE email_tokens SET used_at = now()
              WHERE user_id = $1 AND kind = 'reset' AND used_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        // Reset invalidates browser sessions, desktop OAuth tokens and
        // inference API keys.
        sqlx::query(
            "UPDATE browser_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE oauth_refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE oauth_access_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE api_keys SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(user_id))
    }
    .await;
    match result {
        Ok(Some(user_id)) => {
            let user_agent = headers
                .get(header::USER_AGENT)
                .and_then(|value| value.to_str().ok());
            crate::audit::record(
                &state,
                Some(user_id),
                "auth.password_reset",
                None,
                user_agent,
                serde_json::json!({ "credentialsRevoked": true }),
            )
            .await;
            Redirect::to("/login?notice=reset").into_response()
        }
        Ok(None) => message_page_link(
            StatusCode::BAD_REQUEST,
            "Link inválido ou expirado",
            "Solicite um novo link de redefinição de senha.",
            "/forgot-password",
            "Solicitar novo link",
        ),
        Err(error) => {
            tracing::error!(error = %error, "falha ao redefinir senha");
            message_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Erro",
                "Não foi possível redefinir a senha agora.",
            )
        }
    }
}

/// `GET /billing/success`.
pub async fn billing_success() -> Response {
    render(&BillingResultTemplate {
        success: true,
        title: "Pagamento recebido".into(),
        message: "Obrigado! Os créditos serão adicionados à sua conta automaticamente após a confirmação do Stripe.".into(),
    })
}

/// `GET /billing/cancel`.
pub async fn billing_cancel() -> Response {
    render(&BillingResultTemplate {
        success: false,
        title: "Compra cancelada".into(),
        message: "Nenhum valor foi cobrado. Você pode comprar créditos quando quiser.".into(),
    })
}

/// Referenced so the PKCE helper module is part of the web build graph.
#[allow(dead_code)]
pub fn _pkce_available() -> bool {
    new_pkce().is_ok()
}

#[cfg(test)]
mod design_tests {
    use super::{BASE_CSS, GOOGLE_G_SVG, MARK_SVG};

    #[test]
    fn auth_pages_track_site_dark_design_tokens() {
        for token in [
            "--background: #17171a;",
            "--surface-raised: #1e1e22;",
            "--foreground: #ececf1;",
            "--accent: #8b7bff;",
            "--accent-foreground: #121016;",
            "--danger: #f87171;",
            "--radius-2xl: 1rem;",
        ] {
            assert!(BASE_CSS.contains(token), "token ausente: {token}");
        }
        assert!(
            !BASE_CSS.contains("prefers-color-scheme"),
            "tema claro/escuro automático foi aposentado no site"
        );
        assert!(BASE_CSS.contains(".btn-primary"));
        assert!(BASE_CSS.contains(".btn-google"));
        assert!(BASE_CSS.contains(".btn-icon"));
        assert!(BASE_CSS.contains(".input:focus-visible"));
    }

    #[test]
    fn brand_mark_asset_is_csp_safe() {
        assert!(MARK_SVG.contains("viewBox=\"-400 -400 6025 6025\""));
        assert!(MARK_SVG.contains("fill=\"#5e34fb\""));
        assert!(MARK_SVG.contains("fill=\"#eadffc\""));
        assert!(
            !MARK_SVG.contains("style="),
            "SVG com estilo inline seria bloqueado pela CSP"
        );
    }

    #[test]
    fn console_url_points_to_the_site_billing_page() {
        use super::console_url;
        for web in ["https://www.zylara.dev", "https://www.zylara.dev/"] {
            assert_eq!(console_url(web), "https://www.zylara.dev/pt-BR/billing");
        }
    }

    #[test]
    fn pixel_art_assets_are_csp_safe() {
        for svg in [
            super::PIXEL_SCENE_SVG,
            super::AGENT_GUARDIAN_SVG,
            super::AGENT_CODER_SVG,
            super::AGENT_ASSISTANT_SVG,
        ] {
            assert!(svg.contains("crispEdges"));
            assert!(!svg.contains("style="));
            assert!(!svg.contains("<script"));
        }
    }

    #[test]
    fn google_g_asset_is_csp_safe() {
        assert!(GOOGLE_G_SVG.contains("viewBox=\"0 0 48 48\""));
        for color in ["#FFC107", "#FF3D00", "#4CAF50", "#1976D2"] {
            assert!(
                GOOGLE_G_SVG.contains(color),
                "cor da marca Google ausente: {color}"
            );
        }
        assert!(
            !GOOGLE_G_SVG.contains("style="),
            "SVG com estilo inline seria bloqueado pela CSP"
        );
    }
}

#[cfg(test)]
mod origin_tests {
    use super::origin_allowed_for;
    use axum::http::{HeaderMap, HeaderValue};

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, HeaderValue::from_static(value));
        }
        map
    }

    #[test]
    fn accepts_same_origin_and_null_origin_with_same_origin_fetch_metadata() {
        let base = "https://api.zylara.dev";
        assert!(origin_allowed_for(
            base,
            &headers(&[("origin", "https://api.zylara.dev")])
        ));
        assert!(origin_allowed_for(
            base,
            &headers(&[("sec-fetch-site", "same-origin")])
        ));
        assert!(origin_allowed_for(
            base,
            &headers(&[("sec-fetch-site", "none")])
        ));
        assert!(origin_allowed_for(
            base,
            &headers(&[("origin", "null"), ("sec-fetch-site", "same-origin")])
        ));
        assert!(origin_allowed_for(
            base,
            &headers(&[("origin", "null"), ("sec-fetch-site", "none")])
        ));
    }

    #[test]
    fn rejects_missing_cross_site_and_opaque_origin_without_fetch_metadata() {
        let base = "https://api.zylara.dev";
        assert!(!origin_allowed_for(base, &HeaderMap::new()));
        assert!(!origin_allowed_for(
            base,
            &headers(&[("origin", "https://evil.example")])
        ));
        assert!(!origin_allowed_for(base, &headers(&[("origin", "null")])));
        assert!(!origin_allowed_for(
            base,
            &headers(&[("origin", "null"), ("sec-fetch-site", "cross-site")])
        ));
        assert!(!origin_allowed_for(
            base,
            &headers(&[("origin", "null"), ("sec-fetch-site", "same-site")])
        ));
        assert!(!origin_allowed_for(
            base,
            &headers(&[
                ("origin", "https://evil.example"),
                ("sec-fetch-site", "same-origin"),
            ])
        ));
    }
}
