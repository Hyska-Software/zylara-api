//! ZylaraAI native provider API.
//!
//! Modules:
//! - `auth` / `web`: Google OIDC + e-mail accounts, browser sessions, desktop
//!   OAuth 2.0 (PKCE loopback), API keys and the minimal browser pages.
//! - `models`: official upstream catalog sync and the credit pricing engine.
//! - `credits` / `billing`: wallet, holds, ledger, quota, Stripe Checkout and
//!   signed webhooks.
//! - `inference`: native-protocol pass-through gateway with usage tee and
//!   settlement.
//! - `account` / `usage`: JSON endpoints consumed by the app and future console.

pub mod account;
pub mod admin;
pub mod api_keys;
pub mod audit;
pub mod auth;
pub mod background;
pub mod billing;
pub mod client_ip;
pub mod config;
pub mod credits;
pub mod crypto;
pub mod error;
pub mod health;
pub mod host_metrics;
pub mod inference;
pub mod logging;
pub mod mailer;
pub mod models;
pub mod monitoring;
pub mod rate_limit;
pub mod state;
pub mod team;
pub mod upstream_keys;
pub mod usage;
pub mod web;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{self, HeaderName};
use axum::http::{HeaderValue, Method};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{delete, get, patch, post};
use axum::Router;
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::state::AppState;

const INFERENCE_BODY_LIMIT: usize = 25 * 1024 * 1024;
const WEB_FORM_BODY_LIMIT: usize = 64 * 1024;
const API_JSON_BODY_LIMIT: usize = 256 * 1024;
const WEBHOOK_BODY_LIMIT: usize = 2 * 1024 * 1024;
const HSTS_HEADER: &str = "max-age=63072000; includeSubDomains";
const PERMISSIONS_POLICY: &str =
    "camera=(), microphone=(), geolocation=(), payment=(), usb=(), bluetooth=(), serial=()";
const CSP_FALLBACK: &str = "default-src 'none'; script-src 'none'; connect-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'none'; media-src 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// CSP for HTML pages. `form-action` must include the public site origin and
/// the loopback OAuth callback because Chrome also checks the redirect target
/// after a form POST (login/signup -> site, consent -> desktop loopback).
fn csp_header(state: &AppState) -> String {
    let mut form_action = String::from("'self'");
    if let Some(origin) = state.config.public_web_origin() {
        if !form_action.split_whitespace().any(|part| part == origin) {
            form_action.push(' ');
            form_action.push_str(&origin);
        }
    }
    form_action.push_str(" http://127.0.0.1:* http://localhost:* http://[::1]:*");
    let upgrade = if state.config.public_api_url.starts_with("https://") {
        "; upgrade-insecure-requests"
    } else {
        ""
    };
    format!(
        "default-src 'none'; script-src 'none'; connect-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'none'; media-src 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; form-action {form_action}; frame-ancestors 'none'; base-uri 'none'{upgrade}"
    )
}

/// Applies to every response. HTML pages get the dynamic `form-action`
/// allowlist; JSON and static assets receive the same strict baseline.
fn apply_csp_header(state: &AppState, headers: &mut axum::http::HeaderMap) {
    let csp = csp_header(state);
    match HeaderValue::from_str(&csp) {
        Ok(value) => {
            headers.insert(header::CONTENT_SECURITY_POLICY, value);
        }
        Err(_) => {
            headers.insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(CSP_FALLBACK),
            );
        }
    }
}

async fn security_headers(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let path = request.uri().path().to_string();
    let mut response = next.run(request).await;
    let is_html = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.to_ascii_lowercase().starts_with("text/html"));
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    apply_csp_header(&state, headers);
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(PERMISSIONS_POLICY),
    );
    headers.insert(
        header::HeaderName::from_static("x-permitted-cross-domain-policies"),
        HeaderValue::from_static("none"),
    );
    if is_html {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, max-age=0"),
        );
        headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
        headers.insert(
            header::HeaderName::from_static("cross-origin-opener-policy"),
            HeaderValue::from_static("same-origin"),
        );
        headers.insert(
            header::HeaderName::from_static("cross-origin-resource-policy"),
            HeaderValue::from_static("same-origin"),
        );
        headers.insert(
            header::HeaderName::from_static("x-robots-tag"),
            HeaderValue::from_static("noindex, nofollow"),
        );
    }
    if state.config.public_api_url.starts_with("https://") {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(HSTS_HEADER),
        );
    }
    let no_store = is_html
        || path.starts_with("/v1/")
        || path.starts_with("/oauth/")
        || path.starts_with("/billing/")
        || path.starts_with("/auth/")
        || path.starts_with("/webhooks/")
        || path == "/healthz"
        || matches!(
            path.as_str(),
            "/login"
                | "/signup"
                | "/forgot-password"
                | "/reset-password"
                | "/verify-email"
                | "/logout"
        );
    if no_store {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, max-age=0"),
        );
        headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    }
    response
}

fn cors_layer(state: &AppState) -> CorsLayer {
    let origins: Vec<HeaderValue> = state
        .config
        .allowed_origins()
        .into_iter()
        .filter_map(|origin| HeaderValue::from_str(&origin).ok())
        .collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        // The site console authenticates with the browser session cookie, so
        // credentialed CORS is required (never combine with a wildcard origin).
        .allow_credentials(true)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
            HeaderName::from_static("x-api-key"),
            HeaderName::from_static("x-zylara-csrf"),
            HeaderName::from_static("x-zylara-admin-csrf"),
        ])
        .expose_headers([HeaderName::from_static("x-request-id")])
        .max_age(std::time::Duration::from_secs(600))
}

fn api_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/auth/logout", post(account::handlers::logout))
        .route("/v1/account/me", get(account::handlers::me))
        .route("/v1/account/overview", get(account::handlers::overview))
        .route(
            "/v1/account/profile",
            patch(account::profile::update_profile),
        )
        .route(
            "/v1/account/password",
            post(account::profile::change_password),
        )
        .route(
            "/v1/account/email-change",
            post(account::profile::request_email_change),
        )
        .route(
            "/v1/account/email-change/confirm",
            post(account::profile::confirm_email_change),
        )
        .route(
            "/v1/account/verification-codes",
            post(account::profile::send_verification_code),
        )
        .route("/v1/account/sessions", get(account::profile::list_sessions))
        .route(
            "/v1/account/sessions/revoke-others",
            post(account::profile::revoke_other_sessions),
        )
        .route(
            "/v1/account/sessions/{id}",
            delete(account::profile::revoke_session),
        )
        .route("/v1/account", delete(account::profile::delete_account))
        .route("/v1/account/quota", patch(account::handlers::patch_quota))
        .route("/v1/account/credits/ledger", get(account::handlers::ledger))
        .route(
            "/v1/account/api-keys",
            get(account::handlers::list_api_keys).post(account::handlers::create_api_key),
        )
        .route(
            "/v1/account/api-keys/{id}",
            delete(account::handlers::revoke_api_key).patch(account::handlers::update_api_key),
        )
        .route(
            "/v1/account/api-keys/{id}/rotate",
            post(account::handlers::rotate_api_key),
        )
        .route("/v1/account/usage", get(usage::handlers::list_usage))
        .route(
            "/v1/account/usage/summary",
            get(usage::handlers::usage_summary),
        )
        .route(
            "/v1/account/usage/facets",
            get(usage::handlers::usage_facets),
        )
        .route(
            "/v1/team",
            get(team::get_team).patch(team::update_team),
        )
        .route("/v1/team/members", post(team::add_member))
        .route(
            "/v1/team/members/{user_id}",
            patch(team::update_member).delete(team::remove_member),
        )
        .route("/v1/team/leave", post(team::leave_team))
        .route(
            "/v1/team/models",
            get(team::get_team_models).put(team::put_team_models),
        )
        .route("/v1/billing/catalog", get(billing::checkout::catalog))
        .route("/v1/billing/packs", get(billing::checkout::catalog))
        .route(
            "/v1/billing/checkout-sessions",
            post(billing::checkout::checkout),
        )
        .route(
            "/v1/billing/portal-sessions",
            post(billing::checkout::portal),
        )
}

fn inference_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/models", get(inference::router::models))
        .route(
            "/v1/chat/completions",
            post(inference::router::chat_completions),
        )
        .route("/v1/responses", post(inference::router::responses))
        .route("/v1/messages", post(inference::router::messages))
        .route(
            "/v1beta/models/{model_action}",
            post(inference::router::google_generate),
        )
        .layer(DefaultBodyLimit::max(INFERENCE_BODY_LIMIT))
}

pub fn build_router(state: AppState) -> Router {
    let cors = cors_layer(&state);
    let web_routes = Router::new()
        .route("/", get(web::root))
        .route("/assets/web.css", get(web::web_css))
        .route("/assets/zylara-mark.svg", get(web::web_mark_svg))
        .route("/assets/google-g.svg", get(web::web_google_g_svg))
        .route("/assets/pixel-scene.svg", get(web::web_pixel_scene_svg))
        .route(
            "/assets/agents/guardian.svg",
            get(web::web_agent_guardian_svg),
        )
        .route("/assets/agents/coder.svg", get(web::web_agent_coder_svg))
        .route(
            "/assets/agents/assistant.svg",
            get(web::web_agent_assistant_svg),
        )
        .route("/signup", get(web::signup_page).post(web::signup_submit))
        .route("/login", get(web::login_page).post(web::login_submit))
        .route("/logout", post(web::logout))
        .route(
            "/verify-email",
            get(web::verify_page).post(web::verify_submit),
        )
        .route(
            "/forgot-password",
            get(web::forgot_page).post(web::forgot_submit),
        )
        .route(
            "/reset-password",
            get(web::reset_page).post(web::reset_submit),
        )
        .route("/billing/success", get(web::billing_success))
        .route("/billing/cancel", get(web::billing_cancel))
        .route("/auth/google/start", get(auth::google::start))
        .route("/auth/google/callback", get(auth::google::callback))
        .route(
            "/oauth/authorize",
            get(auth::oauth::authorize).post(auth::oauth::authorize_consent),
        )
        .route("/oauth/token", post(auth::oauth::token))
        .route("/oauth/revoke", post(auth::oauth::revoke))
        .route("/healthz", get(health::healthz))
        .layer(DefaultBodyLimit::max(WEB_FORM_BODY_LIMIT));
    let webhook_routes = Router::new()
        .route("/webhooks/stripe", post(billing::webhooks::stripe_webhook))
        .layer(DefaultBodyLimit::max(WEBHOOK_BODY_LIMIT));
    let api_routes = api_routes().layer(DefaultBodyLimit::max(API_JSON_BODY_LIMIT));
    let admin_state = state.clone();
    let admin_routes = admin::routes()
        .route_layer(middleware::from_fn_with_state(admin_state, admin::ip_guard))
        .layer(DefaultBodyLimit::max(API_JSON_BODY_LIMIT));

    let request_state = state.clone();
    let security_state = state.clone();
    Router::new()
        .merge(web_routes)
        .merge(webhook_routes)
        .merge(api_routes)
        .merge(admin_routes)
        .merge(inference_routes())
        .layer(cors)
        .layer(middleware::from_fn_with_state(
            request_state,
            logging::request_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            security_state,
            security_headers,
        ))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::web_write_allowed;
    use crate::config::Config;
    use crate::mailer::MemoryMailer;
    use std::collections::HashMap;
    use std::sync::Arc;

    fn test_state() -> AppState {
        let database_url = "postgres://user:pass@localhost:5432/db";
        let config = Config::for_tests(
            "http://localhost:8080",
            database_url,
            Vec::new(),
            HashMap::new(),
        );
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy(database_url)
            .expect("lazy pool");
        AppState::new(pool, config, Arc::new(MemoryMailer::new()))
    }

    #[tokio::test]
    async fn csp_form_action_allows_site_and_loopback() {
        let state = test_state();
        let csp = csp_header(&state);
        assert!(
            csp.contains(
                "form-action 'self' http://localhost:3000 http://127.0.0.1:* http://localhost:* http://[::1]:*"
            ),
            "{csp}"
        );
        for directive in [
            "script-src 'none'",
            "object-src 'none'",
            "connect-src 'none'",
            "frame-ancestors 'none'",
            "base-uri 'none'",
        ] {
            assert!(
                csp.contains(directive),
                "diretiva ausente: {directive} em {csp}"
            );
        }
        assert!(!csp.contains("upgrade-insecure-requests"));

        let mut secure = state;
        secure.config = Arc::new({
            let mut config = (*secure.config).clone();
            config.public_api_url = "https://api.zylara.dev".into();
            config
        });
        let csp = csp_header(&secure);
        assert!(csp.contains("upgrade-insecure-requests"), "{csp}");
    }

    #[tokio::test]
    async fn browser_write_requires_allowed_origin_and_csrf_header() {
        let state = test_state();
        let mut headers = axum::http::HeaderMap::new();
        assert!(!web_write_allowed(&state, &headers));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://localhost:3000"),
        );
        assert!(!web_write_allowed(&state, &headers));
        headers.insert(
            HeaderName::from_static("x-zylara-csrf"),
            HeaderValue::from_static("1"),
        );
        assert!(web_write_allowed(&state, &headers));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.test"),
        );
        assert!(!web_write_allowed(&state, &headers));
    }
}
