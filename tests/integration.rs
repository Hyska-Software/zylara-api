//! End-to-end API integration tests against a real PostgreSQL database.
//!
//! Runs only when `TEST_DATABASE_URL` or `DATABASE_URL` is set. The mock
//! upstream server emulates the official models API, the OpenAI Responses
//! stream, Stripe REST and Google OIDC token/JWKS endpoints.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use axum::extract::{ConnectInfo, Form, State as AxumState};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http_body_util::BodyExt;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde_json::{json, Value};
use sqlx::{Connection, PgPool};
use tower::ServiceExt;
use uuid::Uuid;

use zylara_api::admin::keys::generate_admin_bundle;
use zylara_api::admin::totp;
use zylara_api::config::{Config, UpstreamConfig};
use zylara_api::mailer::{Mailer, MemoryMailer};
use zylara_api::models::sync::{sync_all, sync_catalog, sync_prices};
use zylara_api::state::{connect_db, default_http_client, run_migrations, AppState};

fn test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn database_url() -> Option<String> {
    std::env::var("TEST_DATABASE_URL")
        .ok()
        .or_else(|| std::env::var("DATABASE_URL").ok())
        .filter(|value| !value.trim().is_empty())
}

async fn reset_database(pool: &PgPool) {
    sqlx::query(
        "TRUNCATE users, user_identities, email_tokens, browser_sessions, oauth_codes,
                  oauth_access_tokens, oauth_refresh_tokens, api_keys, wallets, credit_holds,
                  credit_ledger, purchases, subscriptions, stripe_events, account_limits,
                  teams, team_members, usage_records,
                  upstream_models, model_prices, model_sync_runs, oauth_login_states,
                  rate_limit_buckets, security_audit_log, active_logs,
                  admin_users, admin_sessions, admin_audit_log, upstream_admin_state,
                  monitoring_alert_state, monitoring_evaluation, monitoring_host_samples,
                  upstream_api_keys
                  RESTART IDENTITY CASCADE",
    )
    .execute(pool)
    .await
    .expect("truncate");
}

/* ------------------------------------------------------------------ */
/* Mock upstream / Stripe / Google server                              */
/* ------------------------------------------------------------------ */

#[derive(Clone)]
struct MockState {
    google_nonce: Arc<Mutex<Option<String>>>,
    google_email: Arc<Mutex<String>>,
    google_key: Arc<EncodingKey>,
    google_jwk: Value,
    upstream_last_body: Arc<Mutex<Option<Value>>>,
    upstream_last_auth: Arc<Mutex<Option<String>>>,
    upstream_auth_log: Arc<Mutex<Vec<String>>>,
    /// Optional per-Authorization-header rejection `(status, retry-after)` for
    /// provider-key failover tests.
    upstream_key_overrides: Arc<Mutex<HashMap<String, (u16, Option<String>)>>>,
    stripe_last_checkout: Arc<Mutex<Option<HashMap<String, String>>>>,
    /// `(input, output)` USD/MTok of `gpt-5.5-test` in the mock models.dev catalog.
    models_dev_price: Arc<Mutex<(f64, f64)>>,
}

async fn mock_models(AxumState(state): AxumState<MockState>, headers: HeaderMap) -> Response {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    *state.upstream_last_auth.lock().unwrap() = auth.clone();
    if let Some(auth_header) = auth.as_deref() {
        state
            .upstream_auth_log
            .lock()
            .unwrap()
            .push(auth_header.to_string());
        if let Some((status, retry_after)) = state
            .upstream_key_overrides
            .lock()
            .unwrap()
            .get(auth_header)
            .cloned()
        {
            return mock_key_rejection(status, retry_after);
        }
    }
    Json(json!({
        "object": "list",
        "data": [
            {
                // Priced by models.dev (the inline cost below must be ignored).
                "id": "gpt-5.5-test",
                "context_window": 64000,
                "max_output_tokens": 1000,
                "cost": { "input": 99.0, "output": 99.0 }
            },
            {
                // Not indexed by models.dev: falls back to the inline cost.
                "id": "gpt-5.5-inline-only",
                "display_name": "GPT Inline Only",
                "cost": { "input": 2.0, "output": 20.0 }
            },
            { "id": "gpt-5.5-unpriced" },
            {
                // models.dev says its output is audio, so it is not a chat model.
                "id": "gpt-5.5-voice",
                "cost": { "input": 1.0, "output": 10.0 }
            },
            {
                "id": "text-embedding-3-small",
                "cost": { "input": 0.02, "output": 0.0 }
            }
        ]
    }))
    .into_response()
}

/// Same shape as `https://models.dev/api.json` (provider buckets → models),
/// mirroring the app catalog's price source for the API-key providers.
async fn mock_models_dev(AxumState(state): AxumState<MockState>) -> Response {
    let (input, output) = *state.models_dev_price.lock().unwrap();
    let tier_input = input * 2.0;
    let tier_output = output * 2.0;
    Json(json!({
        "openai": {
            "id": "openai",
            "models": {
                "gpt-5.5-test": {
                    "id": "gpt-5.5-test",
                    "name": "GPT Test",
                    "description": "Modelo de teste do models.dev",
                    "cost": {
                        "input": input,
                        "output": output,
                        "cache_read": input,
                        "cache_write": input,
                        "tiers": [{
                            "input": tier_input,
                            "output": tier_output,
                            "cache_read": tier_input,
                            "cache_write": tier_input,
                            "tier": { "type": "context", "size": 128000 }
                        }]
                    },
                    "limit": { "context": 128000, "output": 2000 },
                    "reasoning": true,
                    "reasoning_options": [{ "type": "effort", "values": ["low", "high"] }],
                    "attachment": true,
                    "modalities": { "input": ["text", "image"], "output": ["text"] }
                },
                "gpt-5.5-voice": {
                    "id": "gpt-5.5-voice",
                    "cost": { "input": 1, "output": 10 },
                    "modalities": { "input": ["text"], "output": ["audio"] }
                }
            }
        }
    }))
    .into_response()
}

fn mock_key_rejection(status: u16, retry_after: Option<String>) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(retry_after) = retry_after {
        builder = builder.header(header::RETRY_AFTER, retry_after);
    }
    builder
        .body(Body::from(
            r#"{"error":{"message":"mock provider rejection"}}"#,
        ))
        .unwrap()
}

async fn mock_responses(
    AxumState(state): AxumState<MockState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    *state.upstream_last_body.lock().unwrap() = Some(value);
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    *state.upstream_last_auth.lock().unwrap() = auth.clone();
    if let Some(auth_header) = auth.as_deref() {
        state
            .upstream_auth_log
            .lock()
            .unwrap()
            .push(auth_header.to_string());
        if let Some((status, retry_after)) = state
            .upstream_key_overrides
            .lock()
            .unwrap()
            .get(auth_header)
            .cloned()
        {
            return mock_key_rejection(status, retry_after);
        }
    }
    let stream = concat!(
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Hello\"}\n\n",
        "event: response.completed\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":100,\"output_tokens\":10,\"input_tokens_details\":{\"cached_tokens\":20}}}}\n\n"
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from(stream))
        .unwrap()
}

async fn mock_stripe_customer() -> Response {
    Json(json!({ "id": "cus_test_1" })).into_response()
}

async fn mock_stripe_checkout(
    AxumState(state): AxumState<MockState>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    *state.stripe_last_checkout.lock().unwrap() = Some(form);
    Json(json!({
        "id": "cs_test_1",
        "url": "https://checkout.stripe.test/cs_test_1"
    }))
    .into_response()
}

async fn mock_google_jwks(AxumState(state): AxumState<MockState>) -> Response {
    Json(json!({ "keys": [state.google_jwk] })).into_response()
}

async fn mock_google_token(AxumState(state): AxumState<MockState>) -> Response {
    let nonce = state
        .google_nonce
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_default();
    let email = state.google_email.lock().unwrap().clone();
    let now = Utc::now().timestamp();
    let claims = json!({
        "iss": "https://accounts.google.com",
        "aud": "test-google-client",
        "sub": "google-sub-1",
        "email": email,
        "email_verified": true,
        "name": "Google Tester",
        "nonce": nonce,
        "iat": now,
        "exp": now + 600
    });
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test-key".into());
    let id_token = encode(&header, &claims, &state.google_key).expect("sign id token");
    Json(json!({
        "access_token": "google-access",
        "token_type": "Bearer",
        "expires_in": 3600,
        "id_token": id_token
    }))
    .into_response()
}

async fn start_mock() -> (String, MockState) {
    let mut rng = rand::thread_rng();
    let private = RsaPrivateKey::new(&mut rng, 2048).expect("rsa key");
    let public = RsaPublicKey::from(&private);
    let n = URL_SAFE_NO_PAD.encode(public.n().to_bytes_be());
    let e = URL_SAFE_NO_PAD.encode(public.e().to_bytes_be());
    let der = private.to_pkcs1_der().expect("pkcs1 der");
    let encoding = EncodingKey::from_rsa_der(der.as_bytes());
    let state = MockState {
        google_nonce: Arc::new(Mutex::new(None)),
        google_email: Arc::new(Mutex::new("guser@example.com".into())),
        google_key: Arc::new(encoding),
        google_jwk: json!({
            "kid": "test-key", "kty": "RSA", "use": "sig", "alg": "RS256", "n": n, "e": e
        }),
        upstream_last_body: Arc::new(Mutex::new(None)),
        upstream_last_auth: Arc::new(Mutex::new(None)),
        upstream_auth_log: Arc::new(Mutex::new(Vec::new())),
        upstream_key_overrides: Arc::new(Mutex::new(HashMap::new())),
        stripe_last_checkout: Arc::new(Mutex::new(None)),
        models_dev_price: Arc::new(Mutex::new((1.0, 10.0))),
    };
    let app = Router::new()
        .route("/v1/models", get(mock_models))
        .route("/models.dev.json", get(mock_models_dev))
        .route("/v1/responses", post(mock_responses))
        .route("/v1/customers", post(mock_stripe_customer))
        .route("/v1/checkout/sessions", post(mock_stripe_checkout))
        .route("/token", post(mock_google_token))
        .route("/jwks", get(mock_google_jwks))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock");
    let addr = listener.local_addr().expect("mock addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state)
}

/* ------------------------------------------------------------------ */
/* Test environment and HTTP helpers                                   */
/* ------------------------------------------------------------------ */

struct TestEnv {
    app: Router,
    state: AppState,
    pool: PgPool,
    mailer: Arc<MemoryMailer>,
    mock: MockState,
    mock_base: String,
}

async fn setup_env(google: bool) -> Option<TestEnv> {
    let database_url = database_url()?;
    let pool = connect_db(&database_url).await.expect("connect db");
    run_migrations(&pool).await.expect("migrate");
    reset_database(&pool).await;
    let (mock_base, mock) = start_mock().await;

    let upstreams = vec![
        UpstreamConfig {
            id: "openai".into(),
            enabled: true,
            protocol: "openai-responses".into(),
            base_url: format!("{mock_base}/v1"),
            models_url: format!("{mock_base}/v1/models"),
            models_dev_provider: "openai".into(),
            api_key_env: "OPENAI_API_KEY".into(),
        },
        UpstreamConfig {
            id: "google".into(),
            enabled: false,
            protocol: "google".into(),
            base_url: format!("{mock_base}/v1beta"),
            models_url: format!("{mock_base}/v1beta/models"),
            models_dev_provider: "google".into(),
            api_key_env: "GOOGLE_API_KEY".into(),
        },
    ];
    let mut config = Config::for_tests(
        "http://localhost:8080",
        &database_url,
        upstreams,
        HashMap::from([("openai".to_string(), "sk-upstream-test".to_string())]),
    );
    config.models_dev_url = format!("{mock_base}/models.dev.json");
    config.stripe_secret_key = Some("sk_test_stripe".into());
    config.stripe_webhook_secret = Some("whsec_test_secret".into());
    config.stripe_api_url = mock_base.clone();
    if google {
        config.google_client_id = Some("test-google-client".into());
        config.google_client_secret = Some("test-google-secret".into());
        config.google_token_url = format!("{mock_base}/token");
        config.google_jwks_url = format!("{mock_base}/jwks");
        config.google_redirect_url = "http://localhost:8080/auth/google/callback".into();
    }
    let mailer = Arc::new(MemoryMailer::new());
    let http = default_http_client();
    let state = AppState::with_http(pool.clone(), config, mailer.clone(), http);
    let app = zylara_api::build_router(state.clone());
    Some(TestEnv {
        app,
        state,
        pool,
        mailer,
        mock,
        mock_base,
    })
}

async fn send(app: &Router, mut request: Request<Body>) -> (StatusCode, HeaderMap, Bytes) {
    if request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .is_none()
    {
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    }
    let response = app.clone().oneshot(request).await.expect("router response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    (status, headers, bytes)
}

fn form_body(pairs: &[(&str, &str)]) -> String {
    serde_urlencoded::to_string(pairs).expect("form encode")
}

fn get_request(uri: &str, headers: &[(&str, &str)]) -> Request<Body> {
    let mut builder = Request::builder().method(Method::GET).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(Body::empty()).unwrap()
}

fn post_form_request(uri: &str, pairs: &[(&str, &str)], headers: &[(&str, &str)]) -> Request<Body> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    let has_origin_signal = headers.iter().any(|(name, _)| {
        name.eq_ignore_ascii_case("origin") || name.eq_ignore_ascii_case("sec-fetch-site")
    });
    if !has_origin_signal {
        builder = builder.header(header::ORIGIN, "http://localhost:8080");
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(Body::from(form_body(pairs))).unwrap()
}

fn post_form_request_without_origin(
    uri: &str,
    pairs: &[(&str, &str)],
    headers: &[(&str, &str)],
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(Body::from(form_body(pairs))).unwrap()
}

fn post_json_request(uri: &str, body: &Value, headers: &[(&str, &str)]) -> Request<Body> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

fn patch_json_request(uri: &str, body: &Value, headers: &[(&str, &str)]) -> Request<Body> {
    let mut builder = Request::builder()
        .method(Method::PATCH)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

fn put_json_request(uri: &str, body: &Value, headers: &[(&str, &str)]) -> Request<Body> {
    let mut builder = Request::builder()
        .method(Method::PUT)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

fn delete_request(uri: &str, headers: &[(&str, &str)]) -> Request<Body> {
    let mut builder = Request::builder().method(Method::DELETE).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(Body::empty()).unwrap()
}

fn delete_json_request(uri: &str, body: &Value, headers: &[(&str, &str)]) -> Request<Body> {
    let mut builder = Request::builder()
        .method(Method::DELETE)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

fn cookie_pair(headers: &HeaderMap, name: &str) -> String {
    for value in headers.get_all(header::SET_COOKIE) {
        let raw = value.to_str().unwrap_or("");
        let first = raw.split(';').next().unwrap_or("").trim();
        if first.starts_with(&format!("{name}=")) {
            return first.to_string();
        }
    }
    panic!("cookie {name} não encontrado em {headers:?}");
}

fn between<'a>(haystack: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let from = haystack.find(start)? + start.len();
    let rest = &haystack[from..];
    let to = rest.find(end)?;
    Some(&rest[..to])
}

fn query_param(url: &str, key: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    parsed
        .query_pairs()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.to_string())
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

struct UserSession {
    cookie: String,
    access_token: String,
    refresh_token: String,
    user_id: Uuid,
}

const SCOPES: &str =
    "account:read account:write usage:read billing:read keys:read keys:write offline_access";

async fn fetch_csrf(env: &TestEnv, path: &str) -> (String, String) {
    let (status, headers, body) = send(&env.app, get_request(path, &[])).await;
    assert_eq!(status, StatusCode::OK, "GET {path}");
    let cookie = cookie_pair(&headers, "zyl_csrf");
    let html = String::from_utf8_lossy(&body);
    let csrf = between(&html, "name=\"csrf\" value=\"", "\"")
        .expect("csrf hidden field")
        .to_string();
    (cookie, csrf)
}

fn token_from_mail(body: &str) -> String {
    let raw = body
        .split("token=")
        .nth(1)
        .expect("token in email")
        .split_whitespace()
        .next()
        .expect("token value");
    percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .expect("token utf8")
        .to_string()
}

/// Forgot-password e-mails are sent asynchronously; wait for the Nth reset
/// message (excluding the signup verification e-mail sent earlier).
async fn wait_for_mail_token(env: &TestEnv, to: &str, count: usize) -> String {
    for _ in 0..200 {
        let mails: Vec<_> = env
            .mailer
            .sent()
            .into_iter()
            .filter(|mail| {
                mail.to.eq_ignore_ascii_case(to) && mail.body.contains("/reset-password?token=")
            })
            .collect();
        if let Some(mail) = mails.get(count.saturating_sub(1)) {
            return token_from_mail(&mail.body);
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("e-mail de reset #{count} para {to} não foi enviado a tempo");
}

async fn login_browser_session(env: &TestEnv, email: &str, password: &str) -> String {
    let (login_cookie, login_csrf) = fetch_csrf(env, "/login").await;
    let (status, headers, body) = send(
        &env.app,
        post_form_request(
            "/login",
            &[
                ("email", email),
                ("password", password),
                ("return_to", ""),
                ("csrf", &login_csrf),
            ],
            &[("cookie", &login_cookie)],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "login redirects: {}",
        String::from_utf8_lossy(&body)
    );
    cookie_pair(&headers, "zyl_session")
}

fn code_from_mail(body: &str) -> String {
    body.split("código ")
        .nth(1)
        .and_then(|rest| rest.get(..6))
        .expect("six-digit code in e-mail")
        .to_string()
}

async fn bootstrap_user(env: &TestEnv, email: &str) -> UserSession {
    // 1. Signup + verify + login (browser session), with CSRF double-submit.
    let (signup_cookie, signup_csrf) = fetch_csrf(env, "/signup").await;
    let (status, _, _) = send(
        &env.app,
        post_form_request(
            "/signup",
            &[
                ("name", "Test User"),
                ("email", email),
                ("password", "password123"),
                ("return_to", ""),
                ("csrf", &signup_csrf),
            ],
            &[("cookie", &signup_cookie)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "signup redirects");
    let mail = env.mailer.last_to(email).expect("verification email");
    let raw_token = mail
        .body
        .split("token=")
        .nth(1)
        .expect("token in email")
        .split_whitespace()
        .next()
        .unwrap();
    let token = percent_encoding::percent_decode_str(raw_token)
        .decode_utf8()
        .expect("token utf8")
        .to_string();

    // GET renders a confirmation form and does not consume the token.
    let (status, headers, body) = send(
        &env.app,
        get_request(&format!("/verify-email?token={token}"), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "verify confirmation page");
    let verify_cookie = cookie_pair(&headers, "zyl_csrf");
    let verify_html = String::from_utf8_lossy(&body);
    let verify_csrf = between(&verify_html, "name=\"csrf\" value=\"", "\"")
        .expect("verify csrf")
        .to_string();
    let (status, _, body) = send(
        &env.app,
        post_form_request(
            "/verify-email",
            &[("token", &token), ("csrf", &verify_csrf)],
            &[("cookie", &verify_cookie)],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "verify POST redirects: {}",
        String::from_utf8_lossy(&body)
    );

    let (login_cookie, login_csrf) = fetch_csrf(env, "/login").await;
    let (status, headers, _) = send(
        &env.app,
        post_form_request(
            "/login",
            &[
                ("email", email),
                ("password", "password123"),
                ("return_to", ""),
                ("csrf", &login_csrf),
            ],
            &[("cookie", &login_cookie)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "login redirects");
    let cookie = cookie_pair(&headers, "zyl_session");

    // 2. Desktop OAuth authorization code + PKCE.
    let (verifier, challenge) = zylara_api::auth::tokens::new_pkce().expect("pkce");
    let redirect_uri = "http://127.0.0.1:5555/auth/callback";
    let authorize_query = form_body(&[
        ("client_id", "zylara-desktop"),
        ("redirect_uri", redirect_uri),
        ("response_type", "code"),
        ("scope", SCOPES),
        ("state", "state-test"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);
    let (status, _, html) = send(
        &env.app,
        get_request(
            &format!("/oauth/authorize?{authorize_query}"),
            &[("cookie", &cookie)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "consent page");
    let html = String::from_utf8_lossy(&html);
    let csrf = between(&html, "name=\"csrf\" value=\"", "\"")
        .expect("csrf hidden field")
        .to_string();
    let (status, headers, _) = send(
        &env.app,
        post_form_request(
            "/oauth/authorize",
            &[
                ("client_id", "zylara-desktop"),
                ("redirect_uri", redirect_uri),
                ("response_type", "code"),
                ("scope", SCOPES),
                ("state", "state-test"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("csrf", &csrf),
            ],
            // Chrome sends `Origin: null` on same-origin POSTs under
            // `Referrer-Policy: no-referrer`; Fetch Metadata stays same-origin.
            &[
                ("cookie", &cookie),
                ("origin", "null"),
                ("sec-fetch-site", "same-origin"),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "consent redirects");
    let location = headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("redirect location");
    let location = if location.starts_with("http") {
        location.to_string()
    } else {
        format!("http://localhost{location}")
    };
    let code = query_param(&location, "code").expect("authorization code");
    assert_eq!(
        query_param(&location, "state").as_deref(),
        Some("state-test")
    );

    let (status, _, body) = send(
        &env.app,
        post_form_request(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", redirect_uri),
                ("client_id", "zylara-desktop"),
                ("code_verifier", &verifier),
            ],
            &[],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "token exchange: {}",
        String::from_utf8_lossy(&body)
    );
    let tokens: Value = serde_json::from_slice(&body).unwrap();
    let access_token = tokens["access_token"].as_str().unwrap().to_string();
    let refresh_token = tokens["refresh_token"].as_str().unwrap().to_string();

    let (status, _, me) = send(
        &env.app,
        get_request(
            "/v1/account/me",
            &[("authorization", &bearer(&access_token))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let me: Value = serde_json::from_slice(&me).unwrap();
    let user_id = Uuid::parse_str(me["id"].as_str().unwrap()).unwrap();
    assert!(me["emailVerified"].as_bool().unwrap());

    UserSession {
        cookie,
        access_token,
        refresh_token,
        user_id,
    }
}

async fn path_parameter_get(app: &Router, uri: &str, token: &str) -> (StatusCode, Value) {
    let (status, _, body) = send(app, get_request(uri, &[("authorization", &bearer(token))])).await;
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

#[tokio::test]
async fn oauth_desktop_refresh_revocation_and_api_keys_flow() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let session = bootstrap_user(&env, "alice@example.com").await;

    // Overview starts empty.
    let (status, overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(overview["credits"]["balanceMicroCredits"], 0);
    assert_eq!(overview["apiKeyConfigured"], false);
    assert_eq!(overview["quota"]["monthlyLimitMicroCredits"], Value::Null);

    // Quota update.
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            "/v1/account/quota",
            &json!({ "monthlyLimitMicroCredits": 25_000_000, "lowBalanceThresholdMicroCredits": 1_000_000 }),
            &[("authorization", &bearer(&session.access_token))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let overview: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(overview["quota"]["monthlyLimitMicroCredits"], 25_000_000);
    assert_eq!(overview["quota"]["monthlyRemainingMicroCredits"], 25_000_000);
    assert_eq!(overview["credits"]["lowBalanceThresholdMicroCredits"], 1_000_000);

    // API key creation returns secret once and enables inference flag.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/account/api-keys",
            &json!({ "name": "Desktop" }),
            &[("authorization", &bearer(&session.access_token))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let created: Value = serde_json::from_slice(&body).unwrap();
    let secret = created["secret"].as_str().expect("secret").to_string();
    assert!(secret.starts_with("zyl_sk_"));
    let key_id = created["key"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["key"]["lastFour"].as_str().unwrap().len(), 4);
    assert!(created["key"].get("hash").is_none());

    let (_, overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["apiKeyConfigured"], true);

    // List keys never exposes the secret.
    let (_, list) =
        path_parameter_get(&env.app, "/v1/account/api-keys", &session.access_token).await;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert!(!list.to_string().contains(&secret));

    // Refresh token rotation and reuse detection.
    let (status, _, body) = send(
        &env.app,
        post_form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &session.refresh_token),
                ("client_id", "zylara-desktop"),
            ],
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let rotated: Value = serde_json::from_slice(&body).unwrap();
    let new_access = rotated["access_token"].as_str().unwrap().to_string();
    assert_ne!(
        rotated["refresh_token"].as_str().unwrap(),
        session.refresh_token
    );

    // Reusing the old refresh token revokes the whole family and all access tokens.
    let (status, _, body) = send(
        &env.app,
        post_form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &session.refresh_token),
                ("client_id", "zylara-desktop"),
            ],
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"],
        "invalid_grant"
    );

    let (status, _, _) = send(
        &env.app,
        get_request(
            "/v1/account/overview",
            &[("authorization", &bearer(&new_access))],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "family revoked after reuse"
    );

    // API keys remain usable even after the desktop session is revoked.
    let (status, _, _body) = send(
        &env.app,
        delete_request(
            &format!("/v1/account/api-keys/{key_id}"),
            &[("authorization", &bearer(&new_access))],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "revoked access token can't manage keys"
    );

    // Logout without Origin/CSRF is rejected and keeps the session alive.
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/logout")
            .header("cookie", &session.cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Logout with Origin + CSRF clears the browser session and cookies.
    let (status, headers, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/logout")
            .header("cookie", &session.cookie)
            .header("origin", "http://localhost:8080")
            .header("x-zylara-csrf", "1")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(cookie_pair(&headers, "zyl_session").ends_with("zyl_session="));
    assert!(headers
        .get("clear-site-data")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .contains("cookies"));
}

#[tokio::test]
async fn stripe_checkout_webhook_idempotency_and_refund_flow() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let session = bootstrap_user(&env, "billing@example.com").await;

    // Credit catalog: four one-time packs and four monthly plans.
    let (status, catalog) =
        path_parameter_get(&env.app, "/v1/billing/catalog", &session.access_token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(catalog["currency"], "usd");
    assert_eq!(catalog["creditValueMicroUsd"], 930);
    assert_eq!(catalog["packs"].as_array().unwrap().len(), 4);
    assert_eq!(catalog["packs"][0]["credits"], 8_000);
    assert_eq!(catalog["packs"][1]["credits"], 20_500);
    assert_eq!(catalog["packs"][2]["credits"], 41_500);
    assert_eq!(catalog["packs"][3]["credits"], 83_000);
    assert_eq!(catalog["plans"].as_array().unwrap().len(), 10);
    assert_eq!(catalog["plans"][0]["id"], "monthly-10");
    assert_eq!(catalog["plans"][0]["credits"], 8_000);
    assert_eq!(catalog["plans"][0]["interval"], "month");
    let annual_25 = catalog["plans"]
        .as_array()
        .unwrap()
        .iter()
        .find(|plan| plan["id"] == "annual-25")
        .expect("annual-25 plan");
    assert_eq!(annual_25["amountCents"], 27_000);
    assert_eq!(annual_25["credits"], 20_500);
    assert_eq!(annual_25["interval"], "year");
    let business_annual = catalog["plans"]
        .as_array()
        .unwrap()
        .iter()
        .find(|plan| plan["id"] == "business-annual-149")
        .expect("business-annual-149 plan");
    assert_eq!(business_annual["amountCents"], 160_800);
    assert_eq!(business_annual["credits"], 120_000);
    assert_eq!(business_annual["interval"], "year");
    assert_eq!(business_annual["maxMembers"], 10);
    let (status, legacy_packs) =
        path_parameter_get(&env.app, "/v1/billing/packs", &session.access_token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(legacy_packs["packs"].as_array().unwrap().len(), 4);

    // Checkout session creation.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/billing/checkout-sessions",
            &json!({ "packId": "credits-10" }),
            &[("authorization", &bearer(&session.access_token))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let checkout: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(checkout["url"], "https://checkout.stripe.test/cs_test_1");
    assert_eq!(checkout["mode"], "payment");
    assert_eq!(checkout["credits"], 8_000);
    assert_eq!(checkout["packId"], "credits-10");
    let purchase_id = checkout["purchaseId"].as_str().unwrap().to_string();
    let stripe_form = env
        .mock
        .stripe_last_checkout
        .lock()
        .unwrap()
        .clone()
        .expect("stripe checkout form");
    assert_eq!(
        stripe_form.get("metadata[purchase_id]").map(String::as_str),
        Some(purchase_id.as_str())
    );
    assert_eq!(
        stripe_form
            .get("line_items[0][price_data][unit_amount]")
            .map(String::as_str),
        Some("1000")
    );
    assert_eq!(stripe_form.get("mode").map(String::as_str), Some("payment"));

    // Paid webhook via Checkout completion.
    let paid_event = json!({
        "id": "evt_paid_1",
        "type": "checkout.session.completed",
        "data": { "object": {
            "id": "cs_test_1",
            "payment_status": "paid",
            "payment_intent": "pi_test_1",
            "currency": "usd",
            "amount_subtotal": 1000,
            "amount_total": 1100,
            "metadata": {
                "purchase_id": purchase_id.clone(),
                "user_id": session.user_id.to_string(),
                "pack_id": "credits-10"
            }
        }}
    });
    let send_webhook = |event: &Value, _event_id: &str| {
        let payload = serde_json::to_vec(event).unwrap();
        let signature = zylara_api::billing::stripe::sign_webhook_payload(
            "whsec_test_secret",
            zylara_api::billing::stripe::now_unix(),
            &payload,
        );
        let request = Request::builder()
            .method(Method::POST)
            .uri("/webhooks/stripe")
            .header(header::CONTENT_TYPE, "application/json")
            .header("stripe-signature", signature)
            .body(Body::from(payload))
            .unwrap();
        let app = env.app.clone();
        async move {
            let (status, _, body) = send(&app, request).await;
            (
                status,
                serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null),
            )
        }
    };
    // A signed event whose amount does not match the purchase is rejected and
    // never credits the wallet (even before the valid event arrives).
    let mut mismatch_event = paid_event.clone();
    mismatch_event["id"] = json!("evt_mismatch_1");
    mismatch_event["data"]["object"]["amount_subtotal"] = json!(1);
    let (status, body) = send_webhook(&mismatch_event, "evt_mismatch_1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["outcome"], "rejected:amount_mismatch");
    let (_, overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["credits"]["balanceMicroCredits"], 0);

    let (status, body) = send_webhook(&paid_event, "evt_paid_1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["outcome"], "credited");

    let (_, overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["credits"]["balanceMicroCredits"], 8_000_000_000_i64);

    // Same event again (Stripe retry) is deduped.
    let (status, body) = send_webhook(&paid_event, "evt_paid_1").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["duplicate"], true);
    let (_, overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["credits"]["balanceMicroCredits"], 8_000_000_000_i64);

    // A different event id with the same paid session is idempotent by purchase.
    let mut paid_event_retry = paid_event.clone();
    paid_event_retry["id"] = json!("evt_paid_retry");
    let (status, body) = send_webhook(&paid_event_retry, "evt_paid_retry").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["outcome"], "already_credited");
    let (_, overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["credits"]["balanceMicroCredits"], 8_000_000_000_i64);

    // Partial refund reverses credits proportionally.
    let refund_event = json!({
        "id": "evt_refund_1",
        "type": "charge.refunded",
        "data": { "object": {
            "id": "ch_test_1",
            "payment_intent": "pi_test_1",
            "amount_refunded": 500,
            "refunded": false
        }}
    });
    let (status, body) = send_webhook(&refund_event, "evt_refund_1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["outcome"], "refunded");
    let (_, overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["credits"]["balanceMicroCredits"], 4_000_000_000_i64);

    // Duplicate refund with a new event id is not applied twice.
    let mut refund_retry = refund_event.clone();
    refund_retry["id"] = json!("evt_refund_retry");
    let (status, body) = send_webhook(&refund_retry, "evt_refund_retry").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["credits"]["balanceMicroCredits"], 4_000_000_000_i64);

    // Ledger has purchase + refund entries.
    let (_, ledger) = path_parameter_get(
        &env.app,
        "/v1/account/credits/ledger",
        &session.access_token,
    )
    .await;
    let kinds: Vec<&str> = ledger["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, vec!["refund", "purchase"]);
    assert!(ledger["items"][0]["amountMicroCredits"].is_i64());
    assert!(ledger["items"][0]["balanceAfterMicroCredits"].is_i64());
    assert!(ledger["items"][0].get("amountMicroUsd").is_none());

    // Invalid signature is rejected.
    let payload = serde_json::to_vec(&paid_event).unwrap();
    let bad = Request::builder()
        .method(Method::POST)
        .uri("/webhooks/stripe")
        .header(header::CONTENT_TYPE, "application/json")
        .header("stripe-signature", "t=1,v1=deadbeef")
        .body(Body::from(payload))
        .unwrap();
    let (status, _, _) = send(&env.app, bad).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn stripe_subscription_invoice_grants_once_and_tracks_status() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let session = bootstrap_user(&env, "subscriber@example.com").await;
    let auth = bearer(&session.access_token);

    // Subscription checkout: recurring monthly price with plan/user metadata.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/billing/checkout-sessions",
            &json!({ "planId": "monthly-10" }),
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let checkout: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(checkout["mode"], "subscription");
    assert_eq!(checkout["planId"], "monthly-10");
    assert_eq!(checkout["credits"], 8_000);
    assert_eq!(checkout["amountCents"], 1_000);
    assert_eq!(checkout["url"], "https://checkout.stripe.test/cs_test_1");
    let local_subscription_id = checkout["sessionId"].as_str().unwrap().to_string();
    let stripe_form = env
        .mock
        .stripe_last_checkout
        .lock()
        .unwrap()
        .clone()
        .expect("stripe subscription checkout form");
    assert_eq!(stripe_form.get("mode").map(String::as_str), Some("subscription"));
    assert_eq!(
        stripe_form
            .get("line_items[0][price_data][recurring][interval]")
            .map(String::as_str),
        Some("month")
    );
    assert_eq!(
        stripe_form.get("metadata[plan_id]").map(String::as_str),
        Some("monthly-10")
    );
    let subscription_metadata_id = stripe_form
        .get("subscription_data[metadata][subscription_id]")
        .cloned()
        .expect("local subscription id in subscription metadata");
    assert_eq!(
        stripe_form.get("metadata[subscription_id]").map(String::as_str),
        Some(subscription_metadata_id.as_str())
    );
    assert_eq!(
        stripe_form.get("metadata[user_id]").map(String::as_str),
        Some(session.user_id.to_string().as_str())
    );
    // The checkout response's sessionId is the Stripe session id, not the local
    // subscription id; the metadata carries the local id used by webhooks.
    assert_eq!(local_subscription_id, "cs_test_1");

    let (status, overview) = path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    assert_eq!(overview["subscription"]["planId"], "monthly-10");
    assert_eq!(overview["subscription"]["status"], "pending");

    // A second subscription checkout is blocked while one is open.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/billing/checkout-sessions",
            &json!({ "planId": "monthly-25" }),
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "subscription_exists");

    // Checkout completion only links the Stripe subscription; no credits yet.
    let completed = json!({
        "id": "evt_sub_checkout",
        "type": "checkout.session.completed",
        "data": { "object": {
            "id": "cs_test_1",
            "mode": "subscription",
            "payment_status": "paid",
            "subscription": "sub_test_1",
            "metadata": {
                "subscription_id": subscription_metadata_id,
                "user_id": session.user_id.to_string(),
                "plan_id": "monthly-10"
            }
        }}
    });
    let (status, _, body) = send(&env.app, signed_webhook_request(&completed)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["outcome"],
        "subscription_checkout_completed"
    );
    let (_, overview) = path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["credits"]["balanceMicroCredits"], 0);
    assert_eq!(overview["subscription"]["status"], "pending");

    // First paid invoice (subscription_create) grants the plan credits once.
    let invoice_metadata = json!({
        "subscription_id": subscription_metadata_id,
        "user_id": session.user_id.to_string(),
        "plan_id": "monthly-10"
    });
    let invoice_paid = |event_id: &str, invoice_id: &str, reason: &str, subtotal: i64, end: i64| {
        json!({
            "id": event_id,
            "type": "invoice.paid",
            "data": { "object": {
                "id": invoice_id,
                "subscription": "sub_test_1",
                "parent": { "subscription_details": {
                    "subscription": "sub_test_1",
                    "metadata": invoice_metadata
                }},
                "billing_reason": reason,
                "status": "paid",
                "currency": "usd",
                "subtotal": subtotal,
                "amount_paid": subtotal,
                "payment_intent": format!("pi_{invoice_id}"),
                "lines": { "data": [{
                    "period": { "start": 1_800_000_000, "end": end }
                }]}
            }}
        })
    };

    let first_invoice = invoice_paid("evt_sub_inv_1", "in_sub_1", "subscription_create", 1000, 1_802_592_000);
    let (status, _, body) = send(&env.app, signed_webhook_request(&first_invoice)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["outcome"],
        "subscription_credited"
    );
    let (_, overview) = path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["credits"]["balanceMicroCredits"], 8_000_000_000_i64);
    assert_eq!(overview["subscription"]["planId"], "monthly-10");
    assert_eq!(overview["subscription"]["status"], "active");
    assert_eq!(overview["subscription"]["cancelAtPeriodEnd"], false);
    assert!(overview["subscription"]["currentPeriodEnd"].is_string());

    // Duplicate event id is deduped; a new event id for the same invoice is
    // idempotent by invoice hash and never grants twice.
    let (status, _, body) = send(&env.app, signed_webhook_request(&first_invoice)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["duplicate"],
        true
    );
    let retry_invoice = invoice_paid("evt_sub_inv_1_retry", "in_sub_1", "subscription_create", 1000, 1_802_592_000);
    let (status, _, body) = send(&env.app, signed_webhook_request(&retry_invoice)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["outcome"],
        "already_credited"
    );
    let (_, overview) = path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["credits"]["balanceMicroCredits"], 8_000_000_000_i64);

    // Wrong amount is rejected; proration/update invoices do not grant credits.
    let bad_amount = invoice_paid("evt_sub_inv_bad", "in_sub_bad", "subscription_cycle", 999, 1_805_184_000);
    let (status, _, body) = send(&env.app, signed_webhook_request(&bad_amount)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["outcome"],
        "rejected:amount_mismatch"
    );
    let update_invoice = invoice_paid("evt_sub_inv_update", "in_sub_update", "subscription_update", 1000, 1_805_184_000);
    let (status, _, body) = send(&env.app, signed_webhook_request(&update_invoice)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["outcome"],
        "ignored:billing_reason:subscription_update"
    );
    let (_, overview) = path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["credits"]["balanceMicroCredits"], 8_000_000_000_i64);

    // Failed payment marks the subscription past_due without granting credits.
    let payment_failed = json!({
        "id": "evt_sub_fail_1",
        "type": "invoice.payment_failed",
        "data": { "object": {
            "id": "in_sub_failed",
            "subscription": "sub_test_1",
            "parent": { "subscription_details": {
                "subscription": "sub_test_1",
                "metadata": invoice_metadata
            }}
        }}
    });
    let (status, _, body) = send(&env.app, signed_webhook_request(&payment_failed)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["outcome"],
        "invoice_payment_failed"
    );
    let (_, overview) = path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["subscription"]["status"], "past_due");
    assert_eq!(overview["credits"]["balanceMicroCredits"], 8_000_000_000_i64);

    // Subscription updated: active again and scheduled to cancel at period end.
    let subscription_updated = json!({
        "id": "evt_sub_upd_1",
        "type": "customer.subscription.updated",
        "data": { "object": {
            "id": "sub_test_1",
            "status": "active",
            "cancel_at_period_end": true,
            "current_period_start": 1_800_000_000,
            "current_period_end": 1_802_592_000,
            "metadata": {
                "subscription_id": subscription_metadata_id,
                "user_id": session.user_id.to_string(),
                "plan_id": "monthly-10"
            }
        }}
    });
    let (status, _, body) = send(&env.app, signed_webhook_request(&subscription_updated)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["outcome"],
        "subscription_updated"
    );
    let (_, overview) = path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["subscription"]["status"], "active");
    assert_eq!(overview["subscription"]["cancelAtPeriodEnd"], true);

    // Renewal invoice grants the next monthly batch and moves the period end.
    let second_invoice = invoice_paid("evt_sub_inv_2", "in_sub_2", "subscription_cycle", 1000, 1_805_184_000);
    let (status, _, body) = send(&env.app, signed_webhook_request(&second_invoice)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["outcome"],
        "subscription_credited"
    );
    let (_, overview) = path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["credits"]["balanceMicroCredits"], 16_000_000_000_i64);
    let period_end_after_cycle = overview["subscription"]["currentPeriodEnd"].clone();

    // Partial refund of a subscription invoice reverses credits proportionally
    // and finds the grant through the invoice id.
    let refund = json!({
        "id": "evt_sub_refund_1",
        "type": "charge.refunded",
        "data": { "object": {
            "id": "ch_sub_2",
            "payment_intent": "pi_in_sub_2",
            "invoice": "in_sub_2",
            "amount_refunded": 500
        }}
    });
    let (status, _, body) = send(&env.app, signed_webhook_request(&refund)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["outcome"],
        "refunded"
    );
    let (_, overview) = path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["credits"]["balanceMicroCredits"], 12_000_000_000_i64);
    assert_eq!(
        overview["subscription"]["currentPeriodEnd"],
        period_end_after_cycle
    );

    // Deletion hides the open subscription from the overview while keeping
    // already granted credits.
    let subscription_deleted = json!({
        "id": "evt_sub_del_1",
        "type": "customer.subscription.deleted",
        "data": { "object": {
            "id": "sub_test_1",
            "status": "canceled",
            "cancel_at_period_end": false,
            "metadata": {
                "subscription_id": subscription_metadata_id,
                "user_id": session.user_id.to_string(),
                "plan_id": "monthly-10"
            }
        }}
    });
    let (status, _, body) = send(&env.app, signed_webhook_request(&subscription_deleted)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["outcome"],
        "subscription_deleted"
    );
    let (_, overview) = path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert!(overview["subscription"].is_null());
    assert_eq!(overview["credits"]["balanceMicroCredits"], 12_000_000_000_i64);

    let (_, ledger) = path_parameter_get(&env.app, "/v1/account/credits/ledger", &session.access_token).await;
    let kinds: Vec<&str> = ledger["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        vec!["refund", "subscription_grant", "subscription_grant"]
    );
}

#[allow(clippy::too_many_arguments)]
fn annual_invoice_event(
    event_id: &str,
    invoice_id: &str,
    reason: &str,
    stripe_subscription: &str,
    local_subscription_id: &str,
    user_id: Uuid,
    plan_id: &str,
    subtotal: i64,
    period_start: i64,
    period_end: i64,
) -> Value {
    json!({
        "id": event_id,
        "type": "invoice.paid",
        "data": { "object": {
            "id": invoice_id,
            "subscription": stripe_subscription,
            "parent": { "subscription_details": {
                "subscription": stripe_subscription,
                "metadata": {
                    "subscription_id": local_subscription_id,
                    "user_id": user_id.to_string(),
                    "plan_id": plan_id
                }
            }},
            "billing_reason": reason,
            "status": "paid",
            "currency": "usd",
            "subtotal": subtotal,
            "amount_paid": subtotal,
            "payment_intent": format!("pi_{invoice_id}"),
            "period_start": period_start,
            "period_end": period_end,
            "lines": { "data": [{
                "period": { "start": period_start, "end": period_end }
            }]}
        }}
    })
}

#[tokio::test]
async fn annual_plan_checkout_grants_monthly_quota_and_scheduler_catches_up() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let session = bootstrap_user(&env, "annual@example.com").await;
    let auth = bearer(&session.access_token);

    // Yearly checkout is a 12-month subscription priced with the annual discount.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/billing/checkout-sessions",
            &json!({ "planId": "annual-25" }),
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let checkout: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(checkout["mode"], "subscription");
    assert_eq!(checkout["planId"], "annual-25");
    assert_eq!(checkout["amountCents"], 27_000);
    assert_eq!(checkout["credits"], 20_500);
    assert_eq!(checkout["interval"], "year");
    let stripe_form = env
        .mock
        .stripe_last_checkout
        .lock()
        .unwrap()
        .clone()
        .expect("stripe annual checkout form");
    assert_eq!(stripe_form.get("mode").map(String::as_str), Some("subscription"));
    assert_eq!(
        stripe_form
            .get("line_items[0][price_data][recurring][interval]")
            .map(String::as_str),
        Some("year")
    );
    assert_eq!(
        stripe_form
            .get("line_items[0][price_data][unit_amount]")
            .map(String::as_str),
        Some("27000")
    );
    let local_subscription_id = stripe_form
        .get("subscription_data[metadata][subscription_id]")
        .cloned()
        .expect("local subscription id in annual metadata");

    // The first paid annual invoice grants only month 0 (20,500 credits) and
    // schedules the remaining 11 monthly quotas.
    let now = Utc::now();
    let period_start = now.timestamp();
    let period_end = (now + chrono::Duration::days(365)).timestamp();
    let first_invoice = annual_invoice_event(
        "evt_annual_1",
        "in_annual_1",
        "subscription_create",
        "sub_annual_1",
        &local_subscription_id,
        session.user_id,
        "annual-25",
        27_000,
        period_start,
        period_end,
    );
    let (status, _, body) = send(&env.app, signed_webhook_request(&first_invoice)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["outcome"],
        "subscription_credited"
    );
    let (_, overview) = path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["credits"]["balanceMicroCredits"], 20_500_000_000_i64);
    assert_eq!(overview["subscription"]["planId"], "annual-25");
    assert_eq!(overview["subscription"]["status"], "active");
    let billing_interval: String = sqlx::query_scalar(
        "SELECT billing_interval FROM subscriptions WHERE plan_id = 'annual-25'",
    )
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert_eq!(billing_interval, "year");
    let next_credit_at: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT next_credit_at FROM subscriptions WHERE plan_id = 'annual-25'")
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert!(next_credit_at.is_some());

    // Nothing is due before the first monthly anniversary.
    let report = zylara_api::billing::annual::grant_due_annual_credits(&env.state)
        .await
        .unwrap();
    assert_eq!(report.grants, 0);

    // Simulate two monthly anniversaries passing in the current annual period.
    sqlx::query(
        "UPDATE subscriptions
            SET current_period_start = now() - interval '2 months 2 days',
                current_period_end = now() + interval '10 months',
                next_credit_at = now() - interval '1 second'
          WHERE plan_id = 'annual-25'",
    )
    .execute(&env.pool)
    .await
    .unwrap();
    let report = zylara_api::billing::annual::grant_due_annual_credits(&env.state)
        .await
        .unwrap();
    assert_eq!(report.subscriptions, 1);
    assert_eq!(report.grants, 2);
    let (_, overview) = path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["credits"]["balanceMicroCredits"], 61_500_000_000_i64);

    // Re-running the scheduler is idempotent and advances next_credit_at.
    let report = zylara_api::billing::annual::grant_due_annual_credits(&env.state)
        .await
        .unwrap();
    assert_eq!(report.grants, 0);
    let (_, overview) = path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["credits"]["balanceMicroCredits"], 61_500_000_000_i64);
    let next_credit_at: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT next_credit_at FROM subscriptions WHERE plan_id = 'annual-25'")
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert!(next_credit_at.expect("next monthly quota") > Utc::now());

    let (_, ledger) = path_parameter_get(&env.app, "/v1/account/credits/ledger", &session.access_token).await;
    let grants = ledger["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["kind"] == "subscription_grant")
        .count();
    assert_eq!(grants, 3);
}

#[tokio::test]
async fn annual_plan_renewal_catches_up_previous_period_before_new_schedule() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let session = bootstrap_user(&env, "annual-renewal@example.com").await;
    let auth = bearer(&session.access_token);

    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/billing/checkout-sessions",
            &json!({ "planId": "annual-10" }),
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let stripe_form = env
        .mock
        .stripe_last_checkout
        .lock()
        .unwrap()
        .clone()
        .expect("stripe annual checkout form");
    let local_subscription_id = stripe_form
        .get("subscription_data[metadata][subscription_id]")
        .cloned()
        .expect("local subscription id in annual metadata");

    let now = Utc::now();
    let first_invoice = annual_invoice_event(
        "evt_annual_renew_1",
        "in_annual_renew_1",
        "subscription_create",
        "sub_annual_10",
        &local_subscription_id,
        session.user_id,
        "annual-10",
        10_800,
        now.timestamp(),
        (now + chrono::Duration::days(365)).timestamp(),
    );
    let (status, _, body) = send(&env.app, signed_webhook_request(&first_invoice)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (_, overview) = path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["credits"]["balanceMicroCredits"], 8_000_000_000_i64);

    // Simulate a full year passing without the monthly scheduler running: the
    // old period is now over and its 11 scheduled quotas are still unpaid.
    sqlx::query(
        "UPDATE subscriptions
            SET current_period_start = now() - interval '12 months',
                current_period_end = now() - interval '1 day',
                next_credit_at = now() - interval '11 months'
          WHERE plan_id = 'annual-10'",
    )
    .execute(&env.pool)
    .await
    .unwrap();

    // The renewal invoice settles the previous period's 11 pending quotas and
    // grants month 0 of the new period: 12 quotas in total for this event.
    let renewal_now = Utc::now();
    let renewal = annual_invoice_event(
        "evt_annual_renew_2",
        "in_annual_renew_2",
        "subscription_cycle",
        "sub_annual_10",
        &local_subscription_id,
        session.user_id,
        "annual-10",
        10_800,
        renewal_now.timestamp(),
        (renewal_now + chrono::Duration::days(365)).timestamp(),
    );
    let (status, _, body) = send(&env.app, signed_webhook_request(&renewal)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["outcome"],
        "subscription_credited"
    );
    let (_, overview) = path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(
        overview["credits"]["balanceMicroCredits"],
        104_000_000_000_i64
    );

    // Replaying the renewal through a new event id is idempotent by invoice.
    let retry = annual_invoice_event(
        "evt_annual_renew_2_retry",
        "in_annual_renew_2",
        "subscription_cycle",
        "sub_annual_10",
        &local_subscription_id,
        session.user_id,
        "annual-10",
        10_800,
        renewal_now.timestamp(),
        (renewal_now + chrono::Duration::days(365)).timestamp(),
    );
    let (status, _, body) = send(&env.app, signed_webhook_request(&retry)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["outcome"],
        "already_credited"
    );
    let (_, overview) = path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(
        overview["credits"]["balanceMicroCredits"],
        104_000_000_000_i64
    );
}

async fn create_api_key(env: &TestEnv, access_token: &str) -> String {
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/account/api-keys",
            &json!({ "name": "Inference" }),
            &[("authorization", &bearer(access_token))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    serde_json::from_slice::<Value>(&body).unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn catalog_sync_streaming_settlement_quota_and_revocation_flow() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };

    // Catalog sync: availability from the official models API (mock), prices
    // and capabilities from models.dev (mock) — the same source the app uses.
    let reports = sync_all(&env.pool, &env.state.http, &env.state.config).await;
    assert_eq!(reports.len(), 1);
    assert!(reports[0].ok, "sync failed: {:?}", reports[0].error);
    assert_eq!(reports[0].models_seen, 4);
    assert_eq!(reports[0].prices_seen, 2);
    assert_eq!(
        env.mock.upstream_last_auth.lock().unwrap().as_deref(),
        Some("Bearer sk-upstream-test")
    );
    // A full sync = catalog job + prices job: one run row per kind.
    let kinds: Vec<(String,)> = sqlx::query_as("SELECT kind FROM model_sync_runs ORDER BY kind")
        .fetch_all(&env.pool)
        .await
        .unwrap();
    assert_eq!(
        kinds,
        vec![("catalog".to_string(),), ("prices".to_string(),)]
    );
    let models_dev_url = format!("{}/models.dev.json", env.mock_base);
    let (source_urls,): (Value,) =
        sqlx::query_as("SELECT source_urls FROM model_sync_runs WHERE kind = 'catalog' LIMIT 1")
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert!(source_urls
        .as_array()
        .unwrap()
        .iter()
        .any(|url| url.as_str() == Some(models_dev_url.as_str())));
    let gpt_test_source: (String,) =
        sqlx::query_as("SELECT source_url FROM model_prices WHERE public_id = 'gpt-5.5-test'")
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(gpt_test_source.0, models_dev_url);
    let inline_source: (String,) = sqlx::query_as(
        "SELECT source_url FROM model_prices WHERE public_id = 'gpt-5.5-inline-only'",
    )
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert_eq!(inline_source.0, format!("{}/v1/models", env.mock_base));

    let session = bootstrap_user(&env, "inference@example.com").await;

    // Fund the wallet through Checkout + paid webhook.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/billing/checkout-sessions",
            &json!({ "packId": "credits-10" }),
            &[("authorization", &bearer(&session.access_token))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let purchase_id = serde_json::from_slice::<Value>(&body).unwrap()["purchaseId"]
        .as_str()
        .unwrap()
        .to_string();
    let payload = serde_json::to_vec(&json!({
        "id": "evt_infer_fund",
        "type": "checkout.session.completed",
        "data": { "object": {
            "id": "cs_test_1", "payment_status": "paid", "payment_intent": "pi_infer_1",
            "currency": "usd", "amount_subtotal": 1000, "amount_total": 1000,
            "metadata": {
                "purchase_id": purchase_id,
                "user_id": session.user_id.to_string(),
                "pack_id": "credits-10"
            }
        }}
    }))
    .unwrap();
    let signature = zylara_api::billing::stripe::sign_webhook_payload(
        "whsec_test_secret",
        zylara_api::billing::stripe::now_unix(),
        &payload,
    );
    let (status, _, _) = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/webhooks/stripe")
            .header(header::CONTENT_TYPE, "application/json")
            .header("stripe-signature", signature)
            .body(Body::from(payload))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let api_key = create_api_key(&env, &session.access_token).await;
    let auth = bearer(&api_key);

    // Models require a valid API key.
    let (status, _, _) = send(&env.app, get_request("/v1/models", &[])).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/models", &[("authorization", &auth)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let models: Value = serde_json::from_slice(&body).unwrap();
    let listed: Vec<&str> = models["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|model| model["id"].as_str().unwrap())
        .collect();
    // gpt-5.5-unpriced has no price anywhere; gpt-5.5-voice outputs audio (not chat).
    assert_eq!(listed, vec!["gpt-5.5-inline-only", "gpt-5.5-test"]);
    let model_by_id = |id: &str| -> &Value {
        models["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|model| model["id"] == id)
            .unwrap_or_else(|| panic!("modelo {id} ausente em {models}"))
    };
    let gpt_test = model_by_id("gpt-5.5-test");
    assert_eq!(gpt_test["upstreamProvider"], "openai");
    assert_eq!(gpt_test["protocols"], json!(["openai-responses"]));
    // models.dev price wins over the inline cost (99/99) from the models API.
    assert_eq!(gpt_test["cost"]["input"], 1.0);
    assert_eq!(gpt_test["cost"]["output"], 10.0);
    assert_eq!(gpt_test["cost"]["cache_read"], 1.0);
    assert_eq!(gpt_test["cost"]["cache_write"], 1.0);
    assert_eq!(gpt_test["cost"]["tiers"][0]["tier"]["size"], 128_000);
    assert_eq!(gpt_test["cost"]["tiers"][0]["input"], 2.0);
    // models.dev fills what the models API omits; explicit upstream metadata
    // (limits) is kept.
    assert_eq!(gpt_test["name"], "GPT Test");
    assert_eq!(gpt_test["contextWindow"], 64_000);
    assert_eq!(gpt_test["maxOutput"], 1_000);
    assert_eq!(gpt_test["reasoning"], true);
    assert_eq!(
        gpt_test["reasoningOptions"],
        json!([{ "type": "effort", "values": ["low", "high"] }])
    );
    assert_eq!(gpt_test["attachment"], true);
    assert_eq!(
        gpt_test["modalities"],
        json!({ "input": ["text", "image"], "output": ["text"] })
    );
    assert_eq!(gpt_test["description"], "Modelo de teste do models.dev");

    let inline_only = model_by_id("gpt-5.5-inline-only");
    assert_eq!(inline_only["name"], "GPT Inline Only");
    assert_eq!(inline_only["cost"]["input"], 2.0);
    assert_eq!(inline_only["cost"]["output"], 20.0);
    assert!(inline_only["cost"]["tiers"].is_null());

    // Streaming inference: upstream SSE is passed through and settled by usage.
    let request_body = json!({
        "model": "gpt-5.5-test",
        "input": "hello there",
        "stream": true
    });
    let (status, response_headers, streamed) = send(
        &env.app,
        post_json_request("/v1/responses", &request_body, &[("authorization", &auth)]),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&streamed)
    );
    let text = String::from_utf8_lossy(&streamed);
    assert!(text.contains("response.output_text.delta"));
    assert!(text.contains("response.completed"));
    assert!(response_headers.get("x-request-id").is_some());
    assert!(response_headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .starts_with("text/event-stream"));

    let upstream_body = env
        .mock
        .upstream_last_body
        .lock()
        .unwrap()
        .clone()
        .expect("upstream body");
    assert_eq!(upstream_body["model"], "gpt-5.5-test");
    assert!(upstream_body["max_output_tokens"].as_u64().is_some());
    assert_eq!(
        env.mock.upstream_last_auth.lock().unwrap().as_deref(),
        Some("Bearer sk-upstream-test"),
        "server-side upstream key is used, never the client's Zylara key"
    );

    // Wait briefly for the spawned settlement transaction to commit.
    let mut usage_row: Option<(String, i64, i64, i64, i64, i64, bool)> = None;
    for _ in 0..50 {
        usage_row = sqlx::query_as(
            "SELECT status, input_tokens, cache_read_tokens, output_tokens, cost_micro_usd, cost_credits_micros, usage_estimated
               FROM usage_records WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1",
        )
        .bind(session.user_id)
        .fetch_optional(&env.pool)
        .await
        .unwrap();
        if usage_row.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let (
        usage_status,
        input_tokens,
        cache_read,
        output_tokens,
        cost_micro_usd,
        cost_credit_micros,
        estimated,
    ) = usage_row.expect("usage record");
    assert_eq!(usage_status, "completed");
    assert_eq!(input_tokens, 80);
    assert_eq!(cache_read, 20);
    assert_eq!(output_tokens, 10);
    assert_eq!(cost_micro_usd, 200); // 80*1 + 20*1 + 10*10 micro-USD
    assert_eq!(cost_credit_micros, 215_054); // 200 * 1_000_000 / 930, rounded
    assert!(!estimated);

    let (_, overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(
        overview["credits"]["balanceMicroCredits"],
        8_000_000_000_i64 - 215_054
    );
    assert_eq!(overview["credits"]["heldMicroCredits"], 0);

    let (api_key_id,): (Uuid,) = sqlx::query_as(
        "SELECT id FROM api_keys WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(session.user_id)
    .fetch_one(&env.pool)
    .await
    .unwrap();

    // Usage filters and summary.
    let (status, _, body) = send(
        &env.app,
        get_request(
            &format!(
                "/v1/account/usage?model=gpt-5.5-test&provider=openai&status=completed&apiKeyId={api_key_id}"
            ),
            &[("authorization", &bearer(&session.access_token))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let usage: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(usage["items"].as_array().unwrap().len(), 1);
    assert_eq!(usage["items"][0]["costMicroCredits"], 215_054);
    assert_eq!(usage["items"][0]["upstreamProvider"], "openai");
    assert_eq!(usage["items"][0]["apiKeyId"], api_key_id.to_string());
    assert_eq!(usage["items"][0]["apiKeyName"], "Inference");

    let (status, summary) = path_parameter_get(
        &env.app,
        "/v1/account/usage/summary?groupBy=model",
        &session.access_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(summary["totals"]["requests"], 1);
    assert_eq!(summary["totals"]["costMicroCredits"], 215_054);
    assert_eq!(summary["groups"][0]["key"], "gpt-5.5-test");
    assert_eq!(summary["groups"][0]["costMicroCredits"], 215_054);

    let (status, hourly) = path_parameter_get(
        &env.app,
        &format!("/v1/account/usage/summary?groupBy=hour&apiKeyId={api_key_id}"),
        &session.access_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hourly["totals"]["requests"], 1);
    let hour_key = hourly["groups"][0]["key"].as_str().unwrap();
    assert_eq!(hour_key.len(), 20);
    assert!(hour_key.ends_with(":00:00Z"), "hour key: {hour_key}");

    let (status, by_key) = path_parameter_get(
        &env.app,
        "/v1/account/usage/summary?groupBy=apiKey",
        &session.access_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(by_key["groups"][0]["key"], api_key_id.to_string());

    let (status, facets) =
        path_parameter_get(&env.app, "/v1/account/usage/facets", &session.access_token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(facets["models"][0]["id"], "gpt-5.5-test");
    assert_eq!(facets["providers"][0]["id"], "openai");
    assert_eq!(facets["providers"][0]["enabled"], true);
    assert_eq!(
        facets["providers"][1],
        json!({ "id": "google", "requests": 0, "enabled": false })
    );
    assert_eq!(facets["apiKeys"][0]["id"], api_key_id.to_string());
    assert_eq!(facets["apiKeys"][0]["name"], "Inference");
    assert_eq!(facets["apiKeys"][0]["revoked"], false);

    // Disabled upstream: its synced models are listed as disabled on
    // /v1/models and inference through it fails before any hold is created.
    sqlx::query(
        "INSERT INTO upstream_models
            (public_id, upstream, upstream_model, display_name, family, protocols,
             status, enabled)
         VALUES ('gemini-disabled', 'google', 'gemini-disabled', 'Gemini Disabled',
                 'gemini', ARRAY['google'], 'stable', TRUE)",
    )
    .execute(&env.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO model_prices (public_id, cost)
         VALUES ('gemini-disabled', '{\"input\":1.0,\"output\":2.0}'::jsonb)",
    )
    .execute(&env.pool)
    .await
    .unwrap();
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/models", &[("authorization", &auth)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let models: Value = serde_json::from_slice(&body).unwrap();
    let disabled_model = models["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|model| model["id"] == "gemini-disabled")
        .expect("disabled model listed");
    assert_eq!(disabled_model["status"], "disabled");
    assert_eq!(disabled_model["upstreamProvider"], "google");

    let (status, response_headers, body) = send(
        &env.app,
        post_json_request(
            "/v1/responses",
            &json!({ "model": "gemini-disabled", "input": "hello" }),
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let error: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(error["error"]["code"], "model_unavailable");
    assert!(error["error"]["message"]
        .as_str()
        .unwrap()
        .contains("desativado"));
    let disabled_request_id = response_headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .expect("request id");
    let (hold_count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::BIGINT FROM credit_holds WHERE user_id = $1 AND request_id = $2",
    )
    .bind(session.user_id)
    .bind(disabled_request_id)
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert_eq!(hold_count, 0);

    // Monthly quota blocks with a distinct 402 code.
    let (status, _, _) = send(
        &env.app,
        patch_json_request(
            "/v1/account/quota",
            &json!({ "monthlyLimitMicroCredits": 1, "lowBalanceThresholdMicroCredits": null }),
            &[("authorization", &bearer(&session.access_token))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = send(
        &env.app,
        post_json_request("/v1/responses", &request_body, &[("authorization", &auth)]),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::PAYMENT_REQUIRED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let error: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(error["error"]["code"], "quota_exceeded");

    // Insufficient credits after removing quota and draining the wallet.
    let (status, _, _) = send(
        &env.app,
        patch_json_request(
            "/v1/account/quota",
            &json!({ "monthlyLimitMicroCredits": null, "lowBalanceThresholdMicroCredits": null }),
            &[("authorization", &bearer(&session.access_token))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    sqlx::query("UPDATE wallets SET balance_credits_micros = 0 WHERE user_id = $1")
        .bind(session.user_id)
        .execute(&env.pool)
        .await
        .unwrap();
    let (status, _, body) = send(
        &env.app,
        post_json_request("/v1/responses", &request_body, &[("authorization", &auth)]),
    )
    .await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
    let error: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(error["error"]["code"], "insufficient_credits");
    assert!(
        error["error"]["details"]["requiredMicroCredits"]
            .as_i64()
            .unwrap()
            > 0
    );

    // Look up the key id to revoke it; revoked keys stop working.
    let key_rows: Vec<(Uuid,)> = sqlx::query_as("SELECT id FROM api_keys WHERE user_id = $1")
        .bind(session.user_id)
        .fetch_all(&env.pool)
        .await
        .unwrap();
    let key_id = key_rows[0].0;
    let (status, _, _) = send(
        &env.app,
        delete_request(
            &format!("/v1/account/api-keys/{key_id}"),
            &[("authorization", &bearer(&session.access_token))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send(
        &env.app,
        get_request("/v1/models", &[("authorization", &auth)]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn daily_catalog_and_price_jobs_update_separately() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };

    // 19:00 job (models): writes upstream_models only, never model_prices.
    let reports = sync_catalog(&env.pool, &env.state.http, &env.state.config).await;
    assert_eq!(reports.len(), 1);
    assert!(reports[0].ok, "catalog failed: {:?}", reports[0].error);
    // gpt-5.5-test, gpt-5.5-inline-only and gpt-5.5-unpriced (gpt-5.5-voice is audio output).
    assert_eq!(reports[0].models_upserted, 3);
    assert_eq!(reports[0].prices_seen, 0);
    let enabled: (i64,) =
        sqlx::query_as("SELECT COUNT(*)::BIGINT FROM upstream_models WHERE enabled")
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(enabled.0, 3);
    let price_rows: (i64,) = sqlx::query_as("SELECT COUNT(*)::BIGINT FROM model_prices")
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert_eq!(price_rows.0, 0, "o job de catálogo não grava preços");

    // 20:00 job (prices): models.dev for gpt-5.5-test, inline raw fallback for
    // gpt-5.5-inline-only; gpt-5.5-unpriced stays without a price.
    let reports = sync_prices(&env.pool, &env.state.http, &env.state.config).await;
    assert_eq!(reports.len(), 1);
    assert!(reports[0].ok, "prices failed: {:?}", reports[0].error);
    assert_eq!(reports[0].models_seen, 3);
    assert_eq!(reports[0].prices_seen, 2);
    let models_dev_url = format!("{}/models.dev.json", env.mock_base);
    let models_url = format!("{}/v1/models", env.mock_base);
    let rows: Vec<(String, Value, Option<String>)> =
        sqlx::query_as("SELECT public_id, cost, source_url FROM model_prices ORDER BY public_id")
            .fetch_all(&env.pool)
            .await
            .unwrap();
    let ids: Vec<&str> = rows.iter().map(|row| row.0.as_str()).collect();
    assert_eq!(ids, vec!["gpt-5.5-inline-only", "gpt-5.5-test"]);
    assert_eq!(rows[1].1["input"], 1.0);
    assert_eq!(rows[1].1["output"], 10.0);
    assert_eq!(rows[1].1["tiers"][0]["tier"]["size"], 128_000);
    assert_eq!(rows[1].2.as_deref(), Some(models_dev_url.as_str()));
    assert_eq!(rows[0].1["input"], 2.0);
    assert_eq!(rows[0].1["output"], 20.0);
    assert_eq!(rows[0].2.as_deref(), Some(models_url.as_str()));

    // Next daily price job picks up the new models.dev prices.
    *env.mock.models_dev_price.lock().unwrap() = (2.5, 25.0);
    let reports = sync_prices(&env.pool, &env.state.http, &env.state.config).await;
    assert_eq!(reports.len(), 1);
    assert!(reports[0].ok, "prices failed: {:?}", reports[0].error);
    let (cost, source): (Value, Option<String>) = sqlx::query_as(
        "SELECT cost, source_url FROM model_prices WHERE public_id = 'gpt-5.5-test'",
    )
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert_eq!(cost["input"], 2.5);
    assert_eq!(cost["output"], 25.0);
    assert_eq!(cost["tiers"][0]["input"], 5.0);
    assert_eq!(source.as_deref(), Some(models_dev_url.as_str()));

    // models.dev down: price job records an error and preserves the prices.
    let mut broken = (*env.state.config).clone();
    broken.models_dev_url = format!("{}/missing-models-dev.json", env.mock_base);
    let reports = sync_prices(&env.pool, &env.state.http, &broken).await;
    assert_eq!(reports.len(), 1);
    assert!(!reports[0].ok);
    let (cost,): (Value,) =
        sqlx::query_as("SELECT cost FROM model_prices WHERE public_id = 'gpt-5.5-test'")
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(cost["input"], 2.5);
    let (failed_prices,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::BIGINT FROM model_sync_runs WHERE kind = 'prices' AND status = 'error'",
    )
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert_eq!(failed_prices, 1);

    // Models API down: catalog job records an error and keeps the snapshot.
    let mut broken = (*env.state.config).clone();
    broken.upstreams[0].models_url = format!("{}/missing-models.json", env.mock_base);
    let reports = sync_catalog(&env.pool, &env.state.http, &broken).await;
    assert_eq!(reports.len(), 1);
    assert!(!reports[0].ok);
    let (enabled,): (i64,) =
        sqlx::query_as("SELECT COUNT(*)::BIGINT FROM upstream_models WHERE enabled")
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(enabled, 3, "catalog falho deve manter o snapshot anterior");
}

#[tokio::test]
async fn google_oidc_login_and_unverified_account_collision() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(true).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };

    let return_to = "/oauth/authorize?client_id=zylara-desktop&redirect_uri=http%3A%2F%2F127.0.0.1%3A5555%2Fauth%2Fcallback&response_type=code&scope=account%3Aread&state=s&code_challenge=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&code_challenge_method=S256";
    let start_uri = format!(
        "/auth/google/start?return_to={}",
        url::form_urlencoded::byte_serialize(return_to.as_bytes()).collect::<String>()
    );
    let (status, headers, _) = send(&env.app, get_request(&start_uri, &[])).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap();
    assert!(location.starts_with("https://accounts.google.com/o/oauth2/v2/auth"));
    let state = query_param(location, "state").expect("state");
    let nonce = query_param(location, "nonce").expect("nonce");
    let oidc_cookie = cookie_pair(&headers, "zyl_oidc");
    assert_eq!(
        query_param(location, "code_challenge_method").as_deref(),
        Some("S256")
    );
    *env.mock.google_nonce.lock().unwrap() = Some(nonce);

    let (status, headers, body) = send(
        &env.app,
        get_request(
            &format!("/auth/google/callback?code=google-code&state={state}"),
            &[("cookie", &oidc_cookie)],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let location = headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap();
    assert!(location.starts_with("/oauth/authorize?"));
    let cookie = cookie_pair(&headers, "zyl_session");

    // Session cookie is valid and lands on the consent page with the Google e-mail.
    let (status, _, html) = send(&env.app, get_request(location, &[("cookie", &cookie)])).await;
    assert_eq!(status, StatusCode::OK);
    let html = String::from_utf8_lossy(&html);
    assert!(html.contains("guser@example.com"));
    let user: (
        Option<String>,
        Option<String>,
        Option<chrono::DateTime<Utc>>,
    ) = sqlx::query_as("SELECT email_enc, email_hash, email_verified_at FROM users LIMIT 1")
        .fetch_one(&env.pool)
        .await
        .unwrap();
    let email_enc = user.0.expect("encrypted email");
    assert!(
        !email_enc.contains("guser@example.com"),
        "email must not be plaintext"
    );
    assert_eq!(
        user.1.as_deref(),
        Some(
            env.state
                .config
                .crypto
                .email_hash("guser@example.com")
                .as_str()
        )
    );
    assert!(
        user.2.is_some(),
        "Google-verified e-mail is marked verified"
    );
    let identity_count: (i64,) =
        sqlx::query_as("SELECT COUNT(*)::BIGINT FROM user_identities WHERE provider = 'google'")
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(identity_count.0, 1);

    // A second Google login reuses the same user instead of duplicating it.
    let (status, headers, _) = send(&env.app, get_request(&start_uri, &[])).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let oidc_cookie = cookie_pair(&headers, "zyl_oidc");
    let location = headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap();
    let state = query_param(location, "state").unwrap();
    *env.mock.google_nonce.lock().unwrap() = query_param(location, "nonce");
    let (status, _, _) = send(
        &env.app,
        get_request(
            &format!("/auth/google/callback?code=google-code-2&state={state}"),
            &[("cookie", &oidc_cookie)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let users: (i64,) = sqlx::query_as("SELECT COUNT(*)::BIGINT FROM users")
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert_eq!(users.0, 1);

    // Collision with an existing local unverified account is blocked.
    reset_database(&env.pool).await;
    let local_id = Uuid::new_v4();
    let local_email = "guser2@example.com";
    let local_email_hash = env.state.config.crypto.email_hash(local_email);
    let local_email_enc = env
        .state
        .config
        .crypto
        .encrypt_user_email(local_id, local_email)
        .unwrap();
    let local_name_enc = env
        .state
        .config
        .crypto
        .encrypt_user_name(local_id, "Local")
        .unwrap();
    sqlx::query(
        "INSERT INTO users (id, email_enc, email_hash, name_enc, password_hash)
         VALUES ($1, $2, $3, $4, 'x')",
    )
    .bind(local_id)
    .bind(&local_email_enc)
    .bind(&local_email_hash)
    .bind(&local_name_enc)
    .execute(&env.pool)
    .await
    .unwrap();
    *env.mock.google_email.lock().unwrap() = local_email.into();
    let (status, headers, _) = send(&env.app, get_request(&start_uri, &[])).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let oidc_cookie = cookie_pair(&headers, "zyl_oidc");
    let location = headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap();
    let state = query_param(location, "state").unwrap();
    *env.mock.google_nonce.lock().unwrap() = query_param(location, "nonce");
    let (status, _, body) = send(
        &env.app,
        get_request(
            &format!("/auth/google/callback?code=google-code-3&state={state}"),
            &[("cookie", &oidc_cookie)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("não verificada"), "{text}");
    let identities: (i64,) = sqlx::query_as("SELECT COUNT(*)::BIGINT FROM user_identities")
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert_eq!(
        identities.0, 0,
        "unverified local account must not be linked"
    );
}

#[tokio::test]
async fn oauth_revoke_accepts_standard_token_parameter() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let session = bootstrap_user(&env, "revoke@example.com").await;

    let (status, _, body) = send(
        &env.app,
        post_form_request("/oauth/revoke", &[("token", &session.refresh_token)], &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["revoked"],
        true
    );

    let (status, _, _) = send(
        &env.app,
        get_request(
            "/v1/account/me",
            &[("authorization", &bearer(&session.access_token))],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "access token family revoked"
    );

    let (status, _, body) = send(
        &env.app,
        post_form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &session.refresh_token),
                ("client_id", "zylara-desktop"),
            ],
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn login_and_signup_reject_missing_csrf_and_cross_site_origin() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let (cookie, csrf) = fetch_csrf(&env, "/login").await;

    // Missing CSRF token.
    let (status, _, _) = send(
        &env.app,
        post_form_request(
            "/login",
            &[("email", "a@example.com"), ("password", "password123")],
            &[("cookie", &cookie)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Valid token but no Origin and no Sec-Fetch-Site is rejected (strict).
    let (status, _, _) = send(
        &env.app,
        post_form_request_without_origin(
            "/login",
            &[
                ("email", "a@example.com"),
                ("password", "password123"),
                ("csrf", &csrf),
            ],
            &[("cookie", &cookie)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Valid token from a cross-site origin.
    let (status, _, _) = send(
        &env.app,
        post_form_request(
            "/login",
            &[
                ("email", "a@example.com"),
                ("password", "password123"),
                ("csrf", &csrf),
            ],
            &[("cookie", &cookie), ("origin", "https://evil.example")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = send(
        &env.app,
        post_form_request(
            "/signup",
            &[
                ("name", "Attacker"),
                ("email", "victim@example.com"),
                ("password", "password123"),
            ],
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn google_callback_requires_the_browser_binding_cookie() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(true).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let (status, headers, _) = send(&env.app, get_request("/auth/google/start", &[])).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap();
    let state = query_param(location, "state").unwrap();
    *env.mock.google_nonce.lock().unwrap() = query_param(location, "nonce");
    let oidc_cookie = cookie_pair(&headers, "zyl_oidc");

    // Without the binding cookie the callback must not create a session.
    let (status, _, body) = send(
        &env.app,
        get_request(
            &format!("/auth/google/callback?code=google-code&state={state}"),
            &[],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let sessions: (i64,) = sqlx::query_as("SELECT COUNT(*)::BIGINT FROM browser_sessions")
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert_eq!(sessions.0, 0);

    // The failed attempt did not consume the state; the binding cookie succeeds.
    let (status, headers, body) = send(
        &env.app,
        get_request(
            &format!("/auth/google/callback?code=google-code&state={state}"),
            &[("cookie", &oidc_cookie)],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "{}",
        String::from_utf8_lossy(&body)
    );
    cookie_pair(&headers, "zyl_session");
}

#[tokio::test]
async fn password_reset_revokes_api_keys_oauth_tokens_and_old_reset_links() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let email = "reset@example.com";
    let session = bootstrap_user(&env, email).await;
    let api_key = create_api_key(&env, &session.access_token).await;

    let (forgot_cookie, forgot_csrf) = fetch_csrf(&env, "/forgot-password").await;
    let request_forgot = |csrf: String, cookie: String| {
        post_form_request(
            "/forgot-password",
            &[("email", email), ("csrf", &csrf)],
            &[("cookie", &cookie)],
        )
    };
    let (status, _, _) = send(
        &env.app,
        request_forgot(forgot_csrf.clone(), forgot_cookie.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let old_token = wait_for_mail_token(&env, email, 1).await;

    // Second request invalidates the first link and issues a new one.
    let (status, _, _) = send(
        &env.app,
        request_forgot(forgot_csrf.clone(), forgot_cookie.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = wait_for_mail_token(&env, email, 2).await;
    assert_ne!(old_token, token);

    // Bogus reset token is rejected before any password hashing.
    let (status, headers, body) =
        send(&env.app, get_request("/reset-password?token=bogus", &[])).await;
    assert_eq!(status, StatusCode::OK);
    let bogus_cookie = cookie_pair(&headers, "zyl_csrf");
    let bogus_html = String::from_utf8_lossy(&body);
    let bogus_csrf = between(&bogus_html, "name=\"csrf\" value=\"", "\"")
        .expect("bogus reset csrf")
        .to_string();
    let (status, _, _) = send(
        &env.app,
        post_form_request(
            "/reset-password",
            &[
                ("token", "bogus"),
                ("password", "bogus-password-123"),
                ("confirm", "bogus-password-123"),
                ("csrf", &bogus_csrf),
            ],
            &[("cookie", &bogus_cookie)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, headers, body) = send(
        &env.app,
        get_request(&format!("/reset-password?token={token}"), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let reset_cookie = cookie_pair(&headers, "zyl_csrf");
    let html = String::from_utf8_lossy(&body);
    let reset_csrf = between(&html, "name=\"csrf\" value=\"", "\"")
        .expect("reset csrf")
        .to_string();
    let (status, _, body) = send(
        &env.app,
        post_form_request(
            "/reset-password",
            &[
                ("token", &token),
                ("password", "new-password-123"),
                ("confirm", "new-password-123"),
                ("csrf", &reset_csrf),
            ],
            &[("cookie", &reset_cookie)],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "{}",
        String::from_utf8_lossy(&body)
    );

    // Old browser/OAuth credentials are dead.
    let (status, _, _) = send(
        &env.app,
        get_request(
            "/v1/account/me",
            &[("authorization", &bearer(&session.access_token))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = send(
        &env.app,
        post_form_request(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &session.refresh_token),
                ("client_id", "zylara-desktop"),
            ],
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Inference API keys are revoked by the password reset.
    let (status, _, _) = send(
        &env.app,
        get_request("/v1/models", &[("authorization", &bearer(&api_key))]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The older reset link was invalidated by the newer request.
    let (status, headers, body) = send(
        &env.app,
        get_request(&format!("/reset-password?token={old_token}"), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let old_cookie = cookie_pair(&headers, "zyl_csrf");
    let old_html = String::from_utf8_lossy(&body);
    let old_csrf = between(&old_html, "name=\"csrf\" value=\"", "\"")
        .expect("old reset csrf")
        .to_string();
    let (status, _, _) = send(
        &env.app,
        post_form_request(
            "/reset-password",
            &[
                ("token", &old_token),
                ("password", "another-password-123"),
                ("confirm", "another-password-123"),
                ("csrf", &old_csrf),
            ],
            &[("cookie", &old_cookie)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The new password works.
    let (login_cookie, login_csrf) = fetch_csrf(&env, "/login").await;
    let (status, _, _) = send(
        &env.app,
        post_form_request(
            "/login",
            &[
                ("email", email),
                ("password", "new-password-123"),
                ("csrf", &login_csrf),
            ],
            &[("cookie", &login_cookie)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn webhook_reprocesses_an_event_left_unprocessed_after_a_crash() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let session = bootstrap_user(&env, "recovery@example.com").await;
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/billing/checkout-sessions",
            &json!({ "packId": "credits-10" }),
            &[("authorization", &bearer(&session.access_token))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let checkout: Value = serde_json::from_slice(&body).unwrap();
    let purchase_id = checkout["purchaseId"].as_str().unwrap().to_string();

    // Simulate a process crash after claiming the event but before processing.
    sqlx::query(
        "INSERT INTO stripe_events (event_id, event_type, status, attempts)
         VALUES ('evt_recovered_1', 'checkout.session.completed', 'received', 0)",
    )
    .execute(&env.pool)
    .await
    .unwrap();

    let event = json!({
        "id": "evt_recovered_1",
        "type": "checkout.session.completed",
        "data": { "object": {
            "id": "cs_test_1",
            "payment_status": "paid",
            "payment_intent": "pi_recovered_1",
            "currency": "usd",
            "amount_subtotal": 1000,
            "amount_total": 1000,
            "metadata": {
                "purchase_id": purchase_id,
                "user_id": session.user_id.to_string(),
                "pack_id": "credits-10"
            }
        }}
    });
    let payload = serde_json::to_vec(&event).unwrap();
    let signature = zylara_api::billing::stripe::sign_webhook_payload(
        "whsec_test_secret",
        zylara_api::billing::stripe::now_unix(),
        &payload,
    );
    let request = Request::builder()
        .method(Method::POST)
        .uri("/webhooks/stripe")
        .header(header::CONTENT_TYPE, "application/json")
        .header("stripe-signature", signature)
        .body(Body::from(payload))
        .unwrap();
    let (status, _, body) = send(&env.app, request).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["outcome"],
        "credited"
    );

    let (_, overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(overview["credits"]["balanceMicroCredits"], 8_000_000_000_i64);
    let (status_value,): (String,) =
        sqlx::query_as("SELECT status FROM stripe_events WHERE event_id = 'evt_recovered_1'")
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(status_value, "processed");
}

#[tokio::test]
async fn security_headers_and_static_stylesheet_are_present() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let (status, headers, body) = send(&env.app, get_request("/login", &[])).await;
    assert_eq!(status, StatusCode::OK);
    let csp = headers
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(csp.contains("default-src 'none'"), "{csp}");
    assert!(
        csp.contains("form-action 'self' http://localhost:3000 http://127.0.0.1:* http://localhost:* http://[::1]:*"),
        "{csp}"
    );
    for directive in [
        "script-src 'none'",
        "object-src 'none'",
        "connect-src 'none'",
    ] {
        assert!(csp.contains(directive), "{directive} ausente: {csp}");
    }
    assert_eq!(
        headers
            .get("cross-origin-opener-policy")
            .and_then(|v| v.to_str().ok()),
        Some("same-origin")
    );
    assert_eq!(
        headers
            .get("cross-origin-resource-policy")
            .and_then(|v| v.to_str().ok()),
        Some("same-origin")
    );
    assert_eq!(
        headers
            .get("x-permitted-cross-domain-policies")
            .and_then(|v| v.to_str().ok()),
        Some("none")
    );
    assert_eq!(
        headers.get("x-robots-tag").and_then(|v| v.to_str().ok()),
        Some("noindex, nofollow")
    );
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert!(headers
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .contains("no-store"));
    let html = String::from_utf8_lossy(&body);
    assert!(html.contains("/assets/web.css"));
    assert!(!html.contains("<style"));

    // Rate-limit buckets use the keyed blind-index HMAC, never plain SHA-256(key).
    let allowed = zylara_api::rate_limit::check_shared(
        &env.pool,
        &env.state.config.crypto,
        "hmac-key-check",
        10,
        std::time::Duration::from_secs(60),
    )
    .await
    .unwrap();
    assert!(allowed);
    let expected_bucket = env
        .state
        .config
        .crypto
        .blind_index("rate-limit-v2", "hmac-key-check");
    let (stored,): (String,) =
        sqlx::query_as("SELECT bucket_key FROM rate_limit_buckets WHERE bucket_key = $1")
            .bind(&expected_bucket)
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(stored, expected_bucket);
    assert_ne!(
        stored,
        zylara_api::auth::sha256_hex("hmac-key-check"),
        "bucket key não pode ser SHA-256 sem chave"
    );

    let (status, headers, body) = send(&env.app, get_request("/assets/web.css", &[])).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .starts_with("text/css"));
    assert!(!body.is_empty());

    let (status, headers, body) = send(&env.app, get_request("/assets/zylara-mark.svg", &[])).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .starts_with("image/svg+xml"));
    let svg = String::from_utf8_lossy(&body);
    assert!(svg.contains("viewBox=\"-400 -400 6025 6025\""));
    assert!(!svg.contains("style="));

    let (status, headers, body) = send(&env.app, get_request("/assets/google-g.svg", &[])).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .starts_with("image/svg+xml"));
    let google_svg = String::from_utf8_lossy(&body);
    assert!(google_svg.contains("viewBox=\"0 0 48 48\""));
    assert!(!google_svg.contains("style="));
}

#[tokio::test]
async fn query_string_api_key_is_not_accepted_for_google_routes() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let session = bootstrap_user(&env, "querykey@example.com").await;
    let api_key = create_api_key(&env, &session.access_token).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "/v1beta/models/gemini-x:generateContent?key={api_key}"
        ))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (status, _, body) = send(&env.app, request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["error"]["status"], "invalid_api_key");
}

fn signed_webhook_request(event: &Value) -> Request<Body> {
    let payload = serde_json::to_vec(event).unwrap();
    let signature = zylara_api::billing::stripe::sign_webhook_payload(
        "whsec_test_secret",
        zylara_api::billing::stripe::now_unix(),
        &payload,
    );
    Request::builder()
        .method(Method::POST)
        .uri("/webhooks/stripe")
        .header(header::CONTENT_TYPE, "application/json")
        .header("stripe-signature", signature)
        .body(Body::from(payload))
        .unwrap()
}

#[tokio::test]
async fn concurrent_refund_events_do_not_over_reverse_credits() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let session = bootstrap_user(&env, "refund-race@example.com").await;
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/billing/checkout-sessions",
            &json!({ "packId": "credits-10" }),
            &[("authorization", &bearer(&session.access_token))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let checkout: Value = serde_json::from_slice(&body).unwrap();
    let purchase_id = checkout["purchaseId"].as_str().unwrap().to_string();
    let paid = json!({
        "id": "evt_paid_race",
        "type": "checkout.session.completed",
        "data": { "object": {
            "id": "cs_test_1",
            "payment_status": "paid",
            "payment_intent": "pi_race_1",
            "currency": "usd",
            "amount_subtotal": 1000,
            "amount_total": 1000,
            "metadata": {
                "purchase_id": purchase_id,
                "user_id": session.user_id.to_string(),
                "pack_id": "credits-10"
            }
        }}
    });
    let (status, _, body) = send(&env.app, signed_webhook_request(&paid)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    let refund_a = json!({
        "id": "evt_refund_race_a",
        "type": "charge.refunded",
        "data": { "object": {
            "id": "ch_race_1",
            "payment_intent": "pi_race_1",
            "amount_refunded": 400
        }}
    });
    let refund_b = json!({
        "id": "evt_refund_race_b",
        "type": "charge.refunded",
        "data": { "object": {
            "id": "ch_race_1",
            "payment_intent": "pi_race_1",
            "amount_refunded": 500
        }}
    });
    let (a, b) = tokio::join!(
        send(&env.app, signed_webhook_request(&refund_a)),
        send(&env.app, signed_webhook_request(&refund_b))
    );
    assert_eq!(a.0, StatusCode::OK, "{}", String::from_utf8_lossy(&a.2));
    assert_eq!(b.0, StatusCode::OK, "{}", String::from_utf8_lossy(&b.2));

    let (_, overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &session.access_token).await;
    assert_eq!(
        overview["credits"]["balanceMicroCredits"], 4_000_000_000_i64,
        "total reversal must equal the 50% cumulative refund, not double-count"
    );
}

#[tokio::test]
async fn healthz_reports_complete_safe_health_and_request_id() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };

    // Fresh database without a synced catalog: DB/migrations are ok, the API serves,
    // and health is explicit about the catalog not being ready yet.
    let (status, headers, body) = send(
        &env.app,
        get_request("/healthz", &[("user-agent", "zylara-test/1.0")]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    assert!(
        content_type.starts_with("application/json"),
        "{content_type}"
    );
    let request_id = headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .expect("x-request-id no healthz");
    assert!(
        Uuid::parse_str(request_id).is_ok(),
        "request id inválido: {request_id}"
    );
    assert!(headers
        .get(header::CACHE_CONTROL)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .contains("no-store"));
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|value| value.to_str().ok()),
        Some("nosniff")
    );

    let value: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(value["status"], "degraded");
    assert_eq!(value["db"], "ok");
    assert_eq!(value["service"], "zylara-api");
    assert_eq!(value["version"], env!("CARGO_PKG_VERSION"));
    assert!(value["uptimeSeconds"].is_u64());
    assert_eq!(value["checks"]["database"]["status"], "ok");
    assert_eq!(value["checks"]["database"]["pool"]["max"], 32);
    assert_eq!(value["checks"]["migrations"]["status"], "ok");
    assert_eq!(value["checks"]["catalog"]["status"], "not_ready");
    assert_eq!(value["checks"]["catalog"]["modelsEnabled"], 0);
    assert_eq!(value["checks"]["catalog"]["modelsPriced"], 0);
    assert_eq!(value["checks"]["sync"]["status"], "never");
    assert_eq!(value["checks"]["cleanup"]["status"], "pending");
    assert_eq!(value["checks"]["inference"]["status"], "ok");
    assert_eq!(value["checks"]["inference"]["concurrencyLimit"], 64);

    let text = String::from_utf8_lossy(&body).to_ascii_lowercase();
    for forbidden in [
        "database_url",
        "postgres://",
        "password",
        "secret",
        "error",
        "stripe",
    ] {
        assert!(
            !text.contains(forbidden),
            "health expôs `{forbidden}`: {text}"
        );
    }

    // After the sync, a fresh state (new cache) reports full health.
    let reports = sync_all(&env.pool, &env.state.http, &env.state.config).await;
    assert!(reports.iter().all(|report| report.ok), "{reports:?}");
    let fresh_state = AppState::with_http(
        env.pool.clone(),
        (*env.state.config).clone(),
        env.mailer.clone(),
        env.state.http.clone(),
    );
    let fresh_app = zylara_api::build_router(fresh_state);
    let (status, _, body) = send(&fresh_app, get_request("/healthz", &[])).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let value: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(value["status"], "ok", "{value}");
    assert_eq!(value["checks"]["catalog"]["status"], "ok");
    assert!(value["checks"]["catalog"]["modelsPriced"].as_i64().unwrap() > 0);
    assert_eq!(value["checks"]["sync"]["status"], "ok");
    assert_eq!(value["checks"]["sync"]["catalog"]["status"], "ok");
    assert_eq!(value["checks"]["sync"]["prices"]["status"], "ok");
}

#[tokio::test]
async fn healthz_returns_503_without_leaking_database_details() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    env.pool.close().await;
    let (status, headers, body) = send(&env.app, get_request("/healthz", &[])).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(headers.get("x-request-id").is_some());
    let value: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(value["status"], "degraded");
    assert_eq!(value["db"], "unavailable");
    assert_eq!(value["checks"]["database"]["status"], "unavailable");
    let text = String::from_utf8_lossy(&body).to_ascii_lowercase();
    for forbidden in [
        "closed",
        "sql",
        "postgres",
        "database_url",
        "password",
        "secret",
        "error",
    ] {
        assert!(
            !text.contains(forbidden),
            "health expôs `{forbidden}`: {text}"
        );
    }
}

#[tokio::test]
async fn active_logs_store_and_cleanup_respect_retention() {
    use sqlx::Row;
    use zylara_api::logging::LogRecord;

    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let now = chrono::Utc::now();
    let mut fresh = LogRecord::new(now, "info", "zylara_api::http", "http_request");
    fresh.request_id = Some("req-test".into());
    fresh.method = Some("GET".into());
    fresh.path = Some("/v1/models".into());
    fresh.route = Some("/v1/models".into());
    fresh.status = Some(200);
    fresh.latency_ms = Some(12);
    fresh.user_id = Some(Uuid::new_v4());
    fresh.metadata = json!({ "input_tokens": 10 });
    let expired = LogRecord::new(
        now - chrono::Duration::days(40),
        "warn",
        "zylara_api::test",
        "registro antigo",
    );

    zylara_api::logging::store::insert_records(&env.pool, &[fresh, expired])
        .await
        .expect("insert active_logs");
    let removed = zylara_api::logging::store::cleanup_active_logs(&env.pool, 30)
        .await
        .expect("cleanup active_logs");
    assert_eq!(removed, 1);

    let rows = sqlx::query(
        "SELECT level, target, message, request_id, method, path, status, latency_ms, user_id, metadata
           FROM active_logs",
    )
    .fetch_all(&env.pool)
    .await
    .expect("select active_logs");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.get::<String, _>("level"), "info");
    assert_eq!(row.get::<String, _>("target"), "zylara_api::http");
    assert_eq!(row.get::<String, _>("message"), "http_request");
    assert_eq!(
        row.get::<Option<String>, _>("request_id").as_deref(),
        Some("req-test")
    );
    assert_eq!(
        row.get::<Option<String>, _>("method").as_deref(),
        Some("GET")
    );
    assert_eq!(
        row.get::<Option<String>, _>("path").as_deref(),
        Some("/v1/models")
    );
    assert_eq!(row.get::<Option<i32>, _>("status"), Some(200));
    assert_eq!(row.get::<Option<i64>, _>("latency_ms"), Some(12));
    assert!(row.get::<Option<Uuid>, _>("user_id").is_some());
    assert_eq!(row.get::<Value, _>("metadata")["input_tokens"], 10);
}

#[tokio::test]
async fn request_middleware_persists_access_logs_with_actor_and_request_id() {
    use sqlx::Row;
    use std::sync::atomic::AtomicU64;
    use tokio::sync::{mpsc, oneshot};
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::prelude::*;
    use zylara_api::logging::layer::DatabaseLogLayer;
    use zylara_api::logging::store::{self, WriterCommand};

    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let (tx, rx) = mpsc::channel(64);
    let dropped = Arc::new(AtomicU64::new(0));
    let cmd_tx = store::spawn_writer(rx, dropped.clone());
    cmd_tx
        .send(WriterCommand::SetPool(env.pool.clone()))
        .await
        .expect("set pool");

    // 401 route: access log at WARN with stable error code.
    let subscriber =
        tracing_subscriber::registry().with(DatabaseLogLayer::new(tx.clone(), dropped.clone()));
    let (status, headers, _) = send(&env.app, get_request("/v1/models", &[]))
        .with_subscriber(subscriber)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let unauth_request_id = headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .expect("x-request-id")
        .to_string();
    assert!(Uuid::parse_str(&unauth_request_id).is_ok());

    // Authenticated inference route: access log carries user_id/api_key_id.
    let session = bootstrap_user(&env, "logging-access@example.com").await;
    let api_key = create_api_key(&env, &session.access_token).await;
    let auth = bearer(&api_key);
    let subscriber = tracing_subscriber::registry().with(DatabaseLogLayer::new(tx, dropped));
    let (status, headers, _) = send(
        &env.app,
        get_request("/v1/models", &[("authorization", &auth)]),
    )
    .with_subscriber(subscriber)
    .await;
    // Catálogo ainda não sincronizado neste banco de teste: o erro 503 é
    // registrado no access log com o ator autenticado e o código estável.
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let auth_request_id = headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .expect("x-request-id")
        .to_string();

    let (ack_tx, ack_rx) = oneshot::channel();
    cmd_tx
        .send(WriterCommand::Flush(ack_tx))
        .await
        .expect("flush command");
    tokio::time::timeout(std::time::Duration::from_secs(5), ack_rx)
        .await
        .expect("flush timeout")
        .expect("flush ack");

    let row = sqlx::query(
        "SELECT level, method, path, route, status, error_code, ip_hash, user_id, api_key_id
           FROM active_logs
          WHERE request_id = $1 AND target = 'zylara_api::http'
          ORDER BY id DESC LIMIT 1",
    )
    .bind(&unauth_request_id)
    .fetch_optional(&env.pool)
    .await
    .expect("select access log")
    .expect("access log 401 persistido");
    assert_eq!(row.get::<String, _>("level"), "warn");
    assert_eq!(
        row.get::<Option<String>, _>("method").as_deref(),
        Some("GET")
    );
    assert_eq!(
        row.get::<Option<String>, _>("path").as_deref(),
        Some("/v1/models")
    );
    assert_eq!(
        row.get::<Option<String>, _>("route").as_deref(),
        Some("/v1/models")
    );
    assert_eq!(row.get::<Option<i32>, _>("status"), Some(401));
    assert_eq!(
        row.get::<Option<String>, _>("error_code").as_deref(),
        Some("invalid_api_key")
    );
    assert!(row.get::<Option<String>, _>("ip_hash").is_some());

    let row = sqlx::query(
        "SELECT level, status, error_code, user_id, api_key_id
           FROM active_logs
          WHERE request_id = $1 AND target = 'zylara_api::http'
          ORDER BY id DESC LIMIT 1",
    )
    .bind(&auth_request_id)
    .fetch_optional(&env.pool)
    .await
    .expect("select access log")
    .expect("access log 200 persistido");
    assert_eq!(row.get::<String, _>("level"), "error");
    assert_eq!(row.get::<Option<i32>, _>("status"), Some(503));
    assert_eq!(
        row.get::<Option<String>, _>("error_code").as_deref(),
        Some("catalog_not_ready")
    );
    assert_eq!(row.get::<Option<Uuid>, _>("user_id"), Some(session.user_id));
    assert!(row.get::<Option<Uuid>, _>("api_key_id").is_some());
}

/// The site console consumes the JSON API with the browser session cookie:
/// reads need only the cookie, writes need the allowed Origin + CSRF header,
/// and logout revokes the session and clears cookies.
#[tokio::test]
async fn browser_session_account_access_cors_and_csrf_flow() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let session = bootstrap_user(&env, "console@example.com").await;
    let origin = "http://localhost:3000";

    // GET with only the cookie works (no Authorization header).
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/account/overview", &[("cookie", &session.cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let overview: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(overview["account"]["email"], "console@example.com");

    // Mutations with the cookie require both the allowed Origin and CSRF header.
    let write_headers = [
        ("cookie", session.cookie.as_str()),
        ("origin", origin),
        ("x-zylara-csrf", "1"),
    ];
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            "/v1/account/quota",
            &json!({ "monthlyLimitMicroCredits": 25_000_000, "lowBalanceThresholdMicroCredits": 1_000_000 }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let quota: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(quota["quota"]["monthlyLimitMicroCredits"], 25_000_000);

    let (status, _, _) = send(
        &env.app,
        patch_json_request(
            "/v1/account/quota",
            &json!({ "monthlyLimitMicroCredits": 1 }),
            &[("cookie", &session.cookie), ("origin", origin)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "missing CSRF header");

    let (status, _, _) = send(
        &env.app,
        patch_json_request(
            "/v1/account/quota",
            &json!({ "monthlyLimitMicroCredits": 1 }),
            &[
                ("cookie", &session.cookie),
                ("origin", "https://evil.test"),
                ("x-zylara-csrf", "1"),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "wrong Origin");

    // API key creation with cookie + Origin + CSRF returns the secret once.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/account/api-keys",
            &json!({ "name": "Site console" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let created: Value = serde_json::from_slice(&body).unwrap();
    assert!(created["secret"]
        .as_str()
        .unwrap_or_default()
        .starts_with("zyl_sk_"));
    let key_id = created["key"]["id"].as_str().unwrap().to_string();

    let (status, _, _) = send(
        &env.app,
        delete_request(&format!("/v1/account/api-keys/{key_id}"), &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "revoke via site session");

    // CORS preflight for the site origin allows credentials and the CSRF header.
    let preflight = Request::builder()
        .method(Method::OPTIONS)
        .uri("/v1/account/overview")
        .header("origin", origin)
        .header("access-control-request-method", "GET")
        .header(
            "access-control-request-headers",
            "x-zylara-csrf,content-type",
        )
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = send(&env.app, preflight).await;
    assert!(status.is_success(), "preflight status {status}");
    assert_eq!(
        headers
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some(origin)
    );
    assert_eq!(
        headers
            .get("access-control-allow-credentials")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let allow_headers = headers
        .get("access-control-allow-headers")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    assert!(allow_headers.contains("x-zylara-csrf"), "{allow_headers}");
    assert_eq!(
        headers
            .get("access-control-max-age")
            .and_then(|v| v.to_str().ok()),
        Some("600")
    );

    // Login page accepts the site URL as return_to (and escapes it as the form value).
    let site_return = "http%3A%2F%2Flocalhost%3A3000%2Fbilling%3Fcheckout%3Dsuccess";
    let (status, _, html) = send(
        &env.app,
        get_request(&format!("/login?return_to={site_return}"), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let html = String::from_utf8_lossy(&html);
    assert!(
        html.contains(
            "name=\"return_to\" value=\"http://localhost:3000/billing?checkout=success\""
        ),
        "site return_to not rendered: {html}"
    );
    let (status, _, html) = send(
        &env.app,
        get_request("/login?return_to=https%3A%2F%2Fevil.test%2Fbilling", &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!String::from_utf8_lossy(&html).contains("evil.test"));

    // Logout requires Origin + CSRF, revokes the session and clears cookies.
    let (status, _, _) = send(
        &env.app,
        post_json_request(
            "/v1/auth/logout",
            &json!({}),
            &[("cookie", &session.cookie), ("origin", origin)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "logout without CSRF");

    let (status, headers, _) = send(
        &env.app,
        post_json_request("/v1/auth/logout", &json!({}), &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(cookie_pair(&headers, "zyl_session").ends_with("zyl_session="));

    let (status, _, _) = send(
        &env.app,
        get_request("/v1/account/overview", &[("cookie", &session.cookie)]),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "session revoked by logout"
    );
}

/// Profile management: name, e-mail change with password + code, sessions,
/// password change and account deletion with additional verification.
#[tokio::test]
async fn profile_management_and_verified_delete_flow() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let session = bootstrap_user(&env, "profile@example.com").await;
    let origin = "http://localhost:3000";
    let write_headers = [
        ("cookie", session.cookie.as_str()),
        ("origin", origin),
        ("x-zylara-csrf", "1"),
    ];

    // Name edit is persisted and reflected in the profile.
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            "/v1/account/profile",
            &json!({ "name": "  Ana Nova  " }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let profile: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(profile["name"], "Ana Nova");
    assert_eq!(profile["hasPassword"], true);
    assert!(profile["authMethods"]
        .as_array()
        .unwrap()
        .contains(&json!("password")));

    // Password accounts cannot request an e-mail action code; they must use
    // their current password.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/account/verification-codes",
            &json!({ "purpose": "delete_account" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(error["error"]["code"], "verification_not_required");

    // E-mail change requires the current password and a code sent to the new
    // address.
    let (status, _, _) = send(
        &env.app,
        post_json_request(
            "/v1/account/email-change",
            &json!({
                "newEmail": "profile-new@example.com",
                "currentPassword": "wrong-password",
            }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "wrong password rejected");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/account/email-change",
            &json!({
                "newEmail": "profile-new@example.com",
                "currentPassword": "password123",
            }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let mail = env
        .mailer
        .last_to("profile-new@example.com")
        .expect("e-mail change code sent to the new address");
    let code = code_from_mail(&mail.body);
    let wrong_code = if code == "000000" { "000001" } else { "000000" };
    let (status, _, _) = send(
        &env.app,
        post_json_request(
            "/v1/account/email-change/confirm",
            &json!({ "code": wrong_code }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "wrong code rejected");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/account/email-change/confirm",
            &json!({ "code": code }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let profile: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(profile["email"], "profile-new@example.com");
    assert_eq!(profile["pendingEmail"], Value::Null);

    // Two browser sessions are listed; the other one can be revoked while the
    // current session stays valid.
    let second_cookie = login_browser_session(&env, "profile-new@example.com", "password123").await;
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/account/sessions", &[("cookie", &session.cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sessions: Value = serde_json::from_slice(&body).unwrap();
    let items = sessions["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(
        items.iter().filter(|item| item["current"] == true).count(),
        1
    );
    let other_id = items
        .iter()
        .find(|item| item["current"] == false)
        .and_then(|item| item["id"].as_str())
        .expect("other session id")
        .to_string();
    let (status, _, body) = send(
        &env.app,
        delete_request(&format!("/v1/account/sessions/{other_id}"), &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let revoked: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(revoked["revoked"], true);
    assert_eq!(revoked["current"], false);
    let (status, _, _) = send(
        &env.app,
        get_request("/v1/account/overview", &[("cookie", &second_cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "other session revoked");

    // Password change needs the current password and keeps the current session.
    let (status, _, _) = send(
        &env.app,
        post_json_request(
            "/v1/account/password",
            &json!({ "currentPassword": "wrong-password", "newPassword": "newpassword123" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "wrong password rejected");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/account/password",
            &json!({ "currentPassword": "password123", "newPassword": "newpassword123" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (status, _, _) = send(
        &env.app,
        get_request("/v1/account/overview", &[("cookie", &session.cookie)]),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "current session survives password change"
    );

    // Account deletion requires a fresh password and clears the session.
    let (status, _, _) = send(
        &env.app,
        delete_json_request(
            "/v1/account",
            &json!({ "password": "wrong-password" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "wrong password rejected");
    let (status, headers, body) = send(
        &env.app,
        delete_json_request(
            "/v1/account",
            &json!({ "password": "newpassword123" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let deleted: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(deleted["deleted"], true);
    assert!(cookie_pair(&headers, "zyl_session").ends_with("zyl_session="));
    let (status, _, _) = send(
        &env.app,
        get_request("/v1/account/overview", &[("cookie", &session.cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "deleted session invalid");

    // The deleted account can no longer sign in with its old credentials.
    let (login_cookie, login_csrf) = fetch_csrf(&env, "/login").await;
    let (status, _, _) = send(
        &env.app,
        post_form_request(
            "/login",
            &[
                ("email", "profile-new@example.com"),
                ("password", "newpassword123"),
                ("return_to", ""),
                ("csrf", &login_csrf),
            ],
            &[("cookie", &login_cookie)],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "deleted account cannot log in"
    );
}

/* ------------------------------------------------------------------ */
/* Private admin console                                               */
/* ------------------------------------------------------------------ */

const ADMIN_ORIGIN: &str = "http://localhost:3000";

struct AdminCreds {
    id: Uuid,
    access_key: String,
    totp_secret: String,
}

async fn seed_admin(env: &TestEnv, label: &str) -> AdminCreds {
    let bundle = generate_admin_bundle(label).expect("admin bundle");
    let encrypted = env
        .state
        .config
        .crypto
        .encrypt_admin_totp(bundle.admin_id, &bundle.totp_secret)
        .expect("encrypt totp");
    sqlx::query(
        "INSERT INTO admin_users
            (id, label, access_key_prefix, access_key_hash, totp_secret_enc)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(bundle.admin_id)
    .bind(label)
    .bind(&bundle.prefix)
    .bind(&bundle.access_key_hash)
    .bind(encrypted)
    .execute(&env.pool)
    .await
    .expect("insert admin");
    AdminCreds {
        id: bundle.admin_id,
        access_key: bundle.access_key,
        totp_secret: bundle.totp_secret,
    }
}

fn current_totp(secret: &str) -> String {
    totp::totp_at(secret, totp::current_step(Utc::now())).expect("totp code")
}

/// Simulates time moving to the next TOTP step so tests can log in/reauth
/// again immediately without sleeping 30 seconds.
async fn rewind_admin_totp(env: &TestEnv, admin_id: Uuid) {
    sqlx::query(
        "UPDATE admin_users
            SET totp_last_step = GREATEST(totp_last_step - 1, 0),
                failed_attempts = 0,
                locked_until = NULL
          WHERE id = $1",
    )
    .bind(admin_id)
    .execute(&env.pool)
    .await
    .expect("rewind totp");
}

async fn admin_login_success(env: &TestEnv, creds: &AdminCreds) -> (String, String, Value) {
    let body = json!({
        "accessKey": creds.access_key,
        "totpCode": current_totp(&creds.totp_secret),
    });
    let (status, headers, response) = send(
        &env.app,
        post_json_request(
            "/v1/admin/auth/login",
            &body,
            &[
                ("origin", ADMIN_ORIGIN),
                ("sec-fetch-site", "same-site"),
                ("user-agent", "AdminTest/1.0"),
            ],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "admin login: {}",
        String::from_utf8_lossy(&response)
    );
    let cookie = cookie_pair(&headers, "zyl_admin");
    let payload: Value = serde_json::from_slice(&response).expect("login json");
    let csrf = payload["csrfToken"]
        .as_str()
        .expect("csrf token")
        .to_string();
    (cookie, csrf, payload)
}

fn admin_write_headers<'a>(cookie: &'a str, csrf: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("cookie", cookie),
        ("origin", ADMIN_ORIGIN),
        ("sec-fetch-site", "same-site"),
        ("x-zylara-admin-csrf", csrf),
        ("user-agent", "AdminTest/1.0"),
    ]
}

fn response_error_code(body: &[u8]) -> String {
    let value: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    value["error"]["code"].as_str().unwrap_or("").to_string()
}

async fn insert_active_api_key(env: &TestEnv, user_id: Uuid) -> String {
    let generated = zylara_api::auth::tokens::generate_api_key().expect("api key");
    sqlx::query(
        "INSERT INTO api_keys
            (id, user_id, name, key_prefix, key_hash, last_four, scopes, expires_at)
         VALUES ($1, $2, 'Admin test', $3, $4, $5, ARRAY['inference']::TEXT[],
                 now() + interval '365 days')",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(&generated.prefix)
    .bind(&generated.hash)
    .bind(&generated.last_four)
    .execute(&env.pool)
    .await
    .expect("insert api key");
    generated.plain
}

#[tokio::test]
async fn admin_auth_requires_two_keys_and_isolated_session() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let creds = seed_admin(&env, "Owner").await;
    let user = bootstrap_user(&env, "admin-auth-user@example.com").await;

    // No cookie, normal user cookie, and desktop Bearer are all rejected.
    let (status, _, body) = send(&env.app, get_request("/v1/admin/overview", &[])).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(response_error_code(&body), "admin_session_invalid");
    let (status, _, _) = send(
        &env.app,
        get_request("/v1/admin/overview", &[("cookie", &user.cookie)]),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "user session cannot enter admin"
    );
    let bearer_header = format!("Bearer {}", user.access_token);
    let (status, _, _) = send(
        &env.app,
        get_request("/v1/admin/overview", &[("authorization", &bearer_header)]),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "OAuth bearer cannot enter admin"
    );

    // Login requires the site Origin, the access key and the TOTP code.
    let code = current_totp(&creds.totp_secret);
    let login_body = json!({ "accessKey": creds.access_key, "totpCode": code });
    let (status, _, _) = send(
        &env.app,
        post_json_request(
            "/v1/admin/auth/login",
            &login_body,
            &[("origin", "https://evil.test")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/auth/login",
            &json!({ "accessKey": "zyl_adm_00000000_wrongwrongwrongwrongwrongwrongwrongwrong", "totpCode": code }),
            &[("origin", ADMIN_ORIGIN), ("sec-fetch-site", "same-site")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(response_error_code(&body), "invalid_admin_credentials");

    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/auth/login",
            &json!({ "accessKey": creds.access_key, "totpCode": "000000" }),
            &[("origin", ADMIN_ORIGIN), ("sec-fetch-site", "same-site")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(response_error_code(&body), "invalid_admin_credentials");

    rewind_admin_totp(&env, creds.id).await;
    let (cookie, csrf, payload) = admin_login_success(&env, &creds).await;
    assert_eq!(payload["admin"]["label"], "Owner");
    assert_eq!(payload["admin"]["role"], "owner");
    assert!(cookie.starts_with("zyl_admin=zyl_adm_s_"));
    assert!(!csrf.is_empty());

    let (status, _headers, payload) = send(
        &env.app,
        get_request("/v1/admin/auth/session", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let session_payload: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(session_payload["csrfToken"], csrf);
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/overview", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let overview: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(overview["users"]["total"], 1);

    // CORS preflight must advertise the admin CSRF header.
    let preflight = Request::builder()
        .method(Method::OPTIONS)
        .uri("/v1/admin/users/00000000-0000-0000-0000-000000000000/status")
        .header(header::ORIGIN, ADMIN_ORIGIN)
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "PATCH")
        .header(
            header::ACCESS_CONTROL_REQUEST_HEADERS,
            "content-type,x-zylara-admin-csrf",
        )
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = send(&env.app, preflight).await;
    assert!(status.is_success(), "preflight status {status}");
    let allowed_headers = headers
        .get("access-control-allow-headers")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    assert!(allowed_headers.contains("x-zylara-admin-csrf"));

    // Mutations require the per-session CSRF token and site Origin.
    let quota_uri = format!("/v1/admin/users/{}/quota", user.user_id);
    let quota_body = json!({ "monthlyLimitMicroCredits": 1_000_000, "lowBalanceThresholdMicroCredits": 0 });
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &quota_uri,
            &quota_body,
            &[("cookie", &cookie), ("origin", ADMIN_ORIGIN)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "invalid_admin_csrf");
    let (status, _, _) = send(
        &env.app,
        patch_json_request(
            &quota_uri,
            &quota_body,
            &[
                ("cookie", &cookie),
                ("origin", ADMIN_ORIGIN),
                ("x-zylara-admin-csrf", "wrong"),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let write_headers = admin_write_headers(&cookie, &csrf);
    let (status, _, body) = send(
        &env.app,
        patch_json_request(&quota_uri, &quota_body, &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    // Logout needs CSRF and revokes the session.
    let (status, _, _) = send(
        &env.app,
        post_json_request(
            "/v1/admin/auth/logout",
            &json!({}),
            &[("cookie", &cookie), ("origin", ADMIN_ORIGIN)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, headers, _) = send(
        &env.app,
        post_json_request("/v1/admin/auth/logout", &json!({}), &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(cookie_pair(&headers, "zyl_admin").ends_with("zyl_admin="));
    let (status, _, _) = send(
        &env.app,
        get_request("/v1/admin/auth/session", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.get(header::SET_COOKIE).is_some());
}

#[tokio::test]
async fn admin_lockout_blocks_after_five_failures() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let creds = seed_admin(&env, "Owner").await;

    for attempt in 0..5 {
        let (status, _, _) = send(
            &env.app,
            post_json_request(
                "/v1/admin/auth/login",
                &json!({ "accessKey": creds.access_key, "totpCode": "000000" }),
                &[("origin", ADMIN_ORIGIN), ("sec-fetch-site", "same-site")],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "failure #{attempt}");
    }
    let (status, _, _) = send(
        &env.app,
        post_json_request(
            "/v1/admin/auth/login",
            &json!({ "accessKey": creds.access_key, "totpCode": "000000" }),
            &[("origin", ADMIN_ORIGIN), ("sec-fetch-site", "same-site")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let row: (i32, Option<chrono::DateTime<Utc>>) =
        sqlx::query_as("SELECT failed_attempts, locked_until FROM admin_users WHERE id = $1")
            .bind(creds.id)
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(row.0, 5);
    assert!(row.1.is_some(), "locked_until persisted");

    // Operator unlock + fresh rate-limit window lets a valid two-key login in.
    sqlx::query("DELETE FROM rate_limit_buckets")
        .execute(&env.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE admin_users SET failed_attempts = 0, locked_until = NULL WHERE id = $1")
        .bind(creds.id)
        .execute(&env.pool)
        .await
        .unwrap();
    let (_cookie, _csrf, payload) = admin_login_success(&env, &creds).await;
    assert_eq!(payload["admin"]["id"], creds.id.to_string());
}

#[tokio::test]
async fn admin_replay_and_reauth_protect_sensitive_actions() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let creds = seed_admin(&env, "Owner").await;
    let user = bootstrap_user(&env, "admin-reauth-user@example.com").await;
    let used_code = current_totp(&creds.totp_secret);
    let (login_headers, login_status, login_body) = {
        let (status, headers, body) = send(
            &env.app,
            post_json_request(
                "/v1/admin/auth/login",
                &json!({ "accessKey": creds.access_key, "totpCode": used_code }),
                &[("origin", ADMIN_ORIGIN), ("sec-fetch-site", "same-site")],
            ),
        )
        .await;
        (headers, status, body)
    };
    assert_eq!(
        login_status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&login_body)
    );
    assert!(cookie_pair(&login_headers, "zyl_admin").starts_with("zyl_admin=zyl_adm_s_"));

    // Reusing the same TOTP step is rejected, even with the right access key.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/auth/login",
            &json!({ "accessKey": creds.access_key, "totpCode": used_code }),
            &[("origin", ADMIN_ORIGIN), ("sec-fetch-site", "same-site")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(response_error_code(&body), "invalid_admin_credentials");

    // Fresh TOTP step (simulated by rewinding last_step) gives a clean session.
    rewind_admin_totp(&env, creds.id).await;
    let (cookie, csrf, _) = admin_login_success(&env, &creds).await;

    let write_headers = admin_write_headers(&cookie, &csrf);
    sqlx::query(
        "UPDATE admin_sessions SET reauth_at = now() - interval '10 minutes' WHERE admin_id = $1",
    )
    .bind(creds.id)
    .execute(&env.pool)
    .await
    .unwrap();
    let adjust_uri = format!("/v1/admin/users/{}/credits/adjust", user.user_id);
    let adjust_body = json!({
        "amountMicroCredits": 1_000_000,
        "reason": "Ajuste após reautenticação",
        "idempotencyKey": "reauth-adjust-key-0001",
    });
    let (status, _, body) = send(
        &env.app,
        post_json_request(&adjust_uri, &adjust_body, &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "admin_reauth_required");

    // Fresh TOTP step (simulated by rewinding last_step) + both keys reauth.
    rewind_admin_totp(&env, creds.id).await;
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/auth/reauth",
            &json!({
                "accessKey": creds.access_key,
                "totpCode": current_totp(&creds.totp_secret),
            }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let reauthed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(reauthed["csrfToken"], csrf);

    let (status, _, body) = send(
        &env.app,
        post_json_request(&adjust_uri, &adjust_body, &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let adjusted: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(adjusted["applied"], true);
    assert_eq!(adjusted["wallet"]["balanceMicroCredits"], 1_000_000);
}

#[tokio::test]
async fn admin_manages_users_credits_quota_and_audit() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let creds = seed_admin(&env, "Owner").await;
    let (cookie, csrf, _) = admin_login_success(&env, &creds).await;
    let write_headers = admin_write_headers(&cookie, &csrf);
    let user = bootstrap_user(&env, "alice-admin@example.com").await;
    let user_id = user.user_id;

    // Exact e-mail search returns only the masked address in the list.
    let (status, _, body) = send(
        &env.app,
        get_request(
            "/v1/admin/users?query=alice-admin%40example.com",
            &[("cookie", &cookie)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let list: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(list["total"], 1);
    assert_eq!(list["items"][0]["emailMasked"], "a***@example.com");
    assert_eq!(list["items"][0]["name"], "Test User");
    assert!(list["items"][0].get("email").is_none());

    let detail_uri = format!("/v1/admin/users/{user_id}");
    let (status, _, body) = send(&env.app, get_request(&detail_uri, &[("cookie", &cookie)])).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let detail: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(detail["user"]["email"], "alice-admin@example.com");
    assert_eq!(detail["user"]["hasPassword"], true);

    // Credit adjustment: positive, idempotent replay, rejected overdraft, debit.
    let adjust_uri = format!("/v1/admin/users/{user_id}/credits/adjust");
    let credit_body = json!({
        "amountMicroCredits": 5_000_000,
        "reason": "Crédito promocional de teste",
        "idempotencyKey": "admin-credit-adjust-0001",
    });
    let (status, _, body) = send(
        &env.app,
        post_json_request(&adjust_uri, &credit_body, &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let first: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(first["applied"], true);
    assert_eq!(first["wallet"]["balanceMicroCredits"], 5_000_000);

    let (status, _, body) = send(
        &env.app,
        post_json_request(&adjust_uri, &credit_body, &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let replay: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(replay["applied"], false);
    assert_eq!(replay["ledgerId"], first["ledgerId"]);

    let overdraft = json!({
        "amountMicroCredits": -9_000_000,
        "reason": "Débito acima do saldo",
        "idempotencyKey": "admin-credit-adjust-0002",
    });
    let (status, _, body) = send(
        &env.app,
        post_json_request(&adjust_uri, &overdraft, &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "insufficient_available_credits");

    let debit = json!({
        "amountMicroCredits": -1_000_000,
        "reason": "Estorno administrativo de teste",
        "idempotencyKey": "admin-credit-adjust-0003",
    });
    let (status, _, body) = send(
        &env.app,
        post_json_request(&adjust_uri, &debit, &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let debited: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(debited["wallet"]["balanceMicroCredits"], 4_000_000);

    let ledger_uri = format!("/v1/admin/users/{user_id}/ledger");
    let (status, _, body) = send(&env.app, get_request(&ledger_uri, &[("cookie", &cookie)])).await;
    assert_eq!(status, StatusCode::OK);
    let ledger: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ledger["items"].as_array().unwrap().len(), 2);
    assert_eq!(ledger["items"][0]["kind"], "admin_adjustment");
    assert_eq!(ledger["items"][0]["amountMicroCredits"], debited["amountMicroCredits"]);
    assert_eq!(
        ledger["items"][0]["balanceAfterMicroCredits"],
        debited["balanceAfterMicroCredits"]
    );
    assert!(ledger["items"][0].get("amountMicroUsd").is_none());

    // Quota override.
    let quota_body = json!({
        "monthlyLimitMicroCredits": 2_000_000,
        "lowBalanceThresholdMicroCredits": 250_000,
    });
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &format!("/v1/admin/users/{user_id}/quota"),
            &quota_body,
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let quota: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(quota["quota"]["monthlyLimitMicroCredits"], 2_000_000);

    // Suspend blocks the user's existing session; reactivation allows login again.
    let status_uri = format!("/v1/admin/users/{user_id}/status");
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &status_uri,
            &json!({ "status": "suspended", "reason": "Verificação antifraude" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (status, _, _) = send(
        &env.app,
        get_request("/v1/account/overview", &[("cookie", &user.cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = send(
        &env.app,
        patch_json_request(
            &status_uri,
            &json!({ "status": "active", "reason": "Revisão concluída" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let _fresh_cookie = login_browser_session(&env, "alice-admin@example.com", "password123").await;

    // Revoke API keys and sessions.
    let _ = insert_active_api_key(&env, user_id).await;
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            &format!("/v1/admin/users/{user_id}/revoke-api-keys"),
            &json!({}),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let revoked: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(revoked["revoked"], 1);
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            &format!("/v1/admin/users/{user_id}/revoke-sessions"),
            &json!({}),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    // Delete requires matching e-mail and scrubs PII; details become unavailable.
    let delete_uri = format!("/v1/admin/users/{user_id}");
    let (status, _, body) = send(
        &env.app,
        delete_json_request(
            &delete_uri,
            &json!({ "reason": "Solicitação do titular", "confirmEmail": "wrong@example.com" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response_error_code(&body), "invalid_confirmation");
    let (status, _, body) = send(
        &env.app,
        delete_json_request(
            &delete_uri,
            &json!({
                "reason": "Solicitação do titular",
                "confirmEmail": "alice-admin@example.com",
            }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (status, _, body) = send(&env.app, get_request(&detail_uri, &[("cookie", &cookie)])).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "user_deleted");
    let row: (String, Option<String>) =
        sqlx::query_as("SELECT status, email_enc FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(row.0, "deleted");
    assert!(row.1.is_none());

    // Audit trail captured the critical operations without raw secrets.
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/audit?perPage=100", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let audit: Value = serde_json::from_slice(&body).unwrap();
    let actions: Vec<&str> = audit["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["action"].as_str())
        .collect();
    for expected in [
        "admin.auth.login",
        "admin.credits.adjusted",
        "admin.quota.updated",
        "admin.user.status_changed",
        "admin.user.api_keys_revoked",
        "admin.user.sessions_revoked",
        "admin.user.deleted",
        "admin.user.viewed",
    ] {
        assert!(
            actions.contains(&expected),
            "audit action missing: {expected}"
        );
    }
    let audit_text = serde_json::to_string(&audit).unwrap();
    assert!(!audit_text.contains(&creds.access_key));
    assert!(!audit_text.contains(&creds.totp_secret));
    assert!(!audit_text.contains("alice-admin@example.com"));
}

#[tokio::test]
async fn user_manages_api_key_expiry_and_rotation() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let user = bootstrap_user(&env, "api-key-lifecycle@example.com").await;
    let auth = bearer(&user.access_token);
    let origin = "http://localhost:3000";
    let write_headers = [
        ("cookie", user.cookie.as_str()),
        ("origin", origin),
        ("x-zylara-csrf", "1"),
    ];
    let now = Utc::now();

    // Explicit expiry (10 days), omitted expiry (365-day default) and never.
    let ten_days = now + chrono::Duration::days(10);
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/account/api-keys",
            &json!({ "name": "Curta", "expiresAt": ten_days.to_rfc3339() }),
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    let created: Value = serde_json::from_slice(&body).unwrap();
    let short_id = created["key"]["id"].as_str().unwrap().to_string();
    let short_secret = created["secret"].as_str().unwrap().to_string();
    let short_prefix = created["key"]["keyPrefix"].as_str().unwrap().to_string();
    assert_eq!(created["key"]["status"], "active");
    let short_expiry = DateTime::parse_from_rfc3339(
        created["key"]["expiresAt"].as_str().expect("expiresAt"),
    )
    .unwrap()
    .with_timezone(&Utc);
    assert!((short_expiry - ten_days).num_seconds().abs() < 5);

    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/account/api-keys",
            &json!({ "name": "Padrão" }),
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    let default_created: Value = serde_json::from_slice(&body).unwrap();
    let default_id = default_created["key"]["id"].as_str().unwrap().to_string();
    let default_expiry = DateTime::parse_from_rfc3339(
        default_created["key"]["expiresAt"]
            .as_str()
            .expect("default expiry"),
    )
    .unwrap()
    .with_timezone(&Utc);
    assert!(default_expiry > now + chrono::Duration::days(364));
    assert!(default_expiry < now + chrono::Duration::days(366));

    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/account/api-keys",
            &json!({ "name": "Eterna", "expiresAt": null }),
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    let never_created: Value = serde_json::from_slice(&body).unwrap();
    let never_id = never_created["key"]["id"].as_str().unwrap().to_string();
    assert!(never_created["key"]["expiresAt"].is_null());
    assert_eq!(never_created["key"]["status"], "active");

    for invalid_expiry in [
        (now - chrono::Duration::days(1)).to_rfc3339(),
        (now + chrono::Duration::seconds(60)).to_rfc3339(),
    ] {
        let (status, _, body) = send(
            &env.app,
            post_json_request(
                "/v1/account/api-keys",
                &json!({ "name": "Inválida", "expiresAt": invalid_expiry }),
                &[("authorization", &auth)],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(response_error_code(&body), "invalid_expiry");
    }

    // PATCH: empty payload, CSRF enforcement, never expiry and future expiry.
    let short_uri = format!("/v1/account/api-keys/{short_id}");
    let (status, _, body) = send(
        &env.app,
        patch_json_request(&short_uri, &json!({}), &[("authorization", &auth)]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response_error_code(&body), "invalid_update");

    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &short_uri,
            &json!({ "name": "Renomeada", "expiresAt": null }),
            &[("cookie", &user.cookie), ("origin", origin)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "invalid_csrf");

    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &short_uri,
            &json!({ "name": "Renomeada", "expiresAt": null }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let renamed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(renamed["key"]["name"], "Renomeada");
    assert!(renamed["key"]["expiresAt"].is_null());
    assert_eq!(renamed["key"]["keyPrefix"], short_prefix);

    let twenty_days = Utc::now() + chrono::Duration::days(20);
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &short_uri,
            &json!({ "expiresAt": twenty_days.to_rfc3339() }),
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let patched: Value = serde_json::from_slice(&body).unwrap();
    let patched_expiry =
        DateTime::parse_from_rfc3339(patched["key"]["expiresAt"].as_str().expect("expiresAt"))
            .unwrap()
            .with_timezone(&Utc);

    // An expired key stays visible with includeExpired=true but cannot be revived.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/account/api-keys",
            &json!({
                "name": "Expirada",
                "expiresAt": (now + chrono::Duration::days(1)).to_rfc3339()
            }),
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let expiring: Value = serde_json::from_slice(&body).unwrap();
    let expired_id = expiring["key"]["id"].as_str().unwrap().to_string();
    sqlx::query("UPDATE api_keys SET expires_at = now() - interval '1 hour' WHERE id = $1")
        .bind(Uuid::parse_str(&expired_id).unwrap())
        .execute(&env.pool)
        .await
        .unwrap();

    let (status, list) =
        path_parameter_get(&env.app, "/v1/account/api-keys", &user.access_token).await;
    assert_eq!(status, StatusCode::OK);
    let active_items = list["items"].as_array().unwrap();
    assert_eq!(active_items.len(), 3);
    assert!(active_items.iter().all(|item| item["status"] == "active"));
    assert!(!active_items
        .iter()
        .any(|item| item["id"] == expired_id.as_str()));

    let (status, list_all) = path_parameter_get(
        &env.app,
        "/v1/account/api-keys?includeExpired=true",
        &user.access_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let all_items = list_all["items"].as_array().unwrap();
    assert_eq!(all_items.len(), 4);
    assert_eq!(all_items.last().unwrap()["id"], expired_id.as_str());
    assert_eq!(all_items.last().unwrap()["status"], "expired");

    let expired_uri = format!("/v1/account/api-keys/{expired_id}");
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &expired_uri,
            &json!({ "name": "Tentar reviver", "expiresAt": null }),
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "api_key_expired");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            &format!("{expired_uri}/rotate"),
            &json!({}),
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "api_key_expired");

    // Rotation replaces the secret in place, preserving id, name and expiry.
    let rotate_uri = format!("/v1/account/api-keys/{short_id}/rotate");
    let (status, _, body) = send(
        &env.app,
        post_json_request(&rotate_uri, &json!({}), &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let rotated: Value = serde_json::from_slice(&body).unwrap();
    let rotated_secret = rotated["secret"].as_str().unwrap().to_string();
    assert_ne!(rotated_secret, short_secret);
    assert_eq!(rotated["key"]["id"], short_id.as_str());
    assert_eq!(rotated["key"]["name"], "Renomeada");
    assert_ne!(rotated["key"]["keyPrefix"], short_prefix.as_str());
    let rotated_expiry =
        DateTime::parse_from_rfc3339(rotated["key"]["expiresAt"].as_str().expect("expiresAt"))
            .unwrap()
            .with_timezone(&Utc);
    assert_eq!(rotated_expiry, patched_expiry);

    let (status, _, body) = send(
        &env.app,
        get_request("/v1/models", &[("authorization", &bearer(&short_secret))]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(response_error_code(&body), "invalid_api_key");
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/models", &[("authorization", &bearer(&rotated_secret))]),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(response_error_code(&body), "catalog_not_ready");

    // Admin-disabled keys are listed as disabled and cannot be edited or rotated.
    sqlx::query("UPDATE api_keys SET admin_disabled_at = now() WHERE id = $1")
        .bind(Uuid::parse_str(&default_id).unwrap())
        .execute(&env.pool)
        .await
        .unwrap();
    let (_, list_all) = path_parameter_get(
        &env.app,
        "/v1/account/api-keys?includeExpired=true",
        &user.access_token,
    )
    .await;
    let disabled = list_all["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == default_id.as_str())
        .expect("disabled key listed");
    assert_eq!(disabled["status"], "disabled");
    let default_uri = format!("/v1/account/api-keys/{default_id}");
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &default_uri,
            &json!({ "name": "Bloqueada" }),
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "api_key_disabled");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            &format!("{default_uri}/rotate"),
            &json!({}),
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "api_key_disabled");

    // Expired keys can still be revoked and disappear from every listing.
    let (status, _, _) = send(
        &env.app,
        delete_request(&expired_uri, &[("authorization", &auth)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = send(
        &env.app,
        delete_request(&expired_uri, &[("authorization", &auth)]),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(response_error_code(&body), "api_key_not_found");
    let (_, list_all) = path_parameter_get(
        &env.app,
        "/v1/account/api-keys?includeExpired=true",
        &user.access_token,
    )
    .await;
    assert!(!list_all["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["id"] == expired_id.as_str()));
    assert!(list_all["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["id"] == never_id.as_str()));
}

#[tokio::test]
async fn admin_manages_all_api_keys_without_exposing_secrets() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let creds = seed_admin(&env, "Owner").await;
    let (cookie, csrf, _) = admin_login_success(&env, &creds).await;
    let write_headers = admin_write_headers(&cookie, &csrf);
    let user = bootstrap_user(&env, "admin-api-keys@example.com").await;
    let secret = insert_active_api_key(&env, user.user_id).await;
    let (key_id, key_hash): (Uuid, String) =
        sqlx::query_as("SELECT id, key_hash FROM api_keys WHERE user_id = $1")
            .bind(user.user_id)
            .fetch_one(&env.pool)
            .await
            .unwrap();

    // Exact owner e-mail search lists metadata only; the secret/hash never appear.
    let (status, _, body) = send(
        &env.app,
        get_request(
            "/v1/admin/api-keys?query=admin-api-keys%40example.com",
            &[("cookie", &cookie)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let list_text = String::from_utf8_lossy(&body);
    assert!(!list_text.contains(&secret));
    assert!(!list_text.contains(&key_hash));
    let list: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(list["total"], 1);
    assert_eq!(list["counts"]["active"], 1);
    let item = &list["items"][0];
    assert_eq!(item["id"], key_id.to_string());
    assert_eq!(item["status"], "active");
    assert_eq!(item["usageLimitMicroCredits"], Value::Null);
    assert_eq!(item["userEmailMasked"], "a***@example.com");
    assert!(item.get("keyHash").is_none());
    assert!(item.get("secret").is_none());

    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/api-keys?status=bogus", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response_error_code(&body), "invalid_filter");

    let detail_uri = format!("/v1/admin/api-keys/{key_id}");
    let (status, _, body) = send(&env.app, get_request(&detail_uri, &[("cookie", &cookie)])).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let detail_text = String::from_utf8_lossy(&body);
    assert!(!detail_text.contains(&secret));
    assert!(!detail_text.contains(&key_hash));
    let detail: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(detail["key"]["id"], key_id.to_string());
    assert_eq!(detail["usage"]["currentPeriodMicroCredits"], 0);

    // Mutations require both the admin session and a recent two-key reauth.
    sqlx::query(
        "UPDATE admin_sessions SET reauth_at = now() - interval '10 minutes' WHERE admin_id = $1",
    )
    .bind(creds.id)
    .execute(&env.pool)
    .await
    .unwrap();
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &detail_uri,
            &json!({ "name": "Chave renomeada", "reason": "Revisão administrativa" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "admin_reauth_required");
    sqlx::query("UPDATE admin_sessions SET reauth_at = now() WHERE admin_id = $1")
        .bind(creds.id)
        .execute(&env.pool)
        .await
        .unwrap();

    // Invalid payloads fail with stable codes.
    let (status, _, body) = send(
        &env.app,
        patch_json_request(&detail_uri, &json!({ "name": "x" }), &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response_error_code(&body), "invalid_reason");
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &detail_uri,
            &json!({ "usageLimitMicroCredits": -1, "reason": "teste" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response_error_code(&body), "invalid_usage_limit");
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &detail_uri,
            &json!({ "expiresAt": "not-a-date", "reason": "teste" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response_error_code(&body), "invalid_expiry");

    // Rename, disable and configure a daily spending cap in one update.
    let future_expiry = (Utc::now() + chrono::Duration::days(30)).to_rfc3339();
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &detail_uri,
            &json!({
                "name": "Chave renomeada",
                "enabled": false,
                "expiresAt": future_expiry,
                "usageLimitMicroCredits": 200,
                "usageLimitPeriod": "daily",
                "reason": "Revisão administrativa",
            }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let patched: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(patched["key"]["name"], "Chave renomeada");
    assert_eq!(patched["key"]["status"], "disabled");
    assert_eq!(patched["key"]["usageLimitMicroCredits"], 200);
    assert_eq!(patched["key"]["usageLimitPeriod"], "daily");
    assert!(patched["key"]["adminDisabledAt"].is_string());
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/models", &[("authorization", &bearer(&secret))]),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "api_key_disabled");

    // Reactivate; a settled charge reaching the cap blocks inference with 402.
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &detail_uri,
            &json!({
                "enabled": true,
                "usageLimitMicroCredits": 200,
                "usageLimitPeriod": "daily",
                "reason": "Liberar novamente",
            }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let enabled: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(enabled["key"]["status"], "active");
    sqlx::query(
        "INSERT INTO usage_records
            (id, request_id, user_id, billing_user_id, api_key_id, upstream, model_id, protocol, status,
             input_tokens, output_tokens, cost_micro_usd, cost_credits_micros)
         VALUES ($1, 'admin-api-key-limit-1', $2, $2, $3, 'openai', 'gpt-test', 'openai-chat',
                 'completed', 10, 5, 200, 200)",
    )
    .bind(Uuid::new_v4())
    .bind(user.user_id)
    .bind(key_id)
    .execute(&env.pool)
    .await
    .unwrap();
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/chat/completions",
            &json!({ "model": "anything", "messages": [{ "role": "user", "content": "hi" }] }),
            &[("authorization", &bearer(&secret))],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::PAYMENT_REQUIRED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(response_error_code(&body), "api_key_limit_exceeded");
    let (_, _, body) = send(&env.app, get_request(&detail_uri, &[("cookie", &cookie)])).await;
    let detail: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(detail["key"]["usageSpentMicroCredits"], 200);
    assert_eq!(detail["key"]["limitExceeded"], true);
    assert_eq!(detail["usage"]["last30d"]["spentMicroCredits"], 200);

    // Explicit null clears the limit and a new period is accepted.
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &detail_uri,
            &json!({
                "usageLimitMicroCredits": null,
                "usageLimitPeriod": "total",
                "reason": "Remover limite",
            }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let cleared: Value = serde_json::from_slice(&body).unwrap();
    assert!(cleared["key"]["usageLimitMicroCredits"].is_null());
    assert_eq!(cleared["key"]["usageLimitPeriod"], "total");
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/models", &[("authorization", &bearer(&secret))]),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response_error_code(&body), "catalog_not_ready");

    // Revocation is permanent: repeat revoke and edits are rejected.
    let revoke_uri = format!("/v1/admin/api-keys/{key_id}/revoke");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            &revoke_uri,
            &json!({ "reason": "Abuso confirmado" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            &revoke_uri,
            &json!({ "reason": "Abuso confirmado" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "api_key_revoked");
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &detail_uri,
            &json!({ "name": "x", "reason": "teste" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "api_key_revoked");
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/models", &[("authorization", &bearer(&secret))]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(response_error_code(&body), "invalid_api_key");

    // Audit captures every action and never stores key material.
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/audit?perPage=100", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let audit_text = String::from_utf8_lossy(&body);
    assert!(!audit_text.contains(&secret));
    assert!(!audit_text.contains(&key_hash));
    let audit: Value = serde_json::from_slice(&body).unwrap();
    let actions: Vec<&str> = audit["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["action"].as_str())
        .collect();
    for expected in [
        "admin.api_key.viewed",
        "admin.api_key.disabled",
        "admin.api_key.updated",
        "admin.api_key.enabled",
        "admin.api_key.revoked",
    ] {
        assert!(
            actions.contains(&expected),
            "audit action missing: {expected} (got {actions:?})"
        );
    }
}

#[tokio::test]
async fn monitoring_snapshot_alerts_notify_and_acknowledge() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let creds = seed_admin(&env, "Owner").await;
    let (cookie, csrf, _) = admin_login_success(&env, &creds).await;
    let write_headers = admin_write_headers(&cookie, &csrf);
    let user = bootstrap_user(&env, "monitor-user@example.com").await;
    let user_id = user.user_id;

    sqlx::query(
        "INSERT INTO wallets (user_id, balance_credits_micros) VALUES ($1, 5000000)
         ON CONFLICT (user_id) DO UPDATE SET balance_credits_micros = 5000000",
    )
    .bind(user_id)
    .execute(&env.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO credit_ledger
            (user_id, kind, amount_credits_micros, balance_after_credits_micros, reference_type,
             reference_id, idempotency_key, metadata, created_at)
         VALUES ($1, 'purchase', 5000000, 5000000, 'test', 'monitor',
                 'monitor-ledger-1', '{}'::jsonb, now() - interval '2 hours')",
    )
    .bind(user_id)
    .execute(&env.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO purchases
            (id, user_id, pack_id, amount_cents, credits_micros, currency, status,
             paid_at, created_at, updated_at)
         VALUES ($1, $2, 'monitor', 1000, 10000000, 'usd', 'paid',
                 now() - interval '1 hour', now() - interval '1 hour', now())",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .execute(&env.pool)
    .await
    .unwrap();

    let usage_rows: [(
        &str,
        &str,
        &str,
        &str,
        i64,
        i64,
        i64,
        Option<i64>,
        Option<i64>,
        Option<&str>,
        i64,
    ); 3] = [
        (
            "monitor-req-1",
            "gpt-monitor",
            "openai",
            "completed",
            100,
            50,
            1000,
            Some(120),
            Some(800),
            None,
            600,
        ),
        (
            "monitor-req-2",
            "gpt-monitor",
            "openai",
            "error",
            0,
            0,
            0,
            None,
            Some(200),
            Some("upstream_unavailable"),
            7200,
        ),
        (
            "monitor-req-3",
            "claude-monitor",
            "anthropic",
            "completed",
            20,
            10,
            500,
            Some(200),
            Some(900),
            None,
            172800,
        ),
    ];
    for (
        request_id,
        model_id,
        upstream,
        status,
        input_tokens,
        output_tokens,
        cost_micro_usd,
        ttft_ms,
        latency_ms,
        error_code,
        seconds_ago,
    ) in usage_rows
    {
        sqlx::query(
            "INSERT INTO usage_records
                (id, request_id, user_id, billing_user_id, upstream, model_id, protocol, status,
                 input_tokens, output_tokens, cost_micro_usd, cost_credits_micros,
                 ttft_ms, latency_ms, error_code, created_at)
             VALUES ($1, $2, $3, $3, $4, $5, 'openai-responses', $6, $7, $8, $9, $9, $10,
                     $11, $12, now() - ($13::bigint * interval '1 second'))",
        )
        .bind(Uuid::new_v4())
        .bind(request_id)
        .bind(user_id)
        .bind(upstream)
        .bind(model_id)
        .bind(status)
        .bind(input_tokens)
        .bind(output_tokens)
        .bind(cost_micro_usd)
        .bind(ttft_ms)
        .bind(latency_ms)
        .bind(error_code)
        .bind(seconds_ago)
        .execute(&env.pool)
        .await
        .unwrap();
    }

    for index in 0..22_i64 {
        sqlx::query(
            "INSERT INTO active_logs
                (occurred_at, level, target, message, route, status, latency_ms,
                 upstream, model_id)
             VALUES (now() - interval '5 minutes', 'info', 'zylara_api::http',
                     'http_request', '/v1/responses', 200, $1, 'openai', 'gpt-monitor')",
        )
        .bind(300 + index * 10)
        .execute(&env.pool)
        .await
        .unwrap();
    }
    for _ in 0..2 {
        sqlx::query(
            "INSERT INTO active_logs
                (occurred_at, level, target, message, route, status, latency_ms,
                 upstream, model_id, error_code)
             VALUES (now() - interval '5 minutes', 'error', 'zylara_api::http',
                     'http_request', '/v1/responses', 502, 1200, 'openai', 'gpt-monitor',
                     'upstream_unavailable')",
        )
        .execute(&env.pool)
        .await
        .unwrap();
    }
    for (route, status, error_code) in [
        ("/v1/chat/completions", 429, "rate_limited"),
        ("/v1/responses", 401, "invalid_api_key"),
        ("/v1/responses", 400, "invalid_request"),
    ] {
        sqlx::query(
            "INSERT INTO active_logs
                (occurred_at, level, target, message, route, status, latency_ms, error_code)
             VALUES (now() - interval '3 hours', 'warn', 'zylara_api::http',
                     'http_request', $1, $2, 150, $3)",
        )
        .bind(route)
        .bind(status)
        .bind(error_code)
        .execute(&env.pool)
        .await
        .unwrap();
    }

    sqlx::query(
        "INSERT INTO stripe_events
            (event_id, event_type, received_at, status, attempts, locked_until, updated_at)
         VALUES
            ('evt_monitor_failed', 'checkout.session.completed', now() - interval '1 hour',
             'failed', 2, NULL, now() - interval '5 minutes'),
            ('evt_monitor_stuck', 'checkout.session.completed', now() - interval '30 minutes',
             'processing', 1, now() - interval '20 minutes', now() - interval '20 minutes')",
    )
    .execute(&env.pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO model_sync_runs (upstream, started_at, finished_at, status, error, kind)
         VALUES ('openai', now() - interval '5 minutes', now() - interval '4 minutes',
                 'error', 'falha simulada', 'catalog')",
    )
    .execute(&env.pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO credit_holds
            (id, user_id, billing_user_id, request_id, amount_credits_micros, status, expires_at, created_at)
         VALUES
            ($1, $3, $3, 'monitor-hold-stale', 500000, 'held',
             now() - interval '2 hours', now() - interval '3 hours'),
            ($2, $3, $3, 'monitor-hold-active', 250000, 'held',
             now() + interval '20 minutes', now())",
    )
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .bind(user_id)
    .execute(&env.pool)
    .await
    .unwrap();

    // Simulate a wallet/ledger mismatch after the consistent ledger entry.
    sqlx::query("UPDATE wallets SET balance_credits_micros = 4900000 WHERE user_id = $1")
        .bind(user_id)
        .execute(&env.pool)
        .await
        .unwrap();
    for _ in 0..5 {
        sqlx::query(
            "INSERT INTO admin_audit_log (action, metadata, created_at)
             VALUES ('admin.auth.login_failed', '{}'::jsonb, now() - interval '1 minute')",
        )
        .execute(&env.pool)
        .await
        .unwrap();
    }

    // A second AppState with alert e-mail enabled exercises the notification path.
    let mut monitor_config = (*env.state.config).clone();
    monitor_config.monitoring_alert_emails = vec!["ops-monitor@example.com".to_string()];
    let monitor_state = AppState::with_http(
        env.pool.clone(),
        monitor_config,
        env.mailer.clone(),
        env.state.http.clone(),
    );
    let monitor_app = zylara_api::build_router(monitor_state.clone());
    let alert_mail_count = || {
        env.mailer
            .sent()
            .into_iter()
            .filter(|mail| mail.to == "ops-monitor@example.com")
            .count()
    };

    let (status, _, body) = send(
        &monitor_app,
        post_json_request("/v1/admin/monitoring/evaluate", &json!({}), &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let evaluated: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(evaluated["ok"], true);
    assert_eq!(evaluated["alertsOpen"], 6);
    assert_eq!(evaluated["notificationsSent"], 6);
    assert_eq!(alert_mail_count(), 6);

    // Immediate re-evaluation respects the cooldown.
    let (status, _, body) = send(
        &monitor_app,
        post_json_request("/v1/admin/monitoring/evaluate", &json!({}), &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let reevaluated: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(reevaluated["alertsOpen"], 6);
    assert_eq!(reevaluated["notificationsSent"], 0);
    assert_eq!(alert_mail_count(), 6);

    let (status, _, body) = send(
        &monitor_app,
        get_request("/v1/admin/monitoring?range=24h", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let snapshot_text = String::from_utf8_lossy(&body);
    assert!(!snapshot_text.contains("monitor-user@example.com"));
    assert!(!snapshot_text.contains("ops-monitor@example.com"));
    let snapshot: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(snapshot["range"], "24h");
    assert_eq!(snapshot["bucket"], "hour");
    assert_eq!(snapshot["health"]["db"], "ok");
    assert_eq!(snapshot["health"]["status"], "degraded");
    assert_eq!(snapshot["jobs"]["sync"]["catalog"]["status"], "failed");
    assert!(snapshot["jobs"]["sync"]["catalog"]["nextRunAt"].is_string());
    assert_eq!(snapshot["jobs"]["sync"]["prices"]["status"], "never");
    assert_eq!(snapshot["jobs"]["stripe"]["pending"], 1);
    assert_eq!(snapshot["jobs"]["stripe"]["processing"], 1);
    assert_eq!(snapshot["jobs"]["stripe"]["stuck"], 1);
    assert_eq!(snapshot["jobs"]["stripe"]["failed24h"], 1);
    assert_eq!(snapshot["jobs"]["holds"]["active"], 1);
    assert_eq!(snapshot["jobs"]["holds"]["activeMicroCredits"], 250_000);
    assert_eq!(snapshot["jobs"]["holds"]["stale"], 1);
    assert_eq!(snapshot["jobs"]["holds"]["staleMicroCredits"], 500_000);

    let traffic = &snapshot["traffic"];
    assert_eq!(traffic["summary"]["requests"], 27);
    assert_eq!(traffic["summary"]["errors"], 5);
    assert_eq!(traffic["summary"]["clientErrors"], 3);
    assert_eq!(traffic["summary"]["serverErrors"], 2);
    assert_eq!(traffic["summary"]["costMicros"], 1000);
    assert_eq!(traffic["summary"]["inputTokens"], 100);
    assert_eq!(traffic["summary"]["outputTokens"], 50);
    assert_eq!(traffic["summary"]["ttftP95Ms"], 120);
    assert!(traffic["summary"]["latencyP95Ms"].is_number());
    let traffic_points = traffic["series"].as_array().unwrap();
    assert_eq!(traffic_points.len(), 24);
    let series_requests: i64 = traffic_points
        .iter()
        .map(|point| point["requests"].as_i64().unwrap())
        .sum();
    assert_eq!(series_requests, 27);
    let error_codes = traffic["errorCodes"].as_array().unwrap();
    assert!(error_codes
        .iter()
        .any(|item| item["code"] == "upstream_unavailable" && item["count"] == 2));
    assert!(error_codes
        .iter()
        .any(|item| item["code"] == "rate_limited" && item["count"] == 1));
    assert!(traffic["models"].as_array().unwrap().iter().any(|item| {
        item["modelId"] == "gpt-monitor" && item["requests"] == 2 && item["costMicros"] == 1000
    }));
    assert!(traffic["providers"].as_array().unwrap().iter().any(|item| {
        item["provider"] == "openai" && item["requests"] == 2 && item["errors"] == 1
    }));

    let credits = &snapshot["credits"];
    assert_eq!(credits["totalBalanceMicroCredits"], 4_900_000);
    assert_eq!(credits["totalHeldMicroCredits"], 250_000);
    assert_eq!(credits["totalAvailableMicroCredits"], 4_650_000);
    assert_eq!(credits["spent"]["last1hMicroCredits"], 1000);
    assert_eq!(credits["spent"]["last24hMicroCredits"], 1000);
    assert_eq!(credits["spent"]["last7dMicroCredits"], 1500);
    assert_eq!(credits["spent"]["last30dMicroCredits"], 1500);
    assert_eq!(credits["spent"]["rangeMicroCredits"], 1000);
    assert_eq!(credits["averageDailyBurnMicroCredits"], 214);
    assert_eq!(credits["runwayDays"], 4_650_000 / 214);
    assert_eq!(credits["purchases"]["paidCount"], 1);
    assert_eq!(credits["purchases"]["amountCents"], 1000);
    assert_eq!(credits["purchases"]["creditsMicroCredits"], 10_000_000);
    let credit_points = credits["series"].as_array().unwrap();
    assert_eq!(credit_points.len(), 24);
    let purchased: i64 = credit_points
        .iter()
        .map(|point| point["purchasedMicroCredits"].as_i64().unwrap())
        .sum();
    assert_eq!(purchased, 10_000_000);
    assert_eq!(credits["reconciliation"]["checkedWallets"], 1);
    assert_eq!(credits["reconciliation"]["mismatches"], 1);

    let alerts = &snapshot["alerts"];
    assert_eq!(alerts["counts"]["critical"], 4);
    assert_eq!(alerts["counts"]["warning"], 2);
    assert_eq!(alerts["counts"]["open"], 6);
    assert_eq!(alerts["counts"]["acknowledged"], 0);
    assert_eq!(alerts["notifications"]["emailRecipients"], 1);
    assert_eq!(alerts["notifications"]["webhookConfigured"], false);
    assert_eq!(alerts["evaluation"]["status"], "ok");
    let alert_items = alerts["items"].as_array().unwrap();
    assert_eq!(alert_items.len(), 6);
    let alert_keys: Vec<&str> = alert_items
        .iter()
        .filter_map(|item| item["ruleKey"].as_str())
        .collect();
    for expected in [
        "stripe_events_unhealthy",
        "sync_catalog_unhealthy",
        "inference_5xx_rate_high",
        "credit_holds_stale",
        "wallet_ledger_mismatch",
        "admin_login_failures_high",
    ] {
        assert!(
            alert_keys.contains(&expected),
            "missing alert {expected}: {alert_keys:?}"
        );
    }
    assert!(!alert_keys.contains(&"sync_prices_unhealthy"));
    assert!(!alert_keys.contains(&"cleanup_unhealthy"));

    // Acknowledge: idempotent, audited, and stops repeated notifications.
    let ack_uri = "/v1/admin/monitoring/alerts/wallet_ledger_mismatch/acknowledge";
    let (status, _, body) = send(
        &monitor_app,
        post_json_request(ack_uri, &json!({}), &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let acked: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(acked["alert"]["status"], "acknowledged");
    assert_eq!(acked["alert"]["acknowledgedByLabel"], "Owner");
    assert!(acked["alert"]["acknowledgedAt"].is_string());
    let (status, _, _) = send(
        &monitor_app,
        post_json_request(ack_uri, &json!({}), &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = send(
        &monitor_app,
        get_request(
            "/v1/admin/audit?action=admin.monitoring.alert_acknowledged&perPage=10",
            &[("cookie", &cookie)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ack_audit: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ack_audit["items"].as_array().unwrap().len(), 1);

    sqlx::query(
        "UPDATE monitoring_alert_state
            SET last_notified_at = now() - interval '2 hours'
          WHERE status IN ('open', 'acknowledged')",
    )
    .execute(&env.pool)
    .await
    .unwrap();
    let (status, _, body) = send(
        &monitor_app,
        post_json_request("/v1/admin/monitoring/evaluate", &json!({}), &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let after_cooldown: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(after_cooldown["alertsOpen"], 6);
    assert_eq!(after_cooldown["notificationsSent"], 5);
    assert_eq!(alert_mail_count(), 11);

    // Resolve every condition and confirm alerts close without notifications.
    sqlx::query(
        "UPDATE stripe_events
            SET status = 'processed', processed_at = now(), locked_until = NULL, updated_at = now()",
    )
    .execute(&env.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO model_sync_runs (upstream, started_at, finished_at, status, kind)
         VALUES ('openai', now() - interval '1 minute', now(), 'ok', 'catalog')",
    )
    .execute(&env.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE active_logs SET occurred_at = now() - interval '2 hours' WHERE status = 502",
    )
    .execute(&env.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE credit_holds SET status = 'expired', settled_at = now() WHERE status = 'held' AND expires_at <= now()")
        .execute(&env.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE wallets SET balance_credits_micros = 5000000 WHERE user_id = $1")
        .bind(user_id)
        .execute(&env.pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE admin_audit_log SET created_at = now() - interval '1 day'
          WHERE action = 'admin.auth.login_failed'",
    )
    .execute(&env.pool)
    .await
    .unwrap();

    let (status, _, body) = send(
        &monitor_app,
        post_json_request("/v1/admin/monitoring/evaluate", &json!({}), &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let resolved: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(resolved["alertsOpen"], 0);
    assert_eq!(resolved["notificationsSent"], 0);
    assert_eq!(alert_mail_count(), 11);

    let (status, _, body) = send(
        &monitor_app,
        get_request("/v1/admin/monitoring?range=24h", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let closed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(closed["alerts"]["items"].as_array().unwrap().len(), 0);
    assert_eq!(closed["alerts"]["counts"]["critical"], 0);
    assert_eq!(closed["alerts"]["counts"]["warning"], 0);
    assert_eq!(
        closed["alerts"]["recentResolved"].as_array().unwrap().len(),
        6
    );
    assert!(closed["alerts"]["recentResolved"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["ruleKey"] == "wallet_ledger_mismatch" && item["status"] == "resolved"));

    // Reopening clears the previous acknowledgement and notifies again.
    sqlx::query("UPDATE wallets SET balance_credits_micros = 4900000 WHERE user_id = $1")
        .bind(user_id)
        .execute(&env.pool)
        .await
        .unwrap();
    let (status, _, body) = send(
        &monitor_app,
        post_json_request("/v1/admin/monitoring/evaluate", &json!({}), &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let reopened: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(reopened["alertsOpen"], 1);
    assert_eq!(reopened["notificationsSent"], 1);
    assert_eq!(alert_mail_count(), 12);
    let (status, _, body) = send(
        &monitor_app,
        get_request("/v1/admin/monitoring?range=24h", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let reopened_snapshot: Value = serde_json::from_slice(&body).unwrap();
    let reopened_item = &reopened_snapshot["alerts"]["items"][0];
    assert_eq!(reopened_item["ruleKey"], "wallet_ledger_mismatch");
    assert_eq!(reopened_item["status"], "open");
    assert!(reopened_item["acknowledgedAt"].is_null());
    assert!(reopened_item["lastNotifiedAt"].is_string());
}

#[tokio::test]
async fn monitoring_requires_admin_and_validates_input() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let creds = seed_admin(&env, "Owner").await;
    let (cookie, csrf, _) = admin_login_success(&env, &creds).await;
    let write_headers = admin_write_headers(&cookie, &csrf);
    let user = bootstrap_user(&env, "monitor-access@example.com").await;

    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/monitoring", &[("cookie", &user.cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(response_error_code(&body), "admin_session_invalid");

    let (status, _, _) = send(
        &env.app,
        get_request(
            "/v1/admin/monitoring",
            &[("authorization", &bearer(&user.access_token))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/monitoring?range=30d", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response_error_code(&body), "invalid_filter");

    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/monitoring?range=7d", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let snapshot: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(snapshot["range"], "7d");
    assert_eq!(snapshot["bucket"], "day");
    assert_eq!(snapshot["traffic"]["series"].as_array().unwrap().len(), 7);
    assert_eq!(snapshot["credits"]["series"].as_array().unwrap().len(), 7);
    assert_eq!(snapshot["alerts"]["counts"]["open"], 0);
    assert!(snapshot["alerts"]["evaluation"].is_null());

    let no_csrf = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/monitoring/evaluate")
        .header(header::CONTENT_TYPE, "application/json")
        .header("cookie", &cookie)
        .header("origin", ADMIN_ORIGIN)
        .header("sec-fetch-site", "same-site")
        .body(Body::from("{}"))
        .unwrap();
    let (status, _, body) = send(&env.app, no_csrf).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "invalid_admin_csrf");

    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/monitoring/alerts/unknown_rule/acknowledge",
            &json!({}),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(response_error_code(&body), "alert_not_found");

    let (status, _, body) = send(
        &env.app,
        post_json_request("/v1/admin/monitoring/evaluate", &json!({}), &write_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let evaluated: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(evaluated["ok"], true);
    assert_eq!(evaluated["alertsOpen"], 0);
    assert_eq!(evaluated["notificationsSent"], 0);
}

#[derive(Clone)]
struct MonitoringWebhookCapture {
    bodies: Arc<Mutex<Vec<Value>>>,
}

async fn capture_monitoring_webhook(
    AxumState(capture): AxumState<MonitoringWebhookCapture>,
    body: Bytes,
) -> StatusCode {
    let payload: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    capture.bodies.lock().unwrap().push(payload);
    StatusCode::OK
}

#[tokio::test]
async fn monitoring_webhook_notification_delivers_aggregate_payload() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let user = bootstrap_user(&env, "webhook-monitor@example.com").await;
    sqlx::query(
        "INSERT INTO wallets (user_id, balance_credits_micros) VALUES ($1, 123456)
         ON CONFLICT (user_id) DO UPDATE SET balance_credits_micros = 123456",
    )
    .bind(user.user_id)
    .execute(&env.pool)
    .await
    .unwrap();

    let capture = MonitoringWebhookCapture {
        bodies: Arc::new(Mutex::new(Vec::new())),
    };
    let webhook_app = Router::new()
        .route("/hook", post(capture_monitoring_webhook))
        .with_state(capture.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind webhook");
    let addr = listener.local_addr().expect("webhook addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, webhook_app).await;
    });

    let mut config = (*env.state.config).clone();
    config.monitoring_alert_emails = Vec::new();
    config.monitoring_alert_webhook_url = Some(format!("http://{addr}/hook"));
    let monitor_state = AppState::with_http(
        env.pool.clone(),
        config,
        env.mailer.clone(),
        env.state.http.clone(),
    );
    let report = zylara_api::monitoring::evaluate_once(&monitor_state)
        .await
        .expect("evaluate monitoring");
    assert_eq!(report.alerts_open, 1);
    assert_eq!(report.notifications_sent, 1);

    let bodies = capture.bodies.lock().unwrap().clone();
    assert_eq!(bodies.len(), 1);
    let payload = &bodies[0];
    assert_eq!(payload["event"], "zylara.monitoring.alert");
    assert_eq!(payload["ruleKey"], "wallet_ledger_mismatch");
    assert_eq!(payload["severity"], "critical");
    assert_eq!(payload["status"], "open");
    assert_eq!(payload["metadata"]["mismatches"], 1);
    assert!(payload["firstDetectedAt"].is_string());
    assert!(payload["lastDetectedAt"].is_string());
    let serialized = serde_json::to_string(payload).unwrap();
    assert!(!serialized.contains("webhook-monitor@example.com"));
    assert!(!serialized.contains(&user.user_id.to_string()));

    // Cooldown prevents an immediate duplicate webhook.
    let second = zylara_api::monitoring::evaluate_once(&monitor_state)
        .await
        .expect("second monitoring evaluation");
    assert_eq!(second.alerts_open, 1);
    assert_eq!(second.notifications_sent, 0);
    assert_eq!(capture.bodies.lock().unwrap().len(), 1);
    server.abort();
}

#[derive(Clone)]
struct HostMetricsFixture {
    hits: Arc<Mutex<u64>>,
}

async fn serve_host_metrics(AxumState(fixture): AxumState<HostMetricsFixture>) -> String {
    let hit = {
        let mut guard = fixture.hits.lock().unwrap();
        *guard += 1;
        *guard
    };
    let hit = hit as f64;
    let cpu_total = 100.0 + hit * 100.0;
    let cpu_idle = 50.0 + hit * 20.0;
    let disk_read = 1000.0 + hit * 5000.0;
    let disk_written = 2000.0 + hit * 3000.0;
    let net_rx = 1000.0 + hit * 10_000.0;
    let net_tx = 1000.0 + hit * 20_000.0;
    format!(
        "node_cpu_seconds_total{{cpu=\"0\",mode=\"idle\"}} {idle0}\n\
         node_cpu_seconds_total{{cpu=\"0\",mode=\"user\"}} {busy0}\n\
         node_load1 0.8\n\
         node_load5 0.6\n\
         node_load15 0.4\n\
         node_memory_MemTotal_bytes 8589934592\n\
         node_memory_MemAvailable_bytes 6442450944\n\
         node_memory_SwapTotal_bytes 0\n\
         node_memory_SwapFree_bytes 0\n\
         node_filesystem_size_bytes{{device=\"/dev/vda1\",fstype=\"ext4\",mountpoint=\"/\"}} 107374182400\n\
         node_filesystem_avail_bytes{{device=\"/dev/vda1\",fstype=\"ext4\",mountpoint=\"/\"}} 64424509440\n\
         node_disk_read_bytes_total{{device=\"vda\"}} {disk_read}\n\
         node_disk_written_bytes_total{{device=\"vda\"}} {disk_written}\n\
         node_network_receive_bytes_total{{device=\"eth0\"}} {net_rx}\n\
         node_network_transmit_bytes_total{{device=\"eth0\"}} {net_tx}\n\
         node_boot_time_seconds 1700000000\n",
        idle0 = cpu_idle / 2.0,
        busy0 = (cpu_total - cpu_idle) / 2.0,
    )
}

#[tokio::test]
async fn host_metrics_collector_scrapes_node_exporter_samples() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let fixture = HostMetricsFixture {
        hits: Arc::new(Mutex::new(0)),
    };
    let metrics_app = Router::new()
        .route("/metrics", get(serve_host_metrics))
        .with_state(fixture.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind node exporter mock");
    let addr = listener.local_addr().expect("node exporter mock addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, metrics_app).await;
    });

    let mut config = (*env.state.config).clone();
    config.host_metrics_url = Some(format!("http://{addr}/metrics"));
    let collector_state = AppState::with_http(
        env.pool.clone(),
        config,
        env.mailer.clone(),
        env.state.http.clone(),
    );
    assert!(zylara_api::host_metrics::collect_once(&collector_state)
        .await
        .expect("first scrape"));
    let first: (Option<f64>, i32) = sqlx::query_as(
        "SELECT cpu_percent, cores FROM monitoring_host_samples ORDER BY collected_at DESC LIMIT 1",
    )
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert!(first.0.is_none(), "first sample has no previous CPU delta");
    assert_eq!(first.1, 1);

    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    assert!(zylara_api::host_metrics::collect_once(&collector_state)
        .await
        .expect("second scrape"));
    let second: (Option<f64>, Option<f64>, Option<f64>) = sqlx::query_as(
        "SELECT cpu_percent, disk_read_bytes_per_sec, net_rx_bytes_per_sec
           FROM monitoring_host_samples ORDER BY collected_at DESC LIMIT 1",
    )
    .fetch_one(&env.pool)
    .await
    .unwrap();
    let cpu = second.0.expect("cpu percent");
    assert!((cpu - 80.0).abs() < 1.0, "cpu={cpu}");
    assert!(second.1.unwrap_or(0.0) > 0.0);
    assert!(second.2.unwrap_or(0.0) > 0.0);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM monitoring_host_samples")
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert_eq!(count, 2);
    server.abort();
}

#[tokio::test]
async fn performance_snapshot_reports_host_and_app_metrics() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let creds = seed_admin(&env, "Owner").await;
    let (cookie, _csrf, _) = admin_login_success(&env, &creds).await;
    let user = bootstrap_user(&env, "perf-user@example.com").await;

    sqlx::query(
        "INSERT INTO monitoring_host_samples
            (collected_at, cpu_percent, cores, load1, load5, load15,
             memory_total_bytes, memory_available_bytes, swap_total_bytes, swap_free_bytes,
             disk_total_bytes, disk_available_bytes, disk_read_bytes_per_sec,
             disk_write_bytes_per_sec, net_rx_bytes_per_sec, net_tx_bytes_per_sec,
             boot_time_seconds)
         VALUES
            (now() - interval '30 seconds', 25.5, 4, 1.2, 0.9, 0.7,
             8589934592, 6442450944, 1073741824, 1073741824, 107374182400,
             64424509440, 1024, 2048, 4096, 8192, extract(epoch from now()) - 90000),
            (now() - interval '20 minutes', 10.0, 4, 0.5, 0.5, 0.5,
             8589934592, 6442450944, 1073741824, 1073741824, 107374182400,
             64424509440, 512, 1024, 2048, 4096, extract(epoch from now()) - 90000)",
    )
    .execute(&env.pool)
    .await
    .unwrap();

    for (status, latency, error_code) in [
        (200_i64, 300_i64, None::<&str>),
        (200, 500, None),
        (200, 700, None),
        (502, 1200, Some("upstream_unavailable")),
    ] {
        sqlx::query(
            "INSERT INTO active_logs
                (occurred_at, level, target, message, route, status, latency_ms, error_code)
             VALUES (now() - interval '5 minutes', 'info', 'zylara_api::http',
                     'http_request', '/v1/responses', $1, $2, $3)",
        )
        .bind(status)
        .bind(latency)
        .bind(error_code)
        .execute(&env.pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO active_logs
            (occurred_at, level, target, message, route, status, latency_ms)
         VALUES (now() - interval '5 minutes', 'info', 'zylara_api::http',
                 'http_request', '/v1/models', 200, 50)",
    )
    .execute(&env.pool)
    .await
    .unwrap();

    let usage_rows: [(
        &str,
        &str,
        &str,
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
        Option<i64>,
        Option<i64>,
    ); 3] = [
        (
            "gpt-perf",
            "openai",
            "completed",
            100,
            50,
            100,
            20,
            300,
            1000,
            Some(200),
            Some(200),
        ),
        (
            "gpt-perf",
            "openai",
            "completed",
            200,
            100,
            0,
            0,
            600,
            2000,
            Some(300),
            Some(300),
        ),
        (
            "claude-perf",
            "anthropic",
            "error",
            0,
            0,
            0,
            0,
            0,
            200,
            None,
            None,
        ),
    ];
    for (index, row) in usage_rows.into_iter().enumerate() {
        let (
            model_id,
            upstream,
            status,
            input_tokens,
            output_tokens,
            cache_read_tokens,
            cache_write_tokens,
            cost_micro_usd,
            latency_ms,
            ttft_ms,
            http_status,
        ) = row;
        sqlx::query(
            "INSERT INTO usage_records
                (id, request_id, user_id, billing_user_id, upstream, model_id, protocol, status,
                 input_tokens, output_tokens, cache_read_tokens, cache_write_tokens,
                 cost_micro_usd, latency_ms, ttft_ms, http_status, created_at)
             VALUES ($1, $2, $3, $3, $4, $5, 'openai-responses', $6, $7, $8, $9, $10,
                     $11, $12, $13, $14, now() - interval '5 minutes')",
        )
        .bind(Uuid::new_v4())
        .bind(format!("perf-req-{index}"))
        .bind(user.user_id)
        .bind(upstream)
        .bind(model_id)
        .bind(status)
        .bind(input_tokens)
        .bind(output_tokens)
        .bind(cache_read_tokens)
        .bind(cache_write_tokens)
        .bind(cost_micro_usd)
        .bind(latency_ms)
        .bind(ttft_ms)
        .bind(http_status)
        .execute(&env.pool)
        .await
        .unwrap();
    }

    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/performance?range=1h", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let body_text = String::from_utf8_lossy(&body);
    assert!(!body_text.contains("perf-user@example.com"));
    let snapshot: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(snapshot["range"], "1h");
    assert_eq!(snapshot["bucketSecs"], 60);
    assert_eq!(snapshot["bucketCount"], 60);

    let host = &snapshot["host"];
    assert_eq!(host["configured"], false);
    assert_eq!(host["latest"]["cores"], 4);
    assert_eq!(host["latest"]["cpuPercent"], 25.5);
    assert_eq!(host["latest"]["memoryUsedPercent"], 25.0);
    assert_eq!(host["latest"]["diskUsedPercent"], 40.0);
    assert_eq!(host["latest"]["stale"], false);
    assert!(host["latest"]["uptimeSeconds"].as_i64().unwrap() > 80_000);
    let host_series = host["series"].as_array().unwrap();
    assert_eq!(host_series.len(), 60);
    assert!(host_series.iter().any(|point| point["cpuPercent"] == 25.5));
    assert!(host_series.iter().any(|point| point["cpuPercent"] == 10.0));

    let app = &snapshot["app"];
    assert_eq!(app["summary"]["requests"], 4);
    assert_eq!(app["summary"]["successful"], 3);
    assert_eq!(app["summary"]["failed"], 1);
    assert_eq!(app["summary"]["serverErrors"], 1);
    assert_eq!(app["summary"]["successRate"], 0.75);
    assert_eq!(app["summary"]["avgLatencyMs"], 675.0);
    assert!(app["summary"]["p95LatencyMs"].is_number());
    assert_eq!(app["summary"]["ttftP95Ms"], 295.0);
    assert_eq!(app["summary"]["inputTokens"], 300);
    assert_eq!(app["summary"]["outputTokens"], 150);
    assert_eq!(app["summary"]["cacheReadTokens"], 100);
    assert_eq!(app["summary"]["cacheWriteTokens"], 20);
    assert_eq!(app["summary"]["totalTokens"], 570);
    assert_eq!(app["summary"]["cacheHitRate"], 0.25);
    assert_eq!(app["summary"]["outputTokensPerSecond"], 50.0);
    assert_eq!(app["summary"]["costMicros"], 900);
    assert_eq!(app["summary"]["costPer1kTokensMicros"], 1578);
    let app_series = app["series"].as_array().unwrap();
    assert_eq!(app_series.len(), 60);
    let series_requests: i64 = app_series
        .iter()
        .map(|point| point["requests"].as_i64().unwrap())
        .sum();
    assert_eq!(series_requests, 4);
    let series_tokens: i64 = app_series
        .iter()
        .map(|point| point["outputTokens"].as_i64().unwrap())
        .sum();
    assert_eq!(series_tokens, 150);
    let models = app["models"].as_array().unwrap();
    assert_eq!(models.len(), 2);
    assert_eq!(models[0]["modelId"], "gpt-perf");
    assert_eq!(models[0]["requests"], 2);
    assert_eq!(models[0]["outputTokens"], 150);
    assert_eq!(models[0]["costMicros"], 900);

    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/performance?range=7d", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let weekly: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(weekly["host"]["series"].as_array().unwrap().len(), 168);
    assert_eq!(weekly["app"]["series"].as_array().unwrap().len(), 168);

    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/performance?range=30d", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response_error_code(&body), "invalid_filter");

    let (status, _, _) = send(
        &env.app,
        get_request(
            "/v1/admin/performance?range=1h",
            &[("cookie", &user.cookie)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

async fn insert_admin_provider_key(
    env: &TestEnv,
    upstream: &str,
    label: &str,
    secret: &str,
    created_seconds_ago: i64,
) -> Uuid {
    let id = Uuid::new_v4();
    let encrypted = env
        .state
        .config
        .crypto
        .encrypt_upstream_key(id, secret)
        .expect("encrypt provider key");
    let fingerprint = env
        .state
        .config
        .crypto
        .upstream_key_fingerprint(upstream, secret);
    let (prefix, last_four) = zylara_api::upstream_keys::key_hint(secret);
    sqlx::query(
        "INSERT INTO upstream_api_keys
            (id, upstream, label, source, key_prefix, key_last_four, secret_enc,
             fingerprint, status, created_at, updated_at)
         VALUES ($1, $2, $3, 'admin', $4, $5, $6, $7, 'active',
                 now() - ($8::bigint * interval '1 second'), now())",
    )
    .bind(id)
    .bind(upstream)
    .bind(label)
    .bind(prefix)
    .bind(last_four)
    .bind(encrypted)
    .bind(fingerprint)
    .bind(created_seconds_ago)
    .execute(&env.pool)
    .await
    .expect("insert provider key");
    id
}

#[tokio::test]
async fn admin_provider_keys_crud_is_secure() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let creds = seed_admin(&env, "Owner").await;
    let (cookie, csrf, _) = admin_login_success(&env, &creds).await;
    let write_headers = admin_write_headers(&cookie, &csrf);
    let user = bootstrap_user(&env, "provider-keys-user@example.com").await;

    // Admin isolation: a normal user cookie cannot list provider keys.
    let (status, _, _) = send(
        &env.app,
        get_request("/v1/admin/providers", &[("cookie", &user.cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // GET imports the environment key and never exposes raw secrets.
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/providers", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let listed_text = String::from_utf8_lossy(&body);
    assert!(!listed_text.contains("sk-upstream-test"));
    let listed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(listed["limits"]["maxKeysPerUpstream"], 20);
    let openai = listed["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|provider| provider["id"] == "openai")
        .expect("openai provider");
    let env_key = &openai["keys"][0];
    assert_eq!(env_key["source"], "env");
    assert_eq!(env_key["label"], "Ambiente (OPENAI_API_KEY)");
    assert_eq!(env_key["lastFour"], "test");
    assert_eq!(env_key["status"], "active");
    let env_key_id = Uuid::parse_str(env_key["id"].as_str().unwrap()).unwrap();

    // Mutations require CSRF/Origin and a recent two-key reauthentication.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/providers/openai/keys",
            &json!({ "label": "Sem CSRF", "secret": "sk-admin-provider-key-0001" }),
            &[
                ("cookie", &cookie),
                ("origin", ADMIN_ORIGIN),
                ("sec-fetch-site", "same-site"),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "invalid_admin_csrf");

    sqlx::query(
        "UPDATE admin_sessions SET reauth_at = now() - interval '10 minutes' WHERE admin_id = $1",
    )
    .bind(creds.id)
    .execute(&env.pool)
    .await
    .unwrap();
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/providers/openai/keys",
            &json!({ "label": "Conta 2", "secret": "sk-admin-provider-key-0001" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "admin_reauth_required");
    sqlx::query("UPDATE admin_sessions SET reauth_at = now() WHERE admin_id = $1")
        .bind(creds.id)
        .execute(&env.pool)
        .await
        .unwrap();

    let secret = "sk-admin-provider-key-0001";
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/providers/openai/keys",
            &json!({ "label": "Conta 2", "secret": secret }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let created_text = String::from_utf8_lossy(&body);
    assert!(!created_text.contains(secret));
    let created: Value = serde_json::from_slice(&body).unwrap();
    let key_id = Uuid::parse_str(created["key"]["id"].as_str().unwrap()).unwrap();
    assert_eq!(created["key"]["label"], "Conta 2");
    assert_eq!(created["key"]["source"], "admin");
    assert_eq!(created["key"]["keyPrefix"], "sk-adm");
    assert_eq!(created["key"]["lastFour"], "0001");
    assert_eq!(created["key"]["status"], "active");

    // Encrypted at rest, decryptable with the row-specific AAD.
    let (encrypted, source): (String, String) =
        sqlx::query_as("SELECT secret_enc, source FROM upstream_api_keys WHERE id = $1")
            .bind(key_id)
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(source, "admin");
    assert_ne!(encrypted, secret);
    assert!(!encrypted.contains(secret));
    assert_eq!(
        env.state
            .config
            .crypto
            .decrypt_upstream_key(key_id, &encrypted)
            .unwrap(),
        secret
    );
    // Env key is imported encrypted as well.
    let env_encrypted: String =
        sqlx::query_scalar("SELECT secret_enc FROM upstream_api_keys WHERE id = $1")
            .bind(env_key_id)
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert!(!env_encrypted.contains("sk-upstream-test"));

    // Duplicate secret is rejected (env key included).
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/providers/openai/keys",
            &json!({ "label": "Duplicada", "secret": secret }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "provider_key_duplicate");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/providers/openai/keys",
            &json!({ "label": "Env duplicada", "secret": "sk-upstream-test" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "provider_key_duplicate");

    // Invalid secret/label are rejected with a stable code.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/providers/openai/keys",
            &json!({ "label": "Inválida", "secret": "short" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response_error_code(&body), "invalid_provider_key");

    // List contains both keys, only masked.
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/providers", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let list_text = String::from_utf8_lossy(&body);
    assert!(!list_text.contains(secret));
    let list: Value = serde_json::from_slice(&body).unwrap();
    let openai = list["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|provider| provider["id"] == "openai")
        .unwrap();
    assert_eq!(openai["keys"].as_array().unwrap().len(), 2);

    // PATCH label + disable, then re-enable.
    let (status, _, body) = send(
        &env.app,
        Request::builder()
            .method(Method::PATCH)
            .uri(format!("/v1/admin/providers/openai/keys/{key_id}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header("cookie", &cookie)
            .header("origin", ADMIN_ORIGIN)
            .header("sec-fetch-site", "same-site")
            .header("x-zylara-admin-csrf", &csrf)
            .body(Body::from(
                json!({ "label": "Conta renomeada", "enabled": false }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let updated: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(updated["key"]["status"], "disabled");
    assert_eq!(updated["key"]["label"], "Conta renomeada");
    assert!(updated["key"]["cooldownUntil"].is_null());

    let (status, _, body) = send(
        &env.app,
        Request::builder()
            .method(Method::PATCH)
            .uri(format!("/v1/admin/providers/openai/keys/{key_id}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header("cookie", &cookie)
            .header("origin", ADMIN_ORIGIN)
            .header("sec-fetch-site", "same-site")
            .header("x-zylara-admin-csrf", &csrf)
            .body(Body::from(json!({ "enabled": true }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let updated: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(updated["key"]["status"], "active");

    // DELETE revokes, clears the ciphertext and keeps fingerprint for dedupe.
    let (status, _, body) = send(
        &env.app,
        Request::builder()
            .method(Method::DELETE)
            .uri(format!("/v1/admin/providers/openai/keys/{key_id}"))
            .header("cookie", &cookie)
            .header("origin", ADMIN_ORIGIN)
            .header("sec-fetch-site", "same-site")
            .header("x-zylara-admin-csrf", &csrf)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let revoked: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(revoked["revoked"], true);
    let (status_str, secret_enc): (String, Option<String>) =
        sqlx::query_as("SELECT status, secret_enc FROM upstream_api_keys WHERE id = $1")
            .bind(key_id)
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(status_str, "revoked");
    assert!(secret_enc.is_none());
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/providers", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let list: Value = serde_json::from_slice(&body).unwrap();
    let openai = list["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|provider| provider["id"] == "openai")
        .unwrap();
    assert_eq!(openai["keys"].as_array().unwrap().len(), 1);
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/providers/openai/keys",
            &json!({ "label": "Reusar revogada", "secret": secret }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "provider_key_duplicate");

    // Limit: 20 non-revoked keys per upstream (1 env + 19 inserted).
    for index in 0..19 {
        insert_admin_provider_key(
            &env,
            "openai",
            &format!("Limite {index}"),
            &format!("sk-limit-key-{index:04}-abcdef"),
            index,
        )
        .await;
    }
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/providers/openai/keys",
            &json!({ "label": "Além do limite", "secret": "sk-one-more-key-0001" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "provider_key_limit_reached");

    // Audit trail covers every action and never contains the secret.
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM admin_audit_log
          WHERE target_type = 'provider_key' AND target_id = $1
          ORDER BY created_at, id",
    )
    .bind(key_id.to_string())
    .fetch_all(&env.pool)
    .await
    .unwrap();
    assert_eq!(
        actions,
        vec![
            "admin.provider_key.created".to_string(),
            "admin.provider_key.disabled".to_string(),
            "admin.provider_key.enabled".to_string(),
            "admin.provider_key.revoked".to_string(),
        ]
    );
    let leaked_audit: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM admin_audit_log
          WHERE COALESCE(metadata::text, '') LIKE '%' || $1 || '%'",
    )
    .bind(secret)
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert_eq!(leaked_audit, 0);
}

#[tokio::test]
async fn provider_keys_failover_cooldown_and_no_double_failure_charge() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let creds = seed_admin(&env, "Owner").await;
    let (cookie, csrf, _) = admin_login_success(&env, &creds).await;
    let write_headers = admin_write_headers(&cookie, &csrf);

    // Register a second OpenAI key through the admin API.
    let admin_secret = "sk-failover-admin-key-0002";
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/providers/openai/keys",
            &json!({ "label": "Failover", "secret": admin_secret }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let admin_key_id = Uuid::parse_str(
        serde_json::from_slice::<Value>(&body).unwrap()["key"]["id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();

    // Populate catalog + prices (uses the environment key).
    let reports = sync_all(&env.pool, &env.state.http, &env.state.config).await;
    assert_eq!(reports.len(), 1);
    assert!(reports[0].ok, "{:?}", reports[0].error);

    let env_key_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM upstream_api_keys WHERE upstream = 'openai' AND source = 'env'",
    )
    .fetch_one(&env.pool)
    .await
    .unwrap();

    // Prepare a funded inference user/API key.
    let user = bootstrap_user(&env, "provider-failover@example.com").await;
    let api_key = create_api_key(&env, &user.access_token).await;
    let auth = bearer(&api_key);
    sqlx::query(
        "INSERT INTO wallets (user_id, balance_credits_micros) VALUES ($1, 5000000)
         ON CONFLICT (user_id) DO UPDATE SET balance_credits_micros = 5000000",
    )
    .bind(user.user_id)
    .execute(&env.pool)
    .await
    .unwrap();

    let inference_body = json!({
        "model": "gpt-5.5-test",
        "input": "hello there",
        "stream": true
    });
    let env_auth = "Bearer sk-upstream-test".to_string();
    let admin_auth = format!("Bearer {admin_secret}");
    env.mock.upstream_auth_log.lock().unwrap().clear();
    // The admin key was created before the env key was imported during sync, so
    // it is first in round-robin order; make it return 429.
    env.mock
        .upstream_key_overrides
        .lock()
        .unwrap()
        .insert(admin_auth.clone(), (429, Some("60".to_string())));

    // First request: first key gets 429 and the pool fails over to the next.
    let (status, _, streamed) = send(
        &env.app,
        post_json_request(
            "/v1/responses",
            &inference_body,
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&streamed)
    );
    assert_eq!(
        *env.mock.upstream_auth_log.lock().unwrap(),
        vec![admin_auth.clone(), env_auth.clone()]
    );

    let (admin_error, admin_cooldown_ok, admin_failures): (Option<String>, bool, i32) =
        sqlx::query_as(
            "SELECT last_error_code, cooldown_until > now(), consecutive_failures
               FROM upstream_api_keys WHERE id = $1",
        )
        .bind(admin_key_id)
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert_eq!(admin_error.as_deref(), Some("rate_limited"));
    assert!(admin_cooldown_ok);
    assert_eq!(admin_failures, 1);
    let env_success: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT last_success_at FROM upstream_api_keys WHERE id = $1")
            .bind(env_key_id)
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert!(env_success.is_some());

    // Wait for the stream settlement transaction (one completed usage only).
    let mut usage_rows: Vec<(String, String, Option<String>)> = Vec::new();
    for _ in 0..100 {
        usage_rows = sqlx::query_as(
            "SELECT status, upstream, error_code FROM usage_records
              WHERE user_id = $1 ORDER BY created_at DESC",
        )
        .bind(user.user_id)
        .fetch_all(&env.pool)
        .await
        .unwrap();
        if usage_rows.first().is_some_and(|row| row.0 == "completed") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(usage_rows.len(), 1);
    assert_eq!(usage_rows[0].0, "completed");
    assert_eq!(usage_rows[0].1, "openai");

    // Second request: the rate-limited key is in cooldown and is skipped entirely.
    env.mock.upstream_auth_log.lock().unwrap().clear();
    let (status, _, _) = send(
        &env.app,
        post_json_request(
            "/v1/responses",
            &inference_body,
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        *env.mock.upstream_auth_log.lock().unwrap(),
        vec![env_auth.clone()]
    );

    // Third request: only the remaining key is ready; its 429 exhausts the pool.
    env.mock
        .upstream_key_overrides
        .lock()
        .unwrap()
        .insert(env_auth.clone(), (429, Some("30".to_string())));
    env.mock.upstream_auth_log.lock().unwrap().clear();
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/responses",
            &inference_body,
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let error: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(error["error"]["code"], "rate_limited");
    assert_eq!(
        *env.mock.upstream_auth_log.lock().unwrap(),
        vec![env_auth.clone()]
    );
    let held: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM credit_holds WHERE user_id = $1 AND status = 'held'",
    )
    .bind(user.user_id)
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert_eq!(held, 0);
    let mut failed_usage = 0_i64;
    for _ in 0..100 {
        failed_usage = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM usage_records
              WHERE user_id = $1 AND status = 'error' AND error_code = 'rate_limited'",
        )
        .bind(user.user_id)
        .fetch_one(&env.pool)
        .await
        .unwrap();
        if failed_usage == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(
        failed_usage, 1,
        "a failed request records usage exactly once"
    );

    // 401 on both keys: tries each key, cools both as unauthorized, then fails
    // the request once without leaking a hold.
    env.mock
        .upstream_key_overrides
        .lock()
        .unwrap()
        .insert(env_auth.clone(), (401, None));
    env.mock
        .upstream_key_overrides
        .lock()
        .unwrap()
        .insert(admin_auth.clone(), (401, None));
    sqlx::query("UPDATE upstream_api_keys SET cooldown_until = NULL WHERE upstream = 'openai'")
        .execute(&env.pool)
        .await
        .unwrap();
    env.state.provider_keys.invalidate().await;
    env.mock.upstream_auth_log.lock().unwrap().clear();
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/responses",
            &inference_body,
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let error: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(error["error"]["code"], "upstream_unavailable");
    assert_eq!(env.mock.upstream_auth_log.lock().unwrap().len(), 2);
    let unauthorized_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM upstream_api_keys
          WHERE upstream = 'openai' AND last_error_code = 'unauthorized'",
    )
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert_eq!(unauthorized_rows, 2);

    // 400 is a client error: no failover and no key penalty.
    env.mock
        .upstream_key_overrides
        .lock()
        .unwrap()
        .insert(env_auth.clone(), (400, None));
    env.mock
        .upstream_key_overrides
        .lock()
        .unwrap()
        .insert(admin_auth.clone(), (400, None));
    sqlx::query(
        "UPDATE upstream_api_keys
            SET cooldown_until = NULL, last_error_code = NULL,
                last_error_at = NULL, consecutive_failures = 0
          WHERE upstream = 'openai'",
    )
    .execute(&env.pool)
    .await
    .unwrap();
    env.state.provider_keys.invalidate().await;
    env.mock.upstream_auth_log.lock().unwrap().clear();
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/responses",
            &inference_body,
            &[("authorization", &auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(error["error"]["code"], "bad_request");
    assert_eq!(env.mock.upstream_auth_log.lock().unwrap().len(), 1);
    let penalized: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM upstream_api_keys
          WHERE upstream = 'openai' AND (last_error_code IS NOT NULL OR cooldown_until IS NOT NULL)",
    )
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert_eq!(penalized, 0);
}

#[tokio::test]
async fn env_provider_keys_import_is_idempotent_and_sync_uses_admin_pool() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    zylara_api::upstream_keys::import_env_keys(&env.pool, &env.state.config)
        .await
        .unwrap();
    zylara_api::upstream_keys::import_env_keys(&env.pool, &env.state.config)
        .await
        .unwrap();
    let keys: Vec<(Uuid, String, String, String)> = sqlx::query_as(
        "SELECT id, label, source, key_last_four FROM upstream_api_keys WHERE upstream = 'openai'",
    )
    .fetch_all(&env.pool)
    .await
    .unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].1, "Ambiente (OPENAI_API_KEY)");
    assert_eq!(keys[0].2, "env");
    assert_eq!(keys[0].3, "test");
    let encrypted: String =
        sqlx::query_scalar("SELECT secret_enc FROM upstream_api_keys WHERE id = $1")
            .bind(keys[0].0)
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(
        env.state
            .config
            .crypto
            .decrypt_upstream_key(keys[0].0, &encrypted)
            .unwrap(),
        "sk-upstream-test"
    );

    // Disabling the env key survives another import; admin keys keep working
    // even when Config has no environment key at all.
    sqlx::query("UPDATE upstream_api_keys SET status = 'disabled' WHERE id = $1")
        .bind(keys[0].0)
        .execute(&env.pool)
        .await
        .unwrap();
    zylara_api::upstream_keys::import_env_keys(&env.pool, &env.state.config)
        .await
        .unwrap();
    let status: String = sqlx::query_scalar("SELECT status FROM upstream_api_keys WHERE id = $1")
        .bind(keys[0].0)
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert_eq!(status, "disabled");
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM upstream_api_keys WHERE upstream = 'openai'",
    )
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert_eq!(count, 1);

    let first_admin =
        insert_admin_provider_key(&env, "openai", "Admin 1", "sk-admin-sync-first-0001", 60).await;
    let second_admin =
        insert_admin_provider_key(&env, "openai", "Admin 2", "sk-admin-sync-second-0002", 30).await;
    let _ = first_admin;

    let mut config = (*env.state.config).clone();
    config.upstream_keys.clear();

    // Without the env key, sync uses the active admin pool (first key succeeds).
    env.mock.upstream_auth_log.lock().unwrap().clear();
    let reports = sync_catalog(&env.pool, &env.state.http, &config).await;
    assert_eq!(reports.len(), 1);
    assert!(reports[0].ok, "{:?}", reports[0].error);
    assert_eq!(
        env.mock.upstream_last_auth.lock().unwrap().as_deref(),
        Some("Bearer sk-admin-sync-first-0001")
    );

    // First admin key gets 429 for the models fetch; sync fails over to the second.
    env.mock.upstream_auth_log.lock().unwrap().clear();
    env.mock.upstream_key_overrides.lock().unwrap().insert(
        "Bearer sk-admin-sync-first-0001".to_string(),
        (429, Some("60".to_string())),
    );
    let reports = sync_catalog(&env.pool, &env.state.http, &config).await;
    assert_eq!(reports.len(), 1);
    assert!(reports[0].ok, "{:?}", reports[0].error);
    assert_eq!(
        *env.mock.upstream_auth_log.lock().unwrap(),
        vec![
            "Bearer sk-admin-sync-first-0001".to_string(),
            "Bearer sk-admin-sync-second-0002".to_string(),
        ]
    );
    let _ = second_admin;
}

#[tokio::test]
async fn background_leader_advisory_lock_is_exclusive() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let url = env.state.config.database_url.clone();
    let mut first = zylara_api::background::connect_leader_connection(&url)
        .await
        .expect("first leader connection");
    let mut second = zylara_api::background::connect_leader_connection(&url)
        .await
        .expect("second leader connection");
    assert!(zylara_api::background::try_acquire_leader_lock(&mut first)
        .await
        .unwrap());
    assert!(
        !zylara_api::background::try_acquire_leader_lock(&mut second)
            .await
            .unwrap()
    );
    first.close().await.expect("close first leader connection");
    // Closing the session releases the session advisory lock (allow a short TCP
    // teardown delay on the server side).
    let mut reacquired = false;
    for _ in 0..40 {
        if zylara_api::background::try_acquire_leader_lock(&mut second)
            .await
            .unwrap()
        {
            reacquired = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        reacquired,
        "follower should acquire the lock after leader disconnect"
    );
    second
        .close()
        .await
        .expect("close second leader connection");
}

async fn create_operator_via_api(
    env: &TestEnv,
    headers: &[(&str, &str)],
    label: &str,
    role: &str,
) -> (HeaderMap, Value, AdminCreds) {
    let (status, response_headers, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/operators",
            &json!({ "label": label, "role": role }),
            headers,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let payload: Value = serde_json::from_slice(&body).unwrap();
    let operator = payload["operator"].clone();
    let creds = AdminCreds {
        id: Uuid::parse_str(operator["id"].as_str().unwrap()).unwrap(),
        access_key: payload["credentials"]["accessKey"]
            .as_str()
            .unwrap()
            .to_string(),
        totp_secret: payload["credentials"]["totpSecret"]
            .as_str()
            .unwrap()
            .to_string(),
    };
    assert!(payload["credentials"]["otpauthUri"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/"));
    (response_headers, payload, creds)
}

#[tokio::test]
async fn admin_operators_crud_bundle_reauth_and_audit() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let owner = seed_admin(&env, "Owner").await;
    let (owner_cookie, owner_csrf, owner_login) = admin_login_success(&env, &owner).await;
    assert_eq!(owner_login["admin"]["role"], "owner");
    let owner_headers = admin_write_headers(&owner_cookie, &owner_csrf);

    // Mutations without the per-session CSRF header are rejected.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/operators",
            &json!({ "label": "Sem CSRF", "role": "operator" }),
            &[
                ("cookie", &owner_cookie),
                ("origin", ADMIN_ORIGIN),
                ("sec-fetch-site", "same-site"),
            ],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "invalid_admin_csrf");

    // Create operator + read_only through the owner-only API.
    let (create_headers, created, operator_creds) =
        create_operator_via_api(&env, &owner_headers, "Suporte", "operator").await;
    assert!(create_headers
        .get(header::CACHE_CONTROL)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .contains("no-store"));
    assert!(create_headers
        .get(header::PRAGMA)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .contains("no-cache"));
    assert_eq!(created["operator"]["role"], "operator");
    assert_eq!(created["operator"]["status"], "active");
    assert_eq!(created["operator"]["label"], "Suporte");
    let operator_secret = created["credentials"]["accessKey"]
        .as_str()
        .unwrap()
        .to_string();
    let operator_totp = created["credentials"]["totpSecret"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(operator_secret.starts_with("zyl_adm_"));
    assert!(operator_totp.len() >= 16);

    let (_, _, read_only_creds) =
        create_operator_via_api(&env, &owner_headers, "Auditor", "read_only").await;

    // Stored only as hash / encrypted TOTP; never plaintext.
    let (stored_hash, stored_totp_enc, stored_role): (String, String, String) = sqlx::query_as(
        "SELECT access_key_hash, totp_secret_enc, role FROM admin_users WHERE id = $1",
    )
    .bind(operator_creds.id)
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert_eq!(stored_role, "operator");
    assert_ne!(stored_hash, operator_secret);
    assert!(!stored_hash.contains(&operator_secret));
    assert!(stored_totp_enc.starts_with("v1:"));
    assert!(!stored_totp_enc.contains(&operator_totp));

    // Listing exposes metadata only (never K1/TOTP/URI).
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/operators", &[("cookie", &owner_cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let list_text = String::from_utf8_lossy(&body);
    assert!(!list_text.contains(&operator_secret));
    assert!(!list_text.contains(&operator_totp));
    assert!(!list_text.contains("otpauth://"));
    let listed: Value = serde_json::from_slice(&body).unwrap();
    let items = listed["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    let owner_row = items
        .iter()
        .find(|item| item["id"] == owner.id.to_string())
        .unwrap();
    assert_eq!(owner_row["current"], true);
    assert_eq!(owner_row["role"], "owner");
    let operator_row = items
        .iter()
        .find(|item| item["id"] == operator_creds.id.to_string())
        .unwrap();
    assert_eq!(operator_row["role"], "operator");
    assert_eq!(operator_row["current"], false);

    // Reauth required on every operator mutation.
    sqlx::query(
        "UPDATE admin_sessions SET reauth_at = now() - interval '10 minutes' WHERE admin_id = $1",
    )
    .bind(owner.id)
    .execute(&env.pool)
    .await
    .unwrap();
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/operators",
            &json!({ "label": "Sem reauth", "role": "operator" }),
            &owner_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "admin_reauth_required");
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &format!("/v1/admin/operators/{}", operator_creds.id),
            &json!({ "role": "read_only" }),
            &owner_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "admin_reauth_required");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            &format!("/v1/admin/operators/{}/revoke-sessions", operator_creds.id),
            &json!({}),
            &owner_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "admin_reauth_required");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            &format!("/v1/admin/operators/{}/revoke", operator_creds.id),
            &json!({}),
            &owner_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "admin_reauth_required");
    sqlx::query("UPDATE admin_sessions SET reauth_at = now() WHERE admin_id = $1")
        .bind(owner.id)
        .execute(&env.pool)
        .await
        .unwrap();

    // Login as the created operator and verify its role/matrix.
    let (op_cookie, op_csrf, op_login) = admin_login_success(&env, &operator_creds).await;
    assert_eq!(op_login["admin"]["role"], "operator");
    assert_eq!(op_login["admin"]["id"], operator_creds.id.to_string());
    let op_headers = admin_write_headers(&op_cookie, &op_csrf);
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/operators", &[("cookie", &op_cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "admin_role_forbidden");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/operators",
            &json!({ "label": "Sem permissão", "role": "operator" }),
            &op_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "admin_role_forbidden");
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &format!("/v1/admin/operators/{}", operator_creds.id),
            &json!({ "role": "owner" }),
            &op_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "admin_role_forbidden");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/providers/openai/keys",
            &json!({ "label": "Sem permissão", "secret": "sk-forbidden-key-0001" }),
            &op_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "admin_role_forbidden");
    let missing_user = Uuid::new_v4();
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            &format!("/v1/admin/users/{missing_user}/credits/adjust"),
            &json!({}),
            &op_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "admin_role_forbidden");
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &format!("/v1/admin/users/{missing_user}/quota"),
            &json!({}),
            &op_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "admin_role_forbidden");
    let (status, _, body) = send(
        &env.app,
        delete_json_request(
            &format!("/v1/admin/users/{missing_user}"),
            &json!({}),
            &op_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "admin_role_forbidden");
    // Operator CAN toggle availability.
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            "/v1/admin/providers/availability",
            &json!({ "upstream": "openai", "enabled": true }),
            &op_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    // read_only: reads allowed, mutations denied, self-service logout works.
    let (ro_cookie, ro_csrf, ro_login) = admin_login_success(&env, &read_only_creds).await;
    assert_eq!(ro_login["admin"]["role"], "read_only");
    let ro_headers = admin_write_headers(&ro_cookie, &ro_csrf);
    let (status, _, _) = send(
        &env.app,
        get_request("/v1/admin/models", &[("cookie", &ro_cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send(
        &env.app,
        get_request("/v1/admin/operators", &[("cookie", &ro_cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            "/v1/admin/providers/availability",
            &json!({ "upstream": "openai", "enabled": true }),
            &ro_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "admin_role_forbidden");
    let (status, _, _) = send(
        &env.app,
        post_json_request("/v1/admin/auth/logout", &json!({}), &ro_headers),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send(
        &env.app,
        get_request("/v1/admin/auth/session", &[("cookie", &ro_cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Changing another operator's role revokes their sessions immediately.
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &format!("/v1/admin/operators/{}", operator_creds.id),
            &json!({ "role": "read_only" }),
            &owner_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let changed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(changed["operator"]["role"], "read_only");
    assert!(changed["sessionsRevoked"].as_u64().unwrap() >= 1);
    let (status, _, _) = send(
        &env.app,
        get_request("/v1/admin/auth/session", &[("cookie", &op_cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Label + role update together; no active sessions to revoke.
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &format!("/v1/admin/operators/{}", operator_creds.id),
            &json!({ "label": "Suporte N1", "role": "operator" }),
            &owner_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let restored: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(restored["operator"]["label"], "Suporte N1");
    assert_eq!(restored["operator"]["role"], "operator");
    assert_eq!(restored["sessionsRevoked"], 0);

    // Re-login and revoke sessions, then revoke the operator permanently.
    rewind_admin_totp(&env, operator_creds.id).await;
    let (op_cookie, _op_csrf, _) = admin_login_success(&env, &operator_creds).await;
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            &format!("/v1/admin/operators/{}/revoke-sessions", operator_creds.id),
            &json!({}),
            &owner_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let revoked_sessions: Value = serde_json::from_slice(&body).unwrap();
    assert!(revoked_sessions["revoked"].as_u64().unwrap() >= 1);
    let (status, _, _) = send(
        &env.app,
        get_request("/v1/admin/auth/session", &[("cookie", &op_cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, body) = send(
        &env.app,
        post_json_request(
            &format!("/v1/admin/operators/{}/revoke", operator_creds.id),
            &json!({ "reason": "desligado" }),
            &owner_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let revoked: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(revoked["revoked"], true);
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            &format!("/v1/admin/operators/{}/revoke", operator_creds.id),
            &json!({}),
            &owner_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "operator_revoked");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            &format!("/v1/admin/operators/{}/revoke-sessions", operator_creds.id),
            &json!({}),
            &owner_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "operator_revoked");
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &format!("/v1/admin/operators/{}", Uuid::new_v4()),
            &json!({ "role": "operator" }),
            &owner_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(response_error_code(&body), "operator_not_found");

    // Audit actions and secret hygiene.
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM admin_audit_log
          WHERE target_type = 'admin_user' AND target_id = $1
          ORDER BY id",
    )
    .bind(operator_creds.id.to_string())
    .fetch_all(&env.pool)
    .await
    .unwrap();
    for expected in [
        "admin.operator.created",
        "admin.operator.role_changed",
        "admin.operator.sessions_revoked",
        "admin.operator.revoked",
    ] {
        assert!(
            actions.iter().any(|action| action == expected),
            "missing audit action {expected}: {actions:?}"
        );
    }
    for secret in [&operator_secret, &operator_totp] {
        let audit_leaks: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM admin_audit_log
              WHERE COALESCE(metadata::text, '') LIKE '%' || $1 || '%'
                 OR COALESCE(target_id, '') LIKE '%' || $1 || '%'",
        )
        .bind(secret)
        .fetch_one(&env.pool)
        .await
        .unwrap();
        assert_eq!(audit_leaks, 0);
        let log_leaks: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM active_logs
              WHERE COALESCE(message, '') LIKE '%' || $1 || '%'
                 OR COALESCE(metadata::text, '') LIKE '%' || $1 || '%'",
        )
        .bind(secret)
        .fetch_one(&env.pool)
        .await
        .unwrap();
        assert_eq!(log_leaks, 0);
    }
}

#[tokio::test]
async fn admin_roles_matrix_self_protection_and_live_role() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let owner_a = seed_admin(&env, "Owner A").await;
    let (a_cookie, a_csrf, _) = admin_login_success(&env, &owner_a).await;
    let a_headers = admin_write_headers(&a_cookie, &a_csrf);

    // Input validation.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/operators",
            &json!({ "label": "Papel inválido", "role": "viewer" }),
            &a_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response_error_code(&body), "invalid_role");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/admin/operators",
            &json!({ "label": "   ", "role": "operator" }),
            &a_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response_error_code(&body), "invalid_operator_label");
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &format!("/v1/admin/operators/{}", owner_a.id),
            &json!({}),
            &a_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response_error_code(&body), "invalid_update");

    // Single owner cannot demote or revoke itself.
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &format!("/v1/admin/operators/{}", owner_a.id),
            &json!({ "role": "read_only" }),
            &a_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "last_owner_required");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            &format!("/v1/admin/operators/{}/revoke", owner_a.id),
            &json!({}),
            &a_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "cannot_modify_self");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            &format!("/v1/admin/operators/{}/revoke-sessions", owner_a.id),
            &json!({}),
            &a_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "cannot_modify_self");

    // Create a second owner and log in as it.
    let (_, _, owner_b) = create_operator_via_api(&env, &a_headers, "Owner B", "owner").await;
    let (b_cookie, b_csrf, b_login) = admin_login_success(&env, &owner_b).await;
    assert_eq!(b_login["admin"]["role"], "owner");
    let b_headers = admin_write_headers(&b_cookie, &b_csrf);

    // Owner A demotes itself; role takes effect immediately on the existing
    // session (no logout), and current session remains valid.
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &format!("/v1/admin/operators/{}", owner_a.id),
            &json!({ "role": "operator" }),
            &a_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let demoted: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(demoted["operator"]["role"], "operator");
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/auth/session", &[("cookie", &a_cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let session_after: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(session_after["admin"]["role"], "operator");
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/operators", &[("cookie", &a_cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "admin_role_forbidden");
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &format!("/v1/admin/operators/{}", owner_b.id),
            &json!({ "role": "read_only" }),
            &a_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "admin_role_forbidden");

    // Owner B is now the sole owner: cannot demote/revoke itself.
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &format!("/v1/admin/operators/{}", owner_b.id),
            &json!({ "role": "operator" }),
            &b_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "last_owner_required");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            &format!("/v1/admin/operators/{}/revoke", owner_b.id),
            &json!({}),
            &b_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "cannot_modify_self");

    // Owner B revokes the demoted operator A; A's session is invalidated.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            &format!("/v1/admin/operators/{}/revoke", owner_a.id),
            &json!({ "reason": "papel alterado" }),
            &b_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let revoked: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(revoked["revoked"], true);
    assert!(revoked["sessionsRevoked"].as_u64().unwrap() >= 1);
    let (status, _, _) = send(
        &env.app,
        get_request("/v1/admin/auth/session", &[("cookie", &a_cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_model_and_provider_toggles_affect_gateway_and_ip_gate_returns_404() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let creds = seed_admin(&env, "Owner").await;
    let (cookie, csrf, _) = admin_login_success(&env, &creds).await;
    let write_headers = admin_write_headers(&cookie, &csrf);
    let user = bootstrap_user(&env, "admin-models-user@example.com").await;
    let api_key = insert_active_api_key(&env, user.user_id).await;

    for (id, name) in [("gpt-toggle", "GPT Toggle"), ("gpt-keep", "GPT Keep")] {
        sqlx::query(
            "INSERT INTO upstream_models
                (public_id, upstream, upstream_model, display_name, protocols, status, enabled, admin_enabled)
             VALUES ($1, 'openai', $1, $2, ARRAY['openai-responses']::TEXT[], 'stable', TRUE, TRUE)",
        )
        .bind(id)
        .bind(name)
        .execute(&env.pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO model_prices (public_id, cost) VALUES ($1, $2)")
            .bind(id)
            .bind(json!({ "input": 1.0, "output": 10.0 }))
            .execute(&env.pool)
            .await
            .unwrap();
    }

    let api_headers = [("x-api-key", api_key.as_str())];
    let (status, _, body) = send(&env.app, get_request("/v1/models", &api_headers)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let catalog: Value = serde_json::from_slice(&body).unwrap();
    let ids: Vec<&str> = catalog["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|model| model["id"].as_str())
        .collect();
    assert!(ids.contains(&"gpt-toggle") && ids.contains(&"gpt-keep"));

    let (status, _, body) = send(
        &env.app,
        get_request("/v1/admin/models", &[("cookie", &cookie)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let admin_models: Value = serde_json::from_slice(&body).unwrap();
    let toggle = admin_models["models"]
        .as_array()
        .unwrap()
        .iter()
        .find(|model| model["publicId"] == "gpt-toggle")
        .unwrap();
    assert_eq!(toggle["effectiveEnabled"], true);
    assert_eq!(toggle["adminEnabled"], true);

    // Disabling a model removes it from the runtime registry immediately.
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            "/v1/admin/models/availability",
            &json!({ "publicId": "gpt-toggle", "enabled": false, "reason": "Manutenção" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (status, _, body) = send(&env.app, get_request("/v1/models", &api_headers)).await;
    assert_eq!(status, StatusCode::OK);
    let catalog: Value = serde_json::from_slice(&body).unwrap();
    let ids: Vec<&str> = catalog["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|model| model["id"].as_str())
        .collect();
    assert_eq!(ids, vec!["gpt-keep"]);

    let inference_body = json!({
        "model": "gpt-toggle",
        "input": "hello",
    });
    let (status, _, body) = send(
        &env.app,
        post_json_request("/v1/responses", &inference_body, &api_headers),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(response_error_code(&body), "model_not_found");

    // Simulating the sync job updating `enabled` never touches `admin_enabled`.
    sqlx::query("UPDATE upstream_models SET enabled = TRUE, synced_at = now() WHERE public_id = 'gpt-toggle'")
        .execute(&env.pool)
        .await
        .unwrap();
    let admin_flag: (bool,) =
        sqlx::query_as("SELECT admin_enabled FROM upstream_models WHERE public_id = 'gpt-toggle'")
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert!(!admin_flag.0);

    // Provider kill switch: listed as disabled and rejected before any hold.
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            "/v1/admin/providers/availability",
            &json!({ "upstream": "openai", "enabled": false, "reason": "Incidente" }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (status, _, body) = send(&env.app, get_request("/v1/models", &api_headers)).await;
    assert_eq!(status, StatusCode::OK);
    let catalog: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(catalog["data"][0]["id"], "gpt-keep");
    assert_eq!(catalog["data"][0]["status"], "disabled");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/responses",
            &json!({ "model": "gpt-keep", "input": "hello" }),
            &api_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response_error_code(&body), "model_unavailable");

    // A provider disabled in upstreams.toml cannot be enabled from the console.
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            "/v1/admin/providers/availability",
            &json!({ "upstream": "google", "enabled": true }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "provider_disabled_in_config");

    let (status, _, _) = send(
        &env.app,
        patch_json_request(
            "/v1/admin/providers/availability",
            &json!({ "upstream": "openai", "enabled": true }),
            &write_headers,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Optional network gate hides every admin route from unauthorised peers.
    let mut restricted_config = (*env.state.config).clone();
    restricted_config.admin_allowed_cidrs = vec!["10.0.0.0/8".parse().expect("cidr")];
    let restricted_state = AppState::with_http(
        env.pool.clone(),
        restricted_config,
        env.mailer.clone(),
        default_http_client(),
    );
    let restricted_app = zylara_api::build_router(restricted_state);
    let (status, _, _) = send(
        &restricted_app,
        post_json_request(
            "/v1/admin/auth/login",
            &json!({ "accessKey": creds.access_key, "totpCode": current_totp(&creds.totp_secret) }),
            &[("origin", ADMIN_ORIGIN), ("sec-fetch-site", "same-site")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn business_team_shares_pool_with_member_limits_models_and_billing_guards() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let reports = sync_all(&env.pool, &env.state.http, &env.state.config).await;
    assert!(reports[0].ok, "sync failed: {:?}", reports[0].error);

    let owner = bootstrap_user(&env, "biz-owner@example.com").await;
    let member = bootstrap_user(&env, "biz-member@example.com").await;
    let owner_auth = bearer(&owner.access_token);
    let member_auth = bearer(&member.access_token);

    // Catalog exposes Business with seats.
    let (status, catalog) =
        path_parameter_get(&env.app, "/v1/billing/catalog", &owner.access_token).await;
    assert_eq!(status, StatusCode::OK);
    let business = catalog["plans"]
        .as_array()
        .unwrap()
        .iter()
        .find(|plan| plan["id"] == "business-149")
        .expect("business plan in catalog");
    assert_eq!(business["maxMembers"], 10);
    assert_eq!(business["credits"], 120_000);
    assert_eq!(business["amountCents"], 14_900);

    // Business subscription checkout and first paid invoice activate the team.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/billing/checkout-sessions",
            &json!({ "planId": "business-149" }),
            &[("authorization", &owner_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let checkout: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(checkout["mode"], "subscription");
    assert_eq!(checkout["planId"], "business-149");
    assert_eq!(checkout["credits"], 120_000);
    assert_eq!(checkout["amountCents"], 14_900);
    let stripe_form = env
        .mock
        .stripe_last_checkout
        .lock()
        .unwrap()
        .clone()
        .expect("stripe form");
    let local_subscription_id = stripe_form
        .get("subscription_data[metadata][subscription_id]")
        .cloned()
        .expect("local subscription id");
    let metadata = json!({
        "subscription_id": local_subscription_id,
        "user_id": owner.user_id.to_string(),
        "plan_id": "business-149",
    });

    let completed = json!({
        "id": "evt_biz_checkout",
        "type": "checkout.session.completed",
        "data": { "object": {
            "id": "cs_test_1",
            "mode": "subscription",
            "payment_status": "paid",
            "subscription": "sub_biz_1",
            "metadata": metadata,
        }}
    });
    let (status, _, body) = send(&env.app, signed_webhook_request(&completed)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    let (_, before_invoice) = path_parameter_get(&env.app, "/v1/team", &owner.access_token).await;
    assert!(before_invoice["team"].is_null());
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/team/members",
            &json!({ "email": "biz-member@example.com" }),
            &[("authorization", &owner_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(response_error_code(&body), "team_not_found");

    let invoice = json!({
        "id": "evt_biz_invoice_1",
        "type": "invoice.paid",
        "data": { "object": {
            "id": "in_biz_1",
            "subscription": "sub_biz_1",
            "parent": { "subscription_details": {
                "subscription": "sub_biz_1",
                "metadata": metadata,
            }},
            "billing_reason": "subscription_create",
            "status": "paid",
            "currency": "usd",
            "subtotal": 14900,
            "amount_paid": 14900,
            "payment_intent": "pi_in_biz_1",
            "lines": { "data": [{ "period": { "start": 1_800_000_000, "end": 1_805_184_000 } }] }
        }}
    });
    let (status, _, body) = send(&env.app, signed_webhook_request(&invoice)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["outcome"],
        "subscription_credited"
    );

    let (_, owner_overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &owner.access_token).await;
    assert_eq!(
        owner_overview["credits"]["balanceMicroCredits"],
        120_000_000_000_i64
    );
    assert_eq!(owner_overview["team"]["role"], "owner");
    assert_eq!(owner_overview["team"]["planId"], "business-149");
    assert_eq!(owner_overview["team"]["maxMembers"], 10);
    assert_eq!(owner_overview["team"]["seatsUsed"], 1);
    assert_eq!(owner_overview["team"]["active"], true);
    assert_eq!(owner_overview["subscription"]["planId"], "business-149");
    assert_eq!(owner_overview["subscription"]["status"], "active");

    // Team model allowlist.
    let (status, _, body) = send(
        &env.app,
        put_json_request(
            "/v1/team/models",
            &json!({ "allowedModels": ["gpt-5.5-test"] }),
            &[("authorization", &owner_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let models: Value = serde_json::from_slice(&body).unwrap();
    let enabled_ids: Vec<&str> = models["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["enabled"] == true)
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(enabled_ids, vec!["gpt-5.5-test"]);

    // Owner adds a member with a 100-credit monthly cap.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/team/members",
            &json!({
                "email": "biz-member@example.com",
                "monthlyLimitMicroCredits": 100_000_000_i64,
            }),
            &[("authorization", &owner_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let added: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(added["member"]["email"], "biz-member@example.com");
    assert_eq!(added["member"]["status"], "active");
    assert_eq!(added["member"]["monthlyLimitMicroCredits"], 100_000_000_i64);

    // Self-add and unknown e-mail are rejected.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/team/members",
            &json!({ "email": "biz-owner@example.com" }),
            &[("authorization", &owner_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(response_error_code(&body), "cannot_add_self");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/team/members",
            &json!({ "email": "nobody-here@example.com" }),
            &[("authorization", &owner_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(response_error_code(&body), "member_not_found");

    // Member overview shows the shared pool and own quota, without owner billing.
    let (_, member_overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &member.access_token).await;
    assert_eq!(
        member_overview["credits"]["balanceMicroCredits"],
        120_000_000_000_i64
    );
    assert_eq!(member_overview["quota"]["monthlyLimitMicroCredits"], 100_000_000_i64);
    assert_eq!(member_overview["quota"]["monthlySpentMicroCredits"], 0);
    assert_eq!(member_overview["team"]["role"], "member");
    assert_eq!(member_overview["team"]["planId"], "business-149");
    assert_eq!(member_overview["team"]["memberStatus"], "active");
    assert!(member_overview["subscription"].is_null());

    // Members cannot see the roster or model list; they cannot buy or self-edit quota.
    let (_, member_team) = path_parameter_get(&env.app, "/v1/team", &member.access_token).await;
    assert_eq!(member_team["members"].as_array().unwrap().len(), 0);
    assert!(member_team["allowedModels"].is_null());
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            "/v1/account/quota",
            &json!({ "monthlyLimitMicroCredits": 1_000_000_000_i64 }),
            &[("authorization", &member_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "member_quota_managed");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/billing/checkout-sessions",
            &json!({ "planId": "monthly-10" }),
            &[("authorization", &member_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "team_member_cannot_purchase");

    // Member API key sees only allowed models and cannot call blocked ones.
    let member_key = create_api_key(&env, &member.access_token).await;
    let member_key_auth = bearer(&member_key);
    let (status, _, body) = send(
        &env.app,
        get_request("/v1/models", &[("authorization", &member_key_auth)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let listed: Value = serde_json::from_slice(&body).unwrap();
    let listed_ids: Vec<&str> = listed["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|model| model["id"].as_str().unwrap())
        .collect();
    assert_eq!(listed_ids, vec!["gpt-5.5-test"]);
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/responses",
            &json!({ "model": "gpt-5.5-inline-only", "input": "hello" }),
            &[("authorization", &member_key_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response_error_code(&body), "model_not_allowed");

    // Allowed inference spends the owner's wallet and attributes the actor.
    let request_body = json!({
        "model": "gpt-5.5-test",
        "input": "hello there",
        "stream": true
    });
    let (status, _, streamed) = send(
        &env.app,
        post_json_request(
            "/v1/responses",
            &request_body,
            &[("authorization", &member_key_auth)],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&streamed)
    );
    let mut usage_row: Option<(Uuid, Uuid, i64)> = None;
    for _ in 0..50 {
        usage_row = sqlx::query_as(
            "SELECT user_id, billing_user_id, cost_credits_micros
               FROM usage_records
              WHERE user_id = $1
              ORDER BY created_at DESC
              LIMIT 1",
        )
        .bind(member.user_id)
        .fetch_optional(&env.pool)
        .await
        .unwrap();
        if usage_row.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let (actor_id, billing_id, cost_credits) = usage_row.expect("member usage settled");
    assert_eq!(actor_id, member.user_id);
    assert_eq!(billing_id, owner.user_id);
    assert_eq!(cost_credits, 215_054);

    let (_, owner_overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &owner.access_token).await;
    assert_eq!(
        owner_overview["credits"]["balanceMicroCredits"],
        120_000_000_000_i64 - 215_054
    );
    assert_eq!(
        owner_overview["quota"]["monthlySpentMicroCredits"],
        215_054
    );
    let (_, member_overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &member.access_token).await;
    assert_eq!(member_overview["quota"]["monthlySpentMicroCredits"], 215_054);
    assert_eq!(
        member_overview["quota"]["monthlyRemainingMicroCredits"],
        100_000_000_i64 - 215_054
    );

    // Owner's usage view aggregates the team; member's usage view is own-only.
    let (_, owner_usage) =
        path_parameter_get(&env.app, "/v1/account/usage", &owner.access_token).await;
    assert_eq!(owner_usage["items"].as_array().unwrap().len(), 1);
    assert_eq!(owner_usage["items"][0]["apiKeyName"], "Inference");
    let (_, member_usage) =
        path_parameter_get(&env.app, "/v1/account/usage", &member.access_token).await;
    assert_eq!(member_usage["items"].as_array().unwrap().len(), 1);

    let (_, roster) = path_parameter_get(&env.app, "/v1/team", &owner.access_token).await;
    assert_eq!(roster["team"]["seatsUsed"], 2);
    assert_eq!(roster["members"][0]["userId"], member.user_id.to_string());
    assert_eq!(roster["members"][0]["monthlySpentMicroCredits"], 215_054);
    assert_eq!(
        roster["members"][0]["monthlyRemainingMicroCredits"],
        100_000_000_i64 - 215_054
    );

    // Zero cap blocks the member before opening a hold.
    let member_path = format!("/v1/team/members/{}", member.user_id);
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &member_path,
            &json!({ "monthlyLimitMicroCredits": 0 }),
            &[("authorization", &owner_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/responses",
            &request_body,
            &[("authorization", &member_key_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(response_error_code(&body), "member_quota_exceeded");

    // Suspend + clear limit: member falls back to personal wallet (empty).
    let (status, _, body) = send(
        &env.app,
        patch_json_request(
            &member_path,
            &json!({ "monthlyLimitMicroCredits": null, "status": "suspended" }),
            &[("authorization", &owner_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let updated: Value = serde_json::from_slice(&body).unwrap();
    assert!(updated["member"]["monthlyLimitMicroCredits"].is_null());
    assert_eq!(updated["member"]["status"], "suspended");
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/responses",
            &request_body,
            &[("authorization", &member_key_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
    assert_eq!(response_error_code(&body), "insufficient_credits");
    let (_, member_overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &member.access_token).await;
    assert_eq!(member_overview["credits"]["balanceMicroCredits"], 0);
    assert_eq!(member_overview["team"]["memberStatus"], "suspended");

    // Reactivate, restore all models, then remove the member.
    let (status, _, _) = send(
        &env.app,
        patch_json_request(
            &member_path,
            &json!({ "monthlyLimitMicroCredits": 100_000_000_i64, "status": "active" }),
            &[("authorization", &owner_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = send(
        &env.app,
        put_json_request(
            "/v1/team/models",
            &json!({ "allowedModels": null }),
            &[("authorization", &owner_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let all_models: Value = serde_json::from_slice(&body).unwrap();
    assert!(all_models["items"]
        .as_array()
        .unwrap()
        .iter()
        .all(|item| item["enabled"] == true));
    let (status, _, body) = send(
        &env.app,
        delete_request(&member_path, &[("authorization", &owner_auth)]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (_, member_overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &member.access_token).await;
    assert!(member_overview["team"].is_null());
    let (_, roster) = path_parameter_get(&env.app, "/v1/team", &owner.access_token).await;
    assert_eq!(roster["team"]["seatsUsed"], 1);
    assert_eq!(roster["members"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn business_team_guards_seats_status_and_owner_deletion() {
    let _guard = test_lock().lock().await;
    let Some(env) = setup_env(false).await else {
        eprintln!("ignored: TEST_DATABASE_URL/DATABASE_URL não definido");
        return;
    };
    let owner = bootstrap_user(&env, "team-owner2@example.com").await;
    let member_a = bootstrap_user(&env, "team-member-a@example.com").await;
    let member_b = bootstrap_user(&env, "team-member-b@example.com").await;
    let owner_auth = bearer(&owner.access_token);

    // Active Business subscription + team + owner pool (direct fixtures for
    // the guard/status paths; activation itself is covered by the webhook test).
    let subscription_id = Uuid::new_v4();
    let sub_hash = env
        .state
        .config
        .crypto
        .blind_index("stripe-subscription", "sub_team_2");
    sqlx::query(
        "INSERT INTO subscriptions
            (id, user_id, plan_id, status, stripe_subscription_hash, current_period_start, current_period_end)
         VALUES ($1, $2, 'business-149', 'active', $3, now(), now() + interval '30 days')",
    )
    .bind(subscription_id)
    .bind(owner.user_id)
    .bind(&sub_hash)
    .execute(&env.pool)
    .await
    .unwrap();
    let team_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO teams (id, owner_user_id, name, plan_id, max_members, subscription_id, status)
         VALUES ($1, $2, 'Team Two', 'business-149', 10, $3, 'active')",
    )
    .bind(team_id)
    .bind(owner.user_id)
    .bind(subscription_id)
    .execute(&env.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO wallets (user_id, balance_credits_micros) VALUES ($1, 10000000000)
         ON CONFLICT (user_id) DO UPDATE SET balance_credits_micros = EXCLUDED.balance_credits_micros",
    )
    .bind(owner.user_id)
    .execute(&env.pool)
    .await
    .unwrap();

    // A member with an open subscription cannot be added until it is gone.
    let member_sub = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO subscriptions (id, user_id, plan_id, status)
         VALUES ($1, $2, 'monthly-10', 'active')",
    )
    .bind(member_sub)
    .bind(member_a.user_id)
    .execute(&env.pool)
    .await
    .unwrap();
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/team/members",
            &json!({ "email": "team-member-a@example.com" }),
            &[("authorization", &owner_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "member_has_subscription");
    sqlx::query("DELETE FROM subscriptions WHERE id = $1")
        .bind(member_sub)
        .execute(&env.pool)
        .await
        .unwrap();
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/team/members",
            &json!({ "email": "team-member-a@example.com" }),
            &[("authorization", &owner_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (_, member_overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &member_a.access_token).await;
    assert_eq!(
        member_overview["credits"]["balanceMicroCredits"],
        10_000_000_000_i64
    );
    assert_eq!(member_overview["team"]["active"], true);

    // Seat limit uses the persisted maxMembers.
    sqlx::query("UPDATE teams SET max_members = 2 WHERE id = $1")
        .bind(team_id)
        .execute(&env.pool)
        .await
        .unwrap();
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/team/members",
            &json!({ "email": "team-member-b@example.com" }),
            &[("authorization", &owner_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(response_error_code(&body), "team_full");

    // Member leaves, freeing the seat for the next account.
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/team/leave",
            &json!({}),
            &[("authorization", &bearer(&member_a.access_token))],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (status, _, body) = send(
        &env.app,
        post_json_request(
            "/v1/team/members",
            &json!({ "email": "team-member-b@example.com" }),
            &[("authorization", &owner_auth)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    // Payment failure inactivates team access; recovery reactivates it.
    let metadata = json!({
        "subscription_id": subscription_id.to_string(),
        "user_id": owner.user_id.to_string(),
        "plan_id": "business-149",
    });
    let failed = json!({
        "id": "evt_team_fail",
        "type": "invoice.payment_failed",
        "data": { "object": {
            "id": "in_team_failed",
            "subscription": "sub_team_2",
            "parent": { "subscription_details": {
                "subscription": "sub_team_2",
                "metadata": metadata,
            }}
        }}
    });
    let (status, _, body) = send(&env.app, signed_webhook_request(&failed)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (_, member_overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &member_b.access_token).await;
    assert_eq!(member_overview["credits"]["balanceMicroCredits"], 0);
    assert_eq!(member_overview["team"]["active"], false);

    let updated = json!({
        "id": "evt_team_recover",
        "type": "customer.subscription.updated",
        "data": { "object": {
            "id": "sub_team_2",
            "status": "active",
            "cancel_at_period_end": false,
            "current_period_start": 1_800_000_000,
            "current_period_end": 1_805_184_000,
            "metadata": metadata,
        }}
    });
    let (status, _, body) = send(&env.app, signed_webhook_request(&updated)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (_, member_overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &member_b.access_token).await;
    assert_eq!(
        member_overview["credits"]["balanceMicroCredits"],
        10_000_000_000_i64
    );
    assert_eq!(member_overview["team"]["active"], true);

    // Deleting the owner disables the team and removes its members.
    let mut tx = env.pool.begin().await.unwrap();
    zylara_api::account::deletion::delete_user_account_tx(&mut tx, owner.user_id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (team_status,): (String,) = sqlx::query_as("SELECT status FROM teams WHERE id = $1")
        .bind(team_id)
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert_eq!(team_status, "disabled");
    let (member_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*)::BIGINT FROM team_members WHERE team_id = $1")
            .bind(team_id)
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(member_count, 0);
    let (_, member_overview) =
        path_parameter_get(&env.app, "/v1/account/overview", &member_b.access_token).await;
    assert!(member_overview["team"].is_null());
    assert_eq!(member_overview["credits"]["balanceMicroCredits"], 0);
}

#[allow(dead_code)]
fn _assert_mailer_object_safe(_: &dyn Mailer) {}
