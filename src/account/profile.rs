//! Profile, security and account-lifecycle endpoints.
//!
//! Read endpoints reuse the browser session cookie from the console. Every
//! state-changing endpoint here is browser-only (cookie + allowed Origin +
//! `x-zylara-csrf: 1`), so desktop OAuth tokens cannot silently change a
//! password, e-mail or delete the account. Sensitive operations also require a
//! fresh proof of ownership: the current password, or a one-time e-mail code
//! for accounts that only sign in with Google.

use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::account::handlers::{load_profile, mutation_allowed, AccountProfile};
use crate::auth::password::{hash_password, validate_password, verify_password, MAX_PASSWORD_LEN};
use crate::auth::session::{
    clear_csrf_cookie, clear_session_cookie, legacy_csrf_cookie_expired,
    legacy_session_cookie_expired, resolve_browser_session, BROWSER_SESSION_IDLE_SECS,
};
use crate::auth::{constant_time_eq, require_account_write, sha256_hex, web_write_allowed};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

const ACTION_CODE_TTL_SECS: i64 = 600;
const EMAIL_CHANGE_TTL_SECS: i64 = 900;
const CODE_PREFIX_DELETE_ACCOUNT: &str = "action-delete-account";
const CODE_PREFIX_SET_PASSWORD: &str = "action-set-password";
const CODE_PREFIX_EMAIL_CHANGE: &str = "email-change";
const EMAIL_CHANGE_MAX_AGE_MINUTES: i64 = 15;

fn db_error(error: sqlx::Error) -> ApiError {
    ApiError::internal(format!("db: {error}"))
}

fn code_error() -> ApiError {
    ApiError::bad_request(
        "invalid_verification_code",
        "Código de verificação inválido ou expirado.",
    )
}

fn is_unique_violation(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(db) if db.code().as_deref() == Some("23505"))
}

fn normalize_profile_name(raw: &str) -> ApiResult<String> {
    let trimmed = raw.trim();
    if trimmed.chars().count() > 120 || trimmed.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "invalid_profile_name",
            "Informe um nome com até 120 caracteres, sem caracteres de controle.",
        ));
    }
    Ok(trimmed.to_string())
}

fn normalize_email(raw: &str) -> Option<String> {
    let email = raw.trim().to_ascii_lowercase();
    if email.is_empty() || email.len() > 320 || email.chars().any(char::is_whitespace) {
        return None;
    }
    let (local, domain) = email.split_once('@')?;
    if local.is_empty() || !domain.contains('.') || domain.starts_with('.') || domain.ends_with('.')
    {
        return None;
    }
    Some(email)
}

fn generate_six_digit_code() -> ApiResult<String> {
    let mut bytes = [0_u8; 8];
    getrandom::getrandom(&mut bytes)
        .map_err(|error| ApiError::internal(format!("entropy: {error}")))?;
    Ok(format!("{:06}", u64::from_le_bytes(bytes) % 1_000_000))
}

fn generate_salt() -> ApiResult<String> {
    let mut bytes = [0_u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|error| ApiError::internal(format!("entropy: {error}")))?;
    Ok(hex::encode(bytes))
}

fn code_hash(salt: &str, code: &str) -> String {
    sha256_hex(&format!("{salt}:{code}"))
}

fn prefix_pattern(prefix: &str) -> String {
    format!("{prefix}:%")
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

async fn hash_password_limited(state: &AppState, password: &str) -> ApiResult<String> {
    let _permit = state
        .password_semaphore
        .acquire()
        .await
        .map_err(|_| ApiError::internal("password semaphore indisponível"))?;
    let password = password.to_string();
    tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|error| ApiError::internal(format!("password hash task: {error}")))?
        .map_err(|error| ApiError::internal(format!("password hash: {error}")))
}

async fn sensitive_allowed(
    state: &AppState,
    user_id: Uuid,
    action: &str,
    limit: u32,
    window_secs: u64,
) -> ApiResult<()> {
    let allowed = crate::rate_limit::check_shared(
        &state.pool,
        &state.config.crypto,
        &format!("profile:{action}:{user_id}"),
        limit,
        Duration::from_secs(window_secs),
    )
    .await
    .map_err(|error| ApiError::internal(format!("rate limit: {error}")))?;
    if allowed {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Muitas tentativas em pouco tempo. Aguarde alguns minutos.",
        ))
    }
}

async fn require_browser_session(
    state: &AppState,
    headers: &HeaderMap,
) -> ApiResult<(Uuid, String)> {
    match resolve_browser_session(state, headers).await? {
        Some((user_id, token)) => {
            crate::logging::record_actor(Some(user_id), None);
            Ok((user_id, token))
        }
        None => Err(ApiError::unauthorized(
            "invalid_token",
            "Sessão web ausente ou expirada.",
        )),
    }
}

async fn require_browser_write(state: &AppState, headers: &HeaderMap) -> ApiResult<(Uuid, String)> {
    let session = require_browser_session(state, headers).await?;
    if !web_write_allowed(state, headers) {
        return Err(ApiError::forbidden(
            "invalid_csrf",
            "Origem ou token CSRF inválido.",
        ));
    }
    Ok(session)
}

/// Invalidates previous unused codes of the same kind and stores a fresh
/// hashed six-digit code. Returns the plaintext code for the e-mail body only.
async fn issue_code(
    state: &AppState,
    user_id: Uuid,
    prefix: &str,
    ttl_secs: i64,
) -> ApiResult<String> {
    let salt = generate_salt()?;
    let code = generate_six_digit_code()?;
    let kind = format!("{prefix}:{salt}");
    let hash = code_hash(&salt, &code);
    let expires = Utc::now() + ChronoDuration::seconds(ttl_secs);
    let pattern = prefix_pattern(prefix);

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    sqlx::query(
        "UPDATE email_tokens SET used_at = now()
          WHERE user_id = $1 AND kind LIKE $2 AND used_at IS NULL",
    )
    .bind(user_id)
    .bind(&pattern)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    sqlx::query(
        "INSERT INTO email_tokens (id, user_id, kind, token_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(&kind)
    .bind(&hash)
    .bind(expires)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(code)
}

async fn consume_code_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    prefix: &str,
    code: &str,
) -> ApiResult<()> {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(code_error());
    }
    let pattern = prefix_pattern(prefix);
    let row = sqlx::query(
        "SELECT id, kind, token_hash
           FROM email_tokens
          WHERE user_id = $1 AND kind LIKE $2 AND used_at IS NULL AND expires_at > now()
          ORDER BY created_at DESC
          LIMIT 1
          FOR UPDATE",
    )
    .bind(user_id)
    .bind(&pattern)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Err(code_error());
    };
    let kind: String = row.get("kind");
    let prefix_with_sep = format!("{prefix}:");
    let Some(salt) = kind.strip_prefix(&prefix_with_sep) else {
        return Err(code_error());
    };
    let stored: String = row.get("token_hash");
    if salt.is_empty() || !constant_time_eq(&stored, &code_hash(salt, code)) {
        return Err(code_error());
    }
    let token_id: Uuid = row.get("id");
    sqlx::query("UPDATE email_tokens SET used_at = now() WHERE id = $1")
        .bind(token_id)
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
    Ok(())
}

fn apply_cleared_session_cookies(response: &mut Response, state: &AppState) {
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
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfilePatch {
    #[serde(default)]
    pub name: String,
}

/// `PATCH /v1/account/profile` — updates the display name.
pub async fn update_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(patch): Json<ProfilePatch>,
) -> ApiResult<Json<AccountProfile>> {
    let auth = require_account_write(&state, &headers, "account:write").await?;
    mutation_allowed(&state, auth.user_id, "profile").await?;
    let name = normalize_profile_name(&patch.name)?;
    let name_enc = state
        .config
        .crypto
        .encrypt_user_name(auth.user_id, &name)
        .map_err(|error| ApiError::internal(format!("encrypt name: {error}")))?;
    let result = sqlx::query(
        "UPDATE users SET name_enc = $2, name = '', updated_at = now()
          WHERE id = $1 AND status = 'active'",
    )
    .bind(auth.user_id)
    .bind(&name_enc)
    .execute(&state.pool)
    .await
    .map_err(db_error)?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found(
            "account_not_found",
            "Conta não encontrada.",
        ));
    }
    crate::audit::record(
        &state,
        Some(auth.user_id),
        "account.profile_updated",
        None,
        None,
        json!({ "fields": ["name"] }),
    )
    .await;
    Ok(Json(load_profile(&state, auth.user_id).await?))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordChangeRequest {
    #[serde(default)]
    pub current_password: Option<String>,
    #[serde(default)]
    pub new_password: String,
    #[serde(default)]
    pub code: Option<String>,
}

/// `POST /v1/account/password` — changes the password (current password) or
/// sets the first password for a Google-only account (e-mail code).
pub async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<PasswordChangeRequest>,
) -> ApiResult<Json<AccountProfile>> {
    let (user_id, session_token) = require_browser_write(&state, &headers).await?;
    sensitive_allowed(&state, user_id, "password-change", 8, 600).await?;
    validate_password(&request.new_password)
        .map_err(|message| ApiError::bad_request("invalid_password", message))?;

    let row = sqlx::query("SELECT password_hash FROM users WHERE id = $1 AND status = 'active'")
        .bind(user_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(db_error)?;
    let Some(row) = row else {
        return Err(ApiError::not_found(
            "account_not_found",
            "Conta não encontrada.",
        ));
    };
    let current_hash: Option<String> = row.get("password_hash");
    let has_password = current_hash.is_some();

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    if let Some(hash) = current_hash.as_deref() {
        let Some(current_password) = request.current_password.as_deref() else {
            return Err(ApiError::bad_request(
                "invalid_current_password",
                "Informe sua senha atual.",
            ));
        };
        if current_password.len() > MAX_PASSWORD_LEN
            || !verify_password_limited(&state, hash, current_password).await
        {
            return Err(ApiError::bad_request(
                "invalid_current_password",
                "Senha atual incorreta.",
            ));
        }
        if current_password == request.new_password {
            return Err(ApiError::bad_request(
                "password_unchanged",
                "A nova senha precisa ser diferente da atual.",
            ));
        }
    } else {
        let Some(code) = request.code.as_deref() else {
            return Err(ApiError::bad_request(
                "verification_required",
                "Solicite um código de verificação por e-mail.",
            ));
        };
        consume_code_tx(&mut tx, user_id, CODE_PREFIX_SET_PASSWORD, code).await?;
    }

    let new_hash = hash_password_limited(&state, &request.new_password).await?;
    let updated = sqlx::query(
        "UPDATE users
            SET password_hash = $2, password_changed_at = now(), updated_at = now()
          WHERE id = $1 AND status = 'active'",
    )
    .bind(user_id)
    .bind(&new_hash)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::not_found(
            "account_not_found",
            "Conta não encontrada.",
        ));
    }

    let current_token_hash = sha256_hex(&session_token);
    let other_sessions = sqlx::query(
        "UPDATE browser_sessions SET revoked_at = now()
          WHERE user_id = $1 AND revoked_at IS NULL AND token_hash <> $2",
    )
    .bind(user_id)
    .bind(&current_token_hash)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?
    .rows_affected();
    sqlx::query(
        "UPDATE oauth_access_tokens SET revoked_at = now()
          WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    sqlx::query(
        "UPDATE oauth_refresh_tokens SET revoked_at = now()
          WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;

    crate::audit::record(
        &state,
        Some(user_id),
        if has_password {
            "auth.password_changed"
        } else {
            "auth.password_set"
        },
        None,
        None,
        json!({
            "otherSessionsRevoked": other_sessions,
            "oauthTokensRevoked": true,
        }),
    )
    .await;
    Ok(Json(load_profile(&state, user_id).await?))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationCodeRequest {
    #[serde(default)]
    pub purpose: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationCodeResponse {
    pub sent: bool,
    pub expires_in_seconds: i64,
}

/// `POST /v1/account/verification-codes` — sends a one-time e-mail code for
/// actions that have no current password to confirm (Google-only accounts).
pub async fn send_verification_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<VerificationCodeRequest>,
) -> ApiResult<Json<VerificationCodeResponse>> {
    let (user_id, _) = require_browser_write(&state, &headers).await?;
    sensitive_allowed(&state, user_id, "verification-send", 3, 600).await?;
    let profile = load_profile(&state, user_id).await?;
    if !profile.email_verified {
        return Err(ApiError::forbidden(
            "email_unverified",
            "Verifique seu e-mail antes de continuar.",
        ));
    }

    let (prefix, subject, action_label) = match request.purpose.as_str() {
        "delete_account" if !profile.has_password => (
            CODE_PREFIX_DELETE_ACCOUNT,
            "Código para excluir sua conta — ZylaraAI",
            "excluir definitivamente sua conta ZylaraAI",
        ),
        "set_password" if !profile.has_password => (
            CODE_PREFIX_SET_PASSWORD,
            "Código para definir sua senha — ZylaraAI",
            "definir sua senha ZylaraAI",
        ),
        "delete_account" | "set_password" => {
            return Err(ApiError::bad_request(
                "verification_not_required",
                "Use sua senha atual para esta verificação.",
            ));
        }
        _ => {
            return Err(ApiError::bad_request(
                "invalid_verification_code",
                "Finalidade de verificação inválida.",
            ));
        }
    };

    let code = issue_code(&state, user_id, prefix, ACTION_CODE_TTL_SECS).await?;
    let body = format!(
        "Olá,\n\nUse o código {code} para {action_label}.\nEle expira em 10 minutos. Se não foi você, ignore este e-mail.\n"
    );
    if let Err(error) = state.mailer.send(&profile.email, subject, body).await {
        tracing::error!(error = %error, "falha ao enviar código de verificação");
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "verification_send_failed",
            "Não foi possível enviar o e-mail de verificação agora. Tente novamente em instantes.",
        ));
    }
    Ok(Json(VerificationCodeResponse {
        sent: true,
        expires_in_seconds: ACTION_CODE_TTL_SECS,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailChangeRequest {
    #[serde(default)]
    pub new_email: String,
    #[serde(default)]
    pub current_password: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailChangeResponse {
    pub sent: bool,
    pub email: String,
    pub expires_in_seconds: i64,
}

/// `POST /v1/account/email-change` — verifies the current password and sends a
/// confirmation code to the new address. Google-only accounts manage their
/// e-mail at Google and cannot change it here.
pub async fn request_email_change(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<EmailChangeRequest>,
) -> ApiResult<Json<EmailChangeResponse>> {
    let (user_id, _) = require_browser_write(&state, &headers).await?;
    sensitive_allowed(&state, user_id, "email-change", 5, 600).await?;
    let profile = load_profile(&state, user_id).await?;
    if !profile.has_password {
        return Err(ApiError::bad_request(
            "email_managed_by_provider",
            "O e-mail desta conta é gerenciado pelo provedor de login.",
        ));
    }
    let Some(current_password) = request.current_password.as_deref() else {
        return Err(ApiError::bad_request(
            "invalid_current_password",
            "Informe sua senha atual.",
        ));
    };
    let hash_row =
        sqlx::query("SELECT password_hash FROM users WHERE id = $1 AND status = 'active'")
            .bind(user_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(db_error)?;
    let Some(hash_row) = hash_row else {
        return Err(ApiError::not_found(
            "account_not_found",
            "Conta não encontrada.",
        ));
    };
    let current_hash: Option<String> = hash_row.get("password_hash");
    let Some(current_hash) = current_hash else {
        return Err(ApiError::bad_request(
            "email_managed_by_provider",
            "O e-mail desta conta é gerenciado pelo provedor de login.",
        ));
    };
    if current_password.len() > MAX_PASSWORD_LEN
        || !verify_password_limited(&state, &current_hash, current_password).await
    {
        return Err(ApiError::bad_request(
            "invalid_current_password",
            "Senha atual incorreta.",
        ));
    }
    let Some(new_email) = normalize_email(&request.new_email) else {
        return Err(ApiError::bad_request(
            "invalid_email",
            "Informe um e-mail válido.",
        ));
    };
    if new_email == profile.email.to_ascii_lowercase() {
        return Err(ApiError::bad_request(
            "invalid_email",
            "Digite um e-mail diferente do atual.",
        ));
    }
    let email_hash = state.config.crypto.email_hash(&new_email);
    let taken: Option<(Uuid,)> =
        sqlx::query_as("SELECT id FROM users WHERE email_hash = $1 AND id <> $2 LIMIT 1")
            .bind(&email_hash)
            .bind(user_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(db_error)?;
    if taken.is_some() {
        return Err(ApiError::conflict(
            "email_unavailable",
            "Este e-mail já está em uso por outra conta.",
        ));
    }
    let pending_enc = state
        .config
        .crypto
        .encrypt_user_pending_email(user_id, &new_email)
        .map_err(|error| ApiError::internal(format!("encrypt pending email: {error}")))?;
    let updated = sqlx::query(
        "UPDATE users
            SET pending_email_enc = $2, pending_email_hash = $3,
                pending_email_requested_at = now(), updated_at = now()
          WHERE id = $1 AND status = 'active'",
    )
    .bind(user_id)
    .bind(&pending_enc)
    .bind(&email_hash)
    .execute(&state.pool)
    .await
    .map_err(db_error)?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::not_found(
            "account_not_found",
            "Conta não encontrada.",
        ));
    }
    let code = issue_code(
        &state,
        user_id,
        CODE_PREFIX_EMAIL_CHANGE,
        EMAIL_CHANGE_TTL_SECS,
    )
    .await?;
    let body = format!(
        "Olá,\n\nUse o código {code} para confirmar o novo e-mail da sua conta ZylaraAI.\nEle expira em 15 minutos. Se não foi você, ignore este e-mail.\n"
    );
    if let Err(error) = state
        .mailer
        .send(&new_email, "Confirme seu novo e-mail — ZylaraAI", body)
        .await
    {
        tracing::error!(error = %error, "falha ao enviar código de alteração de e-mail");
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "verification_send_failed",
            "Não foi possível enviar o e-mail de confirmação agora. Tente novamente em instantes.",
        ));
    }
    Ok(Json(EmailChangeResponse {
        sent: true,
        email: new_email,
        expires_in_seconds: EMAIL_CHANGE_TTL_SECS,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailChangeConfirmRequest {
    #[serde(default)]
    pub code: String,
}

/// `POST /v1/account/email-change/confirm` — consumes the code sent to the new
/// address and swaps the account e-mail.
pub async fn confirm_email_change(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<EmailChangeConfirmRequest>,
) -> ApiResult<Json<AccountProfile>> {
    let (user_id, _) = require_browser_write(&state, &headers).await?;
    sensitive_allowed(&state, user_id, "email-confirm", 8, 600).await?;

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    let row = sqlx::query(
        "SELECT pending_email_enc, pending_email_hash,
                (pending_email_requested_at IS NOT NULL
                 AND pending_email_requested_at > now() - ($2::bigint * interval '1 minute')) AS fresh
           FROM users
          WHERE id = $1 AND status = 'active'
          FOR UPDATE",
    )
    .bind(user_id)
    .bind(EMAIL_CHANGE_MAX_AGE_MINUTES)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Err(ApiError::not_found(
            "account_not_found",
            "Conta não encontrada.",
        ));
    };
    let pending_enc: Option<String> = row.get("pending_email_enc");
    let fresh = row.get::<Option<bool>, _>("fresh").unwrap_or(false);
    let Some(pending_enc) = pending_enc else {
        return Err(ApiError::bad_request(
            "verification_expired",
            "Nenhuma alteração de e-mail pendente.",
        ));
    };
    if !fresh {
        return Err(ApiError::bad_request(
            "verification_expired",
            "O código expirou. Solicite uma nova alteração de e-mail.",
        ));
    }
    consume_code_tx(&mut tx, user_id, CODE_PREFIX_EMAIL_CHANGE, &request.code).await?;

    let new_email = state
        .config
        .crypto
        .decrypt_user_pending_email(user_id, &pending_enc)
        .map_err(|error| ApiError::internal(format!("decrypt pending email: {error}")))?;
    let new_email_enc = state
        .config
        .crypto
        .encrypt_user_email(user_id, &new_email)
        .map_err(|error| ApiError::internal(format!("encrypt email: {error}")))?;
    let new_email_hash = state.config.crypto.email_hash(&new_email);
    let update = sqlx::query(
        "UPDATE users
            SET email_enc = $2, email_hash = $3, email_verified_at = now(),
                pending_email_enc = NULL, pending_email_hash = NULL,
                pending_email_requested_at = NULL, updated_at = now()
          WHERE id = $1 AND status = 'active'",
    )
    .bind(user_id)
    .bind(&new_email_enc)
    .bind(&new_email_hash)
    .execute(&mut *tx)
    .await;
    if let Err(error) = update {
        if is_unique_violation(&error) {
            return Err(ApiError::conflict(
                "email_unavailable",
                "Este e-mail já está em uso por outra conta.",
            ));
        }
        return Err(db_error(error));
    }
    tx.commit().await.map_err(db_error)?;

    crate::audit::record(
        &state,
        Some(user_id),
        "account.email_changed",
        None,
        None,
        json!({}),
    )
    .await;
    Ok(Json(load_profile(&state, user_id).await?))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionView {
    pub id: Uuid,
    pub current: bool,
    pub user_agent: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// `GET /v1/account/sessions` — active browser sessions of the current user.
pub async fn list_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let (user_id, token) = require_browser_session(&state, &headers).await?;
    let current_hash = sha256_hex(&token);
    let rows = sqlx::query(
        "SELECT id, token_hash, user_agent, created_at, last_seen_at, expires_at
           FROM browser_sessions
          WHERE user_id = $1
            AND revoked_at IS NULL
            AND expires_at > now()
            AND last_seen_at > now() - ($2::bigint * interval '1 second')
          ORDER BY last_seen_at DESC
          LIMIT 20",
    )
    .bind(user_id)
    .bind(BROWSER_SESSION_IDLE_SECS)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    let items: Vec<SessionView> = rows
        .iter()
        .map(|row| {
            let token_hash: String = row.get("token_hash");
            SessionView {
                id: row.get("id"),
                current: constant_time_eq(&token_hash, &current_hash),
                user_agent: row
                    .get::<Option<String>, _>("user_agent")
                    .map(|value| value.chars().take(240).collect()),
                created_at: row.get("created_at"),
                last_seen_at: row.get("last_seen_at"),
                expires_at: row.get("expires_at"),
            }
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

/// `DELETE /v1/account/sessions/{id}` — revokes one browser session. Revoking
/// the current session also clears the cookies so the browser signs out.
pub async fn revoke_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(session_id): Path<Uuid>,
) -> ApiResult<Response> {
    let (user_id, token) = require_browser_write(&state, &headers).await?;
    let current_hash = sha256_hex(&token);
    let row = sqlx::query(
        "UPDATE browser_sessions SET revoked_at = now()
          WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
          RETURNING token_hash",
    )
    .bind(session_id)
    .bind(user_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Err(ApiError::not_found(
            "session_not_found",
            "Sessão não encontrada ou já encerrada.",
        ));
    };
    let target_hash: String = row.get("token_hash");
    let current = constant_time_eq(&target_hash, &current_hash);
    let mut response = Json(json!({ "revoked": true, "current": current })).into_response();
    if current {
        apply_cleared_session_cookies(&mut response, &state);
    }
    Ok(response)
}

/// `POST /v1/account/sessions/revoke-others` — signs out every other browser.
pub async fn revoke_other_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let (user_id, token) = require_browser_write(&state, &headers).await?;
    let current_hash = sha256_hex(&token);
    let result = sqlx::query(
        "UPDATE browser_sessions SET revoked_at = now()
          WHERE user_id = $1 AND revoked_at IS NULL AND token_hash <> $2",
    )
    .bind(user_id)
    .bind(&current_hash)
    .execute(&state.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(json!({ "revoked": result.rows_affected() })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteAccountRequest {
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
}

/// `DELETE /v1/account` — permanently deletes the account after re-verifying
/// the current password (or an e-mail code for Google-only accounts).
///
/// PII is scrubbed from `users`, identities/tokens/API keys are revoked or
/// removed, and financial/audit rows stay attached to the anonymized user id
/// so accounting and tax records remain valid.
pub async fn delete_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<DeleteAccountRequest>,
) -> ApiResult<Response> {
    let (user_id, _) = require_browser_write(&state, &headers).await?;
    sensitive_allowed(&state, user_id, "delete-account", 5, 600).await?;

    let row = sqlx::query("SELECT password_hash, status FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(db_error)?;
    let Some(row) = row else {
        return Err(ApiError::not_found(
            "account_not_found",
            "Conta não encontrada.",
        ));
    };
    let password_hash: Option<String> = row.get("password_hash");
    let status: String = row.get("status");
    if status != "active" {
        return Err(ApiError::not_found(
            "account_not_found",
            "Conta não encontrada.",
        ));
    }
    let has_password = password_hash.is_some();
    if let Some(hash) = password_hash.as_deref() {
        let Some(password) = request.password.as_deref() else {
            return Err(ApiError::bad_request(
                "verification_required",
                "Informe sua senha atual para excluir a conta.",
            ));
        };
        if password.len() > MAX_PASSWORD_LEN
            || !verify_password_limited(&state, hash, password).await
        {
            return Err(ApiError::bad_request(
                "invalid_current_password",
                "Senha atual incorreta.",
            ));
        }
    } else if request
        .code
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        return Err(ApiError::bad_request(
            "verification_required",
            "Solicite um código de verificação por e-mail.",
        ));
    }

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    let locked = sqlx::query("SELECT password_hash, status FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?;
    let Some(locked) = locked else {
        return Err(ApiError::not_found(
            "account_not_found",
            "Conta não encontrada.",
        ));
    };
    if locked.get::<String, _>("status") != "active" {
        return Err(ApiError::not_found(
            "account_not_found",
            "Conta não encontrada.",
        ));
    }
    let locked_hash: Option<String> = locked.get("password_hash");
    if locked_hash.is_none() {
        consume_code_tx(
            &mut tx,
            user_id,
            CODE_PREFIX_DELETE_ACCOUNT,
            request.code.as_deref().unwrap_or(""),
        )
        .await?;
    }

    sqlx::query("DELETE FROM browser_sessions WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    sqlx::query("DELETE FROM oauth_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    sqlx::query("UPDATE oauth_refresh_tokens SET replaced_by = NULL WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    sqlx::query("DELETE FROM oauth_refresh_tokens WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    sqlx::query("DELETE FROM oauth_access_tokens WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    sqlx::query("DELETE FROM user_identities WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    sqlx::query("DELETE FROM email_tokens WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    sqlx::query(
        "UPDATE api_keys SET revoked_at = now()
          WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    sqlx::query(
        "UPDATE users
            SET status = 'deleted',
                email = NULL, email_enc = NULL, email_hash = NULL, email_verified_at = NULL,
                name = '', name_enc = NULL,
                password_hash = NULL, password_changed_at = NULL,
                stripe_customer_id = NULL, stripe_customer_id_enc = NULL, stripe_customer_hash = NULL,
                pending_email_enc = NULL, pending_email_hash = NULL, pending_email_requested_at = NULL,
                updated_at = now()
          WHERE id = $1",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;

    crate::audit::record(
        &state,
        Some(user_id),
        "account.deleted",
        None,
        None,
        json!({ "method": if has_password { "password" } else { "email_code" } }),
    )
    .await;

    let mut response = Json(json!({ "deleted": true })).into_response();
    apply_cleared_session_cookies(&mut response, &state);
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_name_is_trimmed_and_validated() {
        assert_eq!(
            normalize_profile_name("  Ana Silva  ").unwrap(),
            "Ana Silva"
        );
        assert_eq!(normalize_profile_name("").unwrap(), "");
        assert!(normalize_profile_name(&"x".repeat(121)).is_err());
        assert!(normalize_profile_name("Ana\nSilva").is_err());
    }

    #[test]
    fn emails_are_normalized_and_validated() {
        assert_eq!(
            normalize_email("  Ana@Example.COM "),
            Some("ana@example.com".to_string())
        );
        assert_eq!(normalize_email("sem-arroba"), None);
        assert_eq!(normalize_email("ana@localhost"), None);
        assert_eq!(normalize_email("ana@example."), None);
        assert_eq!(normalize_email(""), None);
    }

    #[test]
    fn verification_codes_are_six_digits_and_salted_hashes() {
        let first = generate_six_digit_code().unwrap();
        let second = generate_six_digit_code().unwrap();
        assert_eq!(first.len(), 6);
        assert_eq!(second.len(), 6);
        assert!(first.bytes().all(|byte| byte.is_ascii_digit()));
        let salt_a = generate_salt().unwrap();
        let salt_b = generate_salt().unwrap();
        assert_ne!(salt_a, salt_b);
        assert_eq!(code_hash(&salt_a, "123456"), code_hash(&salt_a, "123456"));
        assert_ne!(code_hash(&salt_a, "123456"), code_hash(&salt_b, "123456"));
    }

    #[test]
    fn code_prefixes_do_not_contain_like_wildcards() {
        for prefix in [
            CODE_PREFIX_DELETE_ACCOUNT,
            CODE_PREFIX_SET_PASSWORD,
            CODE_PREFIX_EMAIL_CHANGE,
        ] {
            assert!(!prefix.contains('_'));
            assert!(!prefix.contains('%'));
            assert_eq!(prefix_pattern(prefix), format!("{prefix}:%"));
        }
    }
}
