//! Managed pool of upstream provider API keys.
//!
//! Secrets are encrypted at rest with AES-256-GCM (per-row AAD) and indexed by
//! an HMAC fingerprint for duplicate detection. Inference and catalog sync pick
//! keys round-robin from the pool; transient upstream rejections (429/401/402/403)
//! put a key into cooldown and the request fails over to the next key.
//!
//! This module never logs or returns raw key material. The in-memory cache
//! holds decrypted keys only for the lifetime of the process and refreshes at
//! most every `KEY_CACHE_TTL`, so changes made by an admin on another instance
//! become visible quickly without a DB query per inference request.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};

use anyhow::Context;
use chrono::{DateTime, Utc};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::config::Config;
use crate::error::ApiError;
use crate::state::AppState;

pub const MAX_KEYS_PER_UPSTREAM: usize = 20;
pub const MAX_KEY_ATTEMPTS_PER_REQUEST: usize = 4;
pub const KEY_CACHE_TTL_SECS: u64 = 5;
pub const SUCCESS_TOUCH_INTERVAL_SECS: i64 = 30;
pub const RATE_LIMIT_BASE_COOLDOWN_SECS: i64 = 30;
pub const RATE_LIMIT_MAX_BACKOFF_SECS: i64 = 600;
pub const MAX_RETRY_AFTER_COOLDOWN_SECS: i64 = 900;
pub const AUTH_FAILURE_COOLDOWN_SECS: i64 = 300;

const KEY_PREFIX_CHARS: usize = 6;
const MIN_SECRET_LEN: usize = 8;
const MAX_SECRET_LEN: usize = 512;
const MAX_LABEL_CHARS: usize = 80;

/// A decrypted key ready to be used by inference/sync. `Debug` is implemented
/// manually to avoid leaking `secret`.
#[derive(Clone)]
pub struct PooledKey {
    pub id: Uuid,
    pub upstream: String,
    pub label: String,
    pub source: String,
    pub key_prefix: String,
    pub key_last_four: String,
    pub secret: String,
    pub cooldown_until: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for PooledKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PooledKey")
            .field("id", &self.id)
            .field("upstream", &self.upstream)
            .field("label", &self.label)
            .field("source", &self.source)
            .field("key_last_four", &self.key_last_four)
            .field("secret", &"<redacted>")
            .field("cooldown_until", &self.cooldown_until)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFailure {
    RateLimited { retry_after_secs: Option<i64> },
    Unauthorized,
    QuotaExceeded,
}

impl KeyFailure {
    /// Classifies an upstream HTTP status as a key-specific failure that should
    /// trigger failover (other statuses are either client errors or provider-wide
    /// failures and must not be retried with another key).
    pub fn from_status(status: u16, retry_after_secs: Option<i64>) -> Option<Self> {
        match status {
            429 => Some(Self::RateLimited { retry_after_secs }),
            402 => Some(Self::QuotaExceeded),
            401 | 403 => Some(Self::Unauthorized),
            _ => None,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::RateLimited { .. } => "rate_limited",
            Self::Unauthorized => "unauthorized",
            Self::QuotaExceeded => "quota_exceeded",
        }
    }

    pub fn cooldown_secs(self, previous_failures: i32) -> i64 {
        match self {
            Self::RateLimited {
                retry_after_secs: Some(secs),
            } => secs.clamp(1, MAX_RETRY_AFTER_COOLDOWN_SECS),
            Self::RateLimited {
                retry_after_secs: None,
            } => {
                let exponent = previous_failures.clamp(0, 5) as u32;
                (RATE_LIMIT_BASE_COOLDOWN_SECS * (1_i64 << exponent))
                    .min(RATE_LIMIT_MAX_BACKOFF_SECS)
            }
            Self::Unauthorized | Self::QuotaExceeded => AUTH_FAILURE_COOLDOWN_SECS,
        }
    }
}

/// Parses an upstream `Retry-After` value in seconds (HTTP-date values are
/// ignored and fall back to exponential backoff).
pub fn parse_retry_after(value: Option<&str>) -> Option<i64> {
    let parsed = value?.trim().parse::<i64>().ok()?;
    Some(parsed.clamp(1, MAX_RETRY_AFTER_COOLDOWN_SECS))
}

#[derive(Debug)]
pub enum KeyPoolError {
    NoKeys,
    AllCooling { retry_after_secs: i64 },
    Internal(anyhow::Error),
}

impl KeyPoolError {
    pub fn into_api_error(self) -> ApiError {
        match self {
            Self::NoKeys => ApiError::new(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "model_unavailable",
                "Upstream do modelo está sem credencial no servidor.",
            ),
            Self::AllCooling { retry_after_secs } => ApiError::new(
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "Todas as credenciais do provedor estão temporariamente limitadas. Tente novamente em instantes.",
            )
            .with_details(serde_json::json!({ "retryAfterSecs": retry_after_secs })),
            Self::Internal(error) => ApiError::internal(format!("pool de chaves: {error}")),
        }
    }
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

/// Validates and normalizes an operator-facing key label.
pub fn normalize_key_label(raw: &str) -> Result<String, &'static str> {
    let label = raw.trim();
    if label.is_empty() {
        return Err("Informe um rótulo para a chave.");
    }
    if label.chars().count() > MAX_LABEL_CHARS {
        return Err("O rótulo pode ter no máximo 80 caracteres.");
    }
    if label.chars().any(|ch| ch.is_control()) {
        return Err("O rótulo contém caracteres inválidos.");
    }
    Ok(label.to_string())
}

/// Validates and normalizes a provider API key supplied by an admin.
pub fn normalize_key_secret(raw: &str) -> Result<String, &'static str> {
    let secret = raw.trim();
    if secret.is_empty() {
        return Err("Informe a chave de API do provedor.");
    }
    if !(MIN_SECRET_LEN..=MAX_SECRET_LEN).contains(&secret.len()) {
        return Err("A chave de API precisa ter entre 8 e 512 caracteres.");
    }
    if !secret.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
        return Err("A chave de API contém caracteres inválidos.");
    }
    Ok(secret.to_string())
}

/// First characters and last four of a secret for masked display. The full
/// secret is never included in the result.
pub fn key_hint(secret: &str) -> (String, String) {
    let prefix: String = secret.chars().take(KEY_PREFIX_CHARS).collect();
    let mut tail: Vec<char> = secret.chars().rev().take(4).collect();
    tail.reverse();
    (prefix, tail.into_iter().collect())
}

fn env_key_label(api_key_env: &str) -> String {
    let raw = format!("Ambiente ({})", api_key_env.trim());
    let label = truncate_chars(&raw, MAX_LABEL_CHARS);
    if label.trim().is_empty() {
        "Ambiente".to_string()
    } else {
        label
    }
}

struct CachedPool {
    loaded_at: Instant,
    upstreams: HashMap<String, Vec<PooledKey>>,
}

impl CachedPool {
    fn fresh(&self) -> bool {
        self.loaded_at.elapsed() < Duration::from_secs(KEY_CACHE_TTL_SECS)
    }
}

#[derive(Default)]
pub struct ProviderKeyPool {
    cache: tokio::sync::RwLock<Option<CachedPool>>,
    reload: tokio::sync::Mutex<()>,
    env_imported: AtomicBool,
    cursors: StdMutex<HashMap<String, usize>>,
    last_success_touch: StdMutex<HashMap<Uuid, Instant>>,
}

impl ProviderKeyPool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drops the local cache (and success-write throttle) so the next request
    /// reloads from Postgres. Called after admin mutations and key failures.
    pub async fn invalidate(&self) {
        *self.cache.write().await = None;
        if let Ok(mut touch) = self.last_success_touch.lock() {
            touch.clear();
        }
    }

    async fn ensure_loaded(&self, state: &AppState) -> anyhow::Result<()> {
        {
            let cache = self.cache.read().await;
            if cache.as_ref().is_some_and(CachedPool::fresh) {
                return Ok(());
            }
        }
        let _guard = self.reload.lock().await;
        {
            let cache = self.cache.read().await;
            if cache.as_ref().is_some_and(CachedPool::fresh) {
                return Ok(());
            }
        }
        if !self.env_imported.load(Ordering::Acquire) {
            import_env_keys(&state.pool, &state.config).await?;
            self.env_imported.store(true, Ordering::Release);
        }
        let keys = load_all_active_keys(&state.pool, &state.config).await?;
        let mut upstreams: HashMap<String, Vec<PooledKey>> = HashMap::new();
        for key in keys {
            upstreams.entry(key.upstream.clone()).or_default().push(key);
        }
        *self.cache.write().await = Some(CachedPool {
            loaded_at: Instant::now(),
            upstreams,
        });
        Ok(())
    }

    /// Returns the ready keys for `upstream_id` in round-robin order. Keys in
    /// cooldown are skipped; if every active key is cooling down the error
    /// carries the smallest remaining wait.
    pub async fn resolve(
        &self,
        state: &AppState,
        upstream_id: &str,
    ) -> Result<Vec<PooledKey>, KeyPoolError> {
        self.ensure_loaded(state)
            .await
            .map_err(KeyPoolError::Internal)?;
        let keys = {
            let cache = self.cache.read().await;
            cache
                .as_ref()
                .and_then(|cached| cached.upstreams.get(upstream_id))
                .cloned()
                .unwrap_or_default()
        };
        if keys.is_empty() {
            return Err(KeyPoolError::NoKeys);
        }
        let now = Utc::now();
        let mut ready: Vec<PooledKey> = keys
            .iter()
            .filter(|key| key.cooldown_until.map_or(true, |until| until <= now))
            .cloned()
            .collect();
        if ready.is_empty() {
            let min_until = keys
                .iter()
                .filter_map(|key| key.cooldown_until)
                .min()
                .unwrap_or(now);
            let retry_after_secs = (min_until - now).num_seconds().max(1);
            return Err(KeyPoolError::AllCooling { retry_after_secs });
        }
        let start = {
            let mut cursors = self
                .cursors
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let cursor = cursors.entry(upstream_id.to_string()).or_insert(0);
            let start = *cursor % ready.len();
            *cursor = cursor.wrapping_add(1);
            start
        };
        ready.rotate_left(start);
        Ok(ready)
    }

    /// Records a successful use. `last_used_at`/`last_success_at` writes are
    /// throttled to one per key per 30 s per instance; a failure or admin
    /// mutation clears the throttle so the next success resets error counters.
    pub async fn note_success(&self, state: &AppState, key_id: Uuid) {
        {
            let mut touch = self
                .last_success_touch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(last) = touch.get(&key_id) {
                if last.elapsed() < Duration::from_secs(SUCCESS_TOUCH_INTERVAL_SECS as u64) {
                    return;
                }
            }
            touch.insert(key_id, Instant::now());
        }
        if let Err(error) = mark_key_success(&state.pool, key_id).await {
            if let Ok(mut touch) = self.last_success_touch.lock() {
                touch.remove(&key_id);
            }
            tracing::debug!(error = %error, "falha ao atualizar última utilização de chave de provedor");
        }
    }

    /// Persists a key-specific failure and its cooldown, then drops the cache so
    /// subsequent requests on this instance skip the key immediately.
    pub async fn note_failure(&self, state: &AppState, key_id: Uuid, failure: KeyFailure) {
        if let Err(error) = mark_key_failure(&state.pool, key_id, failure).await {
            tracing::warn!(error = %error, "falha ao registrar cooldown de chave de provedor");
        }
        self.invalidate().await;
    }
}

fn validate_env_secret(raw: &str) -> Option<&str> {
    let secret = raw.trim();
    if secret.is_empty()
        || secret.len() > MAX_SECRET_LEN
        || !secret.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        return None;
    }
    Some(secret)
}

/// Imports the environment-provided keys (`Config.upstream_keys`) as encrypted
/// DB rows (`source='env'`). Idempotent: existing rows are never overwritten,
/// so disabling or revoking an imported key survives restarts and env re-reads.
pub async fn import_env_keys(pool: &PgPool, config: &Config) -> anyhow::Result<()> {
    for upstream in &config.upstreams {
        let Some(raw) = config.upstream_keys.get(&upstream.id) else {
            continue;
        };
        let Some(secret) = validate_env_secret(raw) else {
            tracing::warn!(
                upstream = %upstream.id,
                env = %upstream.api_key_env,
                "chave de ambiente do provedor ignorada: formato inválido"
            );
            continue;
        };
        let fingerprint = config.crypto.upstream_key_fingerprint(&upstream.id, secret);
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1 FROM upstream_api_keys
                  WHERE upstream = $1 AND fingerprint = $2
             )",
        )
        .bind(&upstream.id)
        .bind(&fingerprint)
        .fetch_one(pool)
        .await
        .context("verificando chave de ambiente existente")?;
        if exists {
            continue;
        }
        let id = Uuid::new_v4();
        let secret_enc = config
            .crypto
            .encrypt_upstream_key(id, secret)
            .context("cifrando chave de ambiente")?;
        let (key_prefix, key_last_four) = key_hint(secret);
        let label = env_key_label(&upstream.api_key_env);
        sqlx::query(
            "INSERT INTO upstream_api_keys
                (id, upstream, label, source, key_prefix, key_last_four, secret_enc, fingerprint, status)
             VALUES ($1, $2, $3, 'env', $4, $5, $6, $7, 'active')
             ON CONFLICT (upstream, fingerprint) DO NOTHING",
        )
        .bind(id)
        .bind(&upstream.id)
        .bind(&label)
        .bind(&key_prefix)
        .bind(&key_last_four)
        .bind(&secret_enc)
        .bind(&fingerprint)
        .execute(pool)
        .await
        .context("importando chave de ambiente")?;
    }
    Ok(())
}

async fn load_all_active_keys(pool: &PgPool, config: &Config) -> anyhow::Result<Vec<PooledKey>> {
    let rows = sqlx::query(
        "SELECT id, upstream, label, source, key_prefix, key_last_four, secret_enc,
                cooldown_until, last_used_at
           FROM upstream_api_keys
          WHERE status = 'active' AND secret_enc IS NOT NULL
          ORDER BY upstream, created_at, id",
    )
    .fetch_all(pool)
    .await
    .context("carregando pool de chaves de provedores")?;
    let mut keys = Vec::with_capacity(rows.len());
    for row in rows {
        let id: Uuid = row.get("id");
        let upstream: String = row.get("upstream");
        let secret_enc: String = row.get("secret_enc");
        match config.crypto.decrypt_upstream_key(id, &secret_enc) {
            Ok(secret) if !secret.is_empty() => keys.push(PooledKey {
                id,
                upstream,
                label: row.get("label"),
                source: row.get("source"),
                key_prefix: row.get("key_prefix"),
                key_last_four: row.get("key_last_four"),
                secret,
                cooldown_until: row.get("cooldown_until"),
                last_used_at: row.get("last_used_at"),
            }),
            Ok(_) => {
                tracing::warn!(key_id = %id, upstream = %upstream, "chave de provedor ativa sem segredo")
            }
            Err(_) => {
                tracing::warn!(key_id = %id, upstream = %upstream, "falha ao decifrar chave de provedor")
            }
        }
    }
    Ok(keys)
}

/// Keys available for the daily catalog sync (env-imported + admin keys that
/// are active and not in cooldown).
pub async fn ready_keys_for_sync(
    pool: &PgPool,
    config: &Config,
    upstream_id: &str,
) -> anyhow::Result<Vec<PooledKey>> {
    import_env_keys(pool, config).await?;
    let now = Utc::now();
    Ok(load_all_active_keys(pool, config)
        .await?
        .into_iter()
        .filter(|key| {
            key.upstream == upstream_id && key.cooldown_until.map_or(true, |until| until <= now)
        })
        .collect())
}

/// Whether any enabled upstream currently has at least one active managed key.
pub async fn any_enabled_upstream_has_keys(pool: &PgPool, config: &Config) -> bool {
    if import_env_keys(pool, config).await.is_err() {
        return config
            .upstreams
            .iter()
            .any(|upstream| upstream.enabled && config.upstream_key(&upstream.id).is_some());
    }
    let active: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT upstream FROM upstream_api_keys
          WHERE status = 'active' AND secret_enc IS NOT NULL",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    config
        .upstreams
        .iter()
        .any(|upstream| upstream.enabled && active.iter().any(|id| id == &upstream.id))
}

/// Counts active/usable keys for one upstream (for admin summaries).
pub async fn upstream_key_stats(pool: &PgPool) -> anyhow::Result<HashMap<String, (i64, i64)>> {
    let rows = sqlx::query(
        "SELECT upstream,
                COUNT(*) FILTER (WHERE status = 'active' AND secret_enc IS NOT NULL)::BIGINT AS active,
                COUNT(*) FILTER (WHERE status = 'active' AND secret_enc IS NOT NULL
                                   AND cooldown_until IS NOT NULL AND cooldown_until > now())::BIGINT AS cooling
           FROM upstream_api_keys
          WHERE status <> 'revoked'
          GROUP BY upstream",
    )
    .fetch_all(pool)
    .await
    .context("estatísticas de chaves de provedores")?;
    let mut stats = HashMap::new();
    for row in rows {
        stats.insert(row.get("upstream"), (row.get("active"), row.get("cooling")));
    }
    Ok(stats)
}

async fn mark_key_success(pool: &PgPool, key_id: Uuid) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE upstream_api_keys
            SET last_used_at = now(),
                last_success_at = now(),
                consecutive_failures = 0,
                cooldown_until = NULL,
                last_error_code = NULL,
                last_error_at = NULL,
                updated_at = now()
          WHERE id = $1 AND status = 'active'",
    )
    .bind(key_id)
    .execute(pool)
    .await
    .context("atualizando sucesso de chave de provedor")?;
    Ok(())
}

async fn mark_key_failure(
    pool: &PgPool,
    key_id: Uuid,
    failure: KeyFailure,
) -> anyhow::Result<Option<DateTime<Utc>>> {
    let mut tx = pool
        .begin()
        .await
        .context("abrindo transação de cooldown de chave")?;
    let row = sqlx::query(
        "SELECT consecutive_failures
           FROM upstream_api_keys
          WHERE id = $1 AND status = 'active'
          FOR UPDATE",
    )
    .bind(key_id)
    .fetch_optional(&mut *tx)
    .await
    .context("consultando falhas da chave de provedor")?;
    let Some(row) = row else {
        return Ok(None);
    };
    let previous_failures: i32 = row.get("consecutive_failures");
    let cooldown_secs = failure.cooldown_secs(previous_failures);
    let cooldown_until: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE upstream_api_keys
            SET consecutive_failures = consecutive_failures + 1,
                last_used_at = now(),
                last_error_at = now(),
                last_error_code = $2,
                cooldown_until = now() + ($3::bigint * interval '1 second'),
                updated_at = now()
          WHERE id = $1 AND status = 'active'
          RETURNING cooldown_until",
    )
    .bind(key_id)
    .bind(failure.code())
    .bind(cooldown_secs)
    .fetch_one(&mut *tx)
    .await
    .context("gravando cooldown de chave de provedor")?;
    tx.commit().await.context("confirmando cooldown de chave")?;
    Ok(Some(cooldown_until))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_secret_and_label_and_builds_masked_hint() {
        assert_eq!(
            normalize_key_secret("  sk-test-1234567890  ").unwrap(),
            "sk-test-1234567890"
        );
        assert!(normalize_key_secret("short").is_err());
        assert!(normalize_key_secret("sk-test 1234567890").is_err());
        assert!(normalize_key_secret("sk-test\n1234567890").is_err());
        assert!(normalize_key_secret(&format!("sk-{}", "a".repeat(600))).is_err());
        assert_eq!(
            normalize_key_label("  Conta principal  ").unwrap(),
            "Conta principal"
        );
        assert!(normalize_key_label("   ").is_err());
        assert!(normalize_key_label(&"x".repeat(81)).is_err());
        assert!(normalize_key_label("bad\nlabel").is_err());

        let (prefix, last_four) = key_hint("sk-proj-abcdefgh1234");
        assert_eq!(prefix, "sk-pro");
        assert_eq!(last_four, "1234");
    }

    #[test]
    fn key_failure_classification_and_cooldends() {
        assert_eq!(
            KeyFailure::from_status(429, Some(42)),
            Some(KeyFailure::RateLimited {
                retry_after_secs: Some(42)
            })
        );
        assert_eq!(
            KeyFailure::from_status(401, None),
            Some(KeyFailure::Unauthorized)
        );
        assert_eq!(
            KeyFailure::from_status(403, None),
            Some(KeyFailure::Unauthorized)
        );
        assert_eq!(
            KeyFailure::from_status(402, None),
            Some(KeyFailure::QuotaExceeded)
        );
        assert_eq!(KeyFailure::from_status(400, None), None);
        assert_eq!(KeyFailure::from_status(500, None), None);

        let limited = KeyFailure::RateLimited {
            retry_after_secs: None,
        };
        assert_eq!(limited.cooldown_secs(0), 30);
        assert_eq!(limited.cooldown_secs(1), 60);
        assert_eq!(limited.cooldown_secs(4), 480);
        assert_eq!(limited.cooldown_secs(5), 600);
        assert_eq!(limited.cooldown_secs(10), 600);
        assert_eq!(
            KeyFailure::RateLimited {
                retry_after_secs: Some(120)
            }
            .cooldown_secs(0),
            120
        );
        assert_eq!(
            KeyFailure::RateLimited {
                retry_after_secs: Some(5000)
            }
            .cooldown_secs(0),
            900
        );
        assert_eq!(KeyFailure::Unauthorized.cooldown_secs(0), 300);
        assert_eq!(KeyFailure::QuotaExceeded.cooldown_secs(0), 300);
        assert_eq!(KeyFailure::Unauthorized.code(), "unauthorized");
        assert_eq!(KeyFailure::QuotaExceeded.code(), "quota_exceeded");
        assert_eq!(limited.code(), "rate_limited");
    }

    #[test]
    fn parses_retry_after_seconds_with_bounds() {
        assert_eq!(parse_retry_after(Some("45")), Some(45));
        assert_eq!(parse_retry_after(Some(" 0 ")), Some(1));
        assert_eq!(parse_retry_after(Some("9999")), Some(900));
        assert_eq!(
            parse_retry_after(Some("Wed, 21 Oct 2015 07:28:00 GMT")),
            None
        );
        assert_eq!(parse_retry_after(None), None);
    }

    #[test]
    fn pooled_key_debug_redacts_secret() {
        let key = PooledKey {
            id: Uuid::nil(),
            upstream: "openai".into(),
            label: "test".into(),
            source: "admin".into(),
            key_prefix: "sk-pro".into(),
            key_last_four: "1234".into(),
            secret: "sk-secret-value-should-not-appear".into(),
            cooldown_until: None,
            last_used_at: None,
        };
        let debug = format!("{key:?}");
        assert!(!debug.contains("sk-secret-value-should-not-appear"));
        assert!(debug.contains("<redacted>"));
    }
}
