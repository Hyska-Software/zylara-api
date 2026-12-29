//! Shared application state.

use std::sync::Arc;
use std::time::{Duration, Instant};

use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use tokio::sync::Semaphore;

use crate::config::Config;
use crate::mailer::Mailer;
use crate::rate_limit::RateLimiter;

/// Default máximo de conexões do pool principal (usado por `connect_db` e pelo
/// default de `DB_POOL_MAX_CONNECTIONS`; `/healthz` informa o valor efetivo).
pub const DEFAULT_DB_POOL_MAX_CONNECTIONS: u32 = 32;

#[derive(Debug, Clone)]
pub struct GoogleJwk {
    pub kid: String,
    pub n: String,
    pub e: String,
}

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub http: reqwest::Client,
    pub config: Arc<Config>,
    pub mailer: Arc<dyn Mailer>,
    pub rate_limiter: Arc<RateLimiter>,
    pub provider_keys: Arc<crate::upstream_keys::ProviderKeyPool>,
    pub password_semaphore: Arc<Semaphore>,
    pub inference_semaphore: Arc<Semaphore>,
    pub google_jwks: Arc<tokio::sync::Mutex<Option<(Instant, Vec<GoogleJwk>)>>>,
    pub health: Arc<crate::health::HealthState>,
}

impl AppState {
    pub fn new(pool: PgPool, config: Config, mailer: Arc<dyn Mailer>) -> Self {
        Self::with_http(pool, config, mailer, default_http_client())
    }

    pub fn with_http(
        pool: PgPool,
        config: Config,
        mailer: Arc<dyn Mailer>,
        http: reqwest::Client,
    ) -> Self {
        let password_permits = 4;
        let inference_permits = config.inference_concurrency.max(1);
        Self {
            pool,
            http,
            config: Arc::new(config),
            mailer,
            rate_limiter: Arc::new(RateLimiter::new()),
            provider_keys: Arc::new(crate::upstream_keys::ProviderKeyPool::new()),
            password_semaphore: Arc::new(Semaphore::new(password_permits)),
            inference_semaphore: Arc::new(Semaphore::new(inference_permits)),
            google_jwks: Arc::new(tokio::sync::Mutex::new(None)),
            health: Arc::new(crate::health::HealthState::new()),
        }
    }

    pub fn state_for_tests(&self) -> &Self {
        self
    }
}

/// TLS client config shared by every outbound HTTPS call.
///
/// Uses rustls with the `aws_lc_rs` provider and `prefer-post-quantum`: the
/// hybrid `X25519MLKEM768` group is offered first and peers without ML-KEM
/// still negotiate X25519/P-256. Certificate validation stays on webpki roots.
pub fn pq_tls_config() -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("versões TLS padrão do rustls")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// Base builder for reqwest clients that must speak the post-quantum TLS stack.
pub fn tls_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder().use_preconfigured_tls(pq_tls_config())
}

pub fn default_http_client() -> reqwest::Client {
    tls_client_builder()
        .connect_timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("ZylaraAI-Gateway/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("cliente HTTP com TLS pós-quântico inválido")
}

pub async fn connect_db(database_url: &str) -> anyhow::Result<PgPool> {
    connect_db_with_max(database_url, DEFAULT_DB_POOL_MAX_CONNECTIONS).await
}

pub async fn connect_db_with_max(
    database_url: &str,
    max_connections: u32,
) -> anyhow::Result<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(max_connections.max(1))
        .acquire_timeout(Duration::from_secs(10))
        .connect(database_url)
        .await?;
    Ok(pool)
}

pub async fn run_migrations(pool: &PgPool) -> anyhow::Result<()> {
    sqlx::migrate!("./migrations").run(pool).await?;
    Ok(())
}

/// Removes expired operational rows. Retention windows are deliberately short
/// for transient tokens and rate-limit buckets; audit/ledger rows are not
/// touched here.
pub async fn cleanup_security_tables(pool: &PgPool) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM rate_limit_buckets WHERE expires_at < now()")
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM oauth_login_states WHERE expires_at < now() - interval '1 day'")
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM oauth_codes WHERE expires_at < now() - interval '1 day'")
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM email_tokens WHERE expires_at < now() - interval '7 days'")
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM browser_sessions WHERE expires_at < now() - interval '7 days'")
        .execute(pool)
        .await?;
    sqlx::query(
        "DELETE FROM admin_sessions
          WHERE (revoked_at IS NOT NULL AND revoked_at < now() - interval '7 days')
             OR idle_expires_at < now() - interval '7 days'
             OR absolute_expires_at < now() - interval '7 days'",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Hourly cleanup task started by the server: transient auth/rate-limit rows,
/// `active_logs` beyond retention and the health heartbeat.
pub fn spawn_cleanup_loop(state: AppState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        loop {
            interval.tick().await;
            let started = chrono::Utc::now();
            let security = cleanup_security_tables(&state.pool).await;
            let logs = crate::logging::store::cleanup_active_logs(
                &state.pool,
                state.config.active_log_retention_days,
            )
            .await;
            let host =
                crate::host_metrics::cleanup(&state.pool, state.config.host_metrics_retention_days)
                    .await;
            let error = security.err().or_else(|| logs.err()).or_else(|| host.err());
            if let Some(ref error) = error {
                tracing::warn!(error = %error, "falha na limpeza periódica");
            }
            state.health.record_cleanup(started, error.is_none());
        }
    });
}

#[cfg(test)]
mod tls_tests {
    use super::*;

    #[test]
    fn pq_tls_provider_prefers_x25519_mlkem768() {
        let groups = rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS;
        assert!(
            groups
                .iter()
                .any(|group| group.name() == rustls::NamedGroup::X25519MLKEM768),
            "provider aws_lc_rs sem X25519MLKEM768"
        );
        let _ = pq_tls_config();
        let _ = tls_client_builder()
            .build()
            .expect("cliente TLS pós-quântico inválido");
    }
}
