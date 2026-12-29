//! Runtime configuration loaded from environment variables plus the embedded
//! operational files `config/upstreams.toml` and `config/credit_packs.json`.
//!
//! Nothing here declares model prices: prices come from the upstream catalog
//! sync and live in Postgres.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;

use anyhow::{bail, Context, Result};
use chrono_tz::Tz;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::crypto::Crypto;

pub const DEFAULT_UPSTREAMS_TOML: &str = include_str!("../config/upstreams.toml");
pub const DEFAULT_CREDIT_PACKS_JSON: &str = include_str!("../config/credit_packs.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    Development,
    Production,
}

impl Environment {
    pub fn from_env() -> Self {
        match std::env::var("APP_ENV")
            .ok()
            .map(|value| value.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("production" | "prod") => Self::Production,
            _ => Self::Development,
        }
    }

    pub fn is_production(self) -> bool {
        matches!(self, Self::Production)
    }
}

/// Daily model-catalog sync: 19:00 (7 PM) in `America/Sao_Paulo` by default.
/// Override with `CATALOG_SYNC_HOUR` (0-23) and `SYNC_TIMEZONE` (IANA).
pub const DEFAULT_CATALOG_SYNC_HOUR: u32 = 19;
/// Daily price sync (models.dev): 20:00 (8 PM) in `America/Sao_Paulo` by default.
/// Override with `PRICE_SYNC_HOUR` (0-23) and `SYNC_TIMEZONE` (IANA).
pub const DEFAULT_PRICE_SYNC_HOUR: u32 = 20;
pub const DEFAULT_SYNC_TIMEZONE: &str = "America/Sao_Paulo";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpSecurity {
    None,
    StartTls,
    Tls,
}

/// One credit represents US$ 0.00093 of provider list cost (1,000 credits = US$ 0.93).
pub const DEFAULT_CREDIT_VALUE_MICRO_USD: i64 = 930;
/// Upper bound for one pack/plan grant, in whole credits.
pub const MAX_CREDIT_PACK_CREDITS: i64 = 100_000_000;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CreditPack {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub amount_cents: i64,
    /// Whole credits granted by this pack.
    pub credits: i64,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CreditPlan {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub amount_cents: i64,
    /// Whole credits granted per monthly quota. Monthly plans grant it on each
    /// paid monthly invoice; yearly plans grant the first quota on the paid
    /// annual invoice and the remaining eleven quotas monthly while active.
    pub credits: i64,
    #[serde(default = "default_credit_plan_interval")]
    pub interval: String,
    /// Total seats (owner included) for business plans; `None` is an individual plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_members: Option<i64>,
}

impl CreditPlan {
    /// Yearly plans are billed once a year but keep the same monthly credit quota.
    pub fn is_yearly(&self) -> bool {
        self.interval == "year"
    }
}

fn default_credit_plan_interval() -> String {
    "month".to_string()
}

fn default_credit_value_micro_usd() -> i64 {
    DEFAULT_CREDIT_VALUE_MICRO_USD
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreditPacksFile {
    pub currency: String,
    #[serde(default = "default_credit_value_micro_usd")]
    pub credit_value_micro_usd: i64,
    pub packs: Vec<CreditPack>,
    #[serde(default)]
    pub plans: Vec<CreditPlan>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct UpstreamConfig {
    pub id: String,
    /// Disabled upstreams stay configured (models are listed as disabled and
    /// inference is rejected) but they are skipped by catalog/price sync.
    #[serde(default = "default_upstream_enabled")]
    pub enabled: bool,
    pub protocol: String,
    pub base_url: String,
    pub models_url: String,
    /// models.dev provider bucket (`openai`, `anthropic`, `google`, `deepseek`,
    /// `moonshotai`) — the same price/capability source the app's catalog uses.
    #[serde(default)]
    pub models_dev_provider: String,
    pub api_key_env: String,
}

fn default_upstream_enabled() -> bool {
    true
}

/// Default models.dev bucket for an upstream id (`moonshot` is `moonshotai` there).
pub fn default_models_dev_provider(upstream_id: &str) -> &str {
    match upstream_id {
        "moonshot" => "moonshotai",
        other => other,
    }
}

impl UpstreamConfig {
    /// models.dev bucket used to price this upstream.
    pub fn models_dev_provider(&self) -> &str {
        let configured = self.models_dev_provider.trim();
        if configured.is_empty() {
            default_models_dev_provider(&self.id)
        } else {
            configured
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct UpstreamsFile {
    #[serde(default)]
    pub upstreams: Vec<UpstreamConfig>,
}

/// Fully resolved runtime configuration.
#[derive(Clone)]
pub struct Config {
    pub environment: Environment,
    pub bind_addr: String,
    pub database_url: String,
    /// Maximum connections used by the main Postgres pool (`connect_db_with_max`).
    pub db_pool_max_connections: u32,
    pub public_api_url: String,
    pub public_web_url: String,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_security: SmtpSecurity,
    pub email_from: String,
    pub google_client_id: Option<String>,
    pub google_client_secret: Option<String>,
    pub google_auth_url: String,
    pub google_token_url: String,
    pub google_jwks_url: String,
    pub google_redirect_url: String,
    pub stripe_secret_key: Option<String>,
    pub stripe_webhook_secret: Option<String>,
    pub stripe_api_url: String,
    pub stripe_success_url: String,
    pub stripe_cancel_url: String,
    pub stripe_portal_return_url: String,
    pub stripe_automatic_tax: bool,
    /// models.dev catalog URL (prices and capabilities, same feed as the app).
    pub models_dev_url: String,
    /// Hour (0-23) of the daily catalog (models) sync in `sync_tz`.
    pub catalog_sync_hour: u32,
    /// Hour (0-23) of the daily price sync (models.dev) in `sync_tz`.
    pub price_sync_hour: u32,
    /// IANA timezone of both daily syncs.
    pub sync_tz: Tz,
    pub hold_ttl_secs: i64,
    pub credit_currency: String,
    /// Provider-cost value of one credit, in micro-USD (930 = US$ 0.00093).
    pub credit_value_micro_usd: i64,
    pub credit_packs: Vec<CreditPack>,
    pub credit_plans: Vec<CreditPlan>,
    pub upstreams: Vec<UpstreamConfig>,
    /// upstream API keys resolved from the environment (or tests) at startup.
    pub upstream_keys: HashMap<String, String>,
    pub inference_rpm: u32,
    pub login_rpm: u32,
    pub oauth_rpm: u32,
    pub mutation_rpm: u32,
    /// Máximo de falhas de login admin por IP e por prefixo de chave na janela.
    pub admin_login_max_attempts: u32,
    /// Janela (segundos) do rate limit de login admin.
    pub admin_login_window_secs: i64,
    /// Tempo de bloqueio persistido após esgotar as tentativas de um admin.
    pub admin_lockout_secs: i64,
    /// Inatividade máxima de uma sessão admin antes de expirar.
    pub admin_session_idle_secs: i64,
    /// Validade absoluta de uma sessão admin.
    pub admin_session_absolute_secs: i64,
    /// Janela em que uma reautenticação recente autoriza ações críticas.
    pub admin_reauth_secs: i64,
    /// Redes autorizadas a alcançar `/v1/admin/*`; vazio libera qualquer IP.
    pub admin_allowed_cidrs: Vec<IpNet>,
    pub streaming_idle_timeout_secs: u64,
    pub streaming_total_timeout_secs: u64,
    pub non_streaming_timeout_secs: u64,
    pub inference_concurrency: usize,
    /// Dias de retenção dos logs operacionais em `active_logs`.
    pub active_log_retention_days: i64,
    /// Requisições por minuto (por IP) permitidas em `GET /healthz`; 0 desativa.
    pub health_rpm: u32,
    /// Intervalo (segundos) do ciclo de avaliação de alertas de monitoramento.
    pub monitoring_eval_interval_secs: i64,
    /// Intervalo mínimo entre notificações repetidas de um alerta aberto.
    pub monitoring_alert_cooldown_secs: i64,
    /// Destinatários opcionais dos alertas; vazio desativa o canal de e-mail.
    pub monitoring_alert_emails: Vec<String>,
    /// Webhook opcional (JSON) dos alertas; `None` desativa o canal.
    pub monitoring_alert_webhook_url: Option<String>,
    /// URL interna do node_exporter (ex.: `http://node-exporter:9100/metrics`).
    pub host_metrics_url: Option<String>,
    /// Intervalo (segundos) entre coletas de métricas do host/VPS.
    pub host_metrics_interval_secs: i64,
    /// Retenção (dias) das amostras de métricas do host/VPS.
    pub host_metrics_retention_days: i64,
    pub price_max_change_factor: f64,
    pub trusted_proxy_cidrs: Vec<IpNet>,
    pub crypto: Crypto,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("environment", &self.environment)
            .field("bind_addr", &self.bind_addr)
            .field("public_api_url", &self.public_api_url)
            .field("public_web_url", &self.public_web_url)
            .field("smtp_host", &self.smtp_host)
            .field("smtp_security", &self.smtp_security)
            .field("google_configured", &self.google_configured())
            .field("stripe_configured", &self.stripe_configured())
            .field("upstreams", &self.upstreams.len())
            .field("trusted_proxy_cidrs", &self.trusted_proxy_cidrs.len())
            .field("secrets", &"<redacted>")
            .finish()
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn env_or(key: &str, default: &str) -> String {
    env_non_empty(key).unwrap_or_else(|| default.to_string())
}

fn env_u64(key: &str, default: u64) -> u64 {
    env_non_empty(key)
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(default)
}

fn env_u32(key: &str, default: u32) -> u32 {
    env_non_empty(key)
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(default)
}

fn env_i64(key: &str, default: i64) -> i64 {
    env_non_empty(key)
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(default)
}

fn env_bool(key: &str, default: bool) -> bool {
    env_non_empty(key)
        .map(|value| {
            matches!(
                value.to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(default)
}

fn trim_slash(value: &str) -> String {
    value.trim_end_matches('/').to_string()
}

/// Parses an IANA timezone name (`America/Sao_Paulo`, `UTC`, ...).
pub fn parse_sync_timezone(raw: &str) -> Result<Tz> {
    let trimmed = raw.trim();
    trimmed.parse::<Tz>().map_err(|_| {
        anyhow::anyhow!(
            "SYNC_TIMEZONE inválido: `{raw}` (use um nome IANA, ex.: America/Sao_Paulo ou UTC)"
        )
    })
}

/// Reads an hour-of-day env var (0-23).
fn env_hour(key: &str, default: u32) -> Result<u32> {
    let raw = env_u64(key, default as u64);
    anyhow::ensure!(raw <= 23, "{key} inválido (0-23): {raw}");
    Ok(raw as u32)
}

fn parse_smtp_security(raw: &str) -> Result<SmtpSecurity> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" => Ok(SmtpSecurity::None),
        "starttls" => Ok(SmtpSecurity::StartTls),
        "tls" | "ssl" => Ok(SmtpSecurity::Tls),
        other => bail!("SMTP_SECURITY inválido: `{other}` (use none, starttls ou tls)"),
    }
}

fn parse_monitoring_alert_emails(raw: Option<String>) -> Result<Vec<String>> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let mut emails = Vec::new();
    for part in raw.split(',') {
        let email = part.trim();
        if email.is_empty() {
            continue;
        }
        let valid = email.len() <= 254
            && !email
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
            && email.split_once('@').is_some_and(|(local, domain)| {
                !local.is_empty() && !domain.is_empty() && !domain.contains('@')
            });
        anyhow::ensure!(
            valid,
            "MONITORING_ALERT_EMAILS contém endereço inválido (use endereços separados por vírgula)"
        );
        let normalized = email.to_ascii_lowercase();
        if !emails.contains(&normalized) {
            emails.push(normalized);
        }
    }
    anyhow::ensure!(
        emails.len() <= 10,
        "MONITORING_ALERT_EMAILS aceita no máximo 10 destinatários"
    );
    Ok(emails)
}

fn parse_monitoring_webhook_url(raw: Option<String>) -> Result<Option<String>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let url = url::Url::parse(&raw).context("MONITORING_ALERT_WEBHOOK_URL inválida")?;
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https"),
        "MONITORING_ALERT_WEBHOOK_URL precisa usar http ou https"
    );
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none(),
        "MONITORING_ALERT_WEBHOOK_URL não pode conter credenciais embutidas"
    );
    Ok(Some(raw))
}

fn parse_host_metrics_url(raw: Option<String>) -> Result<Option<String>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let url = url::Url::parse(&raw).context("HOST_METRICS_URL inválida")?;
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https"),
        "HOST_METRICS_URL precisa usar http ou https"
    );
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none(),
        "HOST_METRICS_URL não pode conter credenciais embutidas"
    );
    Ok(Some(raw))
}

fn require_https(label: &str, raw: &str) -> Result<()> {
    let url = url::Url::parse(raw).with_context(|| format!("{label} não é uma URL válida"))?;
    if url.scheme() != "https" {
        bail!("{label} precisa usar https em produção: {raw}");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("{label} não pode conter credenciais embutidas na URL");
    }
    Ok(())
}

/// Public origins must be bare origins: no path other than `/`, query,
/// fragment, userinfo or trailing slash noise.
fn require_https_origin(label: &str, raw: &str) -> Result<()> {
    require_https(label, raw)?;
    let url = url::Url::parse(raw).with_context(|| format!("{label} não é uma URL válida"))?;
    if !url.username().is_empty() || url.password().is_some() {
        bail!("{label} não pode conter credenciais embutidas na URL");
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        bail!("{label} precisa ser apenas a origem (sem path, query ou fragmento): {raw}");
    }
    Ok(())
}

fn same_origin_str(left: &url::Url, right: &url::Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

fn parse_cidrs_named(name: &str, raw: Option<String>) -> Result<Vec<IpNet>> {
    let mut cidrs = Vec::new();
    let Some(raw) = raw else {
        return Ok(cidrs);
    };
    for part in raw
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        let net: IpNet = part
            .parse()
            .with_context(|| format!("{name} inválido: `{part}`"))?;
        cidrs.push(net);
    }
    Ok(cidrs)
}

fn parse_cidrs(raw: Option<String>) -> Result<Vec<IpNet>> {
    parse_cidrs_named("TRUSTED_PROXY_CIDRS", raw)
}

/// Requires exactly one `sslmode=verify-full` query parameter; duplicated or
/// conflicting values are rejected so the effective driver mode cannot differ.
fn database_uses_verify_full(database_url: &str) -> bool {
    let Ok(url) = url::Url::parse(database_url) else {
        return false;
    };
    let modes: Vec<String> = url
        .query_pairs()
        .filter(|(key, _)| key == "sslmode")
        .map(|(_, value)| value.to_string())
        .collect();
    modes.len() == 1 && modes[0] == "verify-full"
}

impl Config {
    /// Loads configuration from the process environment.
    pub fn from_env() -> Result<Self> {
        let public_api_url = trim_slash(&env_or("PUBLIC_API_URL", "http://localhost:8080"));
        let public_web_url = trim_slash(&env_or("PUBLIC_WEB_URL", "https://zylara.dev"));
        let upstreams = load_upstreams(
            env_non_empty("UPSTREAMS_CONFIG_PATH")
                .map(|path| Path::new(&path).to_path_buf())
                .as_deref(),
        )?;
        let credit_catalog = load_credit_packs(
            env_non_empty("CREDIT_PACKS_PATH")
                .map(|path| Path::new(&path).to_path_buf())
                .as_deref(),
        )?;
        let credit_currency = credit_catalog.currency;
        let credit_value_micro_usd = credit_catalog.credit_value_micro_usd;
        let credit_packs = credit_catalog.packs;
        let credit_plans = credit_catalog.plans;

        let mut upstream_keys = HashMap::new();
        for upstream in &upstreams {
            if let Some(key) = env_non_empty(&upstream.api_key_env) {
                upstream_keys.insert(upstream.id.clone(), key);
            }
        }

        let google_redirect_url = env_or(
            "GOOGLE_REDIRECT_URL",
            &format!("{public_api_url}/auth/google/callback"),
        );
        let stripe_success_url = env_or(
            "STRIPE_SUCCESS_URL",
            &format!(
                "{public_web_url}/billing?checkout=success&session_id={{CHECKOUT_SESSION_ID}}"
            ),
        );
        let stripe_cancel_url = env_or(
            "STRIPE_CANCEL_URL",
            &format!("{public_web_url}/billing?checkout=cancel"),
        );
        let stripe_portal_return_url =
            env_or("STRIPE_PORTAL_RETURN_URL", &format!("{public_web_url}/billing"));
        let catalog_sync_hour = env_hour("CATALOG_SYNC_HOUR", DEFAULT_CATALOG_SYNC_HOUR)?;
        let price_sync_hour = env_hour("PRICE_SYNC_HOUR", DEFAULT_PRICE_SYNC_HOUR)?;
        let sync_tz = parse_sync_timezone(&env_or("SYNC_TIMEZONE", DEFAULT_SYNC_TIMEZONE))?;
        let environment = Environment::from_env();
        let smtp_security = parse_smtp_security(&env_or("SMTP_SECURITY", "none"))?;
        let trusted_proxy_cidrs = parse_cidrs(env_non_empty("TRUSTED_PROXY_CIDRS"))?;
        let admin_allowed_cidrs =
            parse_cidrs_named("ADMIN_ALLOWED_CIDRS", env_non_empty("ADMIN_ALLOWED_CIDRS"))?;
        let admin_login_max_attempts = env_u32("ADMIN_LOGIN_MAX_ATTEMPTS", 5);
        let admin_login_window_secs = env_i64("ADMIN_LOGIN_WINDOW_SECS", 900);
        let admin_lockout_secs = env_i64("ADMIN_LOCKOUT_SECS", 900);
        let admin_session_idle_secs = env_i64("ADMIN_SESSION_IDLE_SECS", 900);
        let admin_session_absolute_secs = env_i64("ADMIN_SESSION_ABSOLUTE_SECS", 8 * 60 * 60);
        let admin_reauth_secs = env_i64("ADMIN_REAUTH_SECS", 300);
        let price_max_change_factor = env_non_empty("PRICE_MAX_CHANGE_FACTOR")
            .map(|raw| raw.parse::<f64>())
            .transpose()
            .context("PRICE_MAX_CHANGE_FACTOR inválido")?
            .unwrap_or(5.0);
        anyhow::ensure!(
            price_max_change_factor.is_finite() && price_max_change_factor > 1.0,
            "PRICE_MAX_CHANGE_FACTOR precisa ser um número finito maior que 1"
        );

        let active_log_retention_days = env_i64("ACTIVE_LOG_RETENTION_DAYS", 30);
        anyhow::ensure!(
            (1..=3650).contains(&active_log_retention_days),
            "ACTIVE_LOG_RETENTION_DAYS inválido (use 1 a 3650 dias): {active_log_retention_days}"
        );
        let health_rpm = env_u32("HEALTH_RPM", 120);
        let monitoring_eval_interval_secs = env_i64("MONITORING_EVAL_INTERVAL_SECS", 60);
        let monitoring_alert_cooldown_secs = env_i64("MONITORING_ALERT_COOLDOWN_SECS", 1800);
        let monitoring_alert_emails =
            parse_monitoring_alert_emails(env_non_empty("MONITORING_ALERT_EMAILS"))?;
        let monitoring_alert_webhook_url =
            parse_monitoring_webhook_url(env_non_empty("MONITORING_ALERT_WEBHOOK_URL"))?;
        let host_metrics_url = parse_host_metrics_url(env_non_empty("HOST_METRICS_URL"))?;
        let host_metrics_interval_secs = env_i64("HOST_METRICS_INTERVAL_SECS", 10);
        let host_metrics_retention_days = env_i64("HOST_METRICS_RETENTION_DAYS", 30);

        let active_key_id_env = env_non_empty("DATA_ENCRYPTION_ACTIVE_KEY_ID");
        if environment.is_production() && active_key_id_env.is_none() {
            bail!("DATA_ENCRYPTION_ACTIVE_KEY_ID é obrigatório em produção");
        }
        let crypto = match (
            env_non_empty("DATA_ENCRYPTION_KEYS"),
            env_non_empty("BLIND_INDEX_KEY"),
        ) {
            (Some(keys_raw), Some(blind_raw)) => {
                Crypto::from_env_strings(&keys_raw, active_key_id_env.as_deref(), &blind_raw)
                    .context("configurando criptografia de campos")?
            }
            _ if environment.is_production() => {
                bail!("DATA_ENCRYPTION_KEYS e BLIND_INDEX_KEY são obrigatórios em produção")
            }
            _ => {
                tracing::warn!(
                    "DATA_ENCRYPTION_KEYS/BLIND_INDEX_KEY ausentes; usando chaves de desenvolvimento"
                );
                Crypto::development()
            }
        };
        if environment.is_production() && crypto.is_development_keyring() {
            bail!("o keyring de desenvolvimento não pode ser usado em produção");
        }

        let config = Self {
            environment,
            bind_addr: env_or("API_BIND_ADDR", "0.0.0.0:8080"),
            database_url: env_or(
                "DATABASE_URL",
                "postgres://zylara:zylara_dev@localhost:5432/zylara",
            ),
            db_pool_max_connections: env_u32("DB_POOL_MAX_CONNECTIONS", 32),
            public_api_url,
            public_web_url,
            smtp_host: env_or("SMTP_HOST", "localhost"),
            smtp_port: env_u64("SMTP_PORT", 1025) as u16,
            smtp_security,
            email_from: env_or("EMAIL_FROM", "ZylaraAI <no-reply@zylara.dev>"),
            google_client_id: env_non_empty("GOOGLE_CLIENT_ID"),
            google_client_secret: env_non_empty("GOOGLE_CLIENT_SECRET"),
            google_auth_url: env_or(
                "GOOGLE_AUTH_URL",
                "https://accounts.google.com/o/oauth2/v2/auth",
            ),
            google_token_url: env_or("GOOGLE_TOKEN_URL", "https://oauth2.googleapis.com/token"),
            google_jwks_url: env_or(
                "GOOGLE_JWKS_URL",
                "https://www.googleapis.com/oauth2/v3/certs",
            ),
            google_redirect_url,
            stripe_secret_key: env_non_empty("STRIPE_SECRET_KEY"),
            stripe_webhook_secret: env_non_empty("STRIPE_WEBHOOK_SECRET"),
            stripe_api_url: trim_slash(&env_or("STRIPE_API_URL", "https://api.stripe.com")),
            stripe_success_url,
            stripe_cancel_url,
            stripe_portal_return_url,
            stripe_automatic_tax: env_bool("STRIPE_AUTOMATIC_TAX", true),
            models_dev_url: env_or(
                "MODELS_DEV_URL",
                crate::models::models_dev::DEFAULT_MODELS_DEV_URL,
            ),
            catalog_sync_hour,
            price_sync_hour,
            sync_tz,
            hold_ttl_secs: env_i64("HOLD_TTL_SECS", 35 * 60),
            credit_currency,
            credit_value_micro_usd,
            credit_packs,
            credit_plans,
            upstreams,
            upstream_keys,
            inference_rpm: env_u32("INFERENCE_RPM", 120),
            login_rpm: env_u32("LOGIN_RPM", 30),
            oauth_rpm: env_u32("OAUTH_RPM", 60),
            mutation_rpm: env_u32("MUTATION_RPM", 60),
            admin_login_max_attempts,
            admin_login_window_secs,
            admin_lockout_secs,
            admin_session_idle_secs,
            admin_session_absolute_secs,
            admin_reauth_secs,
            admin_allowed_cidrs,
            streaming_idle_timeout_secs: env_u64("STREAMING_IDLE_TIMEOUT_SECS", 120),
            streaming_total_timeout_secs: env_u64("STREAMING_TOTAL_TIMEOUT_SECS", 1800),
            non_streaming_timeout_secs: env_u64("NON_STREAMING_TIMEOUT_SECS", 120),
            inference_concurrency: env_u64("INFERENCE_CONCURRENCY", 64).max(1) as usize,
            active_log_retention_days,
            health_rpm,
            monitoring_eval_interval_secs,
            monitoring_alert_cooldown_secs,
            monitoring_alert_emails,
            monitoring_alert_webhook_url,
            host_metrics_url,
            host_metrics_interval_secs,
            host_metrics_retention_days,
            price_max_change_factor,
            trusted_proxy_cidrs,
            crypto,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn is_production(&self) -> bool {
        self.environment.is_production()
    }

    /// Nome público do ambiente exposto no healthcheck (`production`/`development`).
    pub fn environment_name(&self) -> &'static str {
        if self.is_production() {
            "production"
        } else {
            "development"
        }
    }

    fn validate_admin(&self) -> Result<()> {
        anyhow::ensure!(
            self.admin_login_max_attempts > 0,
            "ADMIN_LOGIN_MAX_ATTEMPTS precisa ser maior que zero"
        );
        anyhow::ensure!(
            self.admin_login_window_secs > 0,
            "ADMIN_LOGIN_WINDOW_SECS precisa ser maior que zero"
        );
        anyhow::ensure!(
            self.admin_lockout_secs > 0,
            "ADMIN_LOCKOUT_SECS precisa ser maior que zero"
        );
        anyhow::ensure!(
            self.admin_session_idle_secs > 0,
            "ADMIN_SESSION_IDLE_SECS precisa ser maior que zero"
        );
        anyhow::ensure!(
            self.admin_session_absolute_secs >= self.admin_session_idle_secs,
            "ADMIN_SESSION_ABSOLUTE_SECS precisa ser maior ou igual a ADMIN_SESSION_IDLE_SECS"
        );
        anyhow::ensure!(
            self.admin_session_absolute_secs <= 24 * 60 * 60,
            "ADMIN_SESSION_ABSOLUTE_SECS não pode passar de 24 horas"
        );
        anyhow::ensure!(
            self.admin_reauth_secs > 0 && self.admin_reauth_secs <= self.admin_session_idle_secs,
            "ADMIN_REAUTH_SECS precisa estar entre 1 e ADMIN_SESSION_IDLE_SECS"
        );
        Ok(())
    }

    fn validate_monitoring(&self) -> Result<()> {
        anyhow::ensure!(
            (15..=3600).contains(&self.monitoring_eval_interval_secs),
            "MONITORING_EVAL_INTERVAL_SECS inválido (use 15 a 3600 segundos)"
        );
        anyhow::ensure!(
            (60..=86400).contains(&self.monitoring_alert_cooldown_secs),
            "MONITORING_ALERT_COOLDOWN_SECS inválido (use 60 a 86400 segundos)"
        );
        anyhow::ensure!(
            self.monitoring_alert_cooldown_secs >= self.monitoring_eval_interval_secs,
            "MONITORING_ALERT_COOLDOWN_SECS precisa ser maior ou igual a MONITORING_EVAL_INTERVAL_SECS"
        );
        anyhow::ensure!(
            self.monitoring_alert_emails.len() <= 10,
            "MONITORING_ALERT_EMAILS aceita no máximo 10 destinatários"
        );
        if let Some(webhook) = &self.monitoring_alert_webhook_url {
            let parsed =
                url::Url::parse(webhook).context("MONITORING_ALERT_WEBHOOK_URL inválida")?;
            anyhow::ensure!(
                matches!(parsed.scheme(), "http" | "https"),
                "MONITORING_ALERT_WEBHOOK_URL precisa usar http ou https"
            );
            anyhow::ensure!(
                parsed.username().is_empty() && parsed.password().is_none(),
                "MONITORING_ALERT_WEBHOOK_URL não pode conter credenciais embutidas"
            );
            if self.is_production() {
                require_https("MONITORING_ALERT_WEBHOOK_URL", webhook)?;
            }
        }
        anyhow::ensure!(
            (10..=3600).contains(&self.host_metrics_interval_secs),
            "HOST_METRICS_INTERVAL_SECS inválido (use 10 a 3600 segundos)"
        );
        anyhow::ensure!(
            (1..=365).contains(&self.host_metrics_retention_days),
            "HOST_METRICS_RETENTION_DAYS inválido (use 1 a 365 dias)"
        );
        if let Some(url) = &self.host_metrics_url {
            let parsed = url::Url::parse(url).context("HOST_METRICS_URL inválida")?;
            anyhow::ensure!(
                matches!(parsed.scheme(), "http" | "https"),
                "HOST_METRICS_URL precisa usar http ou https"
            );
            anyhow::ensure!(
                parsed.username().is_empty() && parsed.password().is_none(),
                "HOST_METRICS_URL não pode conter credenciais embutidas"
            );
        }
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        self.validate_admin()?;
        self.validate_monitoring()?;
        anyhow::ensure!(
            (5..=80).contains(&self.db_pool_max_connections),
            "DB_POOL_MAX_CONNECTIONS inválido (use 5 a 80 conexões)"
        );
        if !self.is_production() {
            return Ok(());
        }
        require_https_origin("PUBLIC_API_URL", &self.public_api_url)?;
        require_https_origin("PUBLIC_WEB_URL", &self.public_web_url)?;
        require_https("GOOGLE_AUTH_URL", &self.google_auth_url)?;
        require_https("GOOGLE_TOKEN_URL", &self.google_token_url)?;
        require_https("GOOGLE_JWKS_URL", &self.google_jwks_url)?;
        require_https("GOOGLE_REDIRECT_URL", &self.google_redirect_url)?;
        require_https("STRIPE_API_URL", &self.stripe_api_url)?;
        require_https("STRIPE_SUCCESS_URL", &self.stripe_success_url)?;
        require_https("STRIPE_CANCEL_URL", &self.stripe_cancel_url)?;
        require_https("STRIPE_PORTAL_RETURN_URL", &self.stripe_portal_return_url)?;
        require_https("MODELS_DEV_URL", &self.models_dev_url)?;
        let api_url =
            url::Url::parse(&self.public_api_url).with_context(|| "PUBLIC_API_URL inválida")?;
        let google_redirect = url::Url::parse(&self.google_redirect_url)
            .with_context(|| "GOOGLE_REDIRECT_URL inválida")?;
        if !same_origin_str(&api_url, &google_redirect)
            || google_redirect.path() != "/auth/google/callback"
            || google_redirect.query().is_some()
            || google_redirect.fragment().is_some()
            || !google_redirect.username().is_empty()
            || google_redirect.password().is_some()
        {
            bail!(
                "GOOGLE_REDIRECT_URL precisa ser {}/auth/google/callback",
                self.public_api_url
            );
        }
        for upstream in &self.upstreams {
            require_https(
                &format!("upstream {}.base_url", upstream.id),
                &upstream.base_url,
            )?;
            require_https(
                &format!("upstream {}.models_url", upstream.id),
                &upstream.models_url,
            )?;
        }
        if self.smtp_security == SmtpSecurity::None {
            bail!("SMTP_SECURITY precisa usar starttls ou tls em produção");
        }
        if !database_uses_verify_full(&self.database_url) {
            bail!("DATABASE_URL precisa usar exatamente um sslmode=verify-full em produção");
        }
        if self.database_url.contains("zylara_dev") {
            bail!("DATABASE_URL não pode usar as credenciais de desenvolvimento em produção");
        }
        if self.crypto.is_development_keyring() {
            bail!("o keyring de desenvolvimento não pode ser usado em produção");
        }
        if self.login_rpm == 0
            || self.inference_rpm == 0
            || self.oauth_rpm == 0
            || self.mutation_rpm == 0
        {
            bail!("LOGIN_RPM, INFERENCE_RPM, OAUTH_RPM e MUTATION_RPM precisam ser maiores que zero em produção");
        }
        if self.stripe_secret_key.is_some() && self.stripe_webhook_secret.is_none() {
            bail!("STRIPE_WEBHOOK_SECRET é obrigatório quando o Stripe está configurado");
        }
        if self.google_client_id.is_some() != self.google_client_secret.is_some() {
            bail!("GOOGLE_CLIENT_ID e GOOGLE_CLIENT_SECRET devem ser configurados juntos");
        }
        Ok(())
    }

    pub fn google_configured(&self) -> bool {
        self.google_client_id.is_some() && self.google_client_secret.is_some()
    }

    pub fn stripe_configured(&self) -> bool {
        self.stripe_secret_key.is_some()
    }

    /// Canonical origin of the public website (`PUBLIC_WEB_URL`), without a
    /// trailing slash. Used for CORS, CSP `form-action` and post-login returns.
    pub fn public_web_origin(&self) -> Option<String> {
        let url = url::Url::parse(&self.public_web_url).ok()?;
        if !matches!(url.scheme(), "http" | "https") {
            return None;
        }
        Some(url.origin().ascii_serialization())
    }

    /// Origins allowed to call the JSON API with browser credentials. In
    /// development only, the Vite dev server origins are also accepted.
    pub fn allowed_origins(&self) -> Vec<String> {
        let mut origins: Vec<String> = Vec::new();
        let mut push = |raw: &str| {
            let Ok(url) = url::Url::parse(raw.trim()) else {
                return;
            };
            if !matches!(url.scheme(), "http" | "https") {
                return;
            }
            let origin = url.origin().ascii_serialization();
            if !origins.contains(&origin) {
                origins.push(origin);
            }
        };
        push(&self.public_web_url);
        push(&self.public_api_url);
        if !self.is_production() {
            push("http://localhost:5173");
            push("http://127.0.0.1:5173");
        }
        origins
    }

    pub fn is_allowed_origin(&self, raw: &str) -> bool {
        let Ok(url) = url::Url::parse(raw.trim()) else {
            return false;
        };
        if !matches!(url.scheme(), "http" | "https") {
            return false;
        }
        let origin = url.origin().ascii_serialization();
        self.allowed_origins()
            .iter()
            .any(|allowed| allowed == &origin)
    }

    pub fn upstream(&self, id: &str) -> Option<&UpstreamConfig> {
        self.upstreams.iter().find(|upstream| upstream.id == id)
    }

    /// Whether an upstream is configured and enabled for inference and sync.
    pub fn upstream_enabled(&self, id: &str) -> bool {
        self.upstream(id).is_some_and(|upstream| upstream.enabled)
    }

    pub fn upstream_key(&self, upstream_id: &str) -> Option<&str> {
        self.upstream_keys
            .get(upstream_id)
            .map(String::as_str)
            .filter(|key| !key.is_empty())
    }

    pub fn pack(&self, id: &str) -> Option<&CreditPack> {
        self.credit_packs.iter().find(|pack| pack.id == id)
    }

    pub fn plan(&self, id: &str) -> Option<&CreditPlan> {
        self.credit_plans.iter().find(|plan| plan.id == id)
    }

    /// Test-friendly constructor with explicit values.
    #[allow(clippy::too_many_arguments)]
    pub fn for_tests(
        public_api_url: &str,
        database_url: &str,
        upstreams: Vec<UpstreamConfig>,
        upstream_keys: HashMap<String, String>,
    ) -> Self {
        let public_api_url = trim_slash(public_api_url);
        let public_web_url = "http://localhost:3000".to_string();
        let packs: CreditPacksFile =
            serde_json::from_str(DEFAULT_CREDIT_PACKS_JSON).expect("embedded packs");
        Self {
            environment: Environment::Development,
            bind_addr: "127.0.0.1:0".into(),
            database_url: database_url.to_string(),
            db_pool_max_connections: 32,
            public_api_url: public_api_url.clone(),
            public_web_url: public_web_url.clone(),
            smtp_host: "localhost".into(),
            smtp_port: 1025,
            smtp_security: SmtpSecurity::None,
            email_from: "ZylaraAI <no-reply@zylara.test>".into(),
            google_client_id: None,
            google_client_secret: None,
            google_auth_url: "https://accounts.google.com/o/oauth2/v2/auth".into(),
            google_token_url: "https://oauth2.googleapis.com/token".into(),
            google_jwks_url: "https://www.googleapis.com/oauth2/v3/certs".into(),
            google_redirect_url: format!("{public_api_url}/auth/google/callback"),
            stripe_secret_key: None,
            stripe_webhook_secret: None,
            stripe_api_url: "https://api.stripe.com".into(),
            stripe_success_url: format!(
                "{public_web_url}/billing?checkout=success&session_id={{CHECKOUT_SESSION_ID}}"
            ),
            stripe_cancel_url: format!("{public_web_url}/billing?checkout=cancel"),
            stripe_portal_return_url: format!("{public_web_url}/billing"),
            stripe_automatic_tax: false,
            models_dev_url: crate::models::models_dev::DEFAULT_MODELS_DEV_URL.to_string(),
            catalog_sync_hour: DEFAULT_CATALOG_SYNC_HOUR,
            price_sync_hour: DEFAULT_PRICE_SYNC_HOUR,
            sync_tz: chrono_tz::America::Sao_Paulo,
            hold_ttl_secs: 35 * 60,
            credit_currency: packs.currency,
            credit_value_micro_usd: packs.credit_value_micro_usd,
            credit_packs: packs.packs,
            credit_plans: packs.plans,
            upstreams,
            upstream_keys,
            inference_rpm: 600,
            login_rpm: 300,
            oauth_rpm: 600,
            mutation_rpm: 600,
            admin_login_max_attempts: 5,
            admin_login_window_secs: 900,
            admin_lockout_secs: 900,
            admin_session_idle_secs: 900,
            admin_session_absolute_secs: 8 * 60 * 60,
            admin_reauth_secs: 300,
            admin_allowed_cidrs: Vec::new(),
            streaming_idle_timeout_secs: 120,
            streaming_total_timeout_secs: 1800,
            non_streaming_timeout_secs: 120,
            inference_concurrency: 64,
            active_log_retention_days: 30,
            health_rpm: 120,
            monitoring_eval_interval_secs: 60,
            monitoring_alert_cooldown_secs: 1800,
            monitoring_alert_emails: Vec::new(),
            monitoring_alert_webhook_url: None,
            host_metrics_url: None,
            host_metrics_interval_secs: 10,
            host_metrics_retention_days: 30,
            price_max_change_factor: 5.0,
            trusted_proxy_cidrs: Vec::new(),
            crypto: Crypto::for_tests(),
        }
    }
}

pub fn load_upstreams(path: Option<&Path>) -> Result<Vec<UpstreamConfig>> {
    let raw = match path {
        Some(path) => std::fs::read_to_string(path)
            .with_context(|| format!("falha ao ler {}", path.display()))?,
        None => DEFAULT_UPSTREAMS_TOML.to_string(),
    };
    let parsed: UpstreamsFile = toml::from_str(&raw).context("config/upstreams.toml inválido")?;
    let mut seen = std::collections::HashSet::new();
    for upstream in &parsed.upstreams {
        anyhow::ensure!(!upstream.id.trim().is_empty(), "upstream sem id");
        anyhow::ensure!(
            seen.insert(upstream.id.clone()),
            "upstream duplicado: {}",
            upstream.id
        );
        anyhow::ensure!(
            matches!(
                upstream.protocol.as_str(),
                "openai-chat" | "openai-responses" | "anthropic" | "google"
            ),
            "protocolo inválido para {}: {}",
            upstream.id,
            upstream.protocol
        );
        for (label, raw) in [
            ("base_url", upstream.base_url.as_str()),
            ("models_url", upstream.models_url.as_str()),
        ] {
            let url = url::Url::parse(raw)
                .with_context(|| format!("{label} inválida para {}", upstream.id))?;
            anyhow::ensure!(
                matches!(url.scheme(), "http" | "https") && url.host_str().is_some(),
                "{label} inválida para {}: use http(s) com host",
                upstream.id
            );
        }
    }
    Ok(parsed.upstreams)
}

pub fn load_credit_packs(path: Option<&Path>) -> Result<CreditPacksFile> {
    let raw = match path {
        Some(path) => std::fs::read_to_string(path)
            .with_context(|| format!("falha ao ler {}", path.display()))?,
        None => DEFAULT_CREDIT_PACKS_JSON.to_string(),
    };
    let parsed: CreditPacksFile =
        serde_json::from_str(&raw).context("config/credit_packs.json inválido")?;
    anyhow::ensure!(
        parsed.currency.eq_ignore_ascii_case("usd"),
        "moeda de créditos não suportada: {}",
        parsed.currency
    );
    anyhow::ensure!(
        parsed.credit_value_micro_usd > 0,
        "creditValueMicroUsd inválido"
    );
    anyhow::ensure!(
        !parsed.packs.is_empty(),
        "nenhum pack de créditos configurado"
    );
    anyhow::ensure!(!parsed.plans.is_empty(), "nenhum plano mensal configurado");
    let mut seen = std::collections::HashSet::new();
    for pack in &parsed.packs {
        anyhow::ensure!(!pack.id.trim().is_empty(), "pack sem id");
        anyhow::ensure!(seen.insert(pack.id.clone()), "oferta duplicada: {}", pack.id);
        anyhow::ensure!(
            pack.amount_cents > 0,
            "pack com valor inválido: {}",
            pack.id
        );
        anyhow::ensure!(
            (1..=MAX_CREDIT_PACK_CREDITS).contains(&pack.credits),
            "pack com créditos inválidos: {}",
            pack.id
        );
    }
    for plan in &parsed.plans {
        anyhow::ensure!(!plan.id.trim().is_empty(), "plano sem id");
        anyhow::ensure!(seen.insert(plan.id.clone()), "oferta duplicada: {}", plan.id);
        anyhow::ensure!(
            plan.amount_cents > 0,
            "plano com valor inválido: {}",
            plan.id
        );
        anyhow::ensure!(
            (1..=MAX_CREDIT_PACK_CREDITS).contains(&plan.credits),
            "plano com créditos inválidos: {}",
            plan.id
        );
        anyhow::ensure!(
            matches!(plan.interval.as_str(), "month" | "year"),
            "intervalo de plano não suportado: {}",
            plan.id
        );
        if let Some(max_members) = plan.max_members {
            anyhow::ensure!(
                (2..=100).contains(&max_members),
                "plano com maxMembers inválido: {}",
                plan.id
            );
        }
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_credit_packs_are_valid() {
        let catalog = load_credit_packs(None).expect("embedded packs should parse");
        assert_eq!(catalog.currency, "usd");
        assert_eq!(catalog.credit_value_micro_usd, 930);
        assert_eq!(catalog.packs.len(), 4);
        assert_eq!(catalog.packs[0].amount_cents, 1000);
        assert_eq!(catalog.packs[0].credits, 8_000);
        assert_eq!(catalog.packs[1].credits, 20_500);
        assert_eq!(catalog.packs[2].credits, 41_500);
        assert_eq!(catalog.packs[3].credits, 83_000);
        assert_eq!(catalog.plans.len(), 10);
        assert_eq!(catalog.plans[0].id, "monthly-10");
        assert_eq!(catalog.plans[0].credits, 8_000);
        assert_eq!(catalog.plans[0].interval, "month");
        assert_eq!(catalog.plans[0].max_members, None);
        let business = catalog
            .plans
            .iter()
            .find(|plan| plan.id == "business-149")
            .expect("business plan");
        assert_eq!(business.amount_cents, 14_900);
        assert_eq!(business.credits, 120_000);
        assert_eq!(business.max_members, Some(10));
        assert!(!business.is_yearly());

        for (monthly_id, annual_id, monthly_cents, annual_cents, credits) in [
            ("monthly-10", "annual-10", 1_000, 10_800, 8_000),
            ("monthly-25", "annual-25", 2_500, 27_000, 20_500),
            ("monthly-50", "annual-50", 5_000, 54_000, 41_500),
            ("monthly-100", "annual-100", 10_000, 108_000, 83_000),
            (
                "business-149",
                "business-annual-149",
                14_900,
                160_800,
                120_000,
            ),
        ] {
            let monthly = catalog
                .plans
                .iter()
                .find(|plan| plan.id == monthly_id)
                .expect("monthly plan");
            let annual = catalog
                .plans
                .iter()
                .find(|plan| plan.id == annual_id)
                .expect("annual plan");
            assert_eq!(monthly.amount_cents, monthly_cents);
            assert_eq!(monthly.credits, credits);
            assert_eq!(monthly.interval, "month");
            assert_eq!(annual.amount_cents, annual_cents);
            assert_eq!(annual.credits, credits);
            assert_eq!(annual.interval, "year");
            assert!(annual.is_yearly());
            assert_eq!(annual.max_members, monthly.max_members);
            assert!(
                annual_cents <= monthly_cents * 12 * 9 / 10,
                "{annual_id} deve ter pelo menos 10% de desconto"
            );
            assert!(
                annual_cents >= monthly_cents * 12 * 85 / 100,
                "{annual_id} deve manter o desconto pequeno (até 15%)"
            );
            assert_eq!(annual_cents % 12, 0);
        }
    }

    #[test]
    fn embedded_upstreams_are_valid() {
        let upstreams = load_upstreams(None).expect("embedded upstreams should parse");
        let ids: Vec<&str> = upstreams.iter().map(|u| u.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["openai", "anthropic", "google", "deepseek", "moonshot"]
        );
        let buckets: Vec<&str> = upstreams.iter().map(|u| u.models_dev_provider()).collect();
        assert_eq!(
            buckets,
            vec!["openai", "anthropic", "google", "deepseek", "moonshotai"]
        );
        let enabled: Vec<bool> = upstreams.iter().map(|u| u.enabled).collect();
        assert_eq!(enabled, vec![true, true, true, true, false]);
    }

    #[test]
    fn upstream_enabled_defaults_to_true_when_omitted() {
        let dir = std::env::temp_dir().join(format!("zylara-api-cfg-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("tmp dir");
        let path = dir.join("upstreams.toml");
        std::fs::write(
            &path,
            r#"
[[upstreams]]
id = "a"
protocol = "openai-chat"
base_url = "https://example.test/v1"
models_url = "https://example.test/v1/models"
api_key_env = "A"
"#,
        )
        .expect("write");
        let upstreams = load_upstreams(Some(&path)).expect("valid config");
        assert!(upstreams[0].enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn admin_timing_defaults_are_consistent_and_reject_inverted_windows() {
        let mut config = Config::for_tests(
            "http://localhost:8080",
            "postgres://test",
            Vec::new(),
            HashMap::new(),
        );
        assert_eq!(config.admin_login_max_attempts, 5);
        assert_eq!(config.admin_session_idle_secs, 900);
        assert_eq!(config.admin_session_absolute_secs, 28_800);
        assert_eq!(config.admin_reauth_secs, 300);
        assert!(config.validate_admin().is_ok());

        config.admin_reauth_secs = config.admin_session_idle_secs + 1;
        assert!(config.validate_admin().is_err());
        config.admin_reauth_secs = 300;
        config.admin_session_absolute_secs = 60;
        assert!(config.validate_admin().is_err());
    }

    #[test]
    fn monitoring_defaults_validate_and_parsers_reject_invalid_values() {
        let mut config = Config::for_tests(
            "http://localhost:8080",
            "postgres://test",
            Vec::new(),
            HashMap::new(),
        );
        assert_eq!(config.monitoring_eval_interval_secs, 60);
        assert_eq!(config.monitoring_alert_cooldown_secs, 1800);
        assert!(config.monitoring_alert_emails.is_empty());
        assert!(config.monitoring_alert_webhook_url.is_none());
        assert!(config.validate_monitoring().is_ok());

        config.monitoring_alert_cooldown_secs = 30;
        assert!(config.validate_monitoring().is_err());
        config.monitoring_alert_cooldown_secs = 1800;
        config.monitoring_eval_interval_secs = 3600;
        assert!(config.validate_monitoring().is_err());
        config.monitoring_eval_interval_secs = 60;

        assert_eq!(
            parse_monitoring_alert_emails(Some(
                " Ops@Example.com, ops@example.com ,second@example.com".into()
            ))
            .unwrap(),
            vec![
                "ops@example.com".to_string(),
                "second@example.com".to_string()
            ]
        );
        assert!(parse_monitoring_alert_emails(Some("not-an-email".into())).is_err());
        assert!(parse_monitoring_alert_emails(Some(
            "a@b,c@d,e@f,g@h,i@j,k@l,m@n,o@p,q@r,s@t,u@v".into()
        ))
        .is_err());
        assert_eq!(
            parse_monitoring_webhook_url(Some("https://hooks.example.test/alert".into())).unwrap(),
            Some("https://hooks.example.test/alert".to_string())
        );
        assert!(parse_monitoring_webhook_url(Some("ftp://hooks.example.test".into())).is_err());
        assert!(
            parse_monitoring_webhook_url(Some("https://user:pass@hooks.example.test".into()))
                .is_err()
        );

        config.monitoring_alert_webhook_url = Some("http://hooks.example.test/alert".to_string());
        config.environment = Environment::Production;
        assert!(config.validate_monitoring().is_err());

        let mut host_config = Config::for_tests(
            "http://localhost:8080",
            "postgres://test",
            Vec::new(),
            HashMap::new(),
        );
        assert_eq!(host_config.host_metrics_interval_secs, 10);
        assert_eq!(host_config.host_metrics_retention_days, 30);
        assert!(host_config.host_metrics_url.is_none());
        assert!(host_config.validate_monitoring().is_ok());
        host_config.host_metrics_interval_secs = 5;
        assert!(host_config.validate_monitoring().is_err());
        host_config.host_metrics_interval_secs = 10;
        host_config.host_metrics_retention_days = 0;
        assert!(host_config.validate_monitoring().is_err());

        let mut pool_config = Config::for_tests(
            "http://localhost:8080",
            "postgres://test",
            Vec::new(),
            HashMap::new(),
        );
        assert_eq!(pool_config.db_pool_max_connections, 32);
        assert!(pool_config.validate().is_ok());
        pool_config.db_pool_max_connections = 4;
        assert!(pool_config.validate().is_err());
        pool_config.db_pool_max_connections = 81;
        assert!(pool_config.validate().is_err());
        assert_eq!(
            parse_host_metrics_url(Some("http://node-exporter:9100/metrics".into())).unwrap(),
            Some("http://node-exporter:9100/metrics".to_string())
        );
        assert!(parse_host_metrics_url(Some("ftp://node-exporter:9100".into())).is_err());
        assert!(
            parse_host_metrics_url(Some("http://user:pass@node-exporter:9100".into())).is_err()
        );
    }

    #[test]
    fn daily_schedules_default_to_7pm_catalog_and_8pm_prices_in_sao_paulo() {
        let config = Config::for_tests(
            "http://localhost:8080",
            "postgres://test",
            Vec::new(),
            HashMap::new(),
        );
        assert_eq!(config.catalog_sync_hour, 19);
        assert_eq!(config.price_sync_hour, 20);
        assert_eq!(config.sync_tz, chrono_tz::America::Sao_Paulo);
        assert_eq!(
            parse_sync_timezone("America/Sao_Paulo").unwrap(),
            chrono_tz::America::Sao_Paulo
        );
        assert_eq!(parse_sync_timezone("UTC").unwrap(), chrono_tz::UTC);
        assert!(parse_sync_timezone("Mars/Olympus").is_err());
        assert!(parse_sync_timezone("").is_err());
        assert_eq!(env_hour("SYNC_TEST_MISSING_HOUR", 19).unwrap(), 19);
    }

    #[test]
    fn allowed_origins_follow_public_urls_and_environment() {
        let mut config = Config::for_tests(
            "http://localhost:8080",
            "postgres://user:pass@localhost:5432/db",
            Vec::new(),
            HashMap::new(),
        );
        assert_eq!(
            config.public_web_origin().as_deref(),
            Some("http://localhost:3000")
        );
        assert!(config.is_allowed_origin("http://localhost:3000"));
        assert!(config.is_allowed_origin("http://localhost:3000/"));
        assert!(config.is_allowed_origin("http://localhost:8080"));
        assert!(config.is_allowed_origin("http://localhost:5173"));
        assert!(!config.is_allowed_origin("https://evil.test"));
        assert!(!config.is_allowed_origin("http://localhost:3000.evil.test"));
        assert!(!config.is_allowed_origin("null"));
        config.environment = Environment::Production;
        assert!(!config.is_allowed_origin("http://localhost:5173"));
        assert!(config.is_allowed_origin("http://localhost:3000"));
        assert_eq!(
            config.allowed_origins(),
            vec![
                "http://localhost:3000".to_string(),
                "http://localhost:8080".to_string(),
            ]
        );
    }

    #[test]
    fn models_dev_provider_falls_back_to_the_upstream_id() {
        let mut upstream = load_upstreams(None).expect("embedded upstreams")[0].clone();
        upstream.models_dev_provider.clear();
        assert_eq!(upstream.models_dev_provider(), "openai");
        upstream.id = "moonshot".into();
        assert_eq!(upstream.models_dev_provider(), "moonshotai");
        upstream.models_dev_provider = "custom-bucket".into();
        assert_eq!(upstream.models_dev_provider(), "custom-bucket");
    }

    #[test]
    fn smtp_security_rejects_unknown_values_instead_of_disabling_tls() {
        assert_eq!(
            parse_smtp_security("starttls").unwrap(),
            SmtpSecurity::StartTls
        );
        assert_eq!(parse_smtp_security("TLS").unwrap(), SmtpSecurity::Tls);
        assert_eq!(parse_smtp_security("none").unwrap(), SmtpSecurity::None);
        assert!(parse_smtp_security("startls").is_err());
    }

    #[test]
    fn production_validation_rejects_http_smtp_none_and_missing_tls() {
        let mut config = Config::for_tests(
            "http://localhost:8080",
            "postgres://user:pass@localhost:5432/db",
            Vec::new(),
            HashMap::new(),
        );
        config.environment = Environment::Production;
        assert!(config.validate().is_err());
        config.public_api_url = "https://api.zylara.dev".into();
        config.public_web_url = "https://zylara.dev".into();
        config.google_redirect_url = "https://api.zylara.dev/auth/google/callback".into();
        config.stripe_success_url =
            "https://zylara.dev/billing?checkout=success&session_id={CHECKOUT_SESSION_ID}".into();
        config.stripe_cancel_url = "https://zylara.dev/billing?checkout=cancel".into();
        config.stripe_portal_return_url = "https://zylara.dev/".into();
        config.smtp_security = SmtpSecurity::StartTls;
        config.database_url = "postgres://app:secret@db:5432/zylara?sslmode=verify-full".into();
        config.crypto = crate::crypto::for_tests_production();
        assert!(config.validate().is_ok());
        config.stripe_secret_key = Some("sk_live_x".into());
        assert!(
            config.validate().is_err(),
            "stripe sem webhook secret deve falhar"
        );
    }

    #[test]
    fn production_validation_rejects_ambiguous_urls_tls_and_dev_keys() {
        let base = || {
            let mut config = Config::for_tests(
                "http://localhost:8080",
                "postgres://user:pass@localhost:5432/db",
                Vec::new(),
                HashMap::new(),
            );
            config.environment = Environment::Production;
            config.public_api_url = "https://api.zylara.dev".into();
            config.public_web_url = "https://zylara.dev".into();
            config.google_redirect_url = "https://api.zylara.dev/auth/google/callback".into();
            config.stripe_success_url = "https://zylara.dev/billing?checkout=success".into();
            config.stripe_cancel_url = "https://zylara.dev/billing?checkout=cancel".into();
            config.stripe_portal_return_url = "https://zylara.dev/".into();
            config.smtp_security = SmtpSecurity::StartTls;
            config.database_url = "postgres://app:secret@db:5432/zylara?sslmode=verify-full".into();
            config.crypto = crate::crypto::for_tests_production();
            config
        };
        assert!(base().validate().is_ok());

        let mut dup_ssl = base();
        dup_ssl.database_url =
            "postgres://app:secret@db:5432/zylara?sslmode=verify-full&sslmode=disable".into();
        assert!(dup_ssl.validate().is_err(), "sslmode duplicado deve falhar");

        let mut path_origin = base();
        path_origin.public_web_url = "https://zylara.dev/app".into();
        assert!(
            path_origin.validate().is_err(),
            "origem com path deve falhar"
        );

        let mut userinfo = base();
        userinfo.models_dev_url = "https://user:pass@models.dev/api.json".into();
        assert!(userinfo.validate().is_err(), "userinfo deve falhar");

        let mut dev_keys = base();
        dev_keys.crypto = Crypto::for_tests();
        assert!(dev_keys.validate().is_err(), "keyring dev deve falhar");

        let mut bad_redirect = base();
        bad_redirect.google_redirect_url = "https://evil.test/auth/google/callback".into();
        assert!(
            bad_redirect.validate().is_err(),
            "redirect Google externo deve falhar"
        );

        let mut zero_rpm = base();
        zero_rpm.login_rpm = 0;
        assert!(zero_rpm.validate().is_err(), "rate limit zero deve falhar");
    }

    #[test]
    fn database_requires_single_verify_full_mode() {
        assert!(database_uses_verify_full(
            "postgres://u:p@db/z?sslmode=verify-full"
        ));
        assert!(!database_uses_verify_full(
            "postgres://u:p@db/z?sslmode=require"
        ));
        assert!(!database_uses_verify_full(
            "postgres://u:p@db/z?sslmode=verify-full&sslmode=disable"
        ));
        assert!(!database_uses_verify_full(
            "postgres://u:p@db/z?sslmode=disable&sslmode=verify-full"
        ));
    }

    #[test]
    fn debug_output_redacts_secrets() {
        let mut config = Config::for_tests(
            "http://localhost:8080",
            "postgres://user:supersecret@localhost:5432/db",
            Vec::new(),
            HashMap::new(),
        );
        config.stripe_secret_key = Some("sk_test_topsecret".into());
        config.stripe_webhook_secret = Some("whsec_topsecret".into());
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("supersecret"));
        assert!(!rendered.contains("sk_test_topsecret"));
        assert!(!rendered.contains("whsec_topsecret"));
    }

    #[test]
    fn duplicate_upstream_ids_are_rejected() {
        let dir = std::env::temp_dir().join(format!("zylara-api-cfg-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("tmp dir");
        let path = dir.join("upstreams.toml");
        std::fs::write(
            &path,
            r#"
[[upstreams]]
id = "a"
protocol = "openai-chat"
base_url = "https://example.test/v1"
models_url = "https://example.test/v1/models"
api_key_env = "A"

[[upstreams]]
id = "a"
protocol = "openai-chat"
base_url = "https://example.test/v1"
models_url = "https://example.test/v1/models"
api_key_env = "A"
"#,
        )
        .expect("write");
        assert!(load_upstreams(Some(&path)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
