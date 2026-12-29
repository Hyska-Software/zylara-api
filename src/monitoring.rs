//! Monitoring alert evaluation engine and notification dispatch.
//!
//! Rules are evaluated on a fixed interval by the background loop started in
//! `main.rs` (and on demand via the admin endpoint). Alert metadata contains
//! only aggregate counts/statuses — never e-mails, keys, prompts or IPs.

use std::time::Duration;

use anyhow::Context;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::Row;

use crate::state::AppState;

/// Stable rule keys and default severities. Titles/descriptions live in the
/// admin console translations.
pub const ALERT_RULES: &[(&str, &str)] = &[
    ("stripe_events_unhealthy", "critical"),
    ("sync_catalog_unhealthy", "critical"),
    ("sync_prices_unhealthy", "critical"),
    ("cleanup_unhealthy", "warning"),
    ("inference_5xx_rate_high", "critical"),
    ("credit_holds_stale", "warning"),
    ("wallet_ledger_mismatch", "critical"),
    ("admin_login_failures_high", "warning"),
];

/// Inference routes whose access logs feed traffic metrics and alerts.
pub const TRAFFIC_ROUTES: [&str; 4] = [
    "/v1/chat/completions",
    "/v1/responses",
    "/v1/messages",
    "/v1beta/models/{model_action}",
];

pub const INFERENCE_ERROR_WINDOW_MIN: i64 = 15;
pub const INFERENCE_MIN_REQUESTS: i64 = 20;
pub const INFERENCE_5XX_RATE_THRESHOLD: f64 = 0.05;
pub const STALE_HOLD_AFTER_MIN: i64 = 60;
pub const ADMIN_FAILURE_WINDOW_MIN: i64 = 15;
pub const ADMIN_FAILURE_THRESHOLD: i64 = 5;
pub const STRIPE_STUCK_AFTER_MIN: i64 = 10;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EvaluationReport {
    pub alerts_open: i64,
    pub notifications_sent: i64,
}

struct RuleOutcome {
    rule_key: &'static str,
    severity: &'static str,
    firing: bool,
    metadata: Value,
}

struct NotificationCandidate {
    rule_key: String,
    severity: String,
    first_detected_at: DateTime<Utc>,
    last_detected_at: DateTime<Utc>,
    metadata: Value,
}

/// Decides whether an open alert should notify at `now`, respecting the
/// per-alert cooldown. Acknowledged/resolved alerts never notify.
pub fn should_notify(
    status: &str,
    last_notified_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    cooldown_secs: i64,
) -> bool {
    if status != "open" {
        return false;
    }
    match last_notified_at {
        None => true,
        Some(last) => now.signed_duration_since(last).num_seconds() >= cooldown_secs,
    }
}

fn health_status<'a>(health: &'a Value, group: &str, sub: Option<&str>) -> &'a str {
    let mut node = &health["checks"][group];
    if let Some(sub) = sub {
        node = &node[sub];
    }
    node["status"].as_str().unwrap_or("unavailable")
}

async fn evaluate_rules(state: &AppState, health: &Value) -> anyhow::Result<Vec<RuleOutcome>> {
    let routes: Vec<String> = TRAFFIC_ROUTES
        .iter()
        .map(|route| (*route).to_string())
        .collect();

    let stripe = sqlx::query(
        "SELECT
            COUNT(*) FILTER (
                WHERE status = 'failed' AND updated_at >= now() - interval '24 hours'
            )::BIGINT AS failed_24h,
            COUNT(*) FILTER (
                WHERE status IN ('received', 'processing')
                  AND updated_at < now() - ($1::bigint * interval '1 minute')
            )::BIGINT AS stuck_pending
           FROM stripe_events",
    )
    .bind(STRIPE_STUCK_AFTER_MIN)
    .fetch_one(&state.pool)
    .await
    .context("consultando fila de webhooks Stripe")?;
    let failed_24h: i64 = stripe.get("failed_24h");
    let stuck_pending: i64 = stripe.get("stuck_pending");

    let inference = sqlx::query(
        "SELECT COUNT(*)::BIGINT AS requests,
                COUNT(*) FILTER (WHERE status >= 500)::BIGINT AS server_errors
           FROM active_logs
          WHERE target = 'zylara_api::http'
            AND occurred_at >= now() - ($1::bigint * interval '1 minute')
            AND status IS NOT NULL
            AND route = ANY($2)",
    )
    .bind(INFERENCE_ERROR_WINDOW_MIN)
    .bind(&routes)
    .fetch_one(&state.pool)
    .await
    .context("consultando erros de inferência")?;
    let requests: i64 = inference.get("requests");
    let server_errors: i64 = inference.get("server_errors");
    let error_rate = if requests > 0 {
        server_errors as f64 / requests as f64
    } else {
        0.0
    };

    let holds = sqlx::query(
        "SELECT COUNT(*)::BIGINT AS stale_count,
                COALESCE(SUM(amount_credits_micros), 0)::BIGINT AS stale_amount
           FROM credit_holds
          WHERE status = 'held'
            AND expires_at < now() - ($1::bigint * interval '1 minute')",
    )
    .bind(STALE_HOLD_AFTER_MIN)
    .fetch_one(&state.pool)
    .await
    .context("consultando holds de crédito")?;
    let stale_holds: i64 = holds.get("stale_count");
    let stale_hold_amount: i64 = holds.get("stale_amount");

    let mismatches: i64 = sqlx::query_scalar(
        "WITH latest AS (
            SELECT DISTINCT ON (user_id) user_id, balance_after_credits_micros
              FROM credit_ledger
             ORDER BY user_id, id DESC
         )
         SELECT COUNT(*)::BIGINT
           FROM wallets w
           LEFT JOIN latest l ON l.user_id = w.user_id
          WHERE w.balance_credits_micros <> COALESCE(l.balance_after_credits_micros, 0)",
    )
    .fetch_one(&state.pool)
    .await
    .context("reconciliando carteiras e extrato")?;

    let failed_logins: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT
           FROM admin_audit_log
          WHERE action = 'admin.auth.login_failed'
            AND created_at >= now() - ($1::bigint * interval '1 minute')",
    )
    .bind(ADMIN_FAILURE_WINDOW_MIN)
    .fetch_one(&state.pool)
    .await
    .context("consultando falhas de login administrativo")?;

    let sync_node = &health["checks"]["sync"];
    let catalog_status = health_status(health, "sync", Some("catalog"));
    let price_status = health_status(health, "sync", Some("prices"));
    let cleanup_status = health_status(health, "cleanup", None);

    let sync_outcome = |rule_key: &'static str, kind: &str, status: &str| {
        let job = &sync_node[kind];
        RuleOutcome {
            rule_key,
            severity: "critical",
            firing: matches!(status, "failed" | "stale" | "unavailable"),
            metadata: json!({
                "status": status,
                "lastRunStatus": job["lastRunStatus"],
                "lastFinishedAt": job["lastFinishedAt"],
                "lastSuccessAt": job["lastSuccessAt"],
            }),
        }
    };

    Ok(vec![
        RuleOutcome {
            rule_key: "stripe_events_unhealthy",
            severity: "critical",
            firing: failed_24h > 0 || stuck_pending > 0,
            metadata: json!({
                "failed24h": failed_24h,
                "stuckPending": stuck_pending,
            }),
        },
        sync_outcome("sync_catalog_unhealthy", "catalog", catalog_status),
        sync_outcome("sync_prices_unhealthy", "prices", price_status),
        RuleOutcome {
            rule_key: "cleanup_unhealthy",
            severity: "warning",
            firing: cleanup_status == "degraded",
            metadata: json!({
                "status": cleanup_status,
                "lastRunAt": health["checks"]["cleanup"]["lastRunAt"],
            }),
        },
        RuleOutcome {
            rule_key: "inference_5xx_rate_high",
            severity: "critical",
            firing: requests >= INFERENCE_MIN_REQUESTS
                && error_rate >= INFERENCE_5XX_RATE_THRESHOLD,
            metadata: json!({
                "requests": requests,
                "serverErrors": server_errors,
                "rate": error_rate,
                "windowMinutes": INFERENCE_ERROR_WINDOW_MIN,
            }),
        },
        RuleOutcome {
            rule_key: "credit_holds_stale",
            severity: "warning",
            firing: stale_holds > 0,
            metadata: json!({
                "count": stale_holds,
                "amountMicroCredits": stale_hold_amount,
                "olderThanMinutes": STALE_HOLD_AFTER_MIN,
            }),
        },
        RuleOutcome {
            rule_key: "wallet_ledger_mismatch",
            severity: "critical",
            firing: mismatches > 0,
            metadata: json!({ "mismatches": mismatches }),
        },
        RuleOutcome {
            rule_key: "admin_login_failures_high",
            severity: "warning",
            firing: failed_logins >= ADMIN_FAILURE_THRESHOLD,
            metadata: json!({
                "failedAttempts15m": failed_logins,
                "windowMinutes": ADMIN_FAILURE_WINDOW_MIN,
            }),
        },
    ])
}

fn alert_email_body(state: &AppState, candidate: &NotificationCandidate) -> String {
    let metadata =
        serde_json::to_string_pretty(&candidate.metadata).unwrap_or_else(|_| "{}".to_string());
    format!(
        "Alerta de monitoramento ZylaraAI\n\n\
         Regra: {}\n\
         Severidade: {}\n\
         Primeira detecção: {}\n\
         Última detecção: {}\n\n\
         Metadados:\n{}\n\n\
         Reconheça ou acompanhe em: {}/admin/monitoring\n",
        candidate.rule_key,
        candidate.severity,
        candidate.first_detected_at.to_rfc3339(),
        candidate.last_detected_at.to_rfc3339(),
        metadata,
        state.config.public_web_url.trim_end_matches('/')
    )
}

/// Sends the alert through every configured channel. Returns `true` only when
/// at least one channel is configured and all configured channels accepted it.
async fn send_notifications(state: &AppState, candidate: &NotificationCandidate) -> bool {
    let emails = &state.config.monitoring_alert_emails;
    let webhook = state.config.monitoring_alert_webhook_url.as_deref();
    if emails.is_empty() && webhook.is_none() {
        return false;
    }
    let subject = format!(
        "[Zylara] {} {}",
        candidate.severity.to_ascii_uppercase(),
        candidate.rule_key
    );
    let body = alert_email_body(state, candidate);
    let mut all_ok = true;
    let mut attempted = false;

    for to in emails {
        attempted = true;
        if state.mailer.send(to, &subject, body.clone()).await.is_err() {
            all_ok = false;
            tracing::warn!(
                rule_key = %candidate.rule_key,
                channel = "email",
                "falha ao enviar alerta de monitoramento"
            );
        }
    }

    if let Some(url) = webhook {
        attempted = true;
        let payload = json!({
            "event": "zylara.monitoring.alert",
            "ruleKey": candidate.rule_key,
            "severity": candidate.severity,
            "status": "open",
            "firstDetectedAt": candidate.first_detected_at,
            "lastDetectedAt": candidate.last_detected_at,
            "metadata": candidate.metadata,
        });
        match state
            .http
            .post(url)
            .timeout(Duration::from_secs(10))
            .json(&payload)
            .send()
            .await
        {
            Ok(response) if response.status().is_success() => {}
            Ok(response) => {
                all_ok = false;
                tracing::warn!(
                    rule_key = %candidate.rule_key,
                    channel = "webhook",
                    status = response.status().as_u16(),
                    "webhook de alerta retornou erro"
                );
            }
            Err(_) => {
                all_ok = false;
                tracing::warn!(
                    rule_key = %candidate.rule_key,
                    channel = "webhook",
                    "falha de transporte no webhook de alerta"
                );
            }
        }
    }

    attempted && all_ok
}

async fn record_evaluation_success(
    state: &AppState,
    started_at: DateTime<Utc>,
    alerts_open: i64,
    notifications_sent: i64,
) {
    if let Err(error) = sqlx::query(
        "INSERT INTO monitoring_evaluation
            (singleton, last_started_at, last_finished_at, last_status, alerts_open, notifications_sent, updated_at)
         VALUES (TRUE, $1, now(), 'ok', $2, $3, now())
         ON CONFLICT (singleton) DO UPDATE SET
            last_started_at = EXCLUDED.last_started_at,
            last_finished_at = now(),
            last_status = 'ok',
            alerts_open = EXCLUDED.alerts_open,
            notifications_sent = EXCLUDED.notifications_sent,
            updated_at = now()",
    )
    .bind(started_at)
    .bind(alerts_open)
    .bind(notifications_sent)
    .execute(&state.pool)
    .await
    {
        tracing::warn!(error = %error, "falha ao registrar heartbeat de monitoramento");
    }
}

async fn record_evaluation_error(state: &AppState, started_at: DateTime<Utc>) {
    if let Err(error) = sqlx::query(
        "INSERT INTO monitoring_evaluation
            (singleton, last_started_at, last_finished_at, last_status, alerts_open, notifications_sent, updated_at)
         VALUES (TRUE, $1, now(), 'error', 0, 0, now())
         ON CONFLICT (singleton) DO UPDATE SET
            last_started_at = EXCLUDED.last_started_at,
            last_finished_at = now(),
            last_status = 'error',
            notifications_sent = 0,
            updated_at = now()",
    )
    .bind(started_at)
    .execute(&state.pool)
    .await
    {
        tracing::warn!(error = %error, "falha ao registrar erro de monitoramento");
    }
}

async fn evaluate_inner(
    state: &AppState,
    started_at: DateTime<Utc>,
) -> anyhow::Result<EvaluationReport> {
    let (_status, health) = crate::health::compute_health(state).await;
    let outcomes = evaluate_rules(state, &health).await?;

    let mut tx = state
        .pool
        .begin()
        .await
        .context("abrindo transação de alertas")?;
    let mut candidates = Vec::new();

    for outcome in &outcomes {
        if outcome.firing {
            let row = sqlx::query(
                "INSERT INTO monitoring_alert_state
                    (rule_key, severity, status, metadata, first_detected_at, last_detected_at, updated_at)
                 VALUES ($1, $2, 'open', $3, $4, $4, $4)
                 ON CONFLICT (rule_key) DO UPDATE SET
                    severity = EXCLUDED.severity,
                    metadata = EXCLUDED.metadata,
                    last_detected_at = EXCLUDED.last_detected_at,
                    status = CASE
                        WHEN monitoring_alert_state.status = 'resolved' THEN 'open'
                        ELSE monitoring_alert_state.status
                    END,
                    first_detected_at = CASE
                        WHEN monitoring_alert_state.status = 'resolved' THEN EXCLUDED.first_detected_at
                        ELSE monitoring_alert_state.first_detected_at
                    END,
                    acknowledged_at = CASE
                        WHEN monitoring_alert_state.status = 'resolved' THEN NULL
                        ELSE monitoring_alert_state.acknowledged_at
                    END,
                    acknowledged_by = CASE
                        WHEN monitoring_alert_state.status = 'resolved' THEN NULL
                        ELSE monitoring_alert_state.acknowledged_by
                    END,
                    resolved_at = CASE
                        WHEN monitoring_alert_state.status = 'resolved' THEN NULL
                        ELSE monitoring_alert_state.resolved_at
                    END,
                    last_notified_at = CASE
                        WHEN monitoring_alert_state.status = 'resolved' THEN NULL
                        ELSE monitoring_alert_state.last_notified_at
                    END,
                    updated_at = now()
                 RETURNING status, last_notified_at, first_detected_at, last_detected_at, metadata",
            )
            .bind(outcome.rule_key)
            .bind(outcome.severity)
            .bind(&outcome.metadata)
            .bind(started_at)
            .fetch_one(&mut *tx)
            .await
            .with_context(|| format!("atualizando alerta {}", outcome.rule_key))?;
            let status: String = row.get("status");
            let last_notified_at: Option<DateTime<Utc>> = row.get("last_notified_at");
            if should_notify(
                &status,
                last_notified_at,
                started_at,
                state.config.monitoring_alert_cooldown_secs,
            ) {
                candidates.push(NotificationCandidate {
                    rule_key: outcome.rule_key.to_string(),
                    severity: outcome.severity.to_string(),
                    first_detected_at: row.get("first_detected_at"),
                    last_detected_at: row.get("last_detected_at"),
                    metadata: row.get("metadata"),
                });
            }
        } else {
            sqlx::query(
                "UPDATE monitoring_alert_state
                    SET status = 'resolved', resolved_at = now(), updated_at = now()
                  WHERE rule_key = $1 AND status <> 'resolved'",
            )
            .bind(outcome.rule_key)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("resolvendo alerta {}", outcome.rule_key))?;
        }
    }

    let alerts_open: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT
           FROM monitoring_alert_state
          WHERE status IN ('open', 'acknowledged')",
    )
    .fetch_one(&mut *tx)
    .await
    .context("contando alertas ativos")?;
    tx.commit()
        .await
        .context("confirmando transação de alertas")?;

    let mut notifications_sent = 0_i64;
    for candidate in &candidates {
        if send_notifications(state, candidate).await {
            let updated = sqlx::query(
                "UPDATE monitoring_alert_state
                    SET last_notified_at = $2, updated_at = now()
                  WHERE rule_key = $1 AND status = 'open'",
            )
            .bind(&candidate.rule_key)
            .bind(Utc::now())
            .execute(&state.pool)
            .await;
            if let Err(error) = updated {
                tracing::warn!(error = %error, rule_key = %candidate.rule_key, "falha ao registrar notificação de alerta");
            } else {
                notifications_sent += 1;
            }
        }
    }

    record_evaluation_success(state, started_at, alerts_open, notifications_sent).await;
    Ok(EvaluationReport {
        alerts_open,
        notifications_sent,
    })
}

/// Runs one complete alert evaluation cycle. Database/query errors mark the
/// evaluation heartbeat as `error` and are returned to the caller.
pub async fn evaluate_once(state: &AppState) -> anyhow::Result<EvaluationReport> {
    let started_at = Utc::now();
    match evaluate_inner(state, started_at).await {
        Ok(report) => Ok(report),
        Err(error) => {
            record_evaluation_error(state, started_at).await;
            Err(error)
        }
    }
}

/// Background loop started by the server: evaluate immediately, then every
/// `MONITORING_EVAL_INTERVAL_SECS`.
pub fn spawn_monitoring_loop(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let secs = state.config.monitoring_eval_interval_secs.clamp(15, 3600) as u64;
        let mut interval = tokio::time::interval(Duration::from_secs(secs));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            if let Err(error) = evaluate_once(&state).await {
                tracing::warn!(error = %error, "falha no ciclo de monitoramento");
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_gating_respects_status_and_cooldown() {
        let now = Utc::now();
        assert!(should_notify("open", None, now, 1800));
        assert!(should_notify(
            "open",
            Some(now - chrono::Duration::seconds(1800)),
            now,
            1800
        ));
        assert!(!should_notify(
            "open",
            Some(now - chrono::Duration::seconds(1799)),
            now,
            1800
        ));
        assert!(!should_notify("acknowledged", None, now, 1800));
        assert!(!should_notify("resolved", None, now, 1800));
    }

    #[test]
    fn alert_rule_keys_are_unique() {
        let mut keys: Vec<&str> = ALERT_RULES.iter().map(|(key, _)| *key).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), ALERT_RULES.len());
        assert!(ALERT_RULES
            .iter()
            .all(|(_, severity)| matches!(*severity, "critical" | "warning")));
    }
}
