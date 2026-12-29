//! Admin monitoring snapshot, manual alert evaluation and alert acknowledgement.
//!
//! Read-only aggregates expose health, jobs, traffic and credit signals without
//! PII or secrets. Only `evaluate` and `acknowledge` mutate state; both require
//! the admin CSRF/origin protections and the mutation rate limit.

use std::collections::HashMap;
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use chrono::{DateTime, TimeZone, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::admin::audit::{self, AdminAudit};
use crate::admin::session::{admin_mutation_allowed, require_admin_read, require_admin_write};
use crate::admin::{resolve_client_ip, user_agent};
use crate::error::{ApiError, ApiResult};
use crate::logging::RequestId;
use crate::monitoring::TRAFFIC_ROUTES;
use crate::state::AppState;

fn db_error(error: sqlx::Error) -> ApiError {
    ApiError::internal(format!("db: {error}"))
}

#[derive(Debug, Deserialize, Default)]
pub struct MonitoringQuery {
    #[serde(default)]
    pub range: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct RangeSpec {
    key: &'static str,
    bucket: &'static str,
    bucket_secs: i64,
    buckets: i64,
}

fn parse_range(raw: Option<&str>) -> ApiResult<RangeSpec> {
    match raw
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("24h")
    {
        "24h" => Ok(RangeSpec {
            key: "24h",
            bucket: "hour",
            bucket_secs: 3600,
            buckets: 24,
        }),
        "7d" => Ok(RangeSpec {
            key: "7d",
            bucket: "day",
            bucket_secs: 86_400,
            buckets: 7,
        }),
        _ => Err(ApiError::bad_request(
            "invalid_filter",
            "Período de monitoramento inválido. Use 24h ou 7d.",
        )),
    }
}

fn bucket_starts(now: DateTime<Utc>, spec: RangeSpec) -> Vec<DateTime<Utc>> {
    let current = (now.timestamp() / spec.bucket_secs) * spec.bucket_secs;
    let first = current - spec.bucket_secs * (spec.buckets - 1);
    (0..spec.buckets)
        .filter_map(|offset| {
            Utc.timestamp_opt(first + offset * spec.bucket_secs, 0)
                .single()
        })
        .collect()
}

fn traffic_routes() -> Vec<String> {
    TRAFFIC_ROUTES
        .iter()
        .map(|route| (*route).to_string())
        .collect()
}

fn alert_json(row: &PgRow) -> Value {
    json!({
        "ruleKey": row.get::<String, _>("rule_key"),
        "severity": row.get::<String, _>("severity"),
        "status": row.get::<String, _>("status"),
        "metadata": row.get::<Value, _>("metadata"),
        "firstDetectedAt": row.get::<DateTime<Utc>, _>("first_detected_at"),
        "lastDetectedAt": row.get::<DateTime<Utc>, _>("last_detected_at"),
        "lastNotifiedAt": row.get::<Option<DateTime<Utc>>, _>("last_notified_at"),
        "acknowledgedAt": row.get::<Option<DateTime<Utc>>, _>("acknowledged_at"),
        "acknowledgedByLabel": row
            .try_get::<Option<String>, _>("acknowledged_by_label")
            .unwrap_or(None),
        "resolvedAt": row.get::<Option<DateTime<Utc>>, _>("resolved_at"),
    })
}

async fn traffic_snapshot(
    state: &AppState,
    now: DateTime<Utc>,
    range_start: DateTime<Utc>,
    spec: RangeSpec,
) -> ApiResult<Value> {
    let routes = traffic_routes();
    let access = sqlx::query(
        "SELECT COUNT(*)::BIGINT AS requests,
                COUNT(*) FILTER (WHERE status >= 400)::BIGINT AS errors,
                COUNT(*) FILTER (WHERE status >= 400 AND status < 500)::BIGINT AS client_errors,
                COUNT(*) FILTER (WHERE status >= 500)::BIGINT AS server_errors,
                percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms) AS p50,
                percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms) AS p95,
                percentile_cont(0.99) WITHIN GROUP (ORDER BY latency_ms) AS p99
           FROM active_logs
          WHERE target = 'zylara_api::http'
            AND status IS NOT NULL
            AND route = ANY($1)
            AND occurred_at >= $2
            AND occurred_at <= $3",
    )
    .bind(&routes)
    .bind(range_start)
    .bind(now)
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;
    let requests: i64 = access.get("requests");
    let errors: i64 = access.get("errors");
    let client_errors: i64 = access.get("client_errors");
    let server_errors: i64 = access.get("server_errors");

    let usage = sqlx::query(
        "SELECT COUNT(*)::BIGINT AS billed_requests,
                COUNT(*) FILTER (WHERE status <> 'completed')::BIGINT AS failed_requests,
                COALESCE(SUM(cost_micro_usd), 0)::BIGINT AS cost_micros,
                COALESCE(SUM(input_tokens), 0)::BIGINT AS input_tokens,
                COALESCE(SUM(output_tokens), 0)::BIGINT AS output_tokens,
                percentile_cont(0.95) WITHIN GROUP (ORDER BY ttft_ms) AS ttft_p95
           FROM usage_records
          WHERE created_at >= $1 AND created_at <= $2",
    )
    .bind(range_start)
    .bind(now)
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;
    let cost_micros: i64 = usage.get("cost_micros");
    let p50: Option<f64> = access.get("p50");
    let p95: Option<f64> = access.get("p95");
    let p99: Option<f64> = access.get("p99");
    let ttft_p95: Option<f64> = usage.get("ttft_p95");

    let traffic_series = sqlx::query(
        "SELECT to_timestamp(
                    floor(extract(epoch FROM occurred_at) / $1::double precision)
                    * $1::double precision
                ) AS bucket,
                COUNT(*)::BIGINT AS requests,
                COUNT(*) FILTER (WHERE status >= 400)::BIGINT AS errors,
                COUNT(*) FILTER (WHERE status >= 500)::BIGINT AS server_errors
           FROM active_logs
          WHERE target = 'zylara_api::http'
            AND status IS NOT NULL
            AND route = ANY($2)
            AND occurred_at >= $3
            AND occurred_at <= $4
          GROUP BY 1",
    )
    .bind(spec.bucket_secs as f64)
    .bind(&routes)
    .bind(range_start)
    .bind(now)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    let cost_series = sqlx::query(
        "SELECT to_timestamp(
                    floor(extract(epoch FROM created_at) / $1::double precision)
                    * $1::double precision
                ) AS bucket,
                COALESCE(SUM(cost_micro_usd), 0)::BIGINT AS cost_micros
           FROM usage_records
          WHERE created_at >= $2 AND created_at <= $3
          GROUP BY 1",
    )
    .bind(spec.bucket_secs as f64)
    .bind(range_start)
    .bind(now)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;

    let mut by_bucket: HashMap<i64, (i64, i64, i64, i64)> = HashMap::new();
    for row in &traffic_series {
        let bucket: DateTime<Utc> = row.get("bucket");
        by_bucket.insert(
            bucket.timestamp(),
            (
                row.get("requests"),
                row.get("errors"),
                row.get("server_errors"),
                0,
            ),
        );
    }
    for row in &cost_series {
        let bucket: DateTime<Utc> = row.get("bucket");
        let entry = by_bucket.entry(bucket.timestamp()).or_insert((0, 0, 0, 0));
        entry.3 = row.get("cost_micros");
    }
    let series: Vec<Value> = bucket_starts(now, spec)
        .into_iter()
        .map(|bucket| {
            let (requests, errors, server_errors, cost_micros) = by_bucket
                .get(&bucket.timestamp())
                .copied()
                .unwrap_or((0, 0, 0, 0));
            json!({
                "bucketStart": bucket,
                "requests": requests,
                "errors": errors,
                "serverErrors": server_errors,
                "costMicros": cost_micros,
            })
        })
        .collect();

    let error_rows = sqlx::query(
        "SELECT COALESCE(error_code, 'http_' || status::text) AS code,
                COUNT(*)::BIGINT AS count
           FROM active_logs
          WHERE target = 'zylara_api::http'
            AND status IS NOT NULL
            AND status >= 400
            AND route = ANY($1)
            AND occurred_at >= $2
            AND occurred_at <= $3
          GROUP BY 1
          ORDER BY count DESC, code ASC
          LIMIT 8",
    )
    .bind(&routes)
    .bind(range_start)
    .bind(now)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    let error_codes: Vec<Value> = error_rows
        .iter()
        .map(|row| {
            json!({
                "code": row.get::<String, _>("code"),
                "count": row.get::<i64, _>("count"),
            })
        })
        .collect();

    let model_rows = sqlx::query(
        "SELECT model_id, upstream, COUNT(*)::BIGINT AS requests,
                COUNT(*) FILTER (WHERE status <> 'completed')::BIGINT AS errors,
                COALESCE(SUM(cost_micro_usd), 0)::BIGINT AS cost_micros
           FROM usage_records
          WHERE created_at >= $1 AND created_at <= $2
          GROUP BY model_id, upstream
          ORDER BY requests DESC, cost_micros DESC
          LIMIT 8",
    )
    .bind(range_start)
    .bind(now)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    let models: Vec<Value> = model_rows
        .iter()
        .map(|row| {
            json!({
                "modelId": row.get::<String, _>("model_id"),
                "provider": row.get::<String, _>("upstream"),
                "requests": row.get::<i64, _>("requests"),
                "errors": row.get::<i64, _>("errors"),
                "costMicros": row.get::<i64, _>("cost_micros"),
            })
        })
        .collect();

    let provider_rows = sqlx::query(
        "SELECT upstream, COUNT(*)::BIGINT AS requests,
                COUNT(*) FILTER (WHERE status <> 'completed')::BIGINT AS errors,
                COALESCE(SUM(cost_micro_usd), 0)::BIGINT AS cost_micros
           FROM usage_records
          WHERE created_at >= $1 AND created_at <= $2
          GROUP BY upstream
          ORDER BY requests DESC, cost_micros DESC",
    )
    .bind(range_start)
    .bind(now)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    let providers: Vec<Value> = provider_rows
        .iter()
        .map(|row| {
            json!({
                "provider": row.get::<String, _>("upstream"),
                "requests": row.get::<i64, _>("requests"),
                "errors": row.get::<i64, _>("errors"),
                "costMicros": row.get::<i64, _>("cost_micros"),
            })
        })
        .collect();

    Ok(json!({
        "summary": {
            "requests": requests,
            "errors": errors,
            "errorRate": if requests > 0 { errors as f64 / requests as f64 } else { 0.0 },
            "clientErrors": client_errors,
            "serverErrors": server_errors,
            "latencyP50Ms": p50.map(|value| value.round() as i64),
            "latencyP95Ms": p95.map(|value| value.round() as i64),
            "latencyP99Ms": p99.map(|value| value.round() as i64),
            "ttftP95Ms": ttft_p95.map(|value| value.round() as i64),
            "costMicros": cost_micros,
            "inputTokens": usage.get::<i64, _>("input_tokens"),
            "outputTokens": usage.get::<i64, _>("output_tokens"),
            "billedRequests": usage.get::<i64, _>("billed_requests"),
            "failedRequests": usage.get::<i64, _>("failed_requests"),
        },
        "series": series,
        "errorCodes": error_codes,
        "models": models,
        "providers": providers,
    }))
}

async fn credits_snapshot(
    state: &AppState,
    now: DateTime<Utc>,
    range_start: DateTime<Utc>,
    spec: RangeSpec,
) -> ApiResult<Value> {
    let totals = sqlx::query(
        "SELECT
            COALESCE((
                SELECT SUM(w.balance_credits_micros)
                  FROM wallets w
                  JOIN users u ON u.id = w.user_id
                 WHERE u.status <> 'deleted'
            ), 0)::BIGINT AS total_balance,
            COALESCE((
                SELECT SUM(h.amount_credits_micros)
                  FROM credit_holds h
                  JOIN users u ON u.id = h.billing_user_id
                 WHERE u.status <> 'deleted' AND h.status = 'held' AND h.expires_at > now()
            ), 0)::BIGINT AS total_held",
    )
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;
    let total_balance: i64 = totals.get("total_balance");
    let total_held: i64 = totals.get("total_held");

    let spending = sqlx::query(
        "SELECT
            COALESCE(SUM(cost_credits_micros) FILTER (WHERE created_at >= now() - interval '1 hour'), 0)::BIGINT AS last_1h,
            COALESCE(SUM(cost_credits_micros) FILTER (WHERE created_at >= now() - interval '24 hours'), 0)::BIGINT AS last_24h,
            COALESCE(SUM(cost_credits_micros) FILTER (WHERE created_at >= now() - interval '7 days'), 0)::BIGINT AS last_7d,
            COALESCE(SUM(cost_credits_micros), 0)::BIGINT AS last_30d,
            COALESCE(SUM(cost_credits_micros) FILTER (WHERE created_at >= $1 AND created_at <= $2), 0)::BIGINT AS range_spent
           FROM usage_records
          WHERE created_at >= now() - interval '30 days'",
    )
    .bind(range_start)
    .bind(now)
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;
    let last_1h: i64 = spending.get("last_1h");
    let last_24h: i64 = spending.get("last_24h");
    let last_7d: i64 = spending.get("last_7d");
    let last_30d: i64 = spending.get("last_30d");
    let range_spent: i64 = spending.get("range_spent");
    let average_daily_burn = last_7d / 7;
    let total_available = total_balance.saturating_sub(total_held);
    let runway_days = if average_daily_burn > 0 {
        Some(total_available / average_daily_burn)
    } else {
        None
    };

    let purchases = sqlx::query(
        "SELECT COUNT(*)::BIGINT AS paid_count,
                COALESCE(SUM(amount_cents), 0)::BIGINT AS amount_cents,
                COALESCE(SUM(credits_micros), 0)::BIGINT AS credits_micros
           FROM purchases
          WHERE paid_at IS NOT NULL AND paid_at >= $1 AND paid_at <= $2",
    )
    .bind(range_start)
    .bind(now)
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;

    let spent_series = sqlx::query(
        "SELECT to_timestamp(
                    floor(extract(epoch FROM created_at) / $1::double precision)
                    * $1::double precision
                ) AS bucket,
                COALESCE(SUM(cost_credits_micros), 0)::BIGINT AS spent_micros
           FROM usage_records
          WHERE created_at >= $2 AND created_at <= $3
          GROUP BY 1",
    )
    .bind(spec.bucket_secs as f64)
    .bind(range_start)
    .bind(now)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    let purchase_series = sqlx::query(
        "SELECT to_timestamp(
                    floor(extract(epoch FROM paid_at) / $1::double precision)
                    * $1::double precision
                ) AS bucket,
                COALESCE(SUM(credits_micros), 0)::BIGINT AS purchased_micros,
                COALESCE(SUM(amount_cents), 0)::BIGINT AS purchased_cents
           FROM purchases
          WHERE paid_at IS NOT NULL AND paid_at >= $2 AND paid_at <= $3
          GROUP BY 1",
    )
    .bind(spec.bucket_secs as f64)
    .bind(range_start)
    .bind(now)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    let mut by_bucket: HashMap<i64, (i64, i64, i64)> = HashMap::new();
    for row in &spent_series {
        let bucket: DateTime<Utc> = row.get("bucket");
        by_bucket.insert(bucket.timestamp(), (row.get("spent_micros"), 0, 0));
    }
    for row in &purchase_series {
        let bucket: DateTime<Utc> = row.get("bucket");
        let entry = by_bucket.entry(bucket.timestamp()).or_insert((0, 0, 0));
        entry.1 = row.get("purchased_micros");
        entry.2 = row.get("purchased_cents");
    }
    let series: Vec<Value> = bucket_starts(now, spec)
        .into_iter()
        .map(|bucket| {
            let (spent, purchased, purchased_cents) = by_bucket
                .get(&bucket.timestamp())
                .copied()
                .unwrap_or((0, 0, 0));
            json!({
                "bucketStart": bucket,
                "spentMicroCredits": spent,
                "purchasedMicroCredits": purchased,
                "purchasedCents": purchased_cents,
            })
        })
        .collect();

    let reconciliation = sqlx::query(
        "WITH latest AS (
            SELECT DISTINCT ON (user_id) user_id, balance_after_credits_micros
              FROM credit_ledger
             ORDER BY user_id, id DESC
         )
         SELECT
            (SELECT COUNT(*)::BIGINT FROM wallets) AS checked_wallets,
            (SELECT COUNT(*)::BIGINT
               FROM wallets w
               LEFT JOIN latest l ON l.user_id = w.user_id
              WHERE w.balance_credits_micros <> COALESCE(l.balance_after_credits_micros, 0)
            ) AS mismatches",
    )
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;

    Ok(json!({
        "totalBalanceMicroCredits": total_balance,
        "totalHeldMicroCredits": total_held,
        "totalAvailableMicroCredits": total_available,
        "spent": {
            "last1hMicroCredits": last_1h,
            "last24hMicroCredits": last_24h,
            "last7dMicroCredits": last_7d,
            "last30dMicroCredits": last_30d,
            "rangeMicroCredits": range_spent,
        },
        "averageDailyBurnMicroCredits": average_daily_burn,
        "runwayDays": runway_days,
        "purchases": {
            "paidCount": purchases.get::<i64, _>("paid_count"),
            "amountCents": purchases.get::<i64, _>("amount_cents"),
            "creditsMicroCredits": purchases.get::<i64, _>("credits_micros"),
        },
        "series": series,
        "reconciliation": {
            "checkedWallets": reconciliation.get::<i64, _>("checked_wallets"),
            "mismatches": reconciliation.get::<i64, _>("mismatches"),
        },
    }))
}

async fn jobs_snapshot(state: &AppState, health: &Value, now: DateTime<Utc>) -> ApiResult<Value> {
    let sync_job = |kind: &str| -> Value {
        let job = &health["checks"]["sync"][kind];
        json!({
            "status": job["status"],
            "lastRunStatus": job["lastRunStatus"],
            "lastFinishedAt": job["lastFinishedAt"],
            "lastSuccessAt": job["lastSuccessAt"],
            "nextRunAt": crate::models::sync::next_sync_at(kind, &state.config, now),
        })
    };

    let stripe = sqlx::query(
        "SELECT
            COUNT(*) FILTER (WHERE status IN ('received', 'processing'))::BIGINT AS pending,
            COUNT(*) FILTER (WHERE status = 'processing')::BIGINT AS processing,
            COUNT(*) FILTER (
                WHERE status IN ('received', 'processing')
                  AND updated_at < now() - interval '10 minutes'
            )::BIGINT AS stuck,
            COUNT(*) FILTER (
                WHERE status = 'failed' AND updated_at >= now() - interval '24 hours'
            )::BIGINT AS failed_24h,
            COALESCE(MAX(EXTRACT(EPOCH FROM (now() - updated_at))) FILTER (
                WHERE status IN ('received', 'processing')
            ), 0)::BIGINT AS oldest_pending_secs
           FROM stripe_events",
    )
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;

    let holds = sqlx::query(
        "SELECT
            COUNT(*) FILTER (WHERE status = 'held' AND expires_at > now())::BIGINT AS active_count,
            COALESCE(SUM(amount_credits_micros) FILTER (
                WHERE status = 'held' AND expires_at > now()
            ), 0)::BIGINT AS active_micros,
            COUNT(*) FILTER (
                WHERE status = 'held' AND expires_at > now()
                  AND expires_at <= now() + interval '5 minutes'
            )::BIGINT AS expiring_soon,
            COUNT(*) FILTER (WHERE status = 'held' AND expires_at <= now())::BIGINT AS stale_count,
            COALESCE(SUM(amount_credits_micros) FILTER (
                WHERE status = 'held' AND expires_at <= now()
            ), 0)::BIGINT AS stale_micros
           FROM credit_holds",
    )
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;

    Ok(json!({
        "sync": {
            "catalog": sync_job("catalog"),
            "prices": sync_job("prices"),
        },
        "stripe": {
            "pending": stripe.get::<i64, _>("pending"),
            "processing": stripe.get::<i64, _>("processing"),
            "stuck": stripe.get::<i64, _>("stuck"),
            "failed24h": stripe.get::<i64, _>("failed_24h"),
            "oldestPendingSecs": stripe.get::<i64, _>("oldest_pending_secs"),
        },
        "holds": {
            "active": holds.get::<i64, _>("active_count"),
            "activeMicroCredits": holds.get::<i64, _>("active_micros"),
            "expiringSoon": holds.get::<i64, _>("expiring_soon"),
            "stale": holds.get::<i64, _>("stale_count"),
            "staleMicroCredits": holds.get::<i64, _>("stale_micros"),
        },
        "cleanup": health["checks"]["cleanup"].clone(),
    }))
}

async fn alerts_snapshot(state: &AppState) -> ApiResult<Value> {
    let active_rows = sqlx::query(
        "SELECT s.rule_key, s.severity, s.status, s.metadata, s.first_detected_at,
                s.last_detected_at, s.last_notified_at, s.acknowledged_at, s.resolved_at,
                u.label AS acknowledged_by_label
           FROM monitoring_alert_state s
           LEFT JOIN admin_users u ON u.id = s.acknowledged_by
          WHERE s.status IN ('open', 'acknowledged')
          ORDER BY CASE s.severity WHEN 'critical' THEN 0 ELSE 1 END,
                   s.last_detected_at DESC, s.rule_key",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    let resolved_rows = sqlx::query(
        "SELECT s.rule_key, s.severity, s.status, s.metadata, s.first_detected_at,
                s.last_detected_at, s.last_notified_at, s.acknowledged_at, s.resolved_at,
                u.label AS acknowledged_by_label
           FROM monitoring_alert_state s
           LEFT JOIN admin_users u ON u.id = s.acknowledged_by
          WHERE s.status = 'resolved'
          ORDER BY s.resolved_at DESC NULLS LAST
          LIMIT 10",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;

    let items: Vec<Value> = active_rows.iter().map(alert_json).collect();
    let recent_resolved: Vec<Value> = resolved_rows.iter().map(alert_json).collect();
    let mut critical = 0_i64;
    let mut warning = 0_i64;
    let mut open = 0_i64;
    let mut acknowledged = 0_i64;
    for item in &items {
        match item["severity"].as_str() {
            Some("critical") => critical += 1,
            Some("warning") => warning += 1,
            _ => {}
        }
        match item["status"].as_str() {
            Some("open") => open += 1,
            Some("acknowledged") => acknowledged += 1,
            _ => {}
        }
    }

    let evaluation = sqlx::query(
        "SELECT last_started_at, last_finished_at, last_status, alerts_open, notifications_sent
           FROM monitoring_evaluation
          WHERE singleton = TRUE",
    )
    .fetch_optional(&state.pool)
    .await
    .map_err(db_error)?
    .map(|row| {
        json!({
            "lastStartedAt": row.get::<DateTime<Utc>, _>("last_started_at"),
            "lastFinishedAt": row.get::<Option<DateTime<Utc>>, _>("last_finished_at"),
            "status": row.get::<String, _>("last_status"),
            "alertsOpen": row.get::<i32, _>("alerts_open"),
            "notificationsSent": row.get::<i32, _>("notifications_sent"),
        })
    })
    .unwrap_or(Value::Null);

    Ok(json!({
        "evaluation": evaluation,
        "notifications": {
            "emailRecipients": state.config.monitoring_alert_emails.len(),
            "webhookConfigured": state.config.monitoring_alert_webhook_url.is_some(),
            "cooldownSecs": state.config.monitoring_alert_cooldown_secs,
            "evalIntervalSecs": state.config.monitoring_eval_interval_secs,
        },
        "counts": {
            "critical": critical,
            "warning": warning,
            "open": open,
            "acknowledged": acknowledged,
        },
        "items": items,
        "recentResolved": recent_resolved,
    }))
}

/// `GET /v1/admin/monitoring?range=24h|7d`.
pub async fn snapshot(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<MonitoringQuery>,
) -> ApiResult<Json<Value>> {
    require_admin_read(&state, &headers).await?;
    let spec = parse_range(query.range.as_deref())?;
    let now = Utc::now();
    let range_start = bucket_starts(now, spec)
        .first()
        .copied()
        .unwrap_or(now - chrono::Duration::hours(24));
    let (_status, health) = crate::health::compute_health(&state).await;

    let jobs = jobs_snapshot(&state, &health, now).await?;
    let traffic = traffic_snapshot(&state, now, range_start, spec).await?;
    let credits = credits_snapshot(&state, now, range_start, spec).await?;
    let alerts = alerts_snapshot(&state).await?;

    Ok(Json(json!({
        "generatedAt": now,
        "range": spec.key,
        "rangeStart": range_start,
        "bucket": spec.bucket,
        "health": health,
        "jobs": jobs,
        "traffic": traffic,
        "credits": credits,
        "alerts": alerts,
    })))
}

/// `POST /v1/admin/monitoring/evaluate` — forces an alert evaluation cycle.
pub async fn evaluate_now(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_write(&state, &headers).await?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    let report = crate::monitoring::evaluate_once(&state)
        .await
        .map_err(|error| ApiError::internal(format!("monitoramento: {error}")))?;
    Ok(Json(json!({
        "ok": true,
        "alertsOpen": report.alerts_open,
        "notificationsSent": report.notifications_sent,
    })))
}

/// `POST /v1/admin/monitoring/alerts/{rule_key}/acknowledge`.
pub async fn acknowledge_alert(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(rule_key): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_write(&state, &headers).await?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    let existing = sqlx::query(
        "SELECT rule_key, severity, status
           FROM monitoring_alert_state
          WHERE rule_key = $1
          FOR UPDATE",
    )
    .bind(&rule_key)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?;
    let Some(existing) = existing else {
        return Err(ApiError::not_found(
            "alert_not_found",
            "Alerta não encontrado.",
        ));
    };
    let current_status: String = existing.get("status");
    if current_status == "resolved" {
        return Err(ApiError::not_found(
            "alert_not_found",
            "Alerta não encontrado ou já resolvido.",
        ));
    }
    if current_status == "open" {
        sqlx::query(
            "UPDATE monitoring_alert_state
                SET status = 'acknowledged', acknowledged_at = now(),
                    acknowledged_by = $2, updated_at = now()
              WHERE rule_key = $1",
        )
        .bind(&rule_key)
        .bind(auth.admin.id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        let severity: String = existing.get("severity");
        audit::record_tx(
            &state,
            &mut tx,
            AdminAudit {
                admin_id: Some(auth.admin.id),
                action: "admin.monitoring.alert_acknowledged",
                target_type: Some("monitoring_alert"),
                target_id: Some(&rule_key),
                request_id: Some(&request_id.0),
                ip: Some(&ip),
                user_agent: ua,
                metadata: json!({ "severity": severity }),
            },
        )
        .await
        .map_err(|error| ApiError::internal(format!("audit: {error}")))?;
    }
    tx.commit().await.map_err(db_error)?;

    let row = sqlx::query(
        "SELECT s.rule_key, s.severity, s.status, s.metadata, s.first_detected_at,
                s.last_detected_at, s.last_notified_at, s.acknowledged_at, s.resolved_at,
                u.label AS acknowledged_by_label
           FROM monitoring_alert_state s
           LEFT JOIN admin_users u ON u.id = s.acknowledged_by
          WHERE s.rule_key = $1",
    )
    .bind(&rule_key)
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;
    Ok(Json(json!({ "alert": alert_json(&row) })))
}
