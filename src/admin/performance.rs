//! Admin performance snapshot: host/VPS samples plus application usage quality
//! (throughput, latency, cache efficiency, tokens and cost).

use std::collections::HashMap;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::Json;
use chrono::{DateTime, Duration as ChronoDuration, TimeZone, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::admin::session::require_admin_read;
use crate::error::{ApiError, ApiResult};
use crate::host_metrics::{load_latest_sample, StoredSample};
use crate::monitoring::TRAFFIC_ROUTES;
use crate::state::AppState;

fn db_error(error: sqlx::Error) -> ApiError {
    ApiError::internal(format!("db: {error}"))
}

#[derive(Debug, Deserialize, Default)]
pub struct PerformanceQuery {
    #[serde(default)]
    pub range: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct PerformanceRange {
    key: &'static str,
    bucket_secs: i64,
    buckets: i64,
}

fn parse_range(raw: Option<&str>) -> ApiResult<PerformanceRange> {
    match raw
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("1h")
    {
        "1h" => Ok(PerformanceRange {
            key: "1h",
            bucket_secs: 60,
            buckets: 60,
        }),
        "24h" => Ok(PerformanceRange {
            key: "24h",
            bucket_secs: 900,
            buckets: 96,
        }),
        "7d" => Ok(PerformanceRange {
            key: "7d",
            bucket_secs: 3600,
            buckets: 168,
        }),
        _ => Err(ApiError::bad_request(
            "invalid_filter",
            "Período de desempenho inválido. Use 1h, 24h ou 7d.",
        )),
    }
}

fn bucket_starts(now: DateTime<Utc>, spec: PerformanceRange) -> Vec<DateTime<Utc>> {
    let current = (now.timestamp() / spec.bucket_secs) * spec.bucket_secs;
    let first = current - spec.bucket_secs * (spec.buckets - 1);
    (0..spec.buckets)
        .filter_map(|offset| {
            Utc.timestamp_opt(first + offset * spec.bucket_secs, 0)
                .single()
        })
        .collect()
}

fn round2(value: Option<f64>) -> Option<f64> {
    value
        .filter(|value| value.is_finite())
        .map(|value| (value * 100.0).round() / 100.0)
}

fn traffic_routes() -> Vec<String> {
    TRAFFIC_ROUTES
        .iter()
        .map(|route| (*route).to_string())
        .collect()
}

fn host_latest_json(sample: &StoredSample, now: DateTime<Utc>, interval_secs: i64) -> Value {
    let age_seconds = now
        .signed_duration_since(sample.collected_at)
        .num_seconds()
        .max(0);
    let stale = age_seconds > (interval_secs.saturating_mul(3)).max(90);
    let memory_used = sample
        .memory_total_bytes
        .saturating_sub(sample.memory_available_bytes)
        .max(0);
    let memory_used_percent = if sample.memory_total_bytes > 0 {
        memory_used as f64 * 100.0 / sample.memory_total_bytes as f64
    } else {
        0.0
    };
    let swap_used = sample
        .swap_total_bytes
        .saturating_sub(sample.swap_free_bytes)
        .max(0);
    let disk_used = sample
        .disk_total_bytes
        .saturating_sub(sample.disk_available_bytes)
        .max(0);
    let disk_used_percent = if sample.disk_total_bytes > 0 {
        disk_used as f64 * 100.0 / sample.disk_total_bytes as f64
    } else {
        0.0
    };
    let uptime_seconds = sample
        .boot_time_seconds
        .map(|boot| ((now.timestamp() as f64 - boot).max(0.0)).round() as i64);
    json!({
        "collectedAt": sample.collected_at,
        "ageSeconds": age_seconds,
        "stale": stale,
        "cores": sample.cores,
        "cpuPercent": round2(sample.cpu_percent),
        "load1": round2(Some(sample.load1)),
        "load5": round2(Some(sample.load5)),
        "load15": round2(Some(sample.load15)),
        "memoryTotalBytes": sample.memory_total_bytes,
        "memoryUsedBytes": memory_used,
        "memoryUsedPercent": round2(Some(memory_used_percent)),
        "swapTotalBytes": sample.swap_total_bytes,
        "swapUsedBytes": swap_used,
        "diskTotalBytes": sample.disk_total_bytes,
        "diskUsedBytes": disk_used,
        "diskUsedPercent": round2(Some(disk_used_percent)),
        "diskReadBytesPerSec": round2(sample.disk_read_bytes_per_sec),
        "diskWriteBytesPerSec": round2(sample.disk_write_bytes_per_sec),
        "netRxBytesPerSec": round2(sample.net_rx_bytes_per_sec),
        "netTxBytesPerSec": round2(sample.net_tx_bytes_per_sec),
        "uptimeSeconds": uptime_seconds,
    })
}

async fn host_snapshot(
    state: &AppState,
    now: DateTime<Utc>,
    range_start: DateTime<Utc>,
    spec: PerformanceRange,
) -> ApiResult<Value> {
    let configured = state.config.host_metrics_url.is_some();
    let latest = load_latest_sample(&state.pool)
        .await
        .map_err(|error| ApiError::internal(format!("host metrics: {error}")))?;
    let latest_json = latest
        .as_ref()
        .map(|sample| host_latest_json(sample, now, state.config.host_metrics_interval_secs))
        .unwrap_or(Value::Null);

    let rows = sqlx::query(
        "SELECT
            to_timestamp(
                floor(extract(epoch FROM collected_at) / $1::double precision)
                * $1::double precision
            ) AS bucket,
            AVG(cpu_percent) AS cpu_percent,
            AVG(load1) AS load1,
            AVG(
                CASE WHEN memory_total_bytes > 0
                     THEN (memory_total_bytes - memory_available_bytes)::double precision
                          * 100.0 / memory_total_bytes
                END
            ) AS memory_used_percent,
            AVG(
                CASE WHEN disk_total_bytes > 0
                     THEN (disk_total_bytes - disk_available_bytes)::double precision
                          * 100.0 / disk_total_bytes
                END
            ) AS disk_used_percent,
            AVG(disk_read_bytes_per_sec) AS disk_read,
            AVG(disk_write_bytes_per_sec) AS disk_write,
            AVG(net_rx_bytes_per_sec) AS net_rx,
            AVG(net_tx_bytes_per_sec) AS net_tx
           FROM monitoring_host_samples
          WHERE collected_at >= $2 AND collected_at <= $3
          GROUP BY 1",
    )
    .bind(spec.bucket_secs as f64)
    .bind(range_start)
    .bind(now)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    let mut by_bucket: HashMap<i64, Value> = HashMap::new();
    for row in &rows {
        use sqlx::Row;
        let bucket: DateTime<Utc> = row.get("bucket");
        by_bucket.insert(
            bucket.timestamp(),
            json!({
                "cpuPercent": round2(row.get::<Option<f64>, _>("cpu_percent")),
                "memoryUsedPercent": round2(row.get::<Option<f64>, _>("memory_used_percent")),
                "diskUsedPercent": round2(row.get::<Option<f64>, _>("disk_used_percent")),
                "load1": round2(row.get::<Option<f64>, _>("load1")),
                "diskReadBytesPerSec": round2(row.get::<Option<f64>, _>("disk_read")),
                "diskWriteBytesPerSec": round2(row.get::<Option<f64>, _>("disk_write")),
                "netRxBytesPerSec": round2(row.get::<Option<f64>, _>("net_rx")),
                "netTxBytesPerSec": round2(row.get::<Option<f64>, _>("net_tx")),
            }),
        );
    }
    let series: Vec<Value> = bucket_starts(now, spec)
        .into_iter()
        .map(|bucket| {
            let mut entry = by_bucket.remove(&bucket.timestamp()).unwrap_or_else(|| {
                json!({
                    "cpuPercent": null,
                    "memoryUsedPercent": null,
                    "diskUsedPercent": null,
                    "load1": null,
                    "diskReadBytesPerSec": null,
                    "diskWriteBytesPerSec": null,
                    "netRxBytesPerSec": null,
                    "netTxBytesPerSec": null,
                })
            });
            entry["bucketStart"] = json!(bucket);
            entry
        })
        .collect();

    Ok(json!({
        "configured": configured,
        "latest": latest_json,
        "series": series,
    }))
}

async fn app_snapshot(
    state: &AppState,
    now: DateTime<Utc>,
    range_start: DateTime<Utc>,
    spec: PerformanceRange,
) -> ApiResult<Value> {
    use sqlx::Row;
    let routes = traffic_routes();
    let access = sqlx::query(
        "SELECT
            COUNT(*)::BIGINT AS requests,
            COUNT(*) FILTER (WHERE status < 400)::BIGINT AS successful,
            COUNT(*) FILTER (WHERE status >= 400)::BIGINT AS failed,
            COUNT(*) FILTER (WHERE status >= 500)::BIGINT AS server_errors,
            AVG(latency_ms)::double precision AS avg_latency_ms,
            percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms) AS p95_latency_ms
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

    let usage = sqlx::query(
        "SELECT
            COUNT(*)::BIGINT AS records,
            COALESCE(SUM(input_tokens), 0)::BIGINT AS input_tokens,
            COALESCE(SUM(output_tokens), 0)::BIGINT AS output_tokens,
            COALESCE(SUM(cache_read_tokens), 0)::BIGINT AS cache_read_tokens,
            COALESCE(SUM(cache_write_tokens), 0)::BIGINT AS cache_write_tokens,
            COALESCE(SUM(cost_micro_usd), 0)::BIGINT AS cost_micros,
            COALESCE(SUM(output_tokens) FILTER (WHERE status = 'completed'), 0)::BIGINT AS completed_output_tokens,
            COALESCE(SUM(latency_ms) FILTER (WHERE status = 'completed' AND latency_ms IS NOT NULL), 0)::BIGINT AS completed_latency_ms,
            percentile_cont(0.95) WITHIN GROUP (ORDER BY ttft_ms) AS ttft_p95_ms
           FROM usage_records
          WHERE created_at >= $1 AND created_at <= $2",
    )
    .bind(range_start)
    .bind(now)
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;

    let requests: i64 = access.get("requests");
    let successful: i64 = access.get("successful");
    let failed: i64 = access.get("failed");
    let server_errors: i64 = access.get("server_errors");
    let input_tokens: i64 = usage.get("input_tokens");
    let output_tokens: i64 = usage.get("output_tokens");
    let cache_read_tokens: i64 = usage.get("cache_read_tokens");
    let cache_write_tokens: i64 = usage.get("cache_write_tokens");
    let cost_micros: i64 = usage.get("cost_micros");
    let total_tokens = input_tokens
        .saturating_add(output_tokens)
        .saturating_add(cache_read_tokens)
        .saturating_add(cache_write_tokens);
    let cache_denominator = input_tokens.saturating_add(cache_read_tokens);
    let cache_hit_rate = if cache_denominator > 0 {
        cache_read_tokens as f64 / cache_denominator as f64
    } else {
        0.0
    };
    let completed_output_tokens: i64 = usage.get("completed_output_tokens");
    let completed_latency_ms: i64 = usage.get("completed_latency_ms");
    let output_tokens_per_second = if completed_latency_ms > 0 {
        Some(completed_output_tokens as f64 / (completed_latency_ms as f64 / 1000.0))
    } else {
        None
    };
    let cost_per_1k_tokens_micros = if total_tokens > 0 {
        Some(cost_micros.saturating_mul(1000) / total_tokens)
    } else {
        None
    };

    let access_series = sqlx::query(
        "SELECT
            to_timestamp(
                floor(extract(epoch FROM occurred_at) / $1::double precision)
                * $1::double precision
            ) AS bucket,
            COUNT(*)::BIGINT AS requests,
            COUNT(*) FILTER (WHERE status >= 400)::BIGINT AS failed,
            COUNT(*) FILTER (WHERE status >= 500)::BIGINT AS server_errors,
            AVG(latency_ms)::double precision AS avg_latency_ms,
            percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms) AS p95_latency_ms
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

    let usage_series = sqlx::query(
        "SELECT
            to_timestamp(
                floor(extract(epoch FROM created_at) / $1::double precision)
                * $1::double precision
            ) AS bucket,
            COALESCE(SUM(input_tokens), 0)::BIGINT AS input_tokens,
            COALESCE(SUM(output_tokens), 0)::BIGINT AS output_tokens,
            COALESCE(SUM(cache_read_tokens), 0)::BIGINT AS cache_read_tokens,
            COALESCE(SUM(cache_write_tokens), 0)::BIGINT AS cache_write_tokens,
            COALESCE(SUM(cost_micro_usd), 0)::BIGINT AS cost_micros,
            percentile_cont(0.95) WITHIN GROUP (ORDER BY ttft_ms) AS ttft_p95_ms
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

    let mut by_bucket: HashMap<i64, Value> = HashMap::new();
    for row in &access_series {
        let bucket: DateTime<Utc> = row.get("bucket");
        by_bucket.insert(
            bucket.timestamp(),
            json!({
                "requests": row.get::<i64, _>("requests"),
                "failed": row.get::<i64, _>("failed"),
                "serverErrors": row.get::<i64, _>("server_errors"),
                "avgLatencyMs": round2(row.get::<Option<f64>, _>("avg_latency_ms")),
                "p95LatencyMs": round2(row.get::<Option<f64>, _>("p95_latency_ms")),
                "inputTokens": 0,
                "outputTokens": 0,
                "cacheReadTokens": 0,
                "cacheWriteTokens": 0,
                "costMicros": 0,
                "ttftP95Ms": null,
            }),
        );
    }
    for row in &usage_series {
        let bucket: DateTime<Utc> = row.get("bucket");
        let key = bucket.timestamp();
        let entry = by_bucket.entry(key).or_insert_with(|| {
            json!({
                "requests": 0,
                "failed": 0,
                "serverErrors": 0,
                "avgLatencyMs": null,
                "p95LatencyMs": null,
                "inputTokens": 0,
                "outputTokens": 0,
                "cacheReadTokens": 0,
                "cacheWriteTokens": 0,
                "costMicros": 0,
                "ttftP95Ms": null,
            })
        });
        entry["inputTokens"] = json!(row.get::<i64, _>("input_tokens"));
        entry["outputTokens"] = json!(row.get::<i64, _>("output_tokens"));
        entry["cacheReadTokens"] = json!(row.get::<i64, _>("cache_read_tokens"));
        entry["cacheWriteTokens"] = json!(row.get::<i64, _>("cache_write_tokens"));
        entry["costMicros"] = json!(row.get::<i64, _>("cost_micros"));
        entry["ttftP95Ms"] = json!(round2(row.get::<Option<f64>, _>("ttft_p95_ms")));
    }
    let series: Vec<Value> = bucket_starts(now, spec)
        .into_iter()
        .map(|bucket| {
            let mut entry = by_bucket.remove(&bucket.timestamp()).unwrap_or_else(|| {
                json!({
                    "requests": 0,
                    "failed": 0,
                    "serverErrors": 0,
                    "avgLatencyMs": null,
                    "p95LatencyMs": null,
                    "inputTokens": 0,
                    "outputTokens": 0,
                    "cacheReadTokens": 0,
                    "cacheWriteTokens": 0,
                    "costMicros": 0,
                    "ttftP95Ms": null,
                })
            });
            entry["bucketStart"] = json!(bucket);
            entry
        })
        .collect();

    let model_rows = sqlx::query(
        "SELECT
            model_id,
            upstream,
            COUNT(*)::BIGINT AS requests,
            COUNT(*) FILTER (WHERE status <> 'completed')::BIGINT AS failed,
            COALESCE(SUM(input_tokens), 0)::BIGINT AS input_tokens,
            COALESCE(SUM(output_tokens), 0)::BIGINT AS output_tokens,
            COALESCE(SUM(cache_read_tokens), 0)::BIGINT AS cache_read_tokens,
            COALESCE(SUM(cache_write_tokens), 0)::BIGINT AS cache_write_tokens,
            COALESCE(SUM(cost_micro_usd), 0)::BIGINT AS cost_micros,
            AVG(latency_ms)::double precision AS avg_latency_ms,
            percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms) AS p95_latency_ms,
            percentile_cont(0.95) WITHIN GROUP (ORDER BY ttft_ms) AS ttft_p95_ms
           FROM usage_records
          WHERE created_at >= $1 AND created_at <= $2
          GROUP BY model_id, upstream
          ORDER BY requests DESC, cost_micros DESC
          LIMIT 10",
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
                "failed": row.get::<i64, _>("failed"),
                "inputTokens": row.get::<i64, _>("input_tokens"),
                "outputTokens": row.get::<i64, _>("output_tokens"),
                "cacheReadTokens": row.get::<i64, _>("cache_read_tokens"),
                "cacheWriteTokens": row.get::<i64, _>("cache_write_tokens"),
                "costMicros": row.get::<i64, _>("cost_micros"),
                "avgLatencyMs": round2(row.get::<Option<f64>, _>("avg_latency_ms")),
                "p95LatencyMs": round2(row.get::<Option<f64>, _>("p95_latency_ms")),
                "ttftP95Ms": round2(row.get::<Option<f64>, _>("ttft_p95_ms")),
            })
        })
        .collect();

    Ok(json!({
        "summary": {
            "requests": requests,
            "successful": successful,
            "failed": failed,
            "serverErrors": server_errors,
            "successRate": if requests > 0 { successful as f64 / requests as f64 } else { 0.0 },
            "avgLatencyMs": round2(access.get::<Option<f64>, _>("avg_latency_ms")),
            "p95LatencyMs": round2(access.get::<Option<f64>, _>("p95_latency_ms")),
            "ttftP95Ms": round2(usage.get::<Option<f64>, _>("ttft_p95_ms")),
            "usageRecords": usage.get::<i64, _>("records"),
            "inputTokens": input_tokens,
            "outputTokens": output_tokens,
            "cacheReadTokens": cache_read_tokens,
            "cacheWriteTokens": cache_write_tokens,
            "totalTokens": total_tokens,
            "cacheHitRate": cache_hit_rate,
            "outputTokensPerSecond": round2(output_tokens_per_second),
            "costMicros": cost_micros,
            "costPer1kTokensMicros": cost_per_1k_tokens_micros,
        },
        "series": series,
        "models": models,
    }))
}

/// `GET /v1/admin/performance?range=1h|24h|7d`.
pub async fn snapshot(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PerformanceQuery>,
) -> ApiResult<Json<Value>> {
    require_admin_read(&state, &headers).await?;
    let spec = parse_range(query.range.as_deref())?;
    let now = Utc::now();
    let starts = bucket_starts(now, spec);
    let range_start = starts
        .first()
        .copied()
        .unwrap_or(now - ChronoDuration::seconds(spec.bucket_secs * spec.buckets));
    let host = host_snapshot(&state, now, range_start, spec).await?;
    let app = app_snapshot(&state, now, range_start, spec).await?;
    Ok(Json(json!({
        "generatedAt": now,
        "range": spec.key,
        "rangeStart": range_start,
        "bucketSecs": spec.bucket_secs,
        "bucketCount": spec.buckets,
        "host": host,
        "app": app,
    })))
}
