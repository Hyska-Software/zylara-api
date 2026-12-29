//! Usage tracking queries: paginated metadata-only request history and
//! aggregated summaries with filters (period, model, upstream provider, status).

use std::collections::{HashMap, HashSet};

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::auth::require_account_read;
use crate::config::UpstreamConfig;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Owners/personal accounts see all usage billed to their wallet (including
/// team members); active team members see only their own requests.
async fn uses_member_scope(state: &AppState, user_id: Uuid) -> ApiResult<bool> {
    Ok(
        crate::team::resolve_billing_context(&state.pool, &state.config, user_id)
            .await?
            .is_active_member(),
    )
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UsageQuery {
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub api_key_id: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub group_by: Option<String>,
}

#[derive(Debug, Clone)]
struct Filters {
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    model: Option<String>,
    provider: Option<String>,
    status: Option<String>,
    api_key_id: Option<Uuid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UsageGroupBy {
    Hour,
    Day,
    Model,
    Provider,
    ApiKey,
}

impl UsageGroupBy {
    fn key_expression(self) -> &'static str {
        match self {
            Self::Hour => {
                r#"to_char(date_trunc('hour', u.created_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD"T"HH24:00:00"Z"')"#
            }
            Self::Day => "to_char(u.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD')",
            Self::Model => "u.model_id",
            Self::Provider => "u.upstream",
            Self::ApiKey => "COALESCE(u.api_key_id::text, '')",
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Hour => "hour",
            Self::Day => "day",
            Self::Model => "model",
            Self::Provider => "provider",
            Self::ApiKey => "apiKey",
        }
    }
}

fn parse_group_by(raw: &str) -> ApiResult<Option<UsageGroupBy>> {
    match raw {
        "" => Ok(None),
        "hour" => Ok(Some(UsageGroupBy::Hour)),
        "day" => Ok(Some(UsageGroupBy::Day)),
        "model" => Ok(Some(UsageGroupBy::Model)),
        "provider" => Ok(Some(UsageGroupBy::Provider)),
        "apiKey" => Ok(Some(UsageGroupBy::ApiKey)),
        other => Err(ApiError::bad_request(
            "invalid_group_by",
            format!("groupBy inválido: {other} (use hour, day, model, provider ou apiKey)."),
        )),
    }
}

#[derive(Debug, Clone)]
struct UsageCursor {
    created_at: DateTime<Utc>,
    id: Uuid,
}

fn parse_time(raw: &str, as_end: bool) -> ApiResult<DateTime<Utc>> {
    let trimmed = raw.trim();
    if let Ok(value) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(value.with_timezone(&Utc));
    }
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        let naive = date
            .and_hms_opt(0, 0, 0)
            .ok_or_else(|| ApiError::bad_request("invalid_filter", "Data inválida."))?;
        let mut value = Utc.from_utc_datetime(&naive);
        if as_end {
            value += chrono::Duration::days(1);
        }
        return Ok(value);
    }
    if let Ok(ms) = trimmed.parse::<i64>() {
        return DateTime::<Utc>::from_timestamp_millis(ms)
            .ok_or_else(|| ApiError::bad_request("invalid_filter", "Timestamp inválido."));
    }
    Err(ApiError::bad_request(
        "invalid_filter",
        format!("Data inválida: {trimmed} (use RFC3339 ou YYYY-MM-DD)."),
    ))
}

fn parse_filters(query: &UsageQuery) -> ApiResult<Filters> {
    let from = query
        .from
        .as_deref()
        .map(|raw| parse_time(raw, false))
        .transpose()?;
    let to = query
        .to
        .as_deref()
        .map(|raw| parse_time(raw, true))
        .transpose()?;
    if let (Some(from), Some(to)) = (from, to) {
        if from >= to {
            return Err(ApiError::bad_request(
                "invalid_filter",
                "O início do período precisa ser anterior ao fim.",
            ));
        }
        if (to - from) > chrono::Duration::days(366 * 2) {
            return Err(ApiError::bad_request(
                "invalid_filter",
                "Período máximo de 2 anos.",
            ));
        }
    }
    Ok(Filters {
        from,
        to,
        model: query
            .model
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string),
        provider: query
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string),
        status: query
            .status
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string),
        api_key_id: query
            .api_key_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| {
                Uuid::parse_str(value)
                    .map_err(|_| ApiError::bad_request("invalid_filter", "apiKeyId inválido."))
            })
            .transpose()?,
    })
}

fn encode_cursor(created_at: DateTime<Utc>, id: Uuid) -> String {
    URL_SAFE_NO_PAD.encode(format!("{}|{}", created_at.to_rfc3339(), id))
}

fn decode_cursor(raw: &str) -> ApiResult<UsageCursor> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| ApiError::bad_request("invalid_cursor", "Cursor inválido."))?;
    let text = String::from_utf8(bytes)
        .map_err(|_| ApiError::bad_request("invalid_cursor", "Cursor inválido."))?;
    let (time, id) = text
        .split_once('|')
        .ok_or_else(|| ApiError::bad_request("invalid_cursor", "Cursor inválido."))?;
    let created_at = DateTime::parse_from_rfc3339(time)
        .map_err(|_| ApiError::bad_request("invalid_cursor", "Cursor inválido."))?
        .with_timezone(&Utc);
    let id = Uuid::parse_str(id)
        .map_err(|_| ApiError::bad_request("invalid_cursor", "Cursor inválido."))?;
    Ok(UsageCursor { created_at, id })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageItem {
    pub id: Uuid,
    pub request_id: String,
    pub model_id: String,
    pub upstream_provider: String,
    pub protocol: String,
    pub api_key_id: Option<Uuid>,
    pub api_key_name: Option<String>,
    pub api_key_prefix: Option<String>,
    pub api_key_last_four: Option<String>,
    pub status: String,
    pub input_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    pub output_tokens: i64,
    pub cost_micro_credits: i64,
    pub usage_estimated: bool,
    pub latency_ms: Option<i64>,
    pub ttft_ms: Option<i64>,
    pub error_code: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageTotals {
    pub requests: i64,
    pub failed_requests: i64,
    pub input_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    pub output_tokens: i64,
    pub cost_micro_credits: i64,
}

fn totals_from_row(row: &sqlx::postgres::PgRow) -> ApiResult<UsageTotals> {
    Ok(UsageTotals {
        requests: row
            .try_get("requests")
            .map_err(|error| ApiError::internal(format!("db: {error}")))?,
        failed_requests: row
            .try_get("failed_requests")
            .map_err(|error| ApiError::internal(format!("db: {error}")))?,
        input_tokens: row
            .try_get("input_tokens")
            .map_err(|error| ApiError::internal(format!("db: {error}")))?,
        cache_read_tokens: row
            .try_get("cache_read_tokens")
            .map_err(|error| ApiError::internal(format!("db: {error}")))?,
        cache_write_tokens: row
            .try_get("cache_write_tokens")
            .map_err(|error| ApiError::internal(format!("db: {error}")))?,
        output_tokens: row
            .try_get("output_tokens")
            .map_err(|error| ApiError::internal(format!("db: {error}")))?,
        cost_micro_credits: row
            .try_get("cost_credits_micros")
            .map_err(|error| ApiError::internal(format!("db: {error}")))?,
    })
}

/// `GET /v1/account/usage`.
pub async fn list_usage(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<UsageQuery>,
) -> ApiResult<Json<Value>> {
    let auth = require_account_read(&state, &headers, "usage:read").await?;
    let filters = parse_filters(&query)?;
    let cursor = query
        .cursor
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(decode_cursor)
        .transpose()?;
    let limit = query.limit.unwrap_or(30).clamp(1, 100);
    let cursor_time = cursor.as_ref().map(|cursor| cursor.created_at);
    let cursor_id = cursor.as_ref().map(|cursor| cursor.id);
    let scope_column = if uses_member_scope(&state, auth.user_id).await? {
        "u.user_id"
    } else {
        "u.billing_user_id"
    };
    let list_sql = format!(
        "SELECT u.id, u.request_id, u.model_id, u.upstream, u.protocol, u.status,
                u.input_tokens, u.cache_read_tokens, u.cache_write_tokens, u.output_tokens,
                u.cost_credits_micros, u.usage_estimated, u.latency_ms, u.ttft_ms, u.error_code, u.created_at,
                u.api_key_id, k.name AS api_key_name, k.key_prefix AS api_key_prefix,
                k.last_four AS api_key_last_four
           FROM usage_records u
           LEFT JOIN api_keys k ON k.id = u.api_key_id AND k.user_id = u.user_id
          WHERE {scope_column} = $1
            AND ($2::timestamptz IS NULL OR u.created_at >= $2)
            AND ($3::timestamptz IS NULL OR u.created_at < $3)
            AND ($4::text IS NULL OR u.model_id = $4)
            AND ($5::text IS NULL OR u.upstream = $5)
            AND ($6::text IS NULL OR u.status = $6)
            AND ($7::uuid IS NULL OR u.api_key_id = $7)
            AND ($8::timestamptz IS NULL OR (u.created_at, u.id) < ($8::timestamptz, $9::uuid))
          ORDER BY u.created_at DESC, u.id DESC
          LIMIT $10"
    );
    let rows = sqlx::query(&list_sql)
        .bind(auth.user_id)
        .bind(filters.from)
        .bind(filters.to)
        .bind(&filters.model)
        .bind(&filters.provider)
        .bind(&filters.status)
        .bind(filters.api_key_id)
        .bind(cursor_time)
        .bind(cursor_id)
        .bind(limit + 1)
        .fetch_all(&state.pool)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let mut items: Vec<UsageItem> = Vec::with_capacity(rows.len());
    for row in rows.iter().take(limit as usize) {
        items.push(UsageItem {
            id: row.get("id"),
            request_id: row.get("request_id"),
            model_id: row.get("model_id"),
            upstream_provider: row.get("upstream"),
            protocol: row.get("protocol"),
            api_key_id: row.get("api_key_id"),
            api_key_name: row.get("api_key_name"),
            api_key_prefix: row.get("api_key_prefix"),
            api_key_last_four: row.get("api_key_last_four"),
            status: row.get("status"),
            input_tokens: row.get("input_tokens"),
            cache_read_tokens: row.get("cache_read_tokens"),
            cache_write_tokens: row.get("cache_write_tokens"),
            output_tokens: row.get("output_tokens"),
            cost_micro_credits: row.get("cost_credits_micros"),
            usage_estimated: row.get("usage_estimated"),
            latency_ms: row.get("latency_ms"),
            ttft_ms: row.get("ttft_ms"),
            error_code: row.get("error_code"),
            created_at: row.get("created_at"),
        });
    }
    let has_more = rows.len() as i64 > limit;
    let next_cursor = if has_more {
        items
            .last()
            .map(|item| encode_cursor(item.created_at, item.id))
    } else {
        None
    };
    Ok(Json(json!({ "items": items, "nextCursor": next_cursor })))
}

const TOTALS_SELECT: &str = "SELECT COUNT(*)::BIGINT AS requests,
        COUNT(*) FILTER (WHERE u.status = 'error')::BIGINT AS failed_requests,
        COALESCE(SUM(u.input_tokens), 0)::BIGINT AS input_tokens,
        COALESCE(SUM(u.cache_read_tokens), 0)::BIGINT AS cache_read_tokens,
        COALESCE(SUM(u.cache_write_tokens), 0)::BIGINT AS cache_write_tokens,
        COALESCE(SUM(u.output_tokens), 0)::BIGINT AS output_tokens,
        COALESCE(SUM(u.cost_credits_micros), 0)::BIGINT AS cost_credits_micros
   FROM usage_records u";

async fn fetch_usage_groups(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    member_scope: bool,
    filters: &Filters,
    key_expr: &str,
) -> ApiResult<Vec<Value>> {
    let scope_column = if member_scope {
        "u.user_id"
    } else {
        "u.billing_user_id"
    };
    let groups_sql = format!(
        "SELECT {key_expr} AS key,
                COUNT(*)::BIGINT AS requests,
                COUNT(*) FILTER (WHERE u.status = 'error')::BIGINT AS failed_requests,
                COALESCE(SUM(u.input_tokens), 0)::BIGINT AS input_tokens,
                COALESCE(SUM(u.cache_read_tokens), 0)::BIGINT AS cache_read_tokens,
                COALESCE(SUM(u.cache_write_tokens), 0)::BIGINT AS cache_write_tokens,
                COALESCE(SUM(u.output_tokens), 0)::BIGINT AS output_tokens,
                COALESCE(SUM(u.cost_credits_micros), 0)::BIGINT AS cost_credits_micros
           FROM usage_records u
          WHERE {scope_column} = $1
            AND ($2::timestamptz IS NULL OR u.created_at >= $2)
            AND ($3::timestamptz IS NULL OR u.created_at < $3)
            AND ($4::text IS NULL OR u.model_id = $4)
            AND ($5::text IS NULL OR u.upstream = $5)
            AND ($6::text IS NULL OR u.status = $6)
            AND ($7::uuid IS NULL OR u.api_key_id = $7)
          GROUP BY 1
          ORDER BY 1"
    );
    let rows = sqlx::query(&groups_sql)
        .bind(user_id)
        .bind(filters.from)
        .bind(filters.to)
        .bind(&filters.model)
        .bind(&filters.provider)
        .bind(&filters.status)
        .bind(filters.api_key_id)
        .fetch_all(pool)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    rows.iter()
        .map(|row| {
            let totals = totals_from_row(row)?;
            let key: String = row
                .try_get("key")
                .map_err(|error| ApiError::internal(format!("db: {error}")))?;
            Ok(json!({
                "key": key,
                "requests": totals.requests,
                "failedRequests": totals.failed_requests,
                "inputTokens": totals.input_tokens,
                "cacheReadTokens": totals.cache_read_tokens,
                "cacheWriteTokens": totals.cache_write_tokens,
                "outputTokens": totals.output_tokens,
                "costMicroCredits": totals.cost_micro_credits,
            }))
        })
        .collect::<ApiResult<Vec<Value>>>()
}

/// `GET /v1/account/usage/summary`.
pub async fn usage_summary(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<UsageQuery>,
) -> ApiResult<Json<Value>> {
    let auth = require_account_read(&state, &headers, "usage:read").await?;
    let filters = parse_filters(&query)?;
    let group_by = parse_group_by(query.group_by.as_deref().unwrap_or(""))?;
    let member_scope = uses_member_scope(&state, auth.user_id).await?;
    let scope_column = if member_scope {
        "u.user_id"
    } else {
        "u.billing_user_id"
    };

    let totals_sql = format!(
        "{TOTALS_SELECT}
          WHERE {scope_column} = $1
            AND ($2::timestamptz IS NULL OR u.created_at >= $2)
            AND ($3::timestamptz IS NULL OR u.created_at < $3)
            AND ($4::text IS NULL OR u.model_id = $4)
            AND ($5::text IS NULL OR u.upstream = $5)
            AND ($6::text IS NULL OR u.status = $6)
            AND ($7::uuid IS NULL OR u.api_key_id = $7)"
    );
    let totals_row = sqlx::query(&totals_sql)
        .bind(auth.user_id)
        .bind(filters.from)
        .bind(filters.to)
        .bind(&filters.model)
        .bind(&filters.provider)
        .bind(&filters.status)
        .bind(filters.api_key_id)
        .fetch_one(&state.pool)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let totals = totals_from_row(&totals_row)?;

    let groups = match group_by {
        Some(kind) => {
            fetch_usage_groups(
                &state.pool,
                auth.user_id,
                member_scope,
                &filters,
                kind.key_expression(),
            )
            .await?
        }
        None => Vec::new(),
    };

    Ok(Json(json!({
        "totals": totals,
        "groups": groups,
        "groupBy": group_by.map(|kind| json!(kind.as_str())).unwrap_or(Value::Null),
        "from": filters.from,
        "to": filters.to,
    })))
}

/// Configured upstreams come first (with their live enabled flag, even when
/// they have no usage yet); historical providers missing from the config stay
/// listed as disabled.
fn provider_facets(
    configured: &[UpstreamConfig],
    usage_counts: &HashMap<String, i64>,
) -> Vec<Value> {
    let mut providers = Vec::new();
    let mut seen = HashSet::new();
    for upstream in configured {
        providers.push(json!({
            "id": upstream.id,
            "requests": usage_counts.get(&upstream.id).copied().unwrap_or(0),
            "enabled": upstream.enabled,
        }));
        seen.insert(upstream.id.clone());
    }
    let mut extra: Vec<(String, i64)> = usage_counts
        .iter()
        .filter(|(id, _)| !seen.contains(id.as_str()))
        .map(|(id, requests)| (id.clone(), *requests))
        .collect();
    extra.sort_by(|a, b| a.0.cmp(&b.0));
    for (id, requests) in extra {
        providers.push(json!({ "id": id, "requests": requests, "enabled": false }));
    }
    providers
}

/// `GET /v1/account/usage/facets` — distinct filter options present in the
/// account's own usage history (used models/providers and API keys with usage,
/// including revoked keys so historical filters remain selectable).
pub async fn usage_facets(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_account_read(&state, &headers, "usage:read").await?;
    let member_scope = uses_member_scope(&state, auth.user_id).await?;
    let scope_column = if member_scope {
        "user_id"
    } else {
        "billing_user_id"
    };

    let model_sql = format!(
        "SELECT model_id, COUNT(*)::BIGINT AS requests
           FROM usage_records
          WHERE {scope_column} = $1
          GROUP BY model_id
          ORDER BY requests DESC, model_id ASC"
    );
    let model_rows = sqlx::query(&model_sql)
        .bind(auth.user_id)
        .fetch_all(&state.pool)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let models: Vec<Value> = model_rows
        .iter()
        .map(|row| {
            let id: String = row.get("model_id");
            let requests: i64 = row.get("requests");
            json!({ "id": id, "requests": requests })
        })
        .collect();

    let provider_sql = format!(
        "SELECT upstream, COUNT(*)::BIGINT AS requests
           FROM usage_records
          WHERE {scope_column} = $1
          GROUP BY upstream"
    );
    let provider_rows = sqlx::query(&provider_sql)
        .bind(auth.user_id)
        .fetch_all(&state.pool)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let provider_counts: HashMap<String, i64> = provider_rows
        .iter()
        .map(|row| (row.get("upstream"), row.get("requests")))
        .collect();
    let providers = provider_facets(&state.config.upstreams, &provider_counts);

    let key_sql = if member_scope {
        "SELECT k.id, k.name, k.key_prefix, k.last_four,
                (k.revoked_at IS NOT NULL) AS revoked
           FROM api_keys k
          WHERE k.user_id = $1
            AND EXISTS (
                SELECT 1 FROM usage_records u
                 WHERE u.user_id = $1 AND u.api_key_id = k.id
            )
          ORDER BY revoked ASC, k.name ASC, k.id ASC"
    } else {
        "SELECT k.id, k.name, k.key_prefix, k.last_four,
                (k.revoked_at IS NOT NULL) AS revoked
           FROM api_keys k
          WHERE EXISTS (
                SELECT 1 FROM usage_records u
                 WHERE u.billing_user_id = $1 AND u.api_key_id = k.id
            )
          ORDER BY revoked ASC, k.name ASC, k.id ASC"
    };
    let key_rows = sqlx::query(key_sql)
        .bind(auth.user_id)
        .fetch_all(&state.pool)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let api_keys: Vec<Value> = key_rows
        .iter()
        .map(|row| {
            let id: Uuid = row.get("id");
            let name: String = row.get("name");
            let key_prefix: String = row.get("key_prefix");
            let last_four: String = row.get("last_four");
            let revoked: bool = row.get("revoked");
            json!({
                "id": id,
                "name": name,
                "keyPrefix": key_prefix,
                "lastFour": last_four,
                "revoked": revoked,
            })
        })
        .collect();

    Ok(Json(json!({
        "models": models,
        "providers": providers,
        "apiKeys": api_keys,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_iso_and_date_filters() {
        let from = parse_time("2026-12-01", false).unwrap();
        assert_eq!(from.to_rfc3339(), "2026-12-01T00:00:00+00:00");
        let to = parse_time("2026-12-01", true).unwrap();
        assert_eq!(to.to_rfc3339(), "2026-12-02T00:00:00+00:00");
        let iso = parse_time("2026-12-23T10:30:00Z", false).unwrap();
        assert_eq!(iso.timestamp(), 1_798_021_800);
        assert!(parse_time("banana", false).is_err());
    }

    #[test]
    fn cursor_round_trips() {
        let id = Uuid::new_v4();
        let now = Utc::now();
        let cursor = decode_cursor(&encode_cursor(now, id)).unwrap();
        assert_eq!(cursor.id, id);
        assert_eq!(cursor.created_at.timestamp(), now.timestamp());
        assert!(decode_cursor("bad").is_err());
    }

    #[test]
    fn period_validation_rejects_inverted_and_huge_ranges() {
        let inverted = UsageQuery {
            from: Some("2026-12-10".into()),
            to: Some("2026-12-01".into()),
            ..Default::default()
        };
        assert!(parse_filters(&inverted).is_err());
        let too_long = UsageQuery {
            from: Some("2020-01-01".into()),
            to: Some("2026-01-01".into()),
            ..Default::default()
        };
        assert!(parse_filters(&too_long).is_err());
    }

    #[test]
    fn parses_usage_group_by_values() {
        assert_eq!(parse_group_by("").unwrap(), None);
        assert_eq!(parse_group_by("hour").unwrap(), Some(UsageGroupBy::Hour));
        assert_eq!(parse_group_by("day").unwrap(), Some(UsageGroupBy::Day));
        assert_eq!(parse_group_by("model").unwrap(), Some(UsageGroupBy::Model));
        assert_eq!(
            parse_group_by("provider").unwrap(),
            Some(UsageGroupBy::Provider)
        );
        assert_eq!(parse_group_by("apiKey").unwrap(), Some(UsageGroupBy::ApiKey));
        assert!(parse_group_by("week").is_err());
    }

    #[test]
    fn parses_api_key_filter_as_uuid() {
        let id = Uuid::new_v4();
        let valid = UsageQuery {
            api_key_id: Some(id.to_string()),
            ..Default::default()
        };
        assert_eq!(parse_filters(&valid).unwrap().api_key_id, Some(id));

        let invalid = UsageQuery {
            api_key_id: Some("not-a-uuid".into()),
            ..Default::default()
        };
        assert!(parse_filters(&invalid).is_err());
    }

    #[test]
    fn provider_facets_include_disabled_configured_upstreams() {
        let upstream = |id: &str, enabled: bool| UpstreamConfig {
            id: id.into(),
            enabled,
            protocol: "openai-chat".into(),
            base_url: "https://example.test/v1".into(),
            models_url: "https://example.test/v1/models".into(),
            models_dev_provider: id.into(),
            api_key_env: "KEY".into(),
        };
        let configured = vec![upstream("openai", true), upstream("google", false)];
        let usage = HashMap::from([("openai".to_string(), 3), ("legacy".to_string(), 2)]);
        let facets = provider_facets(&configured, &usage);
        assert_eq!(facets[0], json!({ "id": "openai", "requests": 3, "enabled": true }));
        assert_eq!(facets[1], json!({ "id": "google", "requests": 0, "enabled": false }));
        assert_eq!(facets[2], json!({ "id": "legacy", "requests": 2, "enabled": false }));
    }
}
