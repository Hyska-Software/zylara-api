//! Shared inference API key helpers: usage-limit periods and enforcement.
//!
//! Key secrets are only ever stored as SHA-256 hashes; admin tooling and the
//! runtime here only handle metadata, never plaintext key material.

use axum::http::StatusCode;
use chrono::{DateTime, Datelike, Duration, TimeZone, Utc};
use serde_json::json;
use sqlx::PgPool;

use crate::auth::ApiKeyAuth;
use crate::credits::quota::current_month_period;
use crate::error::{ApiError, ApiResult};

pub const USAGE_LIMIT_PERIODS: &[&str] = &["daily", "monthly", "total"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsageLimitWindow {
    pub start: Option<DateTime<Utc>>,
    pub end: Option<DateTime<Utc>>,
}

impl UsageLimitWindow {
    pub fn reset_at(&self) -> Option<DateTime<Utc>> {
        self.end
    }
}

pub fn valid_usage_limit_period(period: &str) -> bool {
    USAGE_LIMIT_PERIODS.contains(&period)
}

/// Returns the `[start, end)` spend window for a usage-limit period. `total`
/// has no bounds; daily and monthly windows use UTC calendar boundaries so
/// they match the admin console's SQL aggregation.
pub fn usage_limit_window(period: &str, now: DateTime<Utc>) -> Option<UsageLimitWindow> {
    match period {
        "daily" => {
            let start = Utc
                .with_ymd_and_hms(now.year(), now.month(), now.day(), 0, 0, 0)
                .single()?;
            Some(UsageLimitWindow {
                start: Some(start),
                end: Some(start + Duration::days(1)),
            })
        }
        "monthly" => {
            let period = current_month_period(now);
            Some(UsageLimitWindow {
                start: Some(period.start),
                end: Some(period.end),
            })
        }
        "total" => Some(UsageLimitWindow {
            start: None,
            end: None,
        }),
        _ => None,
    }
}

/// Returns `(spent_micro_credits, requests, reset_at)` for the key's current
/// period. `reset_at` is `None` for a lifetime (`total`) limit.
pub async fn load_usage_spent(
    pool: &PgPool,
    api_key_id: uuid::Uuid,
    period: &str,
    now: DateTime<Utc>,
) -> Result<(i64, i64, Option<DateTime<Utc>>), sqlx::Error> {
    let Some(window) = usage_limit_window(period, now) else {
        return Err(sqlx::Error::Protocol(format!(
            "período de limite de API key inválido: {period}"
        )));
    };
    let row: (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(cost_credits_micros), 0)::BIGINT,
                COUNT(*)::BIGINT
           FROM usage_records
          WHERE api_key_id = $1
            AND ($2::timestamptz IS NULL OR created_at >= $2)
            AND ($3::timestamptz IS NULL OR created_at < $3)",
    )
    .bind(api_key_id)
    .bind(window.start)
    .bind(window.end)
    .fetch_one(pool)
    .await?;
    Ok((row.0, row.1, window.reset_at()))
}

/// Blocks inference when the key's configured spending cap has been reached.
/// Limits are checked against settled usage before each request; the admin
/// console uses the same calculation so operators see the live state.
pub async fn enforce_usage_limit(pool: &PgPool, auth: &ApiKeyAuth) -> ApiResult<()> {
    let Some(limit) = auth.usage_limit_credits_micros else {
        return Ok(());
    };
    let period = auth.usage_limit_period.as_str();
    let (spent, _requests, reset_at) = load_usage_spent(pool, auth.api_key_id, period, Utc::now())
        .await
        .map_err(|error| ApiError::internal(format!("api key usage limit: {error}")))?;
    if spent >= limit {
        return Err(ApiError::new(
            StatusCode::PAYMENT_REQUIRED,
            "api_key_limit_exceeded",
            "O limite de uso configurado para esta API key foi atingido.",
        )
        .with_details(json!({
            "limitMicroCredits": limit,
            "spentMicroCredits": spent,
            "period": period,
            "resetAt": reset_at,
        })));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(year: i32, month: u32, day: u32, hour: u32, minute: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(year, month, day, hour, minute, 0)
            .single()
            .unwrap()
    }

    #[test]
    fn usage_limit_windows_follow_utc_boundaries() {
        let now = at(2026, 12, 29, 15, 30);
        let daily = usage_limit_window("daily", now).unwrap();
        assert_eq!(daily.start, Some(at(2026, 12, 29, 0, 0)));
        assert_eq!(daily.end, Some(at(2026, 12, 30, 0, 0)));
        let monthly = usage_limit_window("monthly", now).unwrap();
        assert_eq!(monthly.start, Some(at(2026, 12, 1, 0, 0)));
        assert_eq!(monthly.end, Some(at(2027, 1, 1, 0, 0)));
        let total = usage_limit_window("total", now).unwrap();
        assert_eq!(total.start, None);
        assert_eq!(total.end, None);
        assert!(usage_limit_window("weekly", now).is_none());
        assert!(valid_usage_limit_period("daily"));
        assert!(valid_usage_limit_period("monthly"));
        assert!(valid_usage_limit_period("total"));
        assert!(!valid_usage_limit_period("weekly"));
    }
}
