//! Monthly credit grants for yearly-billed plans.
//!
//! A yearly plan is paid once (12 months with a small discount) but keeps the
//! same monthly quota as its monthly counterpart. The paid annual invoice
//! grants month 0; this module grants months 1..=11 on each monthly anniversary
//! while the subscription is `active` or `trialing`.
//!
//! Grants are idempotent per `(subscription, period_start, month)`, so the
//! leader-only background loop can recover after downtime and a renewal invoice
//! can catch up the previous period before starting the next one.

use std::time::Duration;

use anyhow::Context;
use chrono::{DateTime, Months, Utc};
use serde_json::json;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::credits::ledger::apply_ledger_movement_tx;
use crate::credits::pricing::credits_to_micro_credits;
use crate::state::AppState;

/// A yearly plan has 12 monthly quotas: the first on the invoice and 11 scheduled.
pub const MONTHLY_QUOTAS_PER_YEAR: u32 = 12;
const DUE_BATCH_LIMIT: i64 = 100;
const GRANT_INTERVAL_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AnnualGrantReport {
    pub subscriptions: u32,
    pub grants: u32,
}

/// Adds calendar months to a UTC timestamp, clamping the day to the end of the
/// target month (Jan 31 + 1 month = Feb 28/29).
pub fn add_months_utc(base: DateTime<Utc>, months: u32) -> Option<DateTime<Utc>> {
    base.checked_add_months(Months::new(months))
}

/// Due dates of the remaining monthly quotas of one yearly period (`month`
/// 1..=11). The first quota (month 0) is granted by the paid annual invoice.
/// Dates at or after `period_end` are excluded.
pub fn annual_due_dates(
    period_start: DateTime<Utc>,
    period_end: Option<DateTime<Utc>>,
) -> Vec<(u32, DateTime<Utc>)> {
    (1..MONTHLY_QUOTAS_PER_YEAR)
        .filter_map(|month| add_months_utc(period_start, month).map(|due| (month, due)))
        .filter(|(_, due)| period_end.is_none_or(|end| *due < end))
        .collect()
}

/// First scheduled monthly grant still in the future for this period, or
/// `None` when the period has no remaining monthly quotas.
pub fn next_annual_credit_at(
    period_start: DateTime<Utc>,
    period_end: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    annual_due_dates(period_start, period_end)
        .into_iter()
        .find_map(|(_, due)| (due > now).then_some(due))
}

/// Grants every monthly quota whose due date is at or before `now` for one
/// yearly period. Each grant is idempotent by subscription, period start and
/// month, so repeated calls (or webhook retries) never double-credit.
///
/// Returns `(applied_grants, next_due_at)`. The caller updates the subscription
/// row with `next_due_at`.
#[allow(clippy::too_many_arguments)]
pub async fn grant_annual_due_months_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    subscription_id: Uuid,
    plan_id: &str,
    monthly_credits: i64,
    period_start: DateTime<Utc>,
    period_end: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> anyhow::Result<(u32, Option<DateTime<Utc>>)> {
    let next_due = next_annual_credit_at(period_start, period_end, now);
    let credits_micros = credits_to_micro_credits(monthly_credits);
    if credits_micros <= 0 {
        return Ok((0, next_due));
    }

    let subscription_ref = subscription_id.to_string();
    let period_start_key = period_start.timestamp();
    let mut granted = 0u32;

    for (month, due) in annual_due_dates(period_start, period_end) {
        if due > now {
            break;
        }
        let idempotency_key =
            format!("annual-grant:{subscription_id}:{period_start_key}:{month}");
        let metadata = json!({
            "planId": plan_id,
            "billingInterval": "year",
            "eventType": "annual.scheduled_grant",
            "grantMonth": month,
            "periodStart": period_start.to_rfc3339(),
            "dueAt": due.to_rfc3339(),
        });
        let result = apply_ledger_movement_tx(
            tx,
            user_id,
            "subscription_grant",
            credits_micros,
            "subscription",
            &subscription_ref,
            &idempotency_key,
            metadata,
        )
        .await
        .with_context(|| {
            format!(
                "concedendo cota mensal {month} da assinatura anual {subscription_id}"
            )
        })?;
        if result.applied {
            granted += 1;
        }
    }

    Ok((granted, next_due))
}

/// Processes due yearly subscriptions once. Safe to call concurrently: the
/// subscription row lock serializes attempts and ledger idempotency prevents
/// duplicate grants.
pub async fn grant_due_annual_credits(state: &AppState) -> anyhow::Result<AnnualGrantReport> {
    let due_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id
           FROM subscriptions
          WHERE billing_interval = 'year'
            AND status IN ('active', 'trialing')
            AND next_credit_at IS NOT NULL
            AND next_credit_at <= now()
          ORDER BY next_credit_at
          LIMIT $1",
    )
    .bind(DUE_BATCH_LIMIT)
    .fetch_all(&state.pool)
    .await?;

    let now = Utc::now();
    let mut report = AnnualGrantReport::default();
    for subscription_id in due_ids {
        match grant_due_for_subscription(state, subscription_id, now).await {
            Ok(Some(grants)) => {
                report.subscriptions += 1;
                report.grants += grants;
            }
            Ok(None) => {}
            Err(error) => {
                tracing::error!(
                    subscription_id = %subscription_id,
                    error = %error,
                    "falha ao conceder cota mensal de plano anual"
                );
            }
        }
    }
    Ok(report)
}

async fn grant_due_for_subscription(
    state: &AppState,
    subscription_id: Uuid,
    now: DateTime<Utc>,
) -> anyhow::Result<Option<u32>> {
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "SELECT user_id, plan_id, status, billing_interval,
                current_period_start, current_period_end, next_credit_at
           FROM subscriptions
          WHERE id = $1
          FOR UPDATE",
    )
    .bind(subscription_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        tx.commit().await?;
        return Ok(None);
    };

    let status: String = row.try_get("status")?;
    let billing_interval: String = row.try_get("billing_interval")?;
    let next_credit_at: Option<DateTime<Utc>> = row.try_get("next_credit_at")?;
    if (status != "active" && status != "trialing")
        || billing_interval != "year"
        || next_credit_at.is_none_or(|next| next > now)
    {
        tx.commit().await?;
        return Ok(None);
    }

    let user_id: Uuid = row.try_get("user_id")?;
    let plan_id: String = row.try_get("plan_id")?;
    let period_start: Option<DateTime<Utc>> = row.try_get("current_period_start")?;
    let period_end: Option<DateTime<Utc>> = row.try_get("current_period_end")?;

    let Some(period_start) = period_start else {
        sqlx::query("UPDATE subscriptions SET next_credit_at = NULL, updated_at = now() WHERE id = $1")
            .bind(subscription_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(None);
    };
    let Some(plan) = state.config.plan(&plan_id) else {
        tracing::warn!(
            subscription_id = %subscription_id,
            plan_id = %plan_id,
            "plano anual removido da configuração; cota mensal não será agendada"
        );
        sqlx::query("UPDATE subscriptions SET next_credit_at = NULL, updated_at = now() WHERE id = $1")
            .bind(subscription_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(None);
    };
    if !plan.is_yearly() {
        sqlx::query("UPDATE subscriptions SET next_credit_at = NULL, updated_at = now() WHERE id = $1")
            .bind(subscription_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(None);
    }

    let (granted, next_due) = grant_annual_due_months_tx(
        &mut tx,
        user_id,
        subscription_id,
        &plan_id,
        plan.credits,
        period_start,
        period_end,
        now,
    )
    .await?;
    sqlx::query(
        "UPDATE subscriptions
            SET next_credit_at = $2, updated_at = now()
          WHERE id = $1",
    )
    .bind(subscription_id)
    .bind(next_due)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    if granted > 0 {
        tracing::info!(
            subscription_id = %subscription_id,
            plan_id = %plan_id,
            granted,
            "cota mensal de plano anual concedida"
        );
    }
    Ok(Some(granted))
}

/// Leader-only background loop: runs immediately on leadership and then once a
/// minute so monthly quotas arrive close to each anniversary.
pub fn spawn_annual_credit_loop(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(GRANT_INTERVAL_SECS));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            match grant_due_annual_credits(&state).await {
                Ok(report) if report.grants > 0 => tracing::info!(
                    subscriptions = report.subscriptions,
                    grants = report.grants,
                    "cotas mensais de planos anuais concedidas"
                ),
                Ok(_) => {}
                Err(error) => {
                    tracing::error!(error = %error, "falha ao processar cotas mensais de planos anuais");
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(value: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(value)
            .expect("valid rfc3339")
            .with_timezone(&Utc)
    }

    #[test]
    fn add_months_clamps_to_last_day_of_shorter_months() {
        assert_eq!(
            add_months_utc(utc("2026-01-31T12:00:00Z"), 1),
            Some(utc("2026-02-28T12:00:00Z"))
        );
        assert_eq!(
            add_months_utc(utc("2028-01-31T12:00:00Z"), 1),
            Some(utc("2028-02-29T12:00:00Z"))
        );
        assert_eq!(
            add_months_utc(utc("2026-03-31T12:00:00Z"), 1),
            Some(utc("2026-04-30T12:00:00Z"))
        );
    }

    #[test]
    fn annual_due_dates_cover_eleven_remaining_months_before_period_end() {
        let start = utc("2026-01-15T00:00:00Z");
        let end = utc("2027-01-15T00:00:00Z");
        let due = annual_due_dates(start, Some(end));
        assert_eq!(due.len(), 11);
        assert_eq!(due.first().map(|(m, _)| *m), Some(1));
        assert_eq!(due.last().map(|(m, _)| *m), Some(11));
        assert!(due.iter().all(|(_, date)| *date < end));
        assert_eq!(
            next_annual_credit_at(start, Some(end), utc("2026-01-20T00:00:00Z")),
            Some(utc("2026-02-15T00:00:00Z"))
        );
        assert_eq!(
            next_annual_credit_at(start, Some(end), utc("2026-12-15T00:00:00Z")),
            None
        );
    }

    #[test]
    fn annual_due_dates_exclude_dates_at_or_after_period_end() {
        let start = utc("2026-01-01T00:00:00Z");
        let end = utc("2026-03-01T00:00:00Z");
        let due = annual_due_dates(start, Some(end));
        assert_eq!(
            due,
            vec![
                (1, utc("2026-02-01T00:00:00Z")),
                // March 1 equals period_end and is excluded.
            ]
        );
        assert_eq!(annual_due_dates(start, None).len(), 11);
    }
}
