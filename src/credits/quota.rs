//! Wallet snapshot and monthly spending quota helpers (credit micros).

use anyhow::Result;
use chrono::{DateTime, Datelike, Duration, TimeZone, Utc};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::credits::pricing::DEFAULT_LOW_BALANCE_THRESHOLD_CREDIT_MICROS;
use crate::credits::BillingScope;

pub const DEFAULT_LOW_BALANCE_THRESHOLD_MICRO_CREDITS: i64 =
    DEFAULT_LOW_BALANCE_THRESHOLD_CREDIT_MICROS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonthPeriod {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

impl MonthPeriod {
    pub fn next_reset(&self) -> DateTime<Utc> {
        self.end
    }
}

/// Current UTC calendar month `[start, end)`.
pub fn current_month_period(now: DateTime<Utc>) -> MonthPeriod {
    let start = Utc
        .with_ymd_and_hms(now.year(), now.month(), 1, 0, 0, 0)
        .single()
        .unwrap_or(now);
    let (year, month) = if now.month() == 12 {
        (now.year() + 1, 1)
    } else {
        (now.year(), now.month() + 1)
    };
    let end = Utc
        .with_ymd_and_hms(year, month, 1, 0, 0, 0)
        .single()
        .unwrap_or(start + Duration::days(31));
    MonthPeriod { start, end }
}

#[derive(Debug, Clone, Default)]
pub struct AccountLimits {
    pub monthly_limit_credit_micros: Option<i64>,
    pub low_balance_threshold_credit_micros: Option<i64>,
}

impl AccountLimits {
    pub fn effective_low_balance_threshold(&self) -> i64 {
        self.low_balance_threshold_credit_micros
            .unwrap_or(DEFAULT_LOW_BALANCE_THRESHOLD_MICRO_CREDITS)
    }
}

#[derive(Debug, Clone)]
pub struct WalletSnapshot {
    pub balance_credit_micros: i64,
    pub held_credit_micros: i64,
    pub available_credit_micros: i64,
    pub monthly_spent_credit_micros: i64,
    pub monthly_held_credit_micros: i64,
    pub monthly_limit_credit_micros: Option<i64>,
    pub monthly_remaining_credit_micros: Option<i64>,
    pub low_balance_threshold_credit_micros: i64,
    pub low_balance: bool,
    pub period: MonthPeriod,
    /// Per-member monthly cap and spend when the actor is an active team member.
    pub member_limit_credit_micros: Option<i64>,
    pub member_spent_credit_micros: i64,
    pub member_held_credit_micros: i64,
    pub member_remaining_credit_micros: Option<i64>,
}

impl WalletSnapshot {
    /// Amount that can be committed right now across wallet, owner quota and
    /// (when present) the member-specific monthly cap.
    pub fn spendable_credit_micros(&self) -> i64 {
        let mut spendable = match self.monthly_remaining_credit_micros {
            Some(remaining) => self.available_credit_micros.min(remaining),
            None => self.available_credit_micros,
        };
        if let Some(member_remaining) = self.member_remaining_credit_micros {
            spendable = spendable.min(member_remaining);
        }
        spendable
    }
}

pub async fn load_limits(pool: &PgPool, user_id: Uuid) -> Result<AccountLimits> {
    let row = sqlx::query(
        "SELECT monthly_limit_credits_micros, low_balance_threshold_credits_micros
           FROM account_limits WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(match row {
        Some(row) => AccountLimits {
            monthly_limit_credit_micros: row.try_get("monthly_limit_credits_micros")?,
            low_balance_threshold_credit_micros: row
                .try_get("low_balance_threshold_credits_micros")?,
        },
        None => AccountLimits::default(),
    })
}

pub async fn update_limits(
    pool: &PgPool,
    user_id: Uuid,
    monthly_limit_credit_micros: Option<i64>,
    low_balance_threshold_credit_micros: Option<i64>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO account_limits
            (user_id, monthly_limit_credits_micros, low_balance_threshold_credits_micros, updated_at)
         VALUES ($1, $2, $3, now())
         ON CONFLICT (user_id) DO UPDATE SET
            monthly_limit_credits_micros = EXCLUDED.monthly_limit_credits_micros,
            low_balance_threshold_credits_micros = EXCLUDED.low_balance_threshold_credits_micros,
            updated_at = now()",
    )
    .bind(user_id)
    .bind(monthly_limit_credit_micros)
    .bind(low_balance_threshold_credit_micros)
    .execute(pool)
    .await?;
    Ok(())
}

/// Loads a personal snapshot: actor and wallet owner are the same user.
pub async fn load_wallet_snapshot(pool: &PgPool, user_id: Uuid) -> Result<WalletSnapshot> {
    load_wallet_snapshot_for_scope(pool, BillingScope::personal(user_id)).await
}

/// Loads a consistent read of the billing wallet, active holds, monthly usage
/// and limits. `scope.billing_user_id` owns the wallet; when the actor is an
/// active team member, member spend/holds are measured separately and capped by
/// `scope.member_limit_credit_micros`.
pub async fn load_wallet_snapshot_for_scope(
    pool: &PgPool,
    scope: BillingScope,
) -> Result<WalletSnapshot> {
    let billing_user_id = scope.billing_user_id;
    let _ = sqlx::query(
        "UPDATE credit_holds SET status = 'expired', settled_at = now()
          WHERE billing_user_id = $1 AND status = 'held' AND expires_at <= now()",
    )
    .bind(billing_user_id)
    .execute(pool)
    .await;

    // Make sure a wallet row exists for every billing account.
    let _ = sqlx::query(
        "INSERT INTO wallets (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING",
    )
    .bind(billing_user_id)
    .execute(pool)
    .await;

    let period = current_month_period(Utc::now());
    let limits = load_limits(pool, billing_user_id).await?;
    let wallet: (i64,) = sqlx::query_as(
        "SELECT balance_credits_micros FROM wallets WHERE user_id = $1",
    )
    .bind(billing_user_id)
    .fetch_one(pool)
    .await?;
    let held: (i64,) = sqlx::query_as(
        "SELECT COALESCE(SUM(amount_credits_micros), 0)::BIGINT
           FROM credit_holds
          WHERE billing_user_id = $1 AND status = 'held' AND expires_at > now()",
    )
    .bind(billing_user_id)
    .fetch_one(pool)
    .await?;
    let spent: (i64,) = sqlx::query_as(
        "SELECT COALESCE(SUM(cost_credits_micros), 0)::BIGINT
           FROM usage_records
          WHERE billing_user_id = $1 AND created_at >= $2 AND created_at < $3",
    )
    .bind(billing_user_id)
    .bind(period.start)
    .bind(period.end)
    .fetch_one(pool)
    .await?;
    let monthly_held: (i64,) = sqlx::query_as(
        "SELECT COALESCE(SUM(amount_credits_micros), 0)::BIGINT
           FROM credit_holds
          WHERE billing_user_id = $1 AND status = 'held' AND expires_at > now()
            AND created_at >= $2 AND created_at < $3",
    )
    .bind(billing_user_id)
    .bind(period.start)
    .bind(period.end)
    .fetch_one(pool)
    .await?;

    let is_team_actor = scope.actor_user_id != billing_user_id;
    let (member_spent, member_held) = if is_team_actor {
        let member_spent: (i64,) = sqlx::query_as(
            "SELECT COALESCE(SUM(cost_credits_micros), 0)::BIGINT
               FROM usage_records
              WHERE billing_user_id = $1 AND user_id = $2
                AND created_at >= $3 AND created_at < $4",
        )
        .bind(billing_user_id)
        .bind(scope.actor_user_id)
        .bind(period.start)
        .bind(period.end)
        .fetch_one(pool)
        .await?;
        let member_held: (i64,) = sqlx::query_as(
            "SELECT COALESCE(SUM(amount_credits_micros), 0)::BIGINT
               FROM credit_holds
              WHERE billing_user_id = $1 AND user_id = $2
                AND status = 'held' AND expires_at > now()
                AND created_at >= $3 AND created_at < $4",
        )
        .bind(billing_user_id)
        .bind(scope.actor_user_id)
        .bind(period.start)
        .bind(period.end)
        .fetch_one(pool)
        .await?;
        (member_spent.0, member_held.0)
    } else {
        (0, 0)
    };

    let balance = wallet.0;
    let held = held.0;
    let available = balance.saturating_sub(held);
    let monthly_spent = spent.0;
    let monthly_held = monthly_held.0;
    let monthly_remaining = limits.monthly_limit_credit_micros.map(|limit| {
        limit
            .saturating_sub(monthly_spent)
            .saturating_sub(monthly_held)
    });
    let member_remaining = scope.member_limit_credit_micros.map(|limit| {
        limit
            .saturating_sub(member_spent)
            .saturating_sub(member_held)
    });
    let threshold = limits.effective_low_balance_threshold();
    Ok(WalletSnapshot {
        balance_credit_micros: balance,
        held_credit_micros: held,
        available_credit_micros: available,
        monthly_spent_credit_micros: monthly_spent,
        monthly_held_credit_micros: monthly_held,
        monthly_limit_credit_micros: limits.monthly_limit_credit_micros,
        monthly_remaining_credit_micros: monthly_remaining,
        low_balance_threshold_credit_micros: threshold,
        low_balance: available <= threshold,
        period,
        member_limit_credit_micros: scope.member_limit_credit_micros,
        member_spent_credit_micros: member_spent,
        member_held_credit_micros: member_held,
        member_remaining_credit_micros: member_remaining,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn month_period_handles_december_and_leap_years() {
        let now = Utc.with_ymd_and_hms(2026, 12, 23, 15, 0, 0).unwrap();
        let period = current_month_period(now);
        assert_eq!(period.start.to_rfc3339(), "2026-12-01T00:00:00+00:00");
        assert_eq!(period.end.to_rfc3339(), "2027-01-01T00:00:00+00:00");

        let leap = Utc.with_ymd_and_hms(2028, 2, 29, 10, 0, 0).unwrap();
        let period = current_month_period(leap);
        assert_eq!(period.end.to_rfc3339(), "2028-03-01T00:00:00+00:00");
    }

    #[test]
    fn spendable_takes_wallet_and_monthly_remaining() {
        let period = current_month_period(Utc::now());
        let mut snapshot = WalletSnapshot {
            balance_credit_micros: 5_000_000_000,
            held_credit_micros: 1_000_000_000,
            available_credit_micros: 4_000_000_000,
            monthly_spent_credit_micros: 2_000_000_000,
            monthly_held_credit_micros: 0,
            monthly_limit_credit_micros: Some(4_000_000_000),
            monthly_remaining_credit_micros: Some(2_000_000_000),
            low_balance_threshold_credit_micros: 1_000_000_000,
            low_balance: false,
            period,
            member_limit_credit_micros: None,
            member_spent_credit_micros: 0,
            member_held_credit_micros: 0,
            member_remaining_credit_micros: None,
        };
        assert_eq!(snapshot.spendable_credit_micros(), 2_000_000_000);
        snapshot.monthly_limit_credit_micros = None;
        snapshot.monthly_remaining_credit_micros = None;
        assert_eq!(snapshot.spendable_credit_micros(), 4_000_000_000);
        snapshot.member_remaining_credit_micros = Some(1_500_000_000);
        assert_eq!(snapshot.spendable_credit_micros(), 1_500_000_000);
    }
}
