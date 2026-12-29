//! Credit holds: reserve estimated request cost before proxying, settle the
//! actual cost after usage is known, and release unused reservations.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::credits::quota::current_month_period;
use crate::credits::BillingScope;
use crate::models::TokenUsage;

#[derive(Debug, Clone)]
pub struct Hold {
    pub id: Uuid,
    pub amount_credit_micros: i64,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub enum HoldError {
    InsufficientCredits {
        required_credit_micros: i64,
        available_credit_micros: i64,
    },
    QuotaExceeded {
        reset_at: DateTime<Utc>,
    },
    MemberQuotaExceeded {
        reset_at: DateTime<Utc>,
    },
    Database(String),
}

impl std::fmt::Display for HoldError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InsufficientCredits {
                required_credit_micros,
                available_credit_micros,
            } => write!(
                formatter,
                "créditos insuficientes: requer {required_credit_micros}, disponível {available_credit_micros} (micro-créditos)"
            ),
            Self::QuotaExceeded { reset_at } => {
                write!(formatter, "cota mensal excedida; renova em {reset_at}")
            }
            Self::MemberQuotaExceeded { reset_at } => {
                write!(
                    formatter,
                    "cota mensal do membro excedida; renova em {reset_at}"
                )
            }
            Self::Database(error) => write!(formatter, "erro de banco: {error}"),
        }
    }
}

/// Atomically reserves `amount_credit_micros` against the billing wallet, the
/// owner's optional monthly limit and (for active team members) the per-member
/// monthly limit. Locks the wallet row so concurrent requests cannot spend the
/// same funds.
pub async fn open_hold(
    pool: &PgPool,
    scope: BillingScope,
    request_id: &str,
    amount_credit_micros: i64,
    ttl: Duration,
) -> Result<Hold, HoldError> {
    let amount = amount_credit_micros.max(0);
    let billing_user_id = scope.billing_user_id;
    let actor_user_id = scope.actor_user_id;
    let mut tx = pool
        .begin()
        .await
        .map_err(|error| HoldError::Database(error.to_string()))?;

    let _ = sqlx::query(
        "INSERT INTO wallets (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING",
    )
    .bind(billing_user_id)
    .execute(&mut *tx)
    .await;

    let wallet_row = sqlx::query(
        "SELECT balance_credits_micros FROM wallets WHERE user_id = $1 FOR UPDATE",
    )
    .bind(billing_user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| HoldError::Database(error.to_string()))?;
    let balance: i64 = wallet_row
        .try_get("balance_credits_micros")
        .map_err(|error| HoldError::Database(error.to_string()))?;

    let held: (i64,) = sqlx::query_as(
        "SELECT COALESCE(SUM(amount_credits_micros), 0)::BIGINT
           FROM credit_holds
          WHERE billing_user_id = $1 AND status = 'held' AND expires_at > now()",
    )
    .bind(billing_user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| HoldError::Database(error.to_string()))?;
    let available = balance.saturating_sub(held.0);
    if amount > available {
        return Err(HoldError::InsufficientCredits {
            required_credit_micros: amount,
            available_credit_micros: available.max(0),
        });
    }

    let limit: Option<(Option<i64>,)> = sqlx::query_as(
        "SELECT monthly_limit_credits_micros FROM account_limits WHERE user_id = $1",
    )
    .bind(billing_user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| HoldError::Database(error.to_string()))?;
    let period = current_month_period(Utc::now());
    if let Some((Some(limit),)) = limit {
        let spent: (i64,) = sqlx::query_as(
            "SELECT COALESCE(SUM(cost_credits_micros), 0)::BIGINT
               FROM usage_records
              WHERE billing_user_id = $1 AND created_at >= $2 AND created_at < $3",
        )
        .bind(billing_user_id)
        .bind(period.start)
        .bind(period.end)
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| HoldError::Database(error.to_string()))?;
        let monthly_held: (i64,) = sqlx::query_as(
            "SELECT COALESCE(SUM(amount_credits_micros), 0)::BIGINT
               FROM credit_holds
              WHERE billing_user_id = $1 AND status = 'held' AND expires_at > now()
                AND created_at >= $2 AND created_at < $3",
        )
        .bind(billing_user_id)
        .bind(period.start)
        .bind(period.end)
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| HoldError::Database(error.to_string()))?;
        let remaining = limit.saturating_sub(spent.0).saturating_sub(monthly_held.0);
        if amount > remaining {
            let reset_at = period.next_reset();
            let _ = tx.rollback().await;
            return Err(HoldError::QuotaExceeded { reset_at });
        }
    }

    if let Some(member_limit) = scope.member_limit_credit_micros {
        let member_spent: (i64,) = sqlx::query_as(
            "SELECT COALESCE(SUM(cost_credits_micros), 0)::BIGINT
               FROM usage_records
              WHERE billing_user_id = $1 AND user_id = $2
                AND created_at >= $3 AND created_at < $4",
        )
        .bind(billing_user_id)
        .bind(actor_user_id)
        .bind(period.start)
        .bind(period.end)
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| HoldError::Database(error.to_string()))?;
        let member_held: (i64,) = sqlx::query_as(
            "SELECT COALESCE(SUM(amount_credits_micros), 0)::BIGINT
               FROM credit_holds
              WHERE billing_user_id = $1 AND user_id = $2
                AND status = 'held' AND expires_at > now()
                AND created_at >= $3 AND created_at < $4",
        )
        .bind(billing_user_id)
        .bind(actor_user_id)
        .bind(period.start)
        .bind(period.end)
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| HoldError::Database(error.to_string()))?;
        let remaining = member_limit
            .saturating_sub(member_spent.0)
            .saturating_sub(member_held.0);
        if amount > remaining {
            let reset_at = period.next_reset();
            let _ = tx.rollback().await;
            return Err(HoldError::MemberQuotaExceeded { reset_at });
        }
    }

    let id = Uuid::new_v4();
    let expires_at = Utc::now()
        + chrono::Duration::from_std(ttl).unwrap_or_else(|_| chrono::Duration::minutes(35));
    sqlx::query(
        "INSERT INTO credit_holds
            (id, user_id, billing_user_id, request_id, amount_credits_micros, status, expires_at)
         VALUES ($1, $2, $3, $4, $5, 'held', $6)",
    )
    .bind(id)
    .bind(actor_user_id)
    .bind(billing_user_id)
    .bind(request_id)
    .bind(amount)
    .bind(expires_at)
    .execute(&mut *tx)
    .await
    .map_err(|error| HoldError::Database(error.to_string()))?;
    tx.commit()
        .await
        .map_err(|error| HoldError::Database(error.to_string()))?;
    Ok(Hold {
        id,
        amount_credit_micros: amount,
        expires_at,
    })
}

#[derive(Debug, Clone)]
pub struct UsageRecordInput {
    pub request_id: String,
    /// Actor (key owner / team member) that made the request.
    pub user_id: Uuid,
    /// Wallet owner charged for the request (same as `user_id` for personal use).
    pub billing_user_id: Uuid,
    pub api_key_id: Option<Uuid>,
    pub upstream: String,
    pub model_id: String,
    pub protocol: String,
    pub status: String,
    pub usage: TokenUsage,
    /// Real provider list cost in micro-USD.
    pub cost_micro_usd: i64,
    /// Amount charged from the user's credit quota, in micro-credits.
    pub cost_credit_micros: i64,
    pub price_snapshot: Option<Value>,
    pub usage_estimated: bool,
    pub http_status: Option<i32>,
    pub error_code: Option<String>,
    pub latency_ms: Option<i64>,
    pub ttft_ms: Option<i64>,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct Settlement {
    pub balance_after_credit_micros: i64,
    pub already_settled: bool,
}

/// Captures the hold at the actual cost, records usage and the ledger debit in
/// one transaction. Idempotent per hold: a second call never charges again.
pub async fn settle_hold(
    pool: &PgPool,
    hold_id: Uuid,
    billing_user_id: Uuid,
    input: &UsageRecordInput,
) -> anyhow::Result<Settlement> {
    let cost = input.cost_credit_micros.max(0);
    let mut tx = pool.begin().await?;
    let hold_row = sqlx::query(
        "SELECT user_id, billing_user_id, status FROM credit_holds WHERE id = $1 FOR UPDATE",
    )
    .bind(hold_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| anyhow::anyhow!("hold {hold_id} não encontrado"))?;
    let hold_actor: Uuid = hold_row.try_get("user_id")?;
    let hold_billing: Uuid = hold_row.try_get("billing_user_id")?;
    let hold_status: String = hold_row.try_get("status")?;
    if hold_billing != billing_user_id || hold_actor != input.user_id {
        anyhow::bail!("hold {hold_id} não pertence ao usuário/escopo informado");
    }
    if hold_status != "held" {
        let wallet: (i64,) = sqlx::query_as(
            "SELECT balance_credits_micros FROM wallets WHERE user_id = $1",
        )
        .bind(billing_user_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(Settlement {
            balance_after_credit_micros: wallet.0,
            already_settled: true,
        });
    }

    let wallet: (i64,) =
        sqlx::query_as("SELECT balance_credits_micros FROM wallets WHERE user_id = $1 FOR UPDATE")
            .bind(billing_user_id)
            .fetch_one(&mut *tx)
            .await?;
    let balance_after = wallet.0.saturating_sub(cost);
    sqlx::query(
        "UPDATE wallets SET balance_credits_micros = $1, updated_at = now() WHERE user_id = $2",
    )
    .bind(balance_after)
    .bind(billing_user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE credit_holds SET status = 'captured', settled_at = now() WHERE id = $1")
        .bind(hold_id)
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        "INSERT INTO usage_records
            (id, request_id, user_id, billing_user_id, api_key_id, upstream, model_id, protocol, status,
             input_tokens, cache_read_tokens, cache_write_tokens, output_tokens,
             cost_micro_usd, cost_credits_micros,
             price_snapshot, usage_estimated, http_status, error_code, latency_ms, ttft_ms,
             started_at, finished_at, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,now())
         ON CONFLICT (request_id) DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(&input.request_id)
    .bind(input.user_id)
    .bind(input.billing_user_id)
    .bind(input.api_key_id)
    .bind(&input.upstream)
    .bind(&input.model_id)
    .bind(&input.protocol)
    .bind(&input.status)
    .bind(input.usage.input as i64)
    .bind(input.usage.cache_read as i64)
    .bind(input.usage.cache_write as i64)
    .bind(input.usage.output as i64)
    .bind(input.cost_micro_usd.max(0))
    .bind(cost)
    .bind(&input.price_snapshot)
    .bind(input.usage_estimated)
    .bind(input.http_status)
    .bind(&input.error_code)
    .bind(input.latency_ms)
    .bind(input.ttft_ms)
    .bind(input.started_at)
    .bind(input.finished_at)
    .execute(&mut *tx)
    .await?;

    if cost > 0 {
        let idempotency_key = format!("usage:{}", input.request_id);
        let mut metadata = serde_json::json!({
            "modelId": input.model_id,
            "upstream": input.upstream,
            "inputTokens": input.usage.input,
            "cacheReadTokens": input.usage.cache_read,
            "cacheWriteTokens": input.usage.cache_write,
            "outputTokens": input.usage.output,
            "estimated": input.usage_estimated,
            "providerCostMicros": input.cost_micro_usd.max(0),
        });
        if input.user_id != input.billing_user_id {
            metadata["actorUserId"] = serde_json::json!(input.user_id);
        }
        sqlx::query(
            "INSERT INTO credit_ledger
                (user_id, kind, amount_credits_micros, balance_after_credits_micros, reference_type,
                 reference_id, idempotency_key, metadata)
             VALUES ($1, 'usage', $2, $3, 'usage', $4, $5, $6)
             ON CONFLICT (idempotency_key) DO NOTHING",
        )
        .bind(billing_user_id)
        .bind(-cost)
        .bind(balance_after)
        .bind(&input.request_id)
        .bind(&idempotency_key)
        .bind(metadata)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(Settlement {
        balance_after_credit_micros: balance_after,
        already_settled: false,
    })
}

/// Releases a hold without charging. Idempotent.
pub async fn release_hold(pool: &PgPool, hold_id: Uuid) -> anyhow::Result<bool> {
    let mut tx = pool.begin().await?;
    let row = sqlx::query("SELECT status FROM credit_holds WHERE id = $1 FOR UPDATE")
        .bind(hold_id)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(row) = row else {
        return Ok(false);
    };
    let status: String = row.try_get("status")?;
    if status != "held" {
        return Ok(false);
    }
    sqlx::query("UPDATE credit_holds SET status = 'released', settled_at = now() WHERE id = $1")
        .bind(hold_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

/// Records a failed request (cost 0) without a hold. Used when the upstream
/// rejects the request before any billable usage exists.
pub async fn record_failed_usage(pool: &PgPool, input: &UsageRecordInput) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO usage_records
            (id, request_id, user_id, billing_user_id, api_key_id, upstream, model_id, protocol, status,
             input_tokens, cache_read_tokens, cache_write_tokens, output_tokens,
             cost_micro_usd, cost_credits_micros, price_snapshot, usage_estimated,
             http_status, error_code, latency_ms, ttft_ms, started_at, finished_at, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,0,0,0,0,0,0,$10,FALSE,$11,$12,$13,$14,$15,$16,now())
         ON CONFLICT (request_id) DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(&input.request_id)
    .bind(input.user_id)
    .bind(input.billing_user_id)
    .bind(input.api_key_id)
    .bind(&input.upstream)
    .bind(&input.model_id)
    .bind(&input.protocol)
    .bind(&input.status)
    .bind(&input.price_snapshot)
    .bind(input.http_status)
    .bind(&input.error_code)
    .bind(input.latency_ms)
    .bind(input.ttft_ms)
    .bind(input.started_at)
    .bind(input.finished_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Expires stale holds. They no longer count as held in snapshot queries, and
/// this keeps the table clean for operational visibility.
pub async fn cleanup_expired_holds(pool: &PgPool) -> anyhow::Result<u64> {
    let result = sqlx::query(
        "UPDATE credit_holds SET status = 'expired', settled_at = now()
          WHERE status = 'held' AND expires_at <= now()",
    )
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}
