//! Append-only credit ledger movements: purchases, subscription grants,
//! refunds, disputes and manual adjustments. Balance mutation and ledger
//! insertion always happen in the same transaction under the wallet row lock.
//! Amounts are integer micro-credits.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LedgerEntry {
    pub id: i64,
    pub kind: String,
    #[serde(rename = "amountMicroCredits")]
    pub amount_credit_micros: i64,
    #[serde(rename = "balanceAfterMicroCredits")]
    pub balance_after_credit_micros: i64,
    pub reference_type: Option<String>,
    pub reference_id: Option<String>,
    pub metadata: Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct AdjustmentResult {
    pub applied: bool,
    pub balance_after_credit_micros: i64,
}

#[derive(Debug, Clone)]
pub struct AdminAdjustmentOutcome {
    pub applied: bool,
    pub ledger_id: i64,
    pub balance_after_credit_micros: i64,
}

#[derive(Debug)]
pub enum AdminAdjustmentError {
    InsufficientAvailable { available_credit_micros: i64 },
    IdempotencyConflict,
    Database(anyhow::Error),
}

impl From<sqlx::Error> for AdminAdjustmentError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error.into())
    }
}

async fn lock_or_create_wallet(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
) -> anyhow::Result<i64> {
    let _ =
        sqlx::query("INSERT INTO wallets (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING")
            .bind(user_id)
            .execute(&mut **tx)
            .await?;
    let row =
        sqlx::query("SELECT balance_credits_micros FROM wallets WHERE user_id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_one(&mut **tx)
            .await?;
    Ok(row.try_get("balance_credits_micros")?)
}

/// Applies a signed ledger movement exactly once per `idempotency_key` inside
/// an existing transaction. Callers can therefore update purchase/webhook state
/// and the wallet atomically while keeping the wallet row lock ordering.
#[allow(clippy::too_many_arguments)]
pub async fn apply_ledger_movement_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    kind: &str,
    amount_credit_micros: i64,
    reference_type: &str,
    reference_id: &str,
    idempotency_key: &str,
    metadata: Value,
) -> anyhow::Result<AdjustmentResult> {
    let balance = lock_or_create_wallet(tx, user_id).await?;
    let existing: Option<(i64,)> =
        sqlx::query_as("SELECT id FROM credit_ledger WHERE idempotency_key = $1")
            .bind(idempotency_key)
            .fetch_optional(&mut **tx)
            .await?;
    if existing.is_some() {
        return Ok(AdjustmentResult {
            applied: false,
            balance_after_credit_micros: balance,
        });
    }
    let balance_after = balance.saturating_add(amount_credit_micros);
    sqlx::query(
        "UPDATE wallets SET balance_credits_micros = $1, updated_at = now() WHERE user_id = $2",
    )
    .bind(balance_after)
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO credit_ledger
            (user_id, kind, amount_credits_micros, balance_after_credits_micros,
             reference_type, reference_id, idempotency_key, metadata)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(user_id)
    .bind(kind)
    .bind(amount_credit_micros)
    .bind(balance_after)
    .bind(reference_type)
    .bind(reference_id)
    .bind(idempotency_key)
    .bind(metadata)
    .execute(&mut **tx)
    .await?;
    Ok(AdjustmentResult {
        applied: true,
        balance_after_credit_micros: balance_after,
    })
}

/// Applies an administrative wallet movement inside an existing transaction.
///
/// Ordering matches the rest of the ledger: wallet row lock first, then
/// idempotency lookup, active holds check and append-only insert. Debits may
/// never make the available balance negative. Repeating the same
/// `idempotency_key` with the same user/amount returns the original outcome
/// (`applied=false`); reusing it for a different target is a conflict.
#[allow(clippy::too_many_arguments)]
pub async fn apply_admin_adjustment_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    admin_id: Uuid,
    amount_credit_micros: i64,
    reason: &str,
    idempotency_key: &str,
) -> Result<AdminAdjustmentOutcome, AdminAdjustmentError> {
    let balance = lock_or_create_wallet(tx, user_id)
        .await
        .map_err(AdminAdjustmentError::Database)?;
    let existing = sqlx::query(
        "SELECT id, user_id, amount_credits_micros, balance_after_credits_micros, kind
           FROM credit_ledger
          WHERE idempotency_key = $1
          FOR UPDATE",
    )
    .bind(idempotency_key)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(row) = existing {
        let same_target = row.get::<Uuid, _>("user_id") == user_id
            && row.get::<i64, _>("amount_credits_micros") == amount_credit_micros
            && row.get::<String, _>("kind") == "admin_adjustment";
        if !same_target {
            return Err(AdminAdjustmentError::IdempotencyConflict);
        }
        return Ok(AdminAdjustmentOutcome {
            applied: false,
            ledger_id: row.get("id"),
            balance_after_credit_micros: row.get("balance_after_credits_micros"),
        });
    }

    let held: (i64,) = sqlx::query_as(
        "SELECT COALESCE(SUM(amount_credits_micros), 0)::BIGINT
           FROM credit_holds
          WHERE user_id = $1 AND status = 'held' AND expires_at > now()",
    )
    .bind(user_id)
    .fetch_one(&mut **tx)
    .await?;
    let available = balance.saturating_sub(held.0).max(0);
    let balance_after = balance.checked_add(amount_credit_micros).ok_or(
        AdminAdjustmentError::InsufficientAvailable {
            available_credit_micros: available,
        },
    )?;
    if amount_credit_micros < 0 && balance_after < held.0 {
        return Err(AdminAdjustmentError::InsufficientAvailable {
            available_credit_micros: available,
        });
    }

    sqlx::query(
        "UPDATE wallets SET balance_credits_micros = $1, updated_at = now() WHERE user_id = $2",
    )
    .bind(balance_after)
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    let metadata = serde_json::json!({
        "adminId": admin_id,
        "reason": reason,
    });
    let inserted = sqlx::query(
        "INSERT INTO credit_ledger
            (user_id, kind, amount_credits_micros, balance_after_credits_micros,
             reference_type, reference_id, idempotency_key, metadata)
         VALUES ($1, 'admin_adjustment', $2, $3, 'admin_user', $4, $5, $6)
         RETURNING id",
    )
    .bind(user_id)
    .bind(amount_credit_micros)
    .bind(balance_after)
    .bind(admin_id.to_string())
    .bind(idempotency_key)
    .bind(metadata)
    .fetch_one(&mut **tx)
    .await?;
    Ok(AdminAdjustmentOutcome {
        applied: true,
        ledger_id: inserted.get("id"),
        balance_after_credit_micros: balance_after,
    })
}

/// Applies a signed ledger movement exactly once per `idempotency_key`.
#[allow(clippy::too_many_arguments)]
pub async fn apply_ledger_movement(
    pool: &PgPool,
    user_id: Uuid,
    kind: &str,
    amount_credit_micros: i64,
    reference_type: &str,
    reference_id: &str,
    idempotency_key: &str,
    metadata: Value,
) -> anyhow::Result<AdjustmentResult> {
    let mut tx = pool.begin().await?;
    let result = apply_ledger_movement_tx(
        &mut tx,
        user_id,
        kind,
        amount_credit_micros,
        reference_type,
        reference_id,
        idempotency_key,
        metadata,
    )
    .await?;
    tx.commit().await?;
    Ok(result)
}

pub async fn list_ledger(
    pool: &PgPool,
    user_id: Uuid,
    before_id: Option<i64>,
    limit: i64,
) -> anyhow::Result<Vec<LedgerEntry>> {
    let limit = limit.clamp(1, 100);
    let rows = match before_id {
        Some(before) => {
            sqlx::query(
                "SELECT id, kind, amount_credits_micros, balance_after_credits_micros,
                        reference_type, reference_id, metadata, created_at
                   FROM credit_ledger
                  WHERE user_id = $1 AND id < $2
                  ORDER BY id DESC
                  LIMIT $3",
            )
            .bind(user_id)
            .bind(before)
            .bind(limit)
            .fetch_all(pool)
            .await?
        }
        None => {
            sqlx::query(
                "SELECT id, kind, amount_credits_micros, balance_after_credits_micros,
                        reference_type, reference_id, metadata, created_at
                   FROM credit_ledger
                  WHERE user_id = $1
                  ORDER BY id DESC
                  LIMIT $2",
            )
            .bind(user_id)
            .bind(limit)
            .fetch_all(pool)
            .await?
        }
    };
    let mut entries = Vec::with_capacity(rows.len());
    for row in rows {
        entries.push(LedgerEntry {
            id: row.try_get("id")?,
            kind: row.try_get("kind")?,
            amount_credit_micros: row.try_get("amount_credits_micros")?,
            balance_after_credit_micros: row.try_get("balance_after_credits_micros")?,
            reference_type: row.try_get("reference_type")?,
            reference_id: row.try_get("reference_id")?,
            metadata: row.try_get("metadata")?,
            created_at: row.try_get("created_at")?,
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_entry_serializes_documented_amount_fields() {
        let entry = LedgerEntry {
            id: 7,
            kind: "usage".to_string(),
            amount_credit_micros: -250_000,
            balance_after_credit_micros: 9_750_000,
            reference_type: Some("usage".to_string()),
            reference_id: Some("req-1".to_string()),
            metadata: serde_json::json!({ "model": "test" }),
            created_at: Utc::now(),
        };
        let value = serde_json::to_value(&entry).unwrap();
        assert_eq!(value["amountMicroCredits"], -250_000);
        assert_eq!(value["balanceAfterMicroCredits"], 9_750_000);
        assert!(value.get("amountMicros").is_none());
        assert!(value.get("balanceAfterMicros").is_none());
    }
}
