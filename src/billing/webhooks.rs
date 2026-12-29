//! Stripe webhook handling: signature verification, crash-safe event state
//! machine, credit granting (one-time packs and subscription invoices) and
//! serialized refund/dispute reversals. Every ledger movement is idempotent in
//! micro-credits and purchase mutations run under row locks.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::billing::stripe::{now_unix, verify_webhook_signature, StripeClient};
use crate::credits::ledger::{apply_ledger_movement, apply_ledger_movement_tx};
use crate::credits::pricing::credits_to_micro_credits;
use crate::state::AppState;

const EVENT_LEASE_SECS: i64 = 60;

#[derive(Debug, Deserialize)]
struct StripeEvent {
    id: String,
    #[serde(rename = "type")]
    event_type: String,
    data: StripeEventData,
}

#[derive(Debug, Deserialize)]
struct StripeEventData {
    object: Value,
}

#[derive(Debug, Clone)]
struct PurchaseRow {
    id: Uuid,
    user_id: Uuid,
    pack_id: String,
    amount_cents: i64,
    currency: String,
    credits_micros: i64,
    refunded_amount_cents: i64,
    disputed_amount_cents: i64,
}

fn truncate(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

fn hash_invoice(state: &AppState, invoice_id: &str) -> String {
    state.config.crypto.blind_index("stripe-invoice", invoice_id)
}

fn hash_subscription(state: &AppState, subscription_id: &str) -> String {
    state
        .config
        .crypto
        .blind_index("stripe-subscription", subscription_id)
}

async fn load_purchase_for_update(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
) -> anyhow::Result<Option<PurchaseRow>> {
    let row = sqlx::query(
        "SELECT id, user_id, pack_id, amount_cents, currency, credits_micros,
                refunded_amount_cents, disputed_amount_cents
           FROM purchases
          WHERE id = $1
          FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.map(|row| PurchaseRow {
        id: row.get("id"),
        user_id: row.get("user_id"),
        pack_id: row.get("pack_id"),
        amount_cents: row.get("amount_cents"),
        currency: row.get("currency"),
        credits_micros: row.get("credits_micros"),
        refunded_amount_cents: row.get("refunded_amount_cents"),
        disputed_amount_cents: row.get("disputed_amount_cents"),
    }))
}

/// Cross-checks the signed Checkout Session object against the local purchase
/// row before crediting anything. `amount_subtotal` is used (falling back to
/// `amount_total`) because automatic tax makes `amount_total` larger than the
/// pack price while the line-item subtotal still matches `purchase.amount_cents`.
fn validate_checkout_session(purchase: &PurchaseRow, object: &Value) -> Result<(), &'static str> {
    let metadata = object
        .get("metadata")
        .and_then(Value::as_object)
        .ok_or("missing_metadata")?;
    let metadata_matches = |key: &str, expected: &str| {
        metadata
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|value| value == expected)
    };
    if !metadata_matches("purchase_id", &purchase.id.to_string()) {
        return Err("purchase_mismatch");
    }
    if !metadata_matches("user_id", &purchase.user_id.to_string()) {
        return Err("user_mismatch");
    }
    if !metadata_matches("pack_id", &purchase.pack_id) {
        return Err("pack_mismatch");
    }
    let currency = object
        .get("currency")
        .and_then(Value::as_str)
        .ok_or("missing_currency")?;
    if !currency.eq_ignore_ascii_case(&purchase.currency) {
        return Err("currency_mismatch");
    }
    let amount = object
        .get("amount_subtotal")
        .and_then(Value::as_i64)
        .or_else(|| object.get("amount_total").and_then(Value::as_i64))
        .ok_or("missing_amount")?;
    if amount != purchase.amount_cents {
        return Err("amount_mismatch");
    }
    Ok(())
}

/// Finds a purchase by Stripe object identifiers. Lookups use blind indexes.
async fn find_purchase_id(
    state: &AppState,
    session_id: Option<&str>,
    payment_intent: Option<&str>,
    invoice_id: Option<&str>,
    metadata: Option<&Value>,
) -> anyhow::Result<Option<Uuid>> {
    if let Some(session_id) = session_id.filter(|value| !value.is_empty()) {
        let hash = state.config.crypto.stripe_session_hash(session_id);
        let row: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM purchases
              WHERE stripe_checkout_session_hash = $1
              LIMIT 1",
        )
        .bind(&hash)
        .fetch_optional(&state.pool)
        .await?;
        if let Some((id,)) = row {
            return Ok(Some(id));
        }
    }
    if let Some(payment_intent) = payment_intent.filter(|value| !value.is_empty()) {
        let hash = state
            .config
            .crypto
            .stripe_payment_intent_hash(payment_intent);
        let row: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM purchases
              WHERE stripe_payment_intent_hash = $1
              LIMIT 1",
        )
        .bind(&hash)
        .fetch_optional(&state.pool)
        .await?;
        if let Some((id,)) = row {
            return Ok(Some(id));
        }
    }
    if let Some(invoice_id) = invoice_id.filter(|value| !value.is_empty()) {
        let hash = hash_invoice(state, invoice_id);
        let row: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM purchases
              WHERE stripe_invoice_hash = $1
              LIMIT 1",
        )
        .bind(&hash)
        .fetch_optional(&state.pool)
        .await?;
        if let Some((id,)) = row {
            return Ok(Some(id));
        }
    }
    if let Some(purchase_id) = metadata
        .and_then(|meta| meta.get("purchase_id"))
        .and_then(Value::as_str)
        .and_then(|raw| Uuid::parse_str(raw).ok())
    {
        let row: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM purchases WHERE id = $1")
            .bind(purchase_id)
            .fetch_optional(&state.pool)
            .await?;
        return Ok(row.map(|(id,)| id));
    }
    Ok(None)
}

/// Proportional reversal (round half up), never above the original credits.
pub fn prorated_refund_credits(
    credits_micros: i64,
    refund_cents: i64,
    amount_cents: i64,
) -> i64 {
    if refund_cents <= 0 || amount_cents <= 0 || credits_micros <= 0 {
        return 0;
    }
    let numerator = i128::from(credits_micros) * i128::from(refund_cents.min(amount_cents));
    let reversed = ((numerator + i128::from(amount_cents) / 2) / i128::from(amount_cents)) as i64;
    reversed.clamp(0, credits_micros)
}

fn string_field<'a>(object: &'a Value, key: &str) -> Option<&'a str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
}

fn id_from_string_or_object(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::String(value)) if !value.is_empty() => Some(value.clone()),
        Some(Value::Object(map)) => map
            .get("id")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_string),
        _ => None,
    }
}

fn payment_intent_of(object: &Value) -> Option<String> {
    id_from_string_or_object(object.get("payment_intent"))
}

fn invoice_id_of(object: &Value) -> Option<String> {
    id_from_string_or_object(object.get("invoice"))
}

/// Subscription id on an invoice (legacy `subscription` field or the newer
/// `parent.subscription_details.subscription`) or on a subscription object.
fn subscription_id_of(object: &Value) -> Option<String> {
    id_from_string_or_object(object.get("subscription"))
        .or_else(|| {
            object
                .pointer("/parent/subscription_details/subscription")
                .and_then(|value| id_from_string_or_object(Some(value)))
        })
        .or_else(|| {
            object
                .pointer("/subscription_details/subscription")
                .and_then(|value| id_from_string_or_object(Some(value)))
        })
        .or_else(|| id_from_string_or_object(Some(object)))
}

/// Metadata copied from the subscription onto an invoice (both API layouts).
fn subscription_metadata_of(object: &Value) -> Option<&Value> {
    for pointer in [
        "/parent/subscription_details/metadata",
        "/subscription_details/metadata",
        "/metadata",
    ] {
        if let Some(value) = object.pointer(pointer) {
            if value.is_object() {
                return Some(value);
            }
        }
    }
    None
}

fn metadata_uuid(metadata: &Value, key: &str) -> Option<Uuid> {
    metadata
        .get(key)
        .and_then(Value::as_str)
        .and_then(|raw| Uuid::parse_str(raw).ok())
}

fn metadata_str<'a>(metadata: &'a Value, key: &str) -> Option<&'a str> {
    metadata
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
}

fn timestamp_opt(object: &Value, key: &str) -> Option<DateTime<Utc>> {
    object
        .get(key)
        .and_then(Value::as_i64)
        .and_then(|seconds| DateTime::<Utc>::from_timestamp(seconds, 0))
}

/// End of the current billing period on an invoice: max `period.end` across
/// lines, falling back to top-level timestamps.
fn invoice_period_end(object: &Value) -> Option<DateTime<Utc>> {
    let mut latest = timestamp_opt(object, "period_end");
    if let Some(lines) = object.pointer("/lines/data").and_then(Value::as_array) {
        for line in lines {
            if let Some(end) = line.pointer("/period/end").and_then(Value::as_i64) {
                if let Some(parsed) = DateTime::<Utc>::from_timestamp(end, 0) {
                    latest = Some(latest.map_or(parsed, |current| current.max(parsed)));
                }
            }
        }
    }
    latest
}

/// Subscription period bounds: legacy top-level fields or per-item fields from
/// newer Stripe API versions.
fn subscription_period_bounds(
    object: &Value,
) -> (Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
    let mut start = timestamp_opt(object, "current_period_start");
    let mut end = timestamp_opt(object, "current_period_end");
    if let Some(items) = object.pointer("/items/data").and_then(Value::as_array) {
        for item in items {
            if let Some(parsed) = timestamp_opt(item, "current_period_start") {
                start = Some(start.map_or(parsed, |current| current.min(parsed)));
            }
            if let Some(parsed) = timestamp_opt(item, "current_period_end") {
                end = Some(end.map_or(parsed, |current| current.max(parsed)));
            }
        }
    }
    (start, end)
}

async fn handle_checkout_paid(
    state: &AppState,
    purchase_id: Uuid,
    object: &Value,
    event_type: &str,
) -> anyhow::Result<String> {
    let session_id = string_field(object, "id").unwrap_or_default();
    let payment_intent = payment_intent_of(object);
    let payment_status = string_field(object, "payment_status").unwrap_or_default();
    let session_hash =
        (!session_id.is_empty()).then(|| state.config.crypto.stripe_session_hash(session_id));
    let payment_intent_hash = payment_intent
        .as_deref()
        .map(|value| state.config.crypto.stripe_payment_intent_hash(value));
    let mut tx = state.pool.begin().await?;
    let purchase = load_purchase_for_update(&mut tx, purchase_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("purchase {purchase_id} não encontrada"))?;
    if event_type != "checkout.session.async_payment_succeeded" && payment_status != "paid" {
        sqlx::query(
            "UPDATE purchases
                SET stripe_payment_intent_hash = COALESCE($2, stripe_payment_intent_hash),
                    updated_at = now()
              WHERE id = $1",
        )
        .bind(purchase.id)
        .bind(&payment_intent_hash)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(format!("pending_payment:{payment_status}"));
    }
    if let Err(reason) = validate_checkout_session(&purchase, object) {
        tx.rollback().await?;
        tracing::error!(
            purchase_id = %purchase.id,
            event_type,
            reason,
            "webhook Stripe divergente; crédito recusado"
        );
        crate::audit::record(
            state,
            Some(purchase.user_id),
            "billing.webhook_rejected",
            None,
            None,
            json!({ "purchaseId": purchase.id, "reason": reason, "eventType": event_type }),
        )
        .await;
        return Ok(format!("rejected:{reason}"));
    }
    let result = apply_ledger_movement_tx(
        &mut tx,
        purchase.user_id,
        "purchase",
        purchase.credits_micros,
        "purchase",
        &purchase.id.to_string(),
        &format!("purchase:{}", purchase.id),
        json!({
            "packId": purchase.pack_id,
            "amountCents": purchase.amount_cents,
            "eventType": event_type,
        }),
    )
    .await?;
    sqlx::query(
        "UPDATE purchases
            SET stripe_checkout_session_hash = COALESCE($2, stripe_checkout_session_hash),
                stripe_payment_intent_hash = COALESCE($3, stripe_payment_intent_hash),
                status = CASE WHEN status IN ('pending', 'failed') THEN 'paid' ELSE status END,
                paid_at = COALESCE(paid_at, now()),
                updated_at = now()
          WHERE id = $1",
    )
    .bind(purchase.id)
    .bind(&session_hash)
    .bind(&payment_intent_hash)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(if result.applied {
        "credited".to_string()
    } else {
        "already_credited".to_string()
    })
}

/// Subscription Checkout completion only links the Stripe subscription id to
/// the pending local row. Credits are granted by `invoice.paid`.
async fn handle_subscription_checkout(state: &AppState, object: &Value) -> anyhow::Result<String> {
    let metadata = object.get("metadata").cloned().unwrap_or(Value::Null);
    let local_id = metadata_uuid(&metadata, "subscription_id");
    let stripe_subscription = subscription_id_of(object);
    let session_hash = string_field(object, "id").map(|id| state.config.crypto.stripe_session_hash(id));
    let stripe_hash = stripe_subscription
        .as_deref()
        .map(|id| hash_subscription(state, id));
    let user_id = metadata_uuid(&metadata, "user_id");

    let updated = match local_id {
        Some(local_id) => sqlx::query(
            "UPDATE subscriptions
                SET stripe_subscription_hash = COALESCE($2, stripe_subscription_hash),
                    stripe_checkout_session_hash = COALESCE($3, stripe_checkout_session_hash),
                    updated_at = now()
              WHERE id = $1 AND ($4::uuid IS NULL OR user_id = $4)",
        )
        .bind(local_id)
        .bind(&stripe_hash)
        .bind(&session_hash)
        .bind(user_id)
        .execute(&state.pool)
        .await?
        .rows_affected(),
        None => match &session_hash {
            Some(session_hash) => sqlx::query(
                "UPDATE subscriptions
                    SET stripe_subscription_hash = COALESCE($2, stripe_subscription_hash),
                        updated_at = now()
                  WHERE stripe_checkout_session_hash = $1",
            )
            .bind(session_hash)
            .bind(&stripe_hash)
            .execute(&state.pool)
            .await?
            .rows_affected(),
            None => 0,
        },
    };
    Ok(if updated > 0 {
        "subscription_checkout_completed".to_string()
    } else {
        "ignored:unknown_subscription".to_string()
    })
}

async fn reject_subscription_invoice(
    state: &AppState,
    user_id: Option<Uuid>,
    plan_id: Option<&str>,
    billing_reason: Option<&str>,
    reason: &str,
) -> String {
    tracing::error!(reason, plan_id, billing_reason, "webhook de fatura Stripe recusado");
    if let Some(user_id) = user_id {
        crate::audit::record(
            state,
            Some(user_id),
            "billing.webhook_rejected",
            None,
            None,
            json!({
                "reason": reason,
                "eventType": "invoice.paid",
                "planId": plan_id,
                "billingReason": billing_reason,
            }),
        )
        .await;
    }
    format!("rejected:{reason}")
}

/// Grants plan credits for a paid subscription invoice. Only creation and
/// cycle invoices grant credits; prorations and other billing reasons are
/// ignored.
async fn handle_invoice_paid(state: &AppState, object: &Value) -> anyhow::Result<String> {
    let invoice_id = string_field(object, "id").unwrap_or_default().to_string();
    if invoice_id.is_empty() {
        return Ok("ignored:missing_invoice".into());
    }
    let billing_reason = string_field(object, "billing_reason").unwrap_or_default().to_string();
    if billing_reason != "subscription_create" && billing_reason != "subscription_cycle" {
        return Ok(format!("ignored:billing_reason:{billing_reason}"));
    }
    let invoice_hash = hash_invoice(state, &invoice_id);
    let stripe_subscription = subscription_id_of(object);
    let subscription_hash = stripe_subscription
        .as_deref()
        .map(|id| hash_subscription(state, id));
    let metadata = subscription_metadata_of(object).cloned().unwrap_or(Value::Null);
    let local_subscription_id = metadata_uuid(&metadata, "subscription_id");
    let metadata_user_id = metadata_uuid(&metadata, "user_id");
    let metadata_plan_id = metadata_str(&metadata, "plan_id").map(str::to_string);
    let payment_intent_hash = payment_intent_of(object)
        .as_deref()
        .map(|value| state.config.crypto.stripe_payment_intent_hash(value));

    let mut tx = state.pool.begin().await?;
    let existing = match local_subscription_id {
        Some(id) => {
            sqlx::query(
                "SELECT id, user_id, plan_id, current_period_start, current_period_end
                   FROM subscriptions
                  WHERE id = $1
                  FOR UPDATE",
            )
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
        }
        None => match &subscription_hash {
            Some(hash) => {
                sqlx::query(
                    "SELECT id, user_id, plan_id, current_period_start, current_period_end
                       FROM subscriptions
                      WHERE stripe_subscription_hash = $1
                      FOR UPDATE",
                )
                .bind(hash)
                .fetch_optional(&mut *tx)
                .await?
            }
            None => None,
        },
    };

    let (
        subscription_id,
        user_id,
        plan_id,
        previous_period_start,
        previous_period_end,
    ) = match existing {
        Some(row) => (
            row.get::<Uuid, _>("id"),
            row.get::<Uuid, _>("user_id"),
            row.get::<String, _>("plan_id"),
            row.get::<Option<DateTime<Utc>>, _>("current_period_start"),
            row.get::<Option<DateTime<Utc>>, _>("current_period_end"),
        ),
        None => {
            let (Some(local_id), Some(user_id), Some(plan_id)) = (
                local_subscription_id,
                metadata_user_id,
                metadata_plan_id.clone(),
            ) else {
                tx.rollback().await?;
                return Ok(reject_subscription_invoice(
                    state,
                    metadata_user_id,
                    metadata_plan_id.as_deref(),
                    Some(&billing_reason),
                    "unknown_subscription",
                )
                .await);
            };
            let Some(plan) = state.config.plan(&plan_id) else {
                tx.rollback().await?;
                return Ok(reject_subscription_invoice(
                    state,
                    Some(user_id),
                    Some(&plan_id),
                    Some(&billing_reason),
                    "unknown_plan",
                )
                .await);
            };
            // The checkout webhook may arrive after the first invoice; rebuild
            // the pending row from the signed metadata in that case.
            let user_exists: Option<(Uuid,)> =
                sqlx::query_as("SELECT id FROM users WHERE id = $1")
                    .bind(user_id)
                    .fetch_optional(&mut *tx)
                    .await?;
            if user_exists.is_none() {
                tx.rollback().await?;
                return Ok(reject_subscription_invoice(
                    state,
                    None,
                    Some(&plan_id),
                    Some(&billing_reason),
                    "user_mismatch",
                )
                .await);
            }
            let _ = plan;
            sqlx::query(
                "INSERT INTO subscriptions
                    (id, user_id, plan_id, status, stripe_subscription_hash)
                 VALUES ($1, $2, $3, 'pending', $4)
                 ON CONFLICT (id) DO NOTHING",
            )
            .bind(local_id)
            .bind(user_id)
            .bind(&plan_id)
            .bind(&subscription_hash)
            .execute(&mut *tx)
            .await?;
            (local_id, user_id, plan_id, None, None)
        }
    };

    if let Some(meta_user) = metadata_user_id {
        if meta_user != user_id {
            tx.rollback().await?;
            return Ok(reject_subscription_invoice(
                state,
                Some(user_id),
                Some(&plan_id),
                Some(&billing_reason),
                "user_mismatch",
            )
            .await);
        }
    }
    if let Some(meta_plan) = metadata_plan_id.as_deref() {
        if meta_plan != plan_id {
            tx.rollback().await?;
            return Ok(reject_subscription_invoice(
                state,
                Some(user_id),
                Some(&plan_id),
                Some(&billing_reason),
                "plan_mismatch",
            )
            .await);
        }
    }
    let Some(plan) = state.config.plan(&plan_id) else {
        tx.rollback().await?;
        return Ok(reject_subscription_invoice(
            state,
            Some(user_id),
            Some(&plan_id),
            Some(&billing_reason),
            "unknown_plan",
        )
        .await);
    };
    let currency = object
        .get("currency")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !currency.eq_ignore_ascii_case(&state.config.credit_currency) {
        tx.rollback().await?;
        return Ok(reject_subscription_invoice(
            state,
            Some(user_id),
            Some(&plan_id),
            Some(&billing_reason),
            "currency_mismatch",
        )
        .await);
    }
    let paid = object
        .get("status")
        .and_then(Value::as_str)
        .map(|status| status == "paid")
        .unwrap_or(true);
    if !paid {
        tx.rollback().await?;
        return Ok(reject_subscription_invoice(
            state,
            Some(user_id),
            Some(&plan_id),
            Some(&billing_reason),
            "invoice_not_paid",
        )
        .await);
    }
    let amount = object
        .get("subtotal")
        .and_then(Value::as_i64)
        .or_else(|| object.get("amount_subtotal").and_then(Value::as_i64));
    if amount != Some(plan.amount_cents) {
        tx.rollback().await?;
        return Ok(reject_subscription_invoice(
            state,
            Some(user_id),
            Some(&plan_id),
            Some(&billing_reason),
            "amount_mismatch",
        )
        .await);
    }

    let credits_micros = credits_to_micro_credits(plan.credits);
    let purchase_id = Uuid::new_v4();
    let inserted: Option<(Uuid,)> = sqlx::query_as(
        "INSERT INTO purchases
            (id, user_id, pack_id, amount_cents, credits_micros, currency, status, kind,
             stripe_invoice_hash, stripe_subscription_hash, billing_reason,
             stripe_payment_intent_hash, paid_at)
         VALUES ($1, $2, $3, $4, $5, $6, 'paid', 'subscription', $7, $8, $9, $10, now())
         ON CONFLICT DO NOTHING
         RETURNING id",
    )
    .bind(purchase_id)
    .bind(user_id)
    .bind(&plan_id)
    .bind(plan.amount_cents)
    .bind(credits_micros)
    .bind(&state.config.credit_currency)
    .bind(&invoice_hash)
    .bind(&subscription_hash)
    .bind(&billing_reason)
    .bind(&payment_intent_hash)
    .fetch_optional(&mut *tx)
    .await?;

    let period_start = subscription_period_bounds(object)
        .0
        .or_else(|| plan.is_yearly().then(Utc::now));
    let period_end = invoice_period_end(object);
    if inserted.is_none() {
        sqlx::query(
            "UPDATE subscriptions
                SET stripe_subscription_hash = COALESCE($2, stripe_subscription_hash),
                    current_period_start = COALESCE($3, current_period_start),
                    current_period_end = COALESCE($4, current_period_end),
                    updated_at = now()
              WHERE id = $1",
        )
        .bind(subscription_id)
        .bind(&subscription_hash)
        .bind(period_start)
        .bind(period_end)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok("already_credited".into());
    }

    // A yearly renewal invoice starts a new annual period. Before resetting the
    // period, settle any monthly quota that was still due in the previous one.
    if plan.is_yearly() {
        if let Some(previous_start) = previous_period_start {
            let same_period = period_start == Some(previous_start);
            if !same_period {
                crate::billing::annual::grant_annual_due_months_tx(
                    &mut tx,
                    user_id,
                    subscription_id,
                    &plan_id,
                    plan.credits,
                    previous_start,
                    previous_period_end,
                    Utc::now(),
                )
                .await?;
            }
        }
    }

    let credited_id = inserted.map(|(id,)| id).unwrap_or(purchase_id);
    let result = apply_ledger_movement_tx(
        &mut tx,
        user_id,
        "subscription_grant",
        credits_micros,
        "purchase",
        &credited_id.to_string(),
        &format!("purchase:{credited_id}"),
        json!({
            "planId": plan_id,
            "amountCents": plan.amount_cents,
            "billingReason": billing_reason,
            "eventType": "invoice.paid",
        }),
    )
    .await?;
    // The paid invoice already granted the first monthly quota of the period.
    // Yearly plans schedule the remaining monthly quotas from the period start.
    let next_credit_at = if plan.is_yearly() {
        period_start
            .as_ref()
            .and_then(|start| crate::billing::annual::add_months_utc(start.clone(), 1))
    } else {
        None
    };
    sqlx::query(
        "UPDATE subscriptions
            SET plan_id = $2,
                status = 'active',
                billing_interval = $3,
                next_credit_at = $4,
                stripe_subscription_hash = COALESCE($5, stripe_subscription_hash),
                current_period_start = COALESCE($6, current_period_start),
                current_period_end = COALESCE($7, current_period_end),
                canceled_at = NULL,
                updated_at = now()
          WHERE id = $1",
    )
    .bind(subscription_id)
    .bind(&plan_id)
    .bind(&plan.interval)
    .bind(next_credit_at)
    .bind(&subscription_hash)
    .bind(period_start)
    .bind(period_end)
    .execute(&mut *tx)
    .await?;
    if let Some(max_members) = plan.max_members {
        let owner_status: Option<String> =
            sqlx::query_scalar("SELECT status FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?;
        if owner_status.as_deref() == Some("active") {
            crate::team::activate_team_tx(
                &mut tx,
                user_id,
                &plan_id,
                max_members,
                subscription_id,
            )
            .await?;
        }
    }
    tx.commit().await?;
    Ok(if result.applied {
        "subscription_credited".into()
    } else {
        "already_credited".into()
    })
}

async fn update_subscription_failed(
    state: &AppState,
    object: &Value,
) -> anyhow::Result<String> {
    let metadata = subscription_metadata_of(object).cloned().unwrap_or(Value::Null);
    let local_id = metadata_uuid(&metadata, "subscription_id");
    let stripe_subscription = subscription_id_of(object);
    let mut updated = 0;
    if let Some(stripe_subscription) = stripe_subscription.as_deref() {
        let hash = hash_subscription(state, stripe_subscription);
        updated = sqlx::query(
            "UPDATE subscriptions SET status = 'past_due', updated_at = now()
              WHERE stripe_subscription_hash = $1",
        )
        .bind(hash)
        .execute(&state.pool)
        .await?
        .rows_affected();
    }
    if updated == 0 {
        if let Some(local_id) = local_id {
            updated = sqlx::query(
                "UPDATE subscriptions SET status = 'past_due', updated_at = now() WHERE id = $1",
            )
            .bind(local_id)
            .execute(&state.pool)
            .await?
            .rows_affected();
        }
    }
    Ok(if updated > 0 {
        "invoice_payment_failed".into()
    } else {
        "ignored:unknown_subscription".into()
    })
}

/// Mirrors a Stripe subscription object (updated/deleted) into `subscriptions`.
async fn sync_subscription_state(state: &AppState, object: &Value) -> anyhow::Result<bool> {
    let Some(stripe_id) = string_field(object, "id") else {
        return Ok(false);
    };
    let hash = hash_subscription(state, stripe_id);
    let status = string_field(object, "status").unwrap_or("incomplete");
    let metadata = object.get("metadata").cloned().unwrap_or(Value::Null);
    let plan_id = metadata_str(&metadata, "plan_id");
    let local_id = metadata_uuid(&metadata, "subscription_id");
    let user_id = metadata_uuid(&metadata, "user_id");
    let (start, end) = subscription_period_bounds(object);
    let cancel_at_period_end = object
        .get("cancel_at_period_end")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let updated = sqlx::query(
        "UPDATE subscriptions
            SET plan_id = COALESCE($2, plan_id),
                status = $3,
                current_period_start = COALESCE($4, current_period_start),
                current_period_end = COALESCE($5, current_period_end),
                cancel_at_period_end = $6,
                canceled_at = CASE
                    WHEN $3 = 'canceled' THEN COALESCE(canceled_at, now())
                    WHEN $3 IN ('active', 'trialing', 'past_due') THEN NULL
                    ELSE canceled_at
                END,
                updated_at = now()
          WHERE stripe_subscription_hash = $1",
    )
    .bind(&hash)
    .bind(plan_id)
    .bind(status)
    .bind(start)
    .bind(end)
    .bind(cancel_at_period_end)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if updated > 0 {
        return Ok(true);
    }

    let Some(local_id) = local_id else {
        return Ok(false);
    };
    let updated_by_id = sqlx::query(
        "UPDATE subscriptions
            SET stripe_subscription_hash = COALESCE(stripe_subscription_hash, $2),
                plan_id = COALESCE($3, plan_id),
                status = $4,
                current_period_start = COALESCE($5, current_period_start),
                current_period_end = COALESCE($6, current_period_end),
                cancel_at_period_end = $7,
                canceled_at = CASE
                    WHEN $4 = 'canceled' THEN COALESCE(canceled_at, now())
                    WHEN $4 IN ('active', 'trialing', 'past_due') THEN NULL
                    ELSE canceled_at
                END,
                updated_at = now()
          WHERE id = $1",
    )
    .bind(local_id)
    .bind(&hash)
    .bind(plan_id)
    .bind(status)
    .bind(start)
    .bind(end)
    .bind(cancel_at_period_end)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if updated_by_id > 0 {
        return Ok(true);
    }

    let (Some(user_id), Some(plan_id)) = (user_id, plan_id) else {
        return Ok(false);
    };
    let Some(plan) = state.config.plan(plan_id) else {
        return Ok(false);
    };
    let inserted = sqlx::query(
        "INSERT INTO subscriptions
            (id, user_id, plan_id, status, billing_interval, stripe_subscription_hash,
             current_period_start, current_period_end, cancel_at_period_end, canceled_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9,
                 CASE WHEN $4 = 'canceled' THEN now() ELSE NULL END)
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(local_id)
    .bind(user_id)
    .bind(plan_id)
    .bind(status)
    .bind(&plan.interval)
    .bind(&hash)
    .bind(start)
    .bind(end)
    .bind(cancel_at_period_end)
    .execute(&state.pool)
    .await?
    .rows_affected();
    Ok(inserted > 0)
}

async fn handle_refund(state: &AppState, object: &Value) -> anyhow::Result<String> {
    let charge_id = string_field(object, "id").unwrap_or_default().to_string();
    let payment_intent = payment_intent_of(object);
    let invoice_id = invoice_id_of(object);
    let amount_refunded = object
        .get("amount_refunded")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if amount_refunded <= 0 {
        return Ok("ignored:no_refund_amount".into());
    }
    let Some(purchase_id) = find_purchase_id(
        state,
        None,
        payment_intent.as_deref(),
        invoice_id.as_deref(),
        None,
    )
    .await?
    else {
        return Ok("ignored:unknown_purchase".into());
    };
    let mut tx = state.pool.begin().await?;
    let purchase = load_purchase_for_update(&mut tx, purchase_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("purchase {purchase_id} não encontrada"))?;
    let target_refunded = amount_refunded.min(purchase.amount_cents);
    let delta = target_refunded.saturating_sub(purchase.refunded_amount_cents);
    if delta <= 0 {
        tx.commit().await?;
        return Ok("already_processed".into());
    }
    let credits_to_reverse =
        prorated_refund_credits(purchase.credits_micros, delta, purchase.amount_cents);
    let charge_hash = state.config.crypto.blind_index("stripe-charge", &charge_id);
    let result = apply_ledger_movement_tx(
        &mut tx,
        purchase.user_id,
        "refund",
        -credits_to_reverse,
        "purchase",
        &purchase.id.to_string(),
        &format!("refund:{charge_hash}:{target_refunded}"),
        json!({
            "purchaseId": purchase.id,
            "chargeIdHash": charge_hash,
            "amountRefundedCents": target_refunded,
            "creditsReversedMicroCredits": credits_to_reverse,
        }),
    )
    .await?;
    let new_status = if target_refunded >= purchase.amount_cents {
        "refunded"
    } else {
        "partially_refunded"
    };
    sqlx::query(
        "UPDATE purchases SET refunded_amount_cents = $2, status = $3, updated_at = now() WHERE id = $1",
    )
    .bind(purchase.id)
    .bind(target_refunded)
    .bind(new_status)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(if result.applied {
        "refunded".into()
    } else {
        "refund_already_applied".into()
    })
}

async fn handle_dispute_created(state: &AppState, object: &Value) -> anyhow::Result<String> {
    let dispute_id = string_field(object, "id").unwrap_or_default().to_string();
    let charge_id = string_field(object, "charge")
        .unwrap_or_default()
        .to_string();
    let amount = object.get("amount").and_then(Value::as_i64).unwrap_or(0);
    if dispute_id.is_empty() || amount <= 0 {
        return Ok("ignored:empty_dispute".into());
    }
    let mut payment_intent = payment_intent_of(object);
    let mut invoice_id = invoice_id_of(object);
    if (payment_intent.is_none() || invoice_id.is_none()) && !charge_id.is_empty() {
        let stripe = StripeClient::new(&state.config).ok_or_else(|| {
            anyhow::anyhow!("dispute sem payment_intent/invoice e Stripe não configurado")
        })?;
        let charge = stripe.fetch_charge(&charge_id).await?;
        if payment_intent.is_none() {
            payment_intent = payment_intent_of(&charge);
        }
        if invoice_id.is_none() {
            invoice_id = invoice_id_of(&charge);
        }
    }
    let Some(purchase_id) = find_purchase_id(
        state,
        None,
        payment_intent.as_deref(),
        invoice_id.as_deref(),
        None,
    )
    .await?
    else {
        return Ok("ignored:unknown_purchase".into());
    };
    let mut tx = state.pool.begin().await?;
    let purchase = load_purchase_for_update(&mut tx, purchase_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("purchase {purchase_id} não encontrada"))?;
    let target_disputed = amount.min(purchase.amount_cents);
    let delta = target_disputed.saturating_sub(purchase.disputed_amount_cents);
    let credits = prorated_refund_credits(purchase.credits_micros, delta, purchase.amount_cents);
    let dispute_hash = state
        .config
        .crypto
        .blind_index("stripe-dispute", &dispute_id);
    let result = if credits > 0 {
        apply_ledger_movement_tx(
            &mut tx,
            purchase.user_id,
            "dispute",
            -credits,
            "dispute",
            &dispute_hash,
            &format!("dispute:{dispute_hash}"),
            json!({
                "purchaseId": purchase.id,
                "disputeIdHash": dispute_hash,
                "chargeIdHash": state.config.crypto.blind_index("stripe-charge", &charge_id),
                "amountCents": target_disputed,
                "creditsReversedMicroCredits": credits,
            }),
        )
        .await?
    } else {
        crate::credits::ledger::AdjustmentResult {
            applied: false,
            balance_after_credit_micros: 0,
        }
    };
    sqlx::query(
        "UPDATE purchases
            SET disputed_amount_cents = GREATEST(disputed_amount_cents, $2),
                status = CASE WHEN status = 'refunded' THEN status ELSE 'disputed' END,
                updated_at = now()
          WHERE id = $1",
    )
    .bind(purchase.id)
    .bind(target_disputed)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(if result.applied {
        "disputed".into()
    } else {
        "dispute_already_applied".into()
    })
}

async fn handle_dispute_closed(state: &AppState, object: &Value) -> anyhow::Result<String> {
    let dispute_id = string_field(object, "id").unwrap_or_default().to_string();
    let status = string_field(object, "status")
        .unwrap_or_default()
        .to_string();
    let dispute_hash = state
        .config
        .crypto
        .blind_index("stripe-dispute", &dispute_id);
    let row = sqlx::query(
        "SELECT user_id, -amount_credits_micros AS credits, metadata
           FROM credit_ledger WHERE idempotency_key = $1",
    )
    .bind(format!("dispute:{dispute_hash}"))
    .fetch_optional(&state.pool)
    .await?;
    let Some(row) = row else {
        return Ok("ignored:unknown_dispute".into());
    };
    let user_id: Uuid = row.get("user_id");
    let credits: i64 = row.get("credits");
    let metadata: Value = row.get("metadata");
    let purchase_id = metadata
        .get("purchaseId")
        .and_then(Value::as_str)
        .unwrap_or("");
    if status == "won" {
        let result = apply_ledger_movement(
            &state.pool,
            user_id,
            "dispute_won",
            credits,
            "dispute",
            &dispute_hash,
            &format!("dispute_won:{dispute_hash}"),
            json!({ "purchaseId": purchase_id, "disputeIdHash": dispute_hash }),
        )
        .await?;
        if let Ok(purchase_uuid) = Uuid::parse_str(purchase_id) {
            let _ = sqlx::query(
                "UPDATE purchases
                    SET status = CASE
                            WHEN refunded_amount_cents >= amount_cents THEN 'refunded'
                            WHEN refunded_amount_cents > 0 THEN 'partially_refunded'
                            ELSE 'paid'
                        END,
                        updated_at = now()
                  WHERE id = $1 AND status = 'disputed'",
            )
            .bind(purchase_uuid)
            .execute(&state.pool)
            .await;
        }
        Ok(if result.applied {
            "dispute_won".into()
        } else {
            "dispute_won_already_applied".into()
        })
    } else if status == "lost" {
        if let Ok(purchase_uuid) = Uuid::parse_str(purchase_id) {
            let _ = sqlx::query(
                "UPDATE purchases SET status = 'disputed_lost', updated_at = now()
                  WHERE id = $1 AND status = 'disputed'",
            )
            .bind(purchase_uuid)
            .execute(&state.pool)
            .await;
        }
        Ok("dispute_lost".into())
    } else {
        Ok(format!("dispute_closed:{status}"))
    }
}

async fn process_event(state: &AppState, event: &StripeEvent) -> anyhow::Result<String> {
    let object = &event.data.object;
    match event.event_type.as_str() {
        "checkout.session.completed" | "checkout.session.async_payment_succeeded" => {
            if object.get("mode").and_then(Value::as_str) == Some("subscription") {
                return handle_subscription_checkout(state, object).await;
            }
            let metadata = object.get("metadata");
            let session_id = string_field(object, "id");
            let payment_intent = payment_intent_of(object);
            let Some(purchase_id) =
                find_purchase_id(state, session_id, payment_intent.as_deref(), None, metadata)
                    .await?
            else {
                return Ok("ignored:unknown_purchase".into());
            };
            handle_checkout_paid(state, purchase_id, object, &event.event_type).await
        }
        "checkout.session.async_payment_failed" => {
            if object.get("mode").and_then(Value::as_str) == Some("subscription") {
                let metadata = object.get("metadata").cloned().unwrap_or(Value::Null);
                if let Some(local_id) = metadata_uuid(&metadata, "subscription_id") {
                    sqlx::query(
                        "UPDATE subscriptions
                            SET status = 'expired', updated_at = now()
                          WHERE id = $1 AND status = 'pending'",
                    )
                    .bind(local_id)
                    .execute(&state.pool)
                    .await?;
                }
                return Ok("payment_failed".into());
            }
            let metadata = object.get("metadata");
            let session_id = string_field(object, "id");
            let payment_intent = payment_intent_of(object);
            let Some(purchase_id) =
                find_purchase_id(state, session_id, payment_intent.as_deref(), None, metadata)
                    .await?
            else {
                return Ok("ignored:unknown_purchase".into());
            };
            sqlx::query(
                "UPDATE purchases
                    SET status = CASE WHEN status = 'pending' THEN 'failed' ELSE status END,
                        updated_at = now()
                  WHERE id = $1",
            )
            .bind(purchase_id)
            .execute(&state.pool)
            .await?;
            Ok("payment_failed".into())
        }
        "invoice.paid" => handle_invoice_paid(state, object).await,
        "invoice.payment_failed" => update_subscription_failed(state, object).await,
        "customer.subscription.updated" => {
            let updated = sync_subscription_state(state, object).await?;
            Ok(if updated {
                "subscription_updated".into()
            } else {
                "ignored:unknown_subscription".into()
            })
        }
        "customer.subscription.deleted" => {
            let updated = sync_subscription_state(state, object).await?;
            Ok(if updated {
                "subscription_deleted".into()
            } else {
                "ignored:unknown_subscription".into()
            })
        }
        "charge.refunded" => handle_refund(state, object).await,
        "charge.dispute.created" => handle_dispute_created(state, object).await,
        "charge.dispute.closed" => handle_dispute_closed(state, object).await,
        _ => Ok("ignored:event_type".into()),
    }
}

/// Claims an event for processing. Already-processed events or events with an
/// active lease are duplicates (200). `received`/`failed` rows and expired
/// leases are reprocessed, so a crash between insert and processing can never
/// lose a paid event.
async fn claim_event(state: &AppState, event: &StripeEvent) -> anyhow::Result<bool> {
    let claimed: Option<(String,)> = sqlx::query_as(
        "INSERT INTO stripe_events
            (event_id, event_type, status, attempts, locked_until, updated_at)
         VALUES ($1, $2, 'processing', 1, now() + ($3::bigint * interval '1 second'), now())
         ON CONFLICT (event_id) DO UPDATE SET
            status = 'processing',
            attempts = stripe_events.attempts + 1,
            locked_until = now() + ($3::bigint * interval '1 second'),
            updated_at = now()
          WHERE stripe_events.status IN ('received', 'failed')
             OR (stripe_events.status = 'processing'
                 AND stripe_events.locked_until IS NOT NULL
                 AND stripe_events.locked_until < now())
         RETURNING event_id",
    )
    .bind(&event.id)
    .bind(&event.event_type)
    .bind(EVENT_LEASE_SECS)
    .fetch_optional(&state.pool)
    .await?;
    Ok(claimed.is_some())
}

/// `POST /webhooks/stripe`.
pub async fn stripe_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(secret) = state.config.stripe_webhook_secret.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "webhook_unavailable" })),
        )
            .into_response();
    };
    let Some(signature) = headers
        .get("stripe-signature")
        .and_then(|value| value.to_str().ok())
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "missing_signature" })),
        )
            .into_response();
    };
    if let Err(error) = verify_webhook_signature(&secret, signature, &body, now_unix()) {
        tracing::warn!(error = %error, "webhook Stripe rejeitado");
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_signature" })),
        )
            .into_response();
    }
    let event: StripeEvent = match serde_json::from_slice(&body) {
        Ok(event) => event,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_payload" })),
            )
                .into_response();
        }
    };

    match claim_event(&state, &event).await {
        Ok(true) => {}
        Ok(false) => {
            return (
                StatusCode::OK,
                Json(json!({ "received": true, "duplicate": true })),
            )
                .into_response();
        }
        Err(error) => {
            tracing::error!(error = %error, "falha ao reivindicar evento Stripe");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "db_error" })),
            )
                .into_response();
        }
    }

    match process_event(&state, &event).await {
        Ok(outcome) => {
            let _ = sqlx::query(
                "UPDATE stripe_events
                    SET status = 'processed', processed_at = now(), outcome = $2,
                        locked_until = NULL, last_error = NULL, updated_at = now()
                  WHERE event_id = $1",
            )
            .bind(&event.id)
            .bind(&outcome)
            .execute(&state.pool)
            .await;
            tracing::info!(event = %event.id, event_type = %event.event_type, outcome = %outcome, "webhook Stripe processado");
            (
                StatusCode::OK,
                Json(json!({ "received": true, "outcome": outcome })),
            )
                .into_response()
        }
        Err(error) => {
            let detail = truncate(&format!("{error:#}"), 500);
            tracing::error!(event = %event.id, error = %detail, "falha ao processar webhook Stripe; será repetido");
            let _ = sqlx::query(
                "UPDATE stripe_events
                    SET status = 'failed', last_error = $2, locked_until = NULL, updated_at = now()
                  WHERE event_id = $1",
            )
            .bind(&event.id)
            .bind(&detail)
            .execute(&state.pool)
            .await;
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "processing_failed" })),
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prorated_reversals_round_and_clamp() {
        assert_eq!(prorated_refund_credits(8_000_000_000, 1000, 1000), 8_000_000_000);
        assert_eq!(prorated_refund_credits(8_000_000_000, 500, 1000), 4_000_000_000);
        assert_eq!(prorated_refund_credits(8_000_000_000, 333, 1000), 2_664_000_000);
        assert_eq!(prorated_refund_credits(8_000_000_000, 0, 1000), 0);
        assert_eq!(prorated_refund_credits(8_000_000_000, 2000, 1000), 8_000_000_000);
    }

    #[test]
    fn checkout_validation_requires_matching_metadata_amount_and_currency() {
        let purchase = PurchaseRow {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            pack_id: "credits-10".into(),
            amount_cents: 1000,
            currency: "usd".into(),
            credits_micros: 8_000_000_000,
            refunded_amount_cents: 0,
            disputed_amount_cents: 0,
        };
        let valid = json!({
            "metadata": {
                "purchase_id": purchase.id.to_string(),
                "user_id": purchase.user_id.to_string(),
                "pack_id": "credits-10"
            },
            "currency": "usd",
            "amount_subtotal": 1000,
            "amount_total": 1100
        });
        assert!(validate_checkout_session(&purchase, &valid).is_ok());

        let mut wrong_amount = valid.clone();
        wrong_amount["amount_subtotal"] = json!(999);
        assert_eq!(
            validate_checkout_session(&purchase, &wrong_amount),
            Err("amount_mismatch")
        );

        let mut wrong_currency = valid.clone();
        wrong_currency["currency"] = json!("eur");
        assert_eq!(
            validate_checkout_session(&purchase, &wrong_currency),
            Err("currency_mismatch")
        );

        let mut wrong_user = valid.clone();
        wrong_user["metadata"]["user_id"] = json!(Uuid::new_v4().to_string());
        assert_eq!(
            validate_checkout_session(&purchase, &wrong_user),
            Err("user_mismatch")
        );

        let mut missing_metadata = valid.clone();
        missing_metadata.as_object_mut().unwrap().remove("metadata");
        assert_eq!(
            validate_checkout_session(&purchase, &missing_metadata),
            Err("missing_metadata")
        );
    }

    #[test]
    fn payment_intent_accepts_string_or_expanded_object() {
        assert_eq!(
            payment_intent_of(&json!({ "payment_intent": "pi_123" })),
            Some("pi_123".to_string())
        );
        assert_eq!(
            payment_intent_of(&json!({ "payment_intent": { "id": "pi_456" } })),
            Some("pi_456".to_string())
        );
        assert_eq!(payment_intent_of(&json!({})), None);
    }

    #[test]
    fn subscription_helpers_accept_legacy_and_parent_invoice_shapes() {
        let legacy = json!({
            "subscription": "sub_legacy",
            "subscription_details": {
                "metadata": {
                    "subscription_id": "11111111-1111-1111-1111-111111111111",
                    "plan_id": "monthly-10"
                }
            }
        });
        assert_eq!(subscription_id_of(&legacy).as_deref(), Some("sub_legacy"));
        assert_eq!(
            metadata_str(subscription_metadata_of(&legacy).unwrap(), "plan_id"),
            Some("monthly-10")
        );

        let newer = json!({
            "parent": {
                "subscription_details": {
                    "subscription": "sub_new",
                    "metadata": { "plan_id": "monthly-25" }
                }
            }
        });
        assert_eq!(subscription_id_of(&newer).as_deref(), Some("sub_new"));
        assert_eq!(
            metadata_str(subscription_metadata_of(&newer).unwrap(), "plan_id"),
            Some("monthly-25")
        );
    }

    #[test]
    fn period_helpers_read_lines_and_items() {
        let invoice = json!({
            "lines": { "data": [
                { "period": { "start": 1_800_000_000, "end": 1_802_592_000 } },
                { "period": { "start": 1_800_000_000, "end": 1_802_678_400 } }
            ] }
        });
        assert_eq!(invoice_period_end(&invoice).unwrap().timestamp(), 1_802_678_400);

        let subscription = json!({
            "items": { "data": [
                { "current_period_start": 1_800_000_000, "current_period_end": 1_802_592_000 }
            ] }
        });
        let (start, end) = subscription_period_bounds(&subscription);
        assert_eq!(start.unwrap().timestamp(), 1_800_000_000);
        assert_eq!(end.unwrap().timestamp(), 1_802_592_000);
    }
}
