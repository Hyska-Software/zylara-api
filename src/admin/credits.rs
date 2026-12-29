//! Admin credit ledger, idempotent adjustments and quota overrides.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::account::handlers::validate_limit;
use crate::admin::audit::{self, AdminAudit};
use crate::admin::session::{
    admin_mutation_allowed, require_admin_read, require_admin_write_owner, require_recent_reauth,
};
use crate::admin::{normalize_reason, resolve_client_ip, user_agent};
use crate::credits::ledger::{apply_admin_adjustment_tx, list_ledger, AdminAdjustmentError};
use crate::credits::quota::{load_wallet_snapshot, update_limits};
use crate::error::{ApiError, ApiResult};
use crate::logging::RequestId;
use crate::state::AppState;

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AdminLedgerQuery {
    #[serde(default)]
    pub before_id: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
}

/// `GET /v1/admin/users/{id}/ledger`.
pub async fn list_user_ledger(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    Query(query): Query<AdminLedgerQuery>,
) -> ApiResult<Json<Value>> {
    require_admin_read(&state, &headers).await?;
    let exists: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    if exists.is_none() {
        return Err(ApiError::not_found(
            "user_not_found",
            "Usuário não encontrado.",
        ));
    }
    let limit = query.limit.unwrap_or(30).clamp(1, 100);
    let items = list_ledger(&state.pool, user_id, query.before_id, limit)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let next_cursor = if items.len() as i64 == limit {
        items.last().map(|entry| entry.id.to_string())
    } else {
        None
    };
    Ok(Json(json!({ "items": items, "nextCursor": next_cursor })))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AdjustCreditsRequest {
    #[serde(default)]
    pub amount_micro_credits: i64,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub idempotency_key: String,
}

fn valid_idempotency_key(raw: &str) -> bool {
    (16..=64).contains(&raw.len())
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn adjustment_error(error: AdminAdjustmentError) -> ApiError {
    match error {
        AdminAdjustmentError::InsufficientAvailable {
            available_credit_micros,
        } => ApiError::conflict(
            "insufficient_available_credits",
            "O débito deixaria o saldo disponível negativo.",
        )
        .with_details(json!({ "availableMicroCredits": available_credit_micros })),
        AdminAdjustmentError::IdempotencyConflict => ApiError::conflict(
            "idempotency_conflict",
            "Esta chave de idempotência já foi usada para outro ajuste.",
        ),
        AdminAdjustmentError::Database(error) => ApiError::internal(format!("db: {error}")),
    }
}

/// `POST /v1/admin/users/{id}/credits/adjust`.
pub async fn adjust_credits(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    Json(request): Json<AdjustCreditsRequest>,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_write_owner(&state, &headers).await?;
    require_recent_reauth(&state, &auth)?;
    admin_mutation_allowed(&state, auth.admin.id).await?;

    let amount = request.amount_micro_credits;
    if amount == 0
        || amount
            .checked_abs()
            .map(|absolute| absolute > crate::credits::pricing::MAX_LIMIT_CREDIT_MICROS)
            .unwrap_or(true)
    {
        return Err(ApiError::bad_request(
            "invalid_adjustment",
            "Informe um valor de ajuste diferente de zero dentro do limite permitido.",
        ));
    }
    let reason = normalize_reason(&request.reason)?;
    let idempotency_key = request.idempotency_key.trim();
    if !valid_idempotency_key(idempotency_key) {
        return Err(ApiError::bad_request(
            "invalid_idempotency_key",
            "Chave de idempotência inválida.",
        ));
    }
    let ledger_key = format!("admin-adjust:{idempotency_key}");

    let ip = resolve_client_ip(&state, &headers, peer);
    let ua = user_agent(&headers);
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;

    let user = sqlx::query("SELECT status FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let Some(user) = user else {
        return Err(ApiError::not_found(
            "user_not_found",
            "Usuário não encontrado.",
        ));
    };
    if user.get::<String, _>("status") == "deleted" {
        return Err(ApiError::conflict(
            "user_deleted",
            "Esta conta foi excluída e não aceita ajustes.",
        ));
    }

    let outcome = apply_admin_adjustment_tx(
        &mut tx,
        user_id,
        auth.admin.id,
        amount,
        &reason,
        &ledger_key,
    )
    .await
    .map_err(adjustment_error)?;

    if outcome.applied {
        let target = user_id.to_string();
        audit::record_tx(
            &state,
            &mut tx,
            AdminAudit {
                admin_id: Some(auth.admin.id),
                action: "admin.credits.adjusted",
                target_type: Some("user"),
                target_id: Some(&target),
                request_id: Some(&request_id.0),
                ip: Some(&ip),
                user_agent: ua,
                metadata: json!({
                    "amountMicroCredits": amount,
                    "reason": reason,
                    "idempotencyKey": idempotency_key,
                    "ledgerId": outcome.ledger_id,
                }),
            },
        )
        .await
        .map_err(|error| ApiError::internal(format!("audit: {error}")))?;
    }
    tx.commit()
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;

    let snapshot = load_wallet_snapshot(&state.pool, user_id)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    Ok(Json(json!({
        "applied": outcome.applied,
        "ledgerId": outcome.ledger_id,
        "balanceAfterMicroCredits": outcome.balance_after_credit_micros,
        "amountMicroCredits": amount,
        "wallet": {
            "balanceMicroCredits": snapshot.balance_credit_micros,
            "heldMicroCredits": snapshot.held_credit_micros,
            "availableMicroCredits": snapshot.available_credit_micros,
        },
    })))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AdminQuotaPatch {
    #[serde(default)]
    pub monthly_limit_micro_credits: Option<i64>,
    #[serde(default)]
    pub low_balance_threshold_micro_credits: Option<i64>,
}

/// `PATCH /v1/admin/users/{id}/quota`.
pub async fn update_quota(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    Json(patch): Json<AdminQuotaPatch>,
) -> ApiResult<Json<Value>> {
    let auth = require_admin_write_owner(&state, &headers).await?;
    admin_mutation_allowed(&state, auth.admin.id).await?;
    let monthly_limit =
        validate_limit("monthlyLimitMicroCredits", patch.monthly_limit_micro_credits)?;
    let low_balance = validate_limit(
        "lowBalanceThresholdMicroCredits",
        patch.low_balance_threshold_micro_credits,
    )?;

    let user = sqlx::query("SELECT status FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let Some(user) = user else {
        return Err(ApiError::not_found(
            "user_not_found",
            "Usuário não encontrado.",
        ));
    };
    if user.get::<String, _>("status") == "deleted" {
        return Err(ApiError::conflict(
            "user_deleted",
            "Esta conta foi excluída.",
        ));
    }
    update_limits(&state.pool, user_id, monthly_limit, low_balance)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;

    let ip = resolve_client_ip(&state, &headers, peer);
    let target = user_id.to_string();
    audit::record(
        &state,
        AdminAudit {
            admin_id: Some(auth.admin.id),
            action: "admin.quota.updated",
            target_type: Some("user"),
            target_id: Some(&target),
            request_id: Some(&request_id.0),
            ip: Some(&ip),
            user_agent: user_agent(&headers),
            metadata: json!({
                "monthlyLimitMicroCredits": monthly_limit,
                "lowBalanceThresholdMicroCredits": low_balance,
                "at": Utc::now(),
            }),
        },
    )
    .await;

    let snapshot = load_wallet_snapshot(&state.pool, user_id)
        .await
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    Ok(Json(json!({
        "quota": {
            "monthlyLimitMicroCredits": snapshot.monthly_limit_credit_micros,
            "monthlySpentMicroCredits": snapshot.monthly_spent_credit_micros,
            "monthlyHeldMicroCredits": snapshot.monthly_held_credit_micros,
            "monthlyRemainingMicroCredits": snapshot.monthly_remaining_credit_micros,
            "periodStart": snapshot.period.start,
            "periodEnd": snapshot.period.end,
        },
        "lowBalanceThresholdMicroCredits": snapshot.low_balance_threshold_credit_micros,
    })))
}
