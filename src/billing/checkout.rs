//! Checkout, billing portal and credit catalog orchestration.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::auth::{require_account_read, require_account_write, AccountAuth};
use crate::billing::stripe::{CheckoutKind, CheckoutSessionParams, StripeClient};
use crate::config::{CreditPack, CreditPlan};
use crate::credits::pricing::credits_to_micro_credits;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

struct BillingAccount {
    email: String,
    email_verified: bool,
    stripe_customer_id: Option<String>,
}

async fn load_billing_account(state: &AppState, user_id: Uuid) -> ApiResult<BillingAccount> {
    let row = sqlx::query(
        "SELECT email_enc, email_verified_at, stripe_customer_id_enc
           FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?
    .ok_or_else(|| ApiError::not_found("account_not_found", "Conta não encontrada."))?;
    let email_enc: Option<String> = row
        .try_get("email_enc")
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let customer_enc: Option<String> = row
        .try_get("stripe_customer_id_enc")
        .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    let email = match email_enc {
        Some(value) => state
            .config
            .crypto
            .decrypt_user_email(user_id, &value)
            .map_err(|error| ApiError::internal(format!("decrypt email: {error}")))?,
        None => {
            return Err(ApiError::internal(format!(
                "usuário {user_id} sem e-mail cifrado; execute backfill-encryption"
            )));
        }
    };
    let stripe_customer_id = match customer_enc {
        Some(value) => Some(
            state
                .config
                .crypto
                .decrypt_stripe_customer(user_id, &value)
                .map_err(|error| ApiError::internal(format!("decrypt stripe customer: {error}")))?,
        ),
        None => None,
    };
    Ok(BillingAccount {
        email,
        email_verified: row
            .try_get::<Option<chrono::DateTime<Utc>>, _>("email_verified_at")
            .map_err(|error| ApiError::internal(format!("db: {error}")))?
            .is_some(),
        stripe_customer_id,
    })
}

async fn require_verified_account(state: &AppState, auth: &AccountAuth) -> ApiResult<BillingAccount> {
    let account = load_billing_account(state, auth.user_id).await?;
    if !account.email_verified {
        return Err(ApiError::forbidden(
            "email_unverified",
            "Verifique seu e-mail antes de comprar créditos.",
        ));
    }
    Ok(account)
}

fn stripe_or_unavailable(state: &AppState) -> ApiResult<StripeClient> {
    StripeClient::new(&state.config).ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "billing_unavailable",
            "Pagamentos não estão configurados neste servidor.",
        )
    })
}

async fn ensure_stripe_customer(
    state: &AppState,
    user_id: Uuid,
    account: &BillingAccount,
    stripe: &StripeClient,
) -> ApiResult<String> {
    if let Some(customer_id) = account.stripe_customer_id.clone() {
        return Ok(customer_id);
    }
    let created = stripe
        .create_customer(&account.email, &user_id.to_string())
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "falha ao criar cliente Stripe");
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "billing_unavailable",
                "Não foi possível iniciar o pagamento agora.",
            )
        })?;
    let customer_enc = state
        .config
        .crypto
        .encrypt_stripe_customer(user_id, &created)
        .map_err(|error| ApiError::internal(format!("crypto: {error}")))?;
    let customer_hash = state.config.crypto.stripe_customer_hash(&created);
    sqlx::query(
        "UPDATE users
            SET stripe_customer_id_enc = $1,
                stripe_customer_hash = $2,
                updated_at = now()
          WHERE id = $3",
    )
    .bind(&customer_enc)
    .bind(&customer_hash)
    .bind(user_id)
    .execute(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    Ok(created)
}

fn billing_unavailable() -> ApiError {
    ApiError::new(
        StatusCode::BAD_GATEWAY,
        "billing_unavailable",
        "Não foi possível iniciar o pagamento agora. Tente novamente.",
    )
}

pub fn catalog_json(state: &AppState) -> Value {
    json!({
        "currency": state.config.credit_currency,
        "creditValueMicroUsd": state.config.credit_value_micro_usd,
        "packs": state.config.credit_packs,
        "plans": state.config.credit_plans,
    })
}

async fn billing_mutation_allowed(state: &AppState, user_id: Uuid, action: &str) -> ApiResult<()> {
    let allowed = crate::rate_limit::check_shared(
        &state.pool,
        &state.config.crypto,
        &format!("mutation:{action}:{user_id}"),
        state.config.mutation_rpm,
        std::time::Duration::from_secs(300),
    )
    .await
    .map_err(|error| ApiError::internal(format!("rate limit: {error}")))?;
    if allowed {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Muitas operações de cobrança em pouco tempo. Aguarde alguns minutos.",
        ))
    }
}

fn require_https_checkout_url(url: &str) -> ApiResult<()> {
    if url::Url::parse(url)
        .ok()
        .is_some_and(|parsed| parsed.scheme() == "https" && parsed.host_str().is_some())
    {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "billing_unavailable",
            "O provedor de pagamento retornou uma URL inválida.",
        ))
    }
}

/// One-time credit pack checkout (`mode=payment`). The Stripe webhook is the
/// only place that credits the wallet after payment confirmation.
pub async fn create_checkout_session(
    state: &AppState,
    auth: &AccountAuth,
    pack: &CreditPack,
) -> ApiResult<Value> {
    let account = require_verified_account(state, auth).await?;
    let stripe = stripe_or_unavailable(state)?;
    let customer_id = ensure_stripe_customer(state, auth.user_id, &account, &stripe).await?;

    let purchase_id = Uuid::new_v4();
    let credits_micros = credits_to_micro_credits(pack.credits);
    sqlx::query(
        "INSERT INTO purchases
            (id, user_id, pack_id, amount_cents, credits_micros, currency, status, kind)
         VALUES ($1, $2, $3, $4, $5, $6, 'pending', 'pack')",
    )
    .bind(purchase_id)
    .bind(auth.user_id)
    .bind(&pack.id)
    .bind(pack.amount_cents)
    .bind(credits_micros)
    .bind(&state.config.credit_currency)
    .execute(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;

    let params = CheckoutSessionParams {
        customer_id,
        user_id: auth.user_id.to_string(),
        product_name: format!("ZylaraAI — {}", pack.name),
        amount_cents: pack.amount_cents,
        currency: state.config.credit_currency.clone(),
        idempotency_key: format!("checkout:{purchase_id}"),
        kind: CheckoutKind::Pack {
            pack_id: pack.id.clone(),
            purchase_id: purchase_id.to_string(),
        },
    };
    let session = match stripe
        .create_checkout_session(
            &params,
            &state.config.stripe_success_url,
            &state.config.stripe_cancel_url,
            state.config.stripe_automatic_tax,
        )
        .await
    {
        Ok(session) => session,
        Err(error) => {
            tracing::error!(error = %error, "falha ao criar sessão Stripe Checkout");
            let _ = sqlx::query(
                "UPDATE purchases SET status = 'failed', updated_at = now() WHERE id = $1",
            )
            .bind(purchase_id)
            .execute(&state.pool)
            .await;
            return Err(billing_unavailable());
        }
    };
    if let Err(error) = require_https_checkout_url(&session.url) {
        tracing::error!(url = %session.url, "Stripe retornou URL de checkout não-HTTPS");
        let _ = sqlx::query(
            "UPDATE purchases SET status = 'failed', updated_at = now() WHERE id = $1",
        )
        .bind(purchase_id)
        .execute(&state.pool)
        .await;
        return Err(error);
    }
    let session_hash = state.config.crypto.stripe_session_hash(&session.id);
    sqlx::query(
        "UPDATE purchases SET stripe_checkout_session_hash = $1, updated_at = now() WHERE id = $2",
    )
    .bind(&session_hash)
    .bind(purchase_id)
    .execute(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    crate::audit::record(
        state,
        Some(auth.user_id),
        "billing.checkout_created",
        None,
        None,
        json!({ "packId": pack.id, "purchaseId": purchase_id, "credits": pack.credits }),
    )
    .await;

    Ok(json!({
        "mode": "payment",
        "purchaseId": purchase_id,
        "sessionId": session.id,
        "url": session.url,
        "packId": pack.id,
        "amountCents": pack.amount_cents,
        "credits": pack.credits,
        "currency": state.config.credit_currency,
    }))
}

/// Recurring credit plan checkout (`mode=subscription`, monthly or yearly).
/// Credits are granted by the `invoice.paid` webhook and, for yearly plans, by
/// the monthly quota scheduler; the browser return never credits anything.
pub async fn create_subscription_checkout(
    state: &AppState,
    auth: &AccountAuth,
    plan: &CreditPlan,
) -> ApiResult<Value> {
    let account = require_verified_account(state, auth).await?;
    let stripe = stripe_or_unavailable(state)?;

    // Abandoned pending checkouts stop blocking a new attempt after 30 minutes.
    let _ = sqlx::query(
        "UPDATE subscriptions
            SET status = 'expired', updated_at = now()
          WHERE user_id = $1 AND status = 'pending'
            AND created_at < now() - interval '30 minutes'",
    )
    .bind(auth.user_id)
    .execute(&state.pool)
    .await;
    let has_open: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM subscriptions
          WHERE user_id = $1
            AND status IN ('pending', 'active', 'trialing', 'past_due', 'unpaid', 'paused', 'incomplete')
          LIMIT 1",
    )
    .bind(auth.user_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    if has_open.is_some() {
        return Err(ApiError::conflict(
            "subscription_exists",
            "Você já tem uma assinatura ou pagamento de assinatura em andamento. Gerencie pelo portal de cobrança.",
        ));
    }

    let customer_id = ensure_stripe_customer(state, auth.user_id, &account, &stripe).await?;
    let subscription_id = Uuid::new_v4();
    let params = CheckoutSessionParams {
        customer_id,
        user_id: auth.user_id.to_string(),
        product_name: format!("ZylaraAI — {}", plan.name),
        amount_cents: plan.amount_cents,
        currency: state.config.credit_currency.clone(),
        idempotency_key: format!("subscription-checkout:{subscription_id}"),
        kind: CheckoutKind::Subscription {
            plan_id: plan.id.clone(),
            subscription_id: subscription_id.to_string(),
            interval: plan.interval.clone(),
        },
    };
    let session = stripe
        .create_checkout_session(
            &params,
            &state.config.stripe_success_url,
            &state.config.stripe_cancel_url,
            state.config.stripe_automatic_tax,
        )
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "falha ao criar sessão de assinatura Stripe");
            billing_unavailable()
        })?;
    require_https_checkout_url(&session.url)?;

    let session_hash = state.config.crypto.stripe_session_hash(&session.id);
    sqlx::query(
        "INSERT INTO subscriptions
            (id, user_id, plan_id, status, billing_interval, stripe_checkout_session_hash)
         VALUES ($1, $2, $3, 'pending', $4, $5)",
    )
    .bind(subscription_id)
    .bind(auth.user_id)
    .bind(&plan.id)
    .bind(&plan.interval)
    .bind(&session_hash)
    .execute(&state.pool)
    .await
    .map_err(|error| ApiError::internal(format!("db: {error}")))?;
    crate::audit::record(
        state,
        Some(auth.user_id),
        "billing.subscription_checkout_created",
        None,
        None,
        json!({
            "planId": plan.id,
            "subscriptionId": subscription_id,
            "credits": plan.credits,
            "interval": plan.interval,
        }),
    )
    .await;

    Ok(json!({
        "mode": "subscription",
        "sessionId": session.id,
        "url": session.url,
        "planId": plan.id,
        "amountCents": plan.amount_cents,
        "credits": plan.credits,
        "interval": plan.interval,
        "currency": state.config.credit_currency,
    }))
}

pub async fn create_portal_session(state: &AppState, auth: &AccountAuth) -> ApiResult<Value> {
    auth.require("account:write")?;
    let account = load_billing_account(state, auth.user_id).await?;
    let stripe = stripe_or_unavailable(state)?;
    let Some(customer_id) = account.stripe_customer_id else {
        return Err(ApiError::bad_request(
            "no_billing_customer",
            "A conta ainda não tem um cliente de cobrança.",
        ));
    };
    let url = stripe
        .create_portal_session(&customer_id, &state.config.stripe_portal_return_url)
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "falha ao criar sessão do portal Stripe");
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "billing_unavailable",
                "Não foi possível abrir o portal de cobrança agora.",
            )
        })?;
    require_https_checkout_url(&url)?;
    crate::audit::record(
        state,
        Some(auth.user_id),
        "billing.portal_created",
        None,
        None,
        json!({}),
    )
    .await;
    Ok(json!({ "url": url }))
}

/// `GET /v1/billing/catalog` (and legacy `/v1/billing/packs`).
pub async fn catalog(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let _auth = require_account_read(&state, &headers, "billing:read").await?;
    Ok(Json(catalog_json(&state)))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckoutRequest {
    #[serde(default)]
    pub pack_id: Option<String>,
    #[serde(default)]
    pub plan_id: Option<String>,
}

/// `POST /v1/billing/checkout-sessions` — exactly one of `packId` or `planId`.
pub async fn checkout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CheckoutRequest>,
) -> ApiResult<Json<Value>> {
    let auth = require_account_write(&state, &headers, "account:write").await?;
    billing_mutation_allowed(&state, auth.user_id, "billing-checkout").await?;
    let billing =
        crate::team::resolve_billing_context(&state.pool, &state.config, auth.user_id).await?;
    if billing.is_active_member() {
        return Err(ApiError::conflict(
            "team_member_cannot_purchase",
            "Você está usando o plano do time. Saia do time para comprar créditos ou assinar um plano próprio.",
        ));
    }
    let pack_id = request.pack_id.as_deref().map(str::trim).filter(|id| !id.is_empty());
    let plan_id = request.plan_id.as_deref().map(str::trim).filter(|id| !id.is_empty());
    match (pack_id, plan_id) {
        (Some(pack_id), None) => {
            let pack = state.config.pack(pack_id).ok_or_else(|| {
                ApiError::not_found("pack_not_found", "Pacote de créditos não encontrado.")
            })?;
            Ok(Json(
                create_checkout_session(&state, &auth, pack).await?,
            ))
        }
        (None, Some(plan_id)) => {
            let plan = state.config.plan(plan_id).ok_or_else(|| {
                ApiError::not_found("plan_not_found", "Plano mensal não encontrado.")
            })?;
            Ok(Json(
                create_subscription_checkout(&state, &auth, plan).await?,
            ))
        }
        _ => Err(ApiError::bad_request(
            "invalid_offer",
            "Informe exatamente um pacote (packId) ou plano mensal (planId).",
        )),
    }
}

/// `POST /v1/billing/portal-sessions`.
pub async fn portal(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let auth = require_account_write(&state, &headers, "account:write").await?;
    billing_mutation_allowed(&state, auth.user_id, "billing-portal").await?;
    Ok(Json(create_portal_session(&state, &auth).await?))
}
