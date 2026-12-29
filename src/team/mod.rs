//! Business team plans: shared wallet access, owner-managed seats, per-member
//! monthly limits and a team model allowlist.
//!
//! The owner's wallet is the team pool. Active members spend that wallet while
//! their own `user_id` stays on usage/hold rows for attribution. Team access is
//! only active while the linked subscription is `active` or `trialing`.

use std::collections::HashSet;

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::account::handlers::{load_profile, mutation_allowed, validate_limit};
use crate::auth::{require_account_read, require_account_write};
use crate::config::Config;
use crate::credits::quota::current_month_period;
use crate::credits::BillingScope;
use crate::error::{ApiError, ApiResult};
use crate::models::ModelRegistry;
use crate::state::AppState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeamRole {
    Owner,
    Member,
}

impl TeamRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Member => "member",
        }
    }
}

#[derive(Debug, Clone)]
pub struct TeamBilling {
    pub team_id: Uuid,
    pub role: TeamRole,
    pub allowed_models: Option<Vec<String>>,
    pub member_limit_credit_micros: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct BillingContext {
    pub actor_user_id: Uuid,
    pub billing_user_id: Uuid,
    pub team: Option<TeamBilling>,
}

impl BillingContext {
    pub fn personal(user_id: Uuid) -> Self {
        Self {
            actor_user_id: user_id,
            billing_user_id: user_id,
            team: None,
        }
    }

    pub fn is_active_member(&self) -> bool {
        matches!(
            &self.team,
            Some(team) if team.role == TeamRole::Member
        )
    }

    pub fn allowed_models(&self) -> Option<&[String]> {
        self.team
            .as_ref()
            .and_then(|team| team.allowed_models.as_deref())
    }

    pub fn team_id(&self) -> Option<Uuid> {
        self.team.as_ref().map(|team| team.team_id)
    }

    pub fn scope(&self) -> BillingScope {
        let member_limit = self
            .team
            .as_ref()
            .filter(|team| team.role == TeamRole::Member)
            .and_then(|team| team.member_limit_credit_micros);
        BillingScope {
            billing_user_id: self.billing_user_id,
            actor_user_id: self.actor_user_id,
            member_limit_credit_micros: member_limit,
        }
    }
}

#[derive(Debug, Clone)]
struct TeamRecord {
    id: Uuid,
    owner_user_id: Uuid,
    name: String,
    plan_id: String,
    max_members: i64,
    allowed_models: Option<Vec<String>>,
    status: String,
    role: TeamRole,
    member_user_id: Option<Uuid>,
    member_status: Option<String>,
    member_limit_credit_micros: Option<i64>,
    subscription_status: Option<String>,
    subscription_plan_id: Option<String>,
    current_period_end: Option<DateTime<Utc>>,
    cancel_at_period_end: bool,
}

impl TeamRecord {
    fn effective_plan_id(&self) -> &str {
        self.subscription_plan_id
            .as_deref()
            .unwrap_or(&self.plan_id)
    }

    fn is_active(&self, config: &Config) -> bool {
        self.status == "active"
            && matches!(
                self.subscription_status.as_deref(),
                Some("active") | Some("trialing")
            )
            && self
                .subscription_plan_id
                .as_deref()
                .and_then(|plan_id| config.plan(plan_id))
                .and_then(|plan| plan.max_members)
                .is_some()
    }
}

#[derive(Debug, Clone, Default)]
struct MemberUsage {
    spent_credit_micros: i64,
    held_credit_micros: i64,
    remaining_credit_micros: Option<i64>,
}

fn db_error(error: sqlx::Error) -> ApiError {
    ApiError::internal(format!("db: {error}"))
}

fn team_record_from_row(row: &PgRow, role: TeamRole) -> ApiResult<TeamRecord> {
    Ok(TeamRecord {
        id: row.try_get("id").map_err(db_error)?,
        owner_user_id: row.try_get("owner_user_id").map_err(db_error)?,
        name: row.try_get("name").map_err(db_error)?,
        plan_id: row.try_get("plan_id").map_err(db_error)?,
        max_members: row.try_get("max_members").map_err(db_error)?,
        allowed_models: row.try_get("allowed_models").map_err(db_error)?,
        status: row.try_get("status").map_err(db_error)?,
        role,
        member_user_id: row.try_get("member_user_id").map_err(db_error)?,
        member_status: row.try_get("member_status").map_err(db_error)?,
        member_limit_credit_micros: row
            .try_get("member_limit_credits_micros")
            .map_err(db_error)?,
        subscription_status: row.try_get("subscription_status").map_err(db_error)?,
        subscription_plan_id: row.try_get("subscription_plan_id").map_err(db_error)?,
        current_period_end: row.try_get("current_period_end").map_err(db_error)?,
        cancel_at_period_end: row.try_get("cancel_at_period_end").map_err(db_error)?,
    })
}

async fn load_owner_team(pool: &PgPool, owner_user_id: Uuid) -> ApiResult<Option<TeamRecord>> {
    let row = sqlx::query(
        "SELECT t.id, t.owner_user_id, t.name, t.plan_id, t.max_members::BIGINT AS max_members,
                t.subscription_id, t.allowed_models, t.status,
                NULL::uuid AS member_user_id,
                NULL::text AS member_status,
                NULL::bigint AS member_limit_credits_micros,
                s.status AS subscription_status,
                s.plan_id AS subscription_plan_id,
                s.current_period_end,
                COALESCE(s.cancel_at_period_end, FALSE) AS cancel_at_period_end
           FROM teams t
           LEFT JOIN subscriptions s ON s.id = t.subscription_id
          WHERE t.owner_user_id = $1",
    )
    .bind(owner_user_id)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;
    row.as_ref()
        .map(|row| team_record_from_row(row, TeamRole::Owner))
        .transpose()
}

async fn load_member_team(pool: &PgPool, user_id: Uuid) -> ApiResult<Option<TeamRecord>> {
    let row = sqlx::query(
        "SELECT t.id, t.owner_user_id, t.name, t.plan_id, t.max_members::BIGINT AS max_members,
                t.subscription_id, t.allowed_models, t.status,
                tm.user_id AS member_user_id,
                tm.status AS member_status,
                tm.monthly_limit_credits_micros AS member_limit_credits_micros,
                s.status AS subscription_status,
                s.plan_id AS subscription_plan_id,
                s.current_period_end,
                COALESCE(s.cancel_at_period_end, FALSE) AS cancel_at_period_end
           FROM team_members tm
           JOIN teams t ON t.id = tm.team_id
           LEFT JOIN subscriptions s ON s.id = t.subscription_id
          WHERE tm.user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(db_error)?;
    row.as_ref()
        .map(|row| team_record_from_row(row, TeamRole::Member))
        .transpose()
}

async fn load_requester_team(pool: &PgPool, user_id: Uuid) -> ApiResult<Option<TeamRecord>> {
    if let Some(owner) = load_owner_team(pool, user_id).await? {
        return Ok(Some(owner));
    }
    load_member_team(pool, user_id).await
}

/// Resolves who pays for the actor's inference calls. An active business owner
/// spends their own wallet; an active team member spends the owner's wallet;
/// everyone else spends their own wallet.
pub async fn resolve_billing_context(
    pool: &PgPool,
    config: &Config,
    actor_user_id: Uuid,
) -> ApiResult<BillingContext> {
    if let Some(owner) = load_owner_team(pool, actor_user_id).await? {
        if owner.is_active(config) {
            return Ok(BillingContext {
                actor_user_id,
                billing_user_id: actor_user_id,
                team: Some(TeamBilling {
                    team_id: owner.id,
                    role: TeamRole::Owner,
                    allowed_models: owner.allowed_models,
                    member_limit_credit_micros: None,
                }),
            });
        }
        return Ok(BillingContext::personal(actor_user_id));
    }
    if let Some(member) = load_member_team(pool, actor_user_id).await? {
        if member.is_active(config) && member.member_status.as_deref() == Some("active") {
            return Ok(BillingContext {
                actor_user_id,
                billing_user_id: member.owner_user_id,
                team: Some(TeamBilling {
                    team_id: member.id,
                    role: TeamRole::Member,
                    allowed_models: member.allowed_models,
                    member_limit_credit_micros: member.member_limit_credit_micros,
                }),
            });
        }
    }
    Ok(BillingContext::personal(actor_user_id))
}

async fn member_usage_snapshot(
    pool: &PgPool,
    billing_user_id: Uuid,
    member_user_id: Uuid,
    limit_credit_micros: Option<i64>,
) -> ApiResult<MemberUsage> {
    let period = current_month_period(Utc::now());
    let spent: (i64,) = sqlx::query_as(
        "SELECT COALESCE(SUM(cost_credits_micros), 0)::BIGINT
           FROM usage_records
          WHERE billing_user_id = $1 AND user_id = $2
            AND created_at >= $3 AND created_at < $4",
    )
    .bind(billing_user_id)
    .bind(member_user_id)
    .bind(period.start)
    .bind(period.end)
    .fetch_one(pool)
    .await
    .map_err(db_error)?;
    let held: (i64,) = sqlx::query_as(
        "SELECT COALESCE(SUM(amount_credits_micros), 0)::BIGINT
           FROM credit_holds
          WHERE billing_user_id = $1 AND user_id = $2
            AND status = 'held' AND expires_at > now()
            AND created_at >= $3 AND created_at < $4",
    )
    .bind(billing_user_id)
    .bind(member_user_id)
    .bind(period.start)
    .bind(period.end)
    .fetch_one(pool)
    .await
    .map_err(db_error)?;
    let remaining_credit_micros = limit_credit_micros
        .map(|limit| limit.saturating_sub(spent.0).saturating_sub(held.0));
    Ok(MemberUsage {
        spent_credit_micros: spent.0,
        held_credit_micros: held.0,
        remaining_credit_micros,
    })
}

async fn team_info_json(state: &AppState, record: &TeamRecord) -> ApiResult<Value> {
    let seats: (i64,) =
        sqlx::query_as("SELECT COUNT(*)::BIGINT FROM team_members WHERE team_id = $1")
            .bind(record.id)
            .fetch_one(&state.pool)
            .await
            .map_err(db_error)?;
    let active = record.is_active(&state.config);
    let mut value = json!({
        "id": record.id,
        "name": record.name,
        "role": record.role.as_str(),
        "planId": record.effective_plan_id(),
        "maxMembers": record.max_members,
        "seatsUsed": 1 + seats.0,
        "active": active,
        "subscriptionStatus": record.subscription_status,
        "currentPeriodEnd": record.current_period_end,
        "cancelAtPeriodEnd": record.cancel_at_period_end,
    });
    if record.role == TeamRole::Member {
        if let Some(member_user_id) = record.member_user_id {
            let usage = member_usage_snapshot(
                &state.pool,
                record.owner_user_id,
                member_user_id,
                record.member_limit_credit_micros,
            )
            .await?;
            value["memberStatus"] = json!(record.member_status);
            value["monthlyLimitMicroCredits"] = json!(record.member_limit_credit_micros);
            value["monthlySpentMicroCredits"] = json!(usage.spent_credit_micros);
            value["monthlyHeldMicroCredits"] = json!(usage.held_credit_micros);
            value["monthlyRemainingMicroCredits"] = json!(usage.remaining_credit_micros);
        }
    }
    Ok(value)
}

/// Team block embedded in `GET /v1/account/overview` (no roster or model list).
pub async fn team_overview_block(state: &AppState, user_id: Uuid) -> ApiResult<Option<Value>> {
    match load_requester_team(&state.pool, user_id).await? {
        Some(record) => Ok(Some(team_info_json(state, &record).await?)),
        None => Ok(None),
    }
}

async fn require_owner_team(state: &AppState, user_id: Uuid) -> ApiResult<TeamRecord> {
    if let Some(owner) = load_owner_team(&state.pool, user_id).await? {
        return Ok(owner);
    }
    if load_member_team(&state.pool, user_id).await?.is_some() {
        return Err(ApiError::forbidden(
            "team_forbidden",
            "Somente o owner do time pode gerenciar o plano.",
        ));
    }
    Err(ApiError::not_found(
        "team_not_found",
        "Nenhum time Business encontrado para esta conta.",
    ))
}

async fn member_json(
    state: &AppState,
    team_id: Uuid,
    owner_user_id: Uuid,
    user_id: Uuid,
) -> ApiResult<Value> {
    let row = sqlx::query(
        "SELECT status, monthly_limit_credits_micros, joined_at
           FROM team_members
          WHERE team_id = $1 AND user_id = $2",
    )
    .bind(team_id)
    .bind(user_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(db_error)?
    .ok_or_else(|| ApiError::not_found("team_member_not_found", "Membro do time não encontrado."))?;
    let status: String = row.try_get("status").map_err(db_error)?;
    let limit: Option<i64> = row.try_get("monthly_limit_credits_micros").map_err(db_error)?;
    let joined_at: DateTime<Utc> = row.try_get("joined_at").map_err(db_error)?;
    let usage = member_usage_snapshot(&state.pool, owner_user_id, user_id, limit).await?;
    let profile = load_profile(state, user_id).await?;
    Ok(json!({
        "userId": user_id,
        "name": profile.name,
        "email": profile.email,
        "status": status,
        "monthlyLimitMicroCredits": limit,
        "monthlySpentMicroCredits": usage.spent_credit_micros,
        "monthlyHeldMicroCredits": usage.held_credit_micros,
        "monthlyRemainingMicroCredits": usage.remaining_credit_micros,
        "joinedAt": joined_at,
    }))
}

async fn team_members_json(
    state: &AppState,
    team_id: Uuid,
    owner_user_id: Uuid,
) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT user_id FROM team_members WHERE team_id = $1 ORDER BY joined_at ASC, user_id ASC",
    )
    .bind(team_id)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    let mut members = Vec::with_capacity(rows.len());
    for row in rows {
        let user_id: Uuid = row.try_get("user_id").map_err(db_error)?;
        members.push(member_json(state, team_id, owner_user_id, user_id).await?);
    }
    Ok(members)
}

/// `GET /v1/team`.
pub async fn get_team(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_account_read(&state, &headers, "account:read").await?;
    let Some(record) = load_requester_team(&state.pool, auth.user_id).await? else {
        return Ok(Json(json!({
            "team": null,
            "members": [],
            "allowedModels": null,
        })));
    };
    let team = team_info_json(&state, &record).await?;
    let (members, allowed_models) = if record.role == TeamRole::Owner {
        (
            team_members_json(&state, record.id, record.owner_user_id).await?,
            record.allowed_models.clone(),
        )
    } else {
        (Vec::new(), None)
    };
    Ok(Json(json!({
        "team": team,
        "members": members,
        "allowedModels": allowed_models,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamUpdateRequest {
    pub name: String,
}

/// `PATCH /v1/team`.
pub async fn update_team(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<TeamUpdateRequest>,
) -> ApiResult<Json<Value>> {
    let auth = require_account_write(&state, &headers, "account:write").await?;
    mutation_allowed(&state, auth.user_id, "team-update").await?;
    let name = request.name.trim();
    let valid_name = !name.is_empty()
        && name.chars().count() <= 80
        && !name.chars().any(char::is_control);
    if !valid_name {
        return Err(ApiError::bad_request(
            "invalid_team_name",
            "Informe um nome de time entre 1 e 80 caracteres, sem caracteres de controle.",
        ));
    }
    let team = require_owner_team(&state, auth.user_id).await?;
    sqlx::query("UPDATE teams SET name = $2, updated_at = now() WHERE id = $1")
        .bind(team.id)
        .bind(name)
        .execute(&state.pool)
        .await
        .map_err(db_error)?;
    crate::audit::record(
        &state,
        Some(auth.user_id),
        "team.updated",
        None,
        None,
        json!({ "teamId": team.id }),
    )
    .await;
    let updated = load_owner_team(&state.pool, auth.user_id)
        .await?
        .ok_or_else(|| ApiError::not_found("team_not_found", "Time não encontrado."))?;
    Ok(Json(json!({ "team": team_info_json(&state, &updated).await? })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddMemberRequest {
    pub email: String,
    #[serde(default)]
    pub monthly_limit_micro_credits: Option<i64>,
}

fn validate_email(raw: &str) -> ApiResult<String> {
    let email = raw.trim().to_ascii_lowercase();
    let valid = !email.is_empty()
        && email.len() <= 320
        && !email.chars().any(char::is_whitespace)
        && email.contains('@')
        && !email.starts_with('@')
        && !email.ends_with('@');
    if !valid {
        return Err(ApiError::bad_request(
            "invalid_email",
            "Informe um e-mail válido.",
        ));
    }
    Ok(email)
}

async fn subscription_active_tx(
    tx: &mut Transaction<'_, Postgres>,
    config: &Config,
    owner_user_id: Uuid,
) -> ApiResult<bool> {
    let row = sqlx::query(
        "SELECT s.status, s.plan_id
           FROM teams t
           JOIN subscriptions s ON s.id = t.subscription_id
          WHERE t.owner_user_id = $1 AND t.status = 'active'",
    )
    .bind(owner_user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    Ok(row.is_some_and(|row| {
        let status: String = row.try_get("status").unwrap_or_default();
        let plan_id: String = row.try_get("plan_id").unwrap_or_default();
        matches!(status.as_str(), "active" | "trialing")
            && config
                .plan(&plan_id)
                .and_then(|plan| plan.max_members)
                .is_some()
    }))
}

/// `POST /v1/team/members`.
pub async fn add_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<AddMemberRequest>,
) -> ApiResult<Json<Value>> {
    let auth = require_account_write(&state, &headers, "account:write").await?;
    mutation_allowed(&state, auth.user_id, "team-member-add").await?;
    let email = validate_email(&request.email)?;
    let limit = validate_limit(
        "monthlyLimitMicroCredits",
        request.monthly_limit_micro_credits,
    )?;
    require_owner_team(&state, auth.user_id).await?;

    let mut tx = state.pool.begin().await.map_err(db_error)?;
    let team_row = sqlx::query(
        "SELECT id, owner_user_id, max_members::BIGINT AS max_members
           FROM teams
          WHERE owner_user_id = $1
          FOR UPDATE",
    )
    .bind(auth.user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?
    .ok_or_else(|| ApiError::not_found("team_not_found", "Time não encontrado."))?;
    let team_id: Uuid = team_row.try_get("id").map_err(db_error)?;
    let owner_user_id: Uuid = team_row.try_get("owner_user_id").map_err(db_error)?;
    let max_members: i64 = team_row.try_get("max_members").map_err(db_error)?;
    if !subscription_active_tx(&mut tx, &state.config, auth.user_id).await? {
        let _ = tx.rollback().await;
        return Err(ApiError::conflict(
            "team_inactive",
            "O plano Business do time não está ativo. Reative a assinatura para adicionar membros.",
        ));
    }
    let seats: (i64,) =
        sqlx::query_as("SELECT COUNT(*)::BIGINT FROM team_members WHERE team_id = $1")
            .bind(team_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;
    if 1 + seats.0 >= max_members {
        let _ = tx.rollback().await;
        return Err(ApiError::conflict(
            "team_full",
            "O limite de pessoas do plano Business foi atingido.",
        ));
    }

    let email_hash = state.config.crypto.email_hash(&email);
    let target = sqlx::query(
        "SELECT id, status, email_verified_at
           FROM users
          WHERE email_hash = $1
          LIMIT 1",
    )
    .bind(&email_hash)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?;
    let Some(target) = target else {
        let _ = tx.rollback().await;
        return Err(ApiError::not_found(
            "member_not_found",
            "Nenhuma conta ativa e verificada com este e-mail.",
        ));
    };
    let target_id: Uuid = target.try_get("id").map_err(db_error)?;
    let target_status: String = target.try_get("status").map_err(db_error)?;
    let target_verified: Option<DateTime<Utc>> =
        target.try_get("email_verified_at").map_err(db_error)?;
    if target_status != "active" || target_verified.is_none() {
        let _ = tx.rollback().await;
        return Err(ApiError::not_found(
            "member_not_found",
            "Nenhuma conta ativa e verificada com este e-mail.",
        ));
    }
    if target_id == auth.user_id {
        let _ = tx.rollback().await;
        return Err(ApiError::bad_request(
            "cannot_add_self",
            "Você já é o owner deste time.",
        ));
    }
    if sqlx::query("SELECT 1 FROM teams WHERE owner_user_id = $1")
        .bind(target_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?
        .is_some()
    {
        let _ = tx.rollback().await;
        return Err(ApiError::conflict(
            "user_owns_team",
            "Esta conta já é owner de outro time.",
        ));
    }
    if sqlx::query("SELECT 1 FROM team_members WHERE user_id = $1")
        .bind(target_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?
        .is_some()
    {
        let _ = tx.rollback().await;
        return Err(ApiError::conflict(
            "already_in_team",
            "Esta conta já pertence a um time.",
        ));
    }
    if sqlx::query(
        "SELECT 1 FROM subscriptions
          WHERE user_id = $1
            AND status IN ('pending', 'active', 'trialing', 'past_due', 'unpaid', 'paused', 'incomplete')
          LIMIT 1",
    )
    .bind(target_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?
    .is_some()
    {
        let _ = tx.rollback().await;
        return Err(ApiError::conflict(
            "member_has_subscription",
            "Esta conta tem uma assinatura aberta e precisa encerrá-la antes de entrar no time.",
        ));
    }
    let inserted = sqlx::query(
        "INSERT INTO team_members (team_id, user_id, monthly_limit_credits_micros)
         VALUES ($1, $2, $3)",
    )
    .bind(team_id)
    .bind(target_id)
    .bind(limit)
    .execute(&mut *tx)
    .await;
    if let Err(error) = inserted {
        let _ = tx.rollback().await;
        if error
            .as_database_error()
            .and_then(|db| db.code())
            .is_some_and(|code| code == "23505")
        {
            return Err(ApiError::conflict(
                "already_in_team",
                "Esta conta já pertence a um time.",
            ));
        }
        return Err(db_error(error));
    }
    tx.commit().await.map_err(db_error)?;
    crate::audit::record(
        &state,
        Some(auth.user_id),
        "team.member_added",
        None,
        None,
        json!({
            "teamId": team_id,
            "memberId": target_id,
            "monthlyLimitMicroCredits": limit,
        }),
    )
    .await;
    Ok(Json(json!({
        "member": member_json(&state, team_id, owner_user_id, target_id).await?,
    })))
}

fn deserialize_nullable_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateMemberRequest {
    /// Missing = keep; `null` = clear the limit; number = set the limit.
    #[serde(default, deserialize_with = "deserialize_nullable_option")]
    pub monthly_limit_micro_credits: Option<Option<i64>>,
    #[serde(default)]
    pub status: Option<String>,
}

/// `PATCH /v1/team/members/{userId}`.
pub async fn update_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
    Json(request): Json<UpdateMemberRequest>,
) -> ApiResult<Json<Value>> {
    let auth = require_account_write(&state, &headers, "account:write").await?;
    mutation_allowed(&state, auth.user_id, "team-member-update").await?;
    if request.monthly_limit_micro_credits.is_none() && request.status.is_none() {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Informe ao menos uma alteração para o membro.",
        ));
    }
    let limit_update = match request.monthly_limit_micro_credits {
        None => None,
        Some(None) => Some(None),
        Some(Some(value)) => Some(validate_limit("monthlyLimitMicroCredits", Some(value))?),
    };
    let status_update = match request.status.as_deref() {
        None => None,
        Some("active") => Some("active"),
        Some("suspended") => Some("suspended"),
        Some(_) => {
            return Err(ApiError::bad_request(
                "invalid_status",
                "Status inválido para o membro (use active ou suspended).",
            ));
        }
    };
    let team = require_owner_team(&state, auth.user_id).await?;
    let mut tx = state.pool.begin().await.map_err(db_error)?;
    let current = sqlx::query(
        "SELECT monthly_limit_credits_micros, status
           FROM team_members
          WHERE team_id = $1 AND user_id = $2
          FOR UPDATE",
    )
    .bind(team.id)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?;
    let Some(current) = current else {
        let _ = tx.rollback().await;
        return Err(ApiError::not_found(
            "team_member_not_found",
            "Membro do time não encontrado.",
        ));
    };
    let current_limit: Option<i64> = current
        .try_get("monthly_limit_credits_micros")
        .map_err(db_error)?;
    let current_status: String = current.try_get("status").map_err(db_error)?;
    let next_limit = match limit_update {
        Some(value) => value,
        None => current_limit,
    };
    let next_status = status_update.unwrap_or(current_status.as_str());
    sqlx::query(
        "UPDATE team_members
            SET monthly_limit_credits_micros = $3, status = $4, updated_at = now()
          WHERE team_id = $1 AND user_id = $2",
    )
    .bind(team.id)
    .bind(user_id)
    .bind(next_limit)
    .bind(next_status)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    crate::audit::record(
        &state,
        Some(auth.user_id),
        "team.member_updated",
        None,
        None,
        json!({
            "teamId": team.id,
            "memberId": user_id,
            "monthlyLimitMicroCredits": next_limit,
            "status": next_status,
        }),
    )
    .await;
    Ok(Json(json!({
        "member": member_json(&state, team.id, team.owner_user_id, user_id).await?,
    })))
}

/// `DELETE /v1/team/members/{userId}`.
pub async fn remove_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let auth = require_account_write(&state, &headers, "account:write").await?;
    mutation_allowed(&state, auth.user_id, "team-member-remove").await?;
    let team = require_owner_team(&state, auth.user_id).await?;
    let deleted = sqlx::query(
        "DELETE FROM team_members WHERE team_id = $1 AND user_id = $2 RETURNING user_id",
    )
    .bind(team.id)
    .bind(user_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(db_error)?;
    if deleted.is_none() {
        return Err(ApiError::not_found(
            "team_member_not_found",
            "Membro do time não encontrado.",
        ));
    }
    crate::audit::record(
        &state,
        Some(auth.user_id),
        "team.member_removed",
        None,
        None,
        json!({ "teamId": team.id, "memberId": user_id }),
    )
    .await;
    Ok(Json(json!({ "removed": true })))
}

/// `POST /v1/team/leave`.
pub async fn leave_team(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_account_write(&state, &headers, "account:write").await?;
    mutation_allowed(&state, auth.user_id, "team-leave").await?;
    let deleted = sqlx::query(
        "DELETE FROM team_members WHERE user_id = $1 RETURNING team_id",
    )
    .bind(auth.user_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(db_error)?;
    let Some(deleted) = deleted else {
        return Err(ApiError::not_found(
            "team_member_not_found",
            "Você não é membro de um time.",
        ));
    };
    let team_id: Uuid = deleted.try_get("team_id").map_err(db_error)?;
    crate::audit::record(
        &state,
        Some(auth.user_id),
        "team.member_left",
        None,
        None,
        json!({ "teamId": team_id }),
    )
    .await;
    Ok(Json(json!({ "left": true })))
}

async fn model_items_json(
    state: &AppState,
    allowed_models: Option<&[String]>,
) -> ApiResult<Vec<Value>> {
    let registry = ModelRegistry::load_enabled(&state.pool)
        .await
        .map_err(|error| ApiError::internal(format!("catálogo: {error}")))?;
    let items = registry
        .models()
        .iter()
        .filter(|row| registry.upstream_enabled(&state.config, &row.upstream))
        .map(|row| {
            let enabled = allowed_models
                .map(|allowed| allowed.iter().any(|id| id == &row.public_id))
                .unwrap_or(true);
            json!({
                "id": row.public_id,
                "name": row.display_name,
                "upstream": row.upstream,
                "enabled": enabled,
            })
        })
        .collect();
    Ok(items)
}

/// `GET /v1/team/models`.
pub async fn get_team_models(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_account_read(&state, &headers, "account:read").await?;
    let team = require_owner_team(&state, auth.user_id).await?;
    Ok(Json(json!({
        "items": model_items_json(&state, team.allowed_models.as_deref()).await?,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetTeamModelsRequest {
    /// `null` = all gateway-enabled models; `[]` = no models allowed.
    #[serde(default)]
    pub allowed_models: Option<Vec<String>>,
}

/// `PUT /v1/team/models`.
pub async fn put_team_models(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<SetTeamModelsRequest>,
) -> ApiResult<Json<Value>> {
    let auth = require_account_write(&state, &headers, "account:write").await?;
    mutation_allowed(&state, auth.user_id, "team-models-update").await?;
    let team = require_owner_team(&state, auth.user_id).await?;
    let normalized = match request.allowed_models {
        None => None,
        Some(values) => {
            let registry = ModelRegistry::load_enabled(&state.pool)
                .await
                .map_err(|error| ApiError::internal(format!("catálogo: {error}")))?;
            let available: HashSet<String> = registry
                .models()
                .iter()
                .filter(|row| registry.upstream_enabled(&state.config, &row.upstream))
                .map(|row| row.public_id.clone())
                .collect();
            let mut seen = HashSet::new();
            let mut result = Vec::new();
            for raw in values {
                let id = raw.trim().to_string();
                if id.is_empty() {
                    continue;
                }
                if !available.contains(&id) {
                    return Err(ApiError::bad_request(
                        "model_not_found",
                        format!("Modelo indisponível no gateway: {id}"),
                    ));
                }
                if seen.insert(id.clone()) {
                    result.push(id);
                }
            }
            Some(result)
        }
    };
    sqlx::query(
        "UPDATE teams SET allowed_models = $2, updated_at = now() WHERE id = $1",
    )
    .bind(team.id)
    .bind(normalized.as_deref())
    .execute(&state.pool)
    .await
    .map_err(db_error)?;
    crate::audit::record(
        &state,
        Some(auth.user_id),
        "team.models_updated",
        None,
        None,
        json!({
            "teamId": team.id,
            "allModels": normalized.is_none(),
            "modelCount": normalized.as_ref().map(|values| values.len()),
        }),
    )
    .await;
    Ok(Json(json!({
        "items": model_items_json(&state, normalized.as_deref()).await?,
    })))
}

/// Creates or refreshes the owner's team on a paid Business invoice. Runs inside
/// the webhook transaction that grants credits, so team activation and credit
/// grant commit atomically.
pub async fn activate_team_tx(
    tx: &mut Transaction<'_, Postgres>,
    owner_user_id: Uuid,
    plan_id: &str,
    max_members: i64,
    subscription_id: Uuid,
) -> anyhow::Result<()> {
    let max_members = i32::try_from(max_members).unwrap_or(10);
    sqlx::query(
        "INSERT INTO teams
            (id, owner_user_id, name, plan_id, max_members, subscription_id, status)
         VALUES ($1, $2, 'Meu time', $3, $4, $5, 'active')
         ON CONFLICT (owner_user_id) DO UPDATE SET
            plan_id = EXCLUDED.plan_id,
            max_members = EXCLUDED.max_members,
            subscription_id = EXCLUDED.subscription_id,
            status = 'active',
            updated_at = now()",
    )
    .bind(Uuid::new_v4())
    .bind(owner_user_id)
    .bind(plan_id)
    .bind(max_members)
    .bind(subscription_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
