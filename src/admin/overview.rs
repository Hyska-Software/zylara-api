//! Admin dashboard aggregates: users, credits, catalog and recent activity.

use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use chrono::Utc;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::admin::session::require_admin_read;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

fn mask_email(email: &str) -> String {
    let Some((local, domain)) = email.split_once('@') else {
        return "***".to_string();
    };
    let first = local
        .chars()
        .next()
        .map(|c| c.to_string())
        .unwrap_or_default();
    format!("{first}***@{domain}")
}

fn db_error(error: sqlx::Error) -> ApiError {
    ApiError::internal(format!("db: {error}"))
}

/// `GET /v1/admin/overview`.
pub async fn overview(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    require_admin_read(&state, &headers).await?;

    let users = sqlx::query(
        "SELECT COUNT(*)::BIGINT AS total,
                COUNT(*) FILTER (WHERE status = 'active')::BIGINT AS active,
                COUNT(*) FILTER (WHERE status = 'suspended')::BIGINT AS suspended,
                COUNT(*) FILTER (WHERE status = 'deleted')::BIGINT AS deleted,
                COUNT(*) FILTER (WHERE status = 'active' AND email_verified_at IS NOT NULL)::BIGINT AS verified,
                COUNT(*) FILTER (WHERE status = 'active' AND email_verified_at IS NULL)::BIGINT AS unverified,
                COUNT(*) FILTER (WHERE created_at >= now() - interval '7 days')::BIGINT AS new_7d,
                COUNT(*) FILTER (WHERE created_at >= now() - interval '30 days')::BIGINT AS new_30d
           FROM users",
    )
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;

    let credits = sqlx::query(
        "SELECT
            COALESCE((
                SELECT SUM(w.balance_credits_micros)
                  FROM wallets w
                  JOIN users u ON u.id = w.user_id
                 WHERE u.status <> 'deleted'
            ), 0)::BIGINT AS total_balance,
            COALESCE((
                SELECT SUM(h.amount_credits_micros)
                  FROM credit_holds h
                  JOIN users u ON u.id = h.billing_user_id
                 WHERE u.status <> 'deleted' AND h.status = 'held' AND h.expires_at > now()
            ), 0)::BIGINT AS total_held,
            COALESCE((
                SELECT SUM(ur.cost_credits_micros)
                  FROM usage_records ur
                  JOIN users u ON u.id = ur.user_id
                 WHERE u.status <> 'deleted' AND ur.created_at >= now() - interval '30 days'
            ), 0)::BIGINT AS spent_30d",
    )
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;
    let total_balance: i64 = credits.get("total_balance");
    let total_held: i64 = credits.get("total_held");

    let active_api_keys: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT
           FROM api_keys k
           JOIN users u ON u.id = k.user_id
          WHERE u.status = 'active' AND k.revoked_at IS NULL
            AND k.admin_disabled_at IS NULL
            AND (k.expires_at IS NULL OR k.expires_at > now())",
    )
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;
    let active_admin_sessions: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT
           FROM admin_sessions
          WHERE revoked_at IS NULL AND idle_expires_at > now() AND absolute_expires_at > now()",
    )
    .fetch_one(&state.pool)
    .await
    .map_err(db_error)?;

    let models_payload = crate::admin::models::build_models_payload(&state).await?;
    let models_arr = models_payload
        .get("models")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let models_total = models_arr.len() as i64;
    let models_enabled = models_arr
        .iter()
        .filter(|model| model["effectiveEnabled"].as_bool().unwrap_or(false))
        .count() as i64;

    let signup_rows = sqlx::query(
        "SELECT id, email_enc, name_enc, status, created_at
           FROM users
          ORDER BY created_at DESC, id DESC
          LIMIT 5",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    let recent_signups: Vec<Value> = signup_rows
        .iter()
        .map(|row| {
            let id: Uuid = row.get("id");
            let status: String = row.get("status");
            let deleted = status == "deleted";
            let email_enc: Option<String> = row.get("email_enc");
            let name_enc: Option<String> = row.get("name_enc");
            let email_masked = if deleted {
                None
            } else {
                email_enc
                    .as_deref()
                    .and_then(|enc| state.config.crypto.decrypt_user_email(id, enc).ok())
                    .map(|email| mask_email(&email))
            };
            let name = if deleted {
                String::new()
            } else {
                name_enc
                    .as_deref()
                    .and_then(|enc| state.config.crypto.decrypt_user_name(id, enc).ok())
                    .unwrap_or_default()
            };
            json!({
                "id": id,
                "emailMasked": email_masked,
                "name": name,
                "status": status,
                "createdAt": row.get::<chrono::DateTime<Utc>, _>("created_at"),
            })
        })
        .collect();

    let audit_rows = sqlx::query(
        "SELECT a.id, a.admin_id, u.label AS admin_label, a.action, a.target_type,
                a.target_id, a.created_at
           FROM admin_audit_log a
           LEFT JOIN admin_users u ON u.id = a.admin_id
          ORDER BY a.id DESC
          LIMIT 5",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    let recent_audit: Vec<Value> = audit_rows
        .iter()
        .map(|row| {
            json!({
                "id": row.get::<i64, _>("id"),
                "adminId": row.get::<Option<Uuid>, _>("admin_id"),
                "adminLabel": row.get::<Option<String>, _>("admin_label"),
                "action": row.get::<String, _>("action"),
                "targetType": row.get::<Option<String>, _>("target_type"),
                "targetId": row.get::<Option<String>, _>("target_id"),
                "createdAt": row.get::<chrono::DateTime<Utc>, _>("created_at"),
            })
        })
        .collect();

    Ok(Json(json!({
        "generatedAt": Utc::now(),
        "users": {
            "total": users.get::<i64, _>("total"),
            "active": users.get::<i64, _>("active"),
            "suspended": users.get::<i64, _>("suspended"),
            "deleted": users.get::<i64, _>("deleted"),
            "verified": users.get::<i64, _>("verified"),
            "unverified": users.get::<i64, _>("unverified"),
            "new7d": users.get::<i64, _>("new_7d"),
            "new30d": users.get::<i64, _>("new_30d"),
        },
        "credits": {
            "totalBalanceMicroCredits": total_balance,
            "totalHeldMicroCredits": total_held,
            "totalAvailableMicroCredits": total_balance.saturating_sub(total_held),
            "spent30dMicroCredits": credits.get::<i64, _>("spent_30d"),
        },
        "apiKeys": { "active": active_api_keys },
        "models": { "total": models_total, "effectiveEnabled": models_enabled },
        "adminSessions": { "active": active_admin_sessions },
        "recentSignups": recent_signups,
        "recentAudit": recent_audit,
    })))
}
