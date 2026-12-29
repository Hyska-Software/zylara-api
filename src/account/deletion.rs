//! Shared transactional account scrubbing used by self-service deletion and
//! the admin console.

use sqlx::Transaction;
use uuid::Uuid;

/// Scrub PII, remove identity/session/OAuth rows and revoke API keys while
/// keeping the anonymized user UUID for financial and audit records. Callers
/// own the transaction and must have locked/validated the target row first.
pub async fn delete_user_account_tx(
    tx: &mut Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM browser_sessions WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM oauth_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("UPDATE oauth_refresh_tokens SET replaced_by = NULL WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM oauth_refresh_tokens WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM oauth_access_tokens WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM user_identities WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM email_tokens WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "UPDATE api_keys SET revoked_at = now()
          WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "DELETE FROM team_members
          WHERE team_id IN (SELECT id FROM teams WHERE owner_user_id = $1)",
    )
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "UPDATE teams SET status = 'disabled', updated_at = now() WHERE owner_user_id = $1",
    )
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM team_members WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "UPDATE users
            SET status = 'deleted',
                email = NULL, email_enc = NULL, email_hash = NULL, email_verified_at = NULL,
                name = '', name_enc = NULL,
                password_hash = NULL, password_changed_at = NULL,
                stripe_customer_id = NULL, stripe_customer_id_enc = NULL, stripe_customer_hash = NULL,
                pending_email_enc = NULL, pending_email_hash = NULL, pending_email_requested_at = NULL,
                updated_at = now()
          WHERE id = $1",
    )
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
