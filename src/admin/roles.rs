//! Administrative roles, labels and shared owner-invariant helpers.
//!
//! Roles are stored as `owner`, `operator` or `read_only` in `admin_users`.
//! Authorization is always enforced from the database row on each request, so
//! changes take effect immediately for existing sessions.

use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Exclusive transaction advisory lock key for changes that can affect the
/// active owner set (shared by the panel and the `admin revoke` CLI).
pub const ADMIN_OWNERS_LOCK_KEY: i64 = 0x5A59_4C41_5241_0002;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminRole {
    Owner,
    Operator,
    ReadOnly,
}

impl AdminRole {
    /// Strict parser: unknown values are rejected (never coerced to owner).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "owner" => Some(Self::Owner),
            "operator" => Some(Self::Operator),
            "read_only" => Some(Self::ReadOnly),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Operator => "operator",
            Self::ReadOnly => "read_only",
        }
    }

    /// Operator and owner may perform day-to-day mutations; read_only cannot.
    pub fn can_write(self) -> bool {
        !matches!(self, Self::ReadOnly)
    }

    pub fn is_owner(self) -> bool {
        matches!(self, Self::Owner)
    }
}

impl std::fmt::Display for AdminRole {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Validates and normalizes an operator label (1–80 chars, no control chars).
pub fn normalize_operator_label(raw: &str) -> Result<String, &'static str> {
    let label = raw.trim();
    if label.is_empty() {
        return Err("Informe um rótulo para o operador.");
    }
    if label.chars().count() > 80 {
        return Err("O rótulo pode ter no máximo 80 caracteres.");
    }
    if label.chars().any(char::is_control) {
        return Err("O rótulo contém caracteres inválidos.");
    }
    Ok(label.to_string())
}

/// Serializes all mutations that can change the active owner set. CLI and API
/// must call this before reading/counting owners or updating `admin_users`.
pub async fn lock_owner_mutations(tx: &mut Transaction<'_, Postgres>) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(ADMIN_OWNERS_LOCK_KEY)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Revalidates the acting admin inside the transaction (guards against a
/// concurrent demotion/revocation after the request guard passed).
pub async fn lock_actor_as_owner(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT role, status
           FROM admin_users
          WHERE id = $1
          FOR UPDATE",
    )
    .bind(actor_id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.is_some_and(|(role, status)| {
        status == "active" && AdminRole::parse(&role) == Some(AdminRole::Owner)
    }))
}

/// Whether at least one other active owner exists besides `target_id`.
pub async fn has_other_active_owner(
    tx: &mut Transaction<'_, Postgres>,
    target_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT
           FROM admin_users
          WHERE role = 'owner' AND status = 'active' AND id <> $1",
    )
    .bind(target_id)
    .fetch_one(&mut **tx)
    .await?;
    Ok(count > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_parse_and_enforce_permissions() {
        assert_eq!(AdminRole::parse("owner"), Some(AdminRole::Owner));
        assert_eq!(AdminRole::parse(" operator "), Some(AdminRole::Operator));
        assert_eq!(AdminRole::parse("read_only"), Some(AdminRole::ReadOnly));
        assert_eq!(AdminRole::parse("viewer"), None);
        assert_eq!(AdminRole::parse("OWNER"), None);
        assert_eq!(AdminRole::parse(""), None);

        assert_eq!(AdminRole::Owner.as_str(), "owner");
        assert_eq!(AdminRole::Operator.as_str(), "operator");
        assert_eq!(AdminRole::ReadOnly.as_str(), "read_only");
        assert_eq!(AdminRole::Owner.to_string(), "owner");

        assert!(AdminRole::Owner.can_write());
        assert!(AdminRole::Owner.is_owner());
        assert!(AdminRole::Operator.can_write());
        assert!(!AdminRole::Operator.is_owner());
        assert!(!AdminRole::ReadOnly.can_write());
        assert!(!AdminRole::ReadOnly.is_owner());

        assert_eq!(
            serde_json::to_string(&AdminRole::ReadOnly).unwrap(),
            "\"read_only\""
        );
        let parsed: AdminRole = serde_json::from_str("\"operator\"").unwrap();
        assert_eq!(parsed, AdminRole::Operator);
    }

    #[test]
    fn operator_labels_are_validated() {
        assert_eq!(normalize_operator_label("  Suporte  ").unwrap(), "Suporte");
        assert!(normalize_operator_label("   ").is_err());
        assert!(normalize_operator_label(&"x".repeat(81)).is_err());
        assert!(normalize_operator_label("linha\nquebrada").is_err());
    }

    #[test]
    fn owner_lock_key_is_stable() {
        assert_eq!(ADMIN_OWNERS_LOCK_KEY, 6_510_318_579_777_339_394);
    }
}
