//! Credits: wallet, monthly quota, holds, settlement and ledger.

use uuid::Uuid;

pub mod holds;
pub mod ledger;
pub mod pricing;
pub mod quota;

/// Who is spending and whose wallet is charged. Personal accounts use the same
/// UUID for both; an active team member spends the owner's wallet while the
/// member-specific monthly limit is enforced against `actor_user_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BillingScope {
    pub billing_user_id: Uuid,
    pub actor_user_id: Uuid,
    pub member_limit_credit_micros: Option<i64>,
}

impl BillingScope {
    pub fn personal(user_id: Uuid) -> Self {
        Self {
            billing_user_id: user_id,
            actor_user_id: user_id,
            member_limit_credit_micros: None,
        }
    }
}
