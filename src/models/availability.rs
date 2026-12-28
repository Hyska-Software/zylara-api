//! Persistent administrative availability overrides for upstream providers.
//!
//! `config/upstreams.toml` remains the deployment-level allowlist; a row in
//! `upstream_admin_state` lets the admin console disable (or re-enable) an
//! upstream without a restart. The effective state is `configured && override`.

use std::collections::HashMap;

use sqlx::PgPool;

pub async fn load_upstream_overrides(pool: &PgPool) -> anyhow::Result<HashMap<String, bool>> {
    let rows: Vec<(String, bool)> =
        sqlx::query_as("SELECT upstream, enabled FROM upstream_admin_state")
            .fetch_all(pool)
            .await?;
    Ok(rows.into_iter().collect())
}
