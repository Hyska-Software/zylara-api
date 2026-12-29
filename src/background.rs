//! Background job leadership.
//!
//! Cleanup runs in every instance (its deletes are idempotent and it feeds the
//! local health heartbeat). Sync, monitoring alerts and host metrics must have a
//! single writer, so they run only while this process holds a PostgreSQL
//! session advisory lock. If the leader dies, another instance acquires the lock
//! and starts the jobs; followers never duplicate work.

use std::time::Duration;

use sqlx::{Connection, PgConnection};

use crate::state::AppState;

/// Arbitrary, stable 64-bit advisory lock key ("ZYLARA" + version).
pub const LEADER_ADVISORY_LOCK_KEY: i64 = 0x5A59_4C41_5241_0001;
const LEADER_RETRY_INTERVAL: Duration = Duration::from_secs(10);
const LEADER_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);

/// Opens a dedicated connection (not from the app pool) for holding the session
/// advisory lock and its heartbeat.
pub async fn connect_leader_connection(database_url: &str) -> anyhow::Result<PgConnection> {
    Ok(PgConnection::connect(database_url).await?)
}

pub async fn try_acquire_leader_lock(connection: &mut PgConnection) -> anyhow::Result<bool> {
    let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(LEADER_ADVISORY_LOCK_KEY)
        .fetch_one(&mut *connection)
        .await?;
    Ok(acquired)
}

pub fn spawn_background_coordinator(state: AppState) {
    tokio::spawn(run_coordinator(state));
}

fn start_leader_jobs(state: &AppState) -> Vec<tokio::task::JoinHandle<()>> {
    vec![
        crate::models::sync::spawn_sync_loop(state.clone()),
        crate::monitoring::spawn_monitoring_loop(state.clone()),
        crate::host_metrics::spawn_host_metrics_loop(state.clone()),
        crate::billing::annual::spawn_annual_credit_loop(state.clone()),
    ]
}

async fn hold_leadership(connection: &mut PgConnection) -> anyhow::Result<()> {
    let mut heartbeat = tokio::time::interval(LEADER_HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await;
    loop {
        heartbeat.tick().await;
        sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(&mut *connection)
            .await?;
    }
}

async fn run_coordinator(state: AppState) {
    loop {
        let mut connection = match connect_leader_connection(&state.config.database_url).await {
            Ok(connection) => connection,
            Err(error) => {
                tracing::warn!(error = %error, "background jobs: falha ao conectar para liderança");
                tokio::time::sleep(LEADER_RETRY_INTERVAL).await;
                continue;
            }
        };
        match try_acquire_leader_lock(&mut connection).await {
            Ok(true) => {
                tracing::info!("background jobs: liderança adquirida");
                let handles = start_leader_jobs(&state);
                let lost = hold_leadership(&mut connection).await;
                for handle in handles {
                    handle.abort();
                }
                let _ = tokio::time::timeout(Duration::from_secs(2), connection.close()).await;
                if let Err(error) = lost {
                    tracing::warn!(error = %error, "background jobs: liderança perdida; tentando novamente");
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            Ok(false) => {
                let _ = tokio::time::timeout(Duration::from_secs(2), connection.close()).await;
                tokio::time::sleep(LEADER_RETRY_INTERVAL).await;
            }
            Err(error) => {
                tracing::warn!(error = %error, "background jobs: falha ao consultar lock de liderança");
                let _ = tokio::time::timeout(Duration::from_secs(2), connection.close()).await;
                tokio::time::sleep(LEADER_RETRY_INTERVAL).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leader_lock_key_is_stable_and_in_i64_range() {
        assert_eq!(LEADER_ADVISORY_LOCK_KEY, 6_510_318_579_777_339_393);
    }
}
