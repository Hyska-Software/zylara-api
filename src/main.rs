//! ZylaraAI API server entrypoint.

use std::sync::Arc;

use anyhow::Context;
use zylara_api::config::Config;
use zylara_api::mailer::SmtpMailer;
use zylara_api::state::{connect_db_with_max, run_migrations, AppState};

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let log_handle = zylara_api::logging::init();

    let config = Config::from_env().context("carregando configuração")?;
    let pool = connect_db_with_max(&config.database_url, config.db_pool_max_connections)
        .await
        .context("conectando ao PostgreSQL")?;
    run_migrations(&pool)
        .await
        .context("aplicando migrations")?;
    log_handle.attach_pool(pool.clone());
    let mailer = Arc::new(SmtpMailer::from_config(&config).context("configurando SMTP")?);
    let bind_addr = config.bind_addr.clone();

    // One-shot CLI mode: `zylara-api --sync-models-only` exits after syncing.
    if std::env::args().any(|arg| arg == "--sync-models-only") {
        zylara_api::upstream_keys::import_env_keys(&pool, &config)
            .await
            .context("importando chaves de provedores do ambiente")?;
        let reports = zylara_api::models::sync::sync_all(
            &pool,
            &zylara_api::state::default_http_client(),
            &config,
        )
        .await;
        for report in &reports {
            println!(
                "{}: ok={} models_seen={} priced={} upserted={} error={:?}",
                report.upstream,
                report.ok,
                report.models_seen,
                report.prices_seen,
                report.models_upserted,
                report.error
            );
        }
        let failed = reports.iter().any(|report| !report.ok);
        log_handle.flush().await;
        if failed {
            std::process::exit(1);
        }
        return Ok(());
    }

    let state = AppState::new(pool, config, mailer);
    if let Err(error) = zylara_api::upstream_keys::import_env_keys(&state.pool, &state.config).await
    {
        tracing::warn!(error = %error, "falha ao importar chaves de provedores do ambiente");
    }
    zylara_api::state::spawn_cleanup_loop(state.clone());
    zylara_api::background::spawn_background_coordinator(state.clone());

    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("binding {bind_addr}"))?;
    tracing::info!(addr = %bind_addr, "ZylaraAI API ouvindo");
    let app = zylara_api::build_router(state);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    log_handle.flush().await;
    Ok(())
}
