//! The `ceky-node` command line program.

mod api;
mod monitor;
mod settings;

use anyhow::{Context, Result};
use ceky_telemetry::{LogLayer, run_dashboard};
use clap::Parser;
use monitor::Monitor;
use settings::{Cli, Settings};
use std::io::IsTerminal;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use tracing_subscriber::{EnvFilter, prelude::*};

#[cfg(feature = "custom-allocator")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[tokio::main]
async fn main() -> Result<()> {
    let settings = Settings::load(Cli::parse())?;
    // The dashboard needs a terminal. Without one, e.g. under systemd, log.
    let dashboard = !settings.daemon && std::io::stdout().is_terminal();

    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(&settings.log_level))
        .context("invalid log level")?;
    let registry = tracing_subscriber::registry().with(filter);
    let logs = if dashboard {
        let (layer, logs) = LogLayer::new();
        registry.with(layer).init();
        Some(logs)
    } else {
        registry.with(tracing_subscriber::fmt::layer()).init();
        None
    };

    let (node, events) = ceky_node::start(settings.node).await?;
    info!(address = %node.address().await, "share this address to be contacted");

    let stop = CancellationToken::new();
    let monitor = Arc::new(Monitor::new(node.clone()));
    tokio::spawn(monitor.clone().run(events));

    match settings.api_key {
        Some(key) => {
            let api = api::serve(settings.api_port, key, monitor.clone()).await?;
            tokio::spawn(api);
        }
        None => info!("HTTP API disabled, set --api-key to enable it"),
    }

    let dashboard = logs.map(|logs| {
        let (snapshots, stop) = (monitor.watch(stop.clone()), stop.clone());
        tokio::task::spawn_blocking(move || {
            let result = run_dashboard(snapshots, logs, stop.clone());
            stop.cancel();
            result
        })
    });

    tokio::select! {
        () = stop.cancelled() => {}
        () = interrupted() => info!("shutting down"),
    }
    stop.cancel();
    node.shutdown().await;
    if let Some(dashboard) = dashboard {
        dashboard.await?.context("the dashboard failed, try --daemon")?;
    }
    Ok(())
}

/// Wait for Ctrl-C, or a termination request from a service manager.
async fn interrupted() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            warn!(error = %e, "cannot listen for Ctrl-C");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
