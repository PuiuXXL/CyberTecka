//! `security-node --config config/demo/node-a.json`
//!
//! URL-ul PostgreSQL se citeste din variabila de mediu numita in configuratie.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use security_common::config::{self, NodeConfig};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let Some(path) = args.iter().position(|a| a == "--config").and_then(|i| args.get(i + 1)) else {
        eprintln!("usage: security-node --config <node.json>");
        return ExitCode::from(2);
    };
    security_common::init_logging("security-node");
    let cfg: NodeConfig = match config::load(&PathBuf::from(path)) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "configuration");
            return ExitCode::from(2);
        }
    };
    let url = match config::database_url(&cfg.database_url_env) {
        Ok(u) => u,
        Err(e) => {
            tracing::error!(error = %e, "configuration");
            return ExitCode::from(2);
        }
    };
    // Baza de date poate porni dupa nod: reincercari limitate la pornire.
    let mut db = None;
    for attempt in 1..=30 {
        match security_node::connect_db(&url).await {
            Ok(pool) => {
                db = Some(pool);
                break;
            }
            Err(e) => {
                tracing::warn!(attempt, error = %e, "database not ready");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
    let Some(db) = db else {
        tracing::error!("database unavailable: refusing to start");
        return ExitCode::FAILURE;
    };
    tokio::select! {
        r = security_node::run(cfg, db) => match r {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tracing::error!(error = %e, "node stopped");
                ExitCode::FAILURE
            }
        },
        _ = shutdown_signal() => {
            tracing::info!("shutdown requested");
            ExitCode::SUCCESS
        }
    }
}

async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = async { if let Some(t) = term.as_mut() { t.recv().await; } else { std::future::pending::<()>().await } } => {}
    }
}
