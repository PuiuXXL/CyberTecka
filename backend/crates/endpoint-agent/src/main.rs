//! `endpoint-agent --config config/demo/agent-a1.json [--standby]`

use std::path::PathBuf;
use std::process::ExitCode;

use security_common::config::{self, AgentConfig};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let Some(path) = args.iter().position(|a| a == "--config").and_then(|i| args.get(i + 1)) else {
        eprintln!("usage: endpoint-agent --config <agent.json> [--standby]");
        return ExitCode::from(2);
    };
    security_common::init_logging("endpoint-agent");
    let cfg: AgentConfig = match config::load(&PathBuf::from(path)) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "configuration");
            return ExitCode::from(2);
        }
    };
    // `--standby`: porneste fara conexiune; operatorul cere `connect` pe socket-ul local.
    let standby = args.iter().any(|a| a == "--standby");
    let agent = match endpoint_agent::Agent::new(cfg, standby).await {
        Ok(a) => a,
        Err(e) => {
            tracing::error!(error = %e, "agent cannot start");
            return ExitCode::FAILURE;
        }
    };
    tokio::select! {
        r = endpoint_agent::run(agent) => match r {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tracing::error!(error = %e, "agent stopped");
                ExitCode::FAILURE
            }
        },
        _ = tokio::signal::ctrl_c() => ExitCode::SUCCESS,
        _ = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut s) => { s.recv().await; }
                Err(_) => std::future::pending::<()>().await,
            }
        } => ExitCode::SUCCESS,
    }
}
