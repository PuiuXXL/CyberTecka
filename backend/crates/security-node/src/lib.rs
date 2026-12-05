//! # security-node
//!
//! Security Node (Bob): accepta agenti prin mTLS + AHPQ (`ahpq-transport`),
//! autorizeaza fiecare certificat prin allowlist-ul din PostgreSQL inainte de
//! AHPQ, detine dispozitivele prin lease cu fencing, aplica politica
//! deterministica, persista evenimente/comenzi/snapshot-uri si ofera
//! administrare locala prin socket Unix.

#![forbid(unsafe_code)]

pub mod admin;
pub mod conn;
pub mod error;
pub mod policy;
pub mod registry;
pub mod store;

use std::sync::Arc;
use std::time::Duration;

use ahpq::protocol::SessionConfig;
use ahpq_transport::{AcceptLimiter, AuthorizedPeer};
use security_common::config::{self, NodeConfig};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

pub use error::{NodeError, Result};

/// Starea partajata a nodului (fara stare criptografica a sesiunilor).
#[derive(Debug)]
pub struct NodeState {
    /// Numele nodului.
    pub name: String,
    /// PostgreSQL.
    pub db: PgPool,
    /// Conexiunile locale vii.
    pub registry: registry::Registry,
}

/// Migratiile, incorporate la compilare.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Conectare la PostgreSQL cu termen de achizitie scurt si migratii.
pub async fn connect_db(url: &str) -> Result<PgPool> {
    let db = PgPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(5))
        .connect(url)
        .await?;
    MIGRATOR.run(&db).await?;
    Ok(db)
}

/// Ruleaza nodul: administrare locala si acceptarea agentilor.
pub async fn run(cfg: NodeConfig, db: PgPool) -> Result<()> {
    config::require_loopback(&cfg.listen)?;
    let state = Arc::new(NodeState {
        name: cfg.name.clone(),
        db: db.clone(),
        registry: Default::default(),
    });

    let admin_listener = security_common::admin::bind_private(&cfg.admin_socket)?;
    let admin_state = Arc::clone(&state);
    tokio::spawn(async move {
        let handler = move |req| admin::handle(Arc::clone(&admin_state), req);
        if let Err(e) = security_common::admin::serve(admin_listener, handler).await {
            tracing::error!(error = %e, "admin socket stopped");
        }
    });

    let settings = Arc::new(cfg.tls.settings(AuthorizedPeer::Allowlist, "")?);
    let listener = tokio::net::TcpListener::bind(cfg.listen)
        .await
        .map_err(security_common::Error::from)?;
    let limiter = Arc::new(AcceptLimiter::new(
        cfg.max_connections,
        Duration::from_millis(cfg.accept_min_interval_ms),
    ));
    tracing::info!(node = %cfg.name, listen = %cfg.listen, "ready");
    let auth_db = db.clone();
    let auth_name = cfg.name.clone();
    ahpq_transport::serve_bob_authorized(
        listener,
        settings,
        SessionConfig::default(),
        limiter,
        move |cert| conn::authorize(auth_db.clone(), auth_name.clone(), cert),
        move |node, auth| conn::run(Arc::clone(&state), node, auth),
    )
    .await?;
    Ok(())
}
