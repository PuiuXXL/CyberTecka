//! # endpoint-agent
//!
//! Agentul de endpoint (Alice): identitate stabila persistata, conexiune
//! mTLS + AHPQ catre unul din cele doua noduri autorizate, coada locala
//! persistenta, monitorizarea directorului demo (Merkle), snapshot/restore,
//! senzori USB si URL, administrare locala prin socket Unix privat.

#![forbid(unsafe_code)]

pub mod backoff;
pub mod error;
pub mod fault;
pub mod fim;
pub mod identity;
pub mod local;
pub mod session;
pub mod store;
pub mod transfer;
pub mod url_check;
pub mod usb;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use security_common::config::AgentConfig;
use security_common::msg::{EventKind, Hex32, SecurityEvent};
use tokio::sync::Notify;
use uuid::Uuid;

pub use error::{AgentError, Result};

/// Starea vizibila a legaturii cu nodul.
#[derive(Clone, Debug, Default)]
pub struct LinkStatus {
    /// Nodul conectat.
    pub node: Option<String>,
    /// Generatia conexiunii (din `ProtectedStatus`).
    pub generation: Option<i64>,
    /// Epoca AHPQ curenta.
    pub ahpq_epoch: u64,
}

/// Agentul.
pub struct Agent {
    /// Configuratia.
    pub cfg: AgentConfig,
    /// Identitatea stabila.
    pub identity: identity::DeviceIdentity,
    /// Starea locala persistenta.
    pub store: store::Store,
    /// Blocklist-ul URL.
    pub blocklist: url_check::Blocklist,
    /// Radacina Merkle observata.
    pub observed_root: Mutex<Option<Hex32>>,
    /// Legatura curenta.
    pub link: Mutex<LinkStatus>,
    /// Trezeste trimiterea cozii.
    pub wake: Notify,
    /// Cere o scanare imediata.
    pub rescan: Notify,
    /// Serializeaza scanarea, snapshot-ul si restaurarea directorului.
    pub dir_lock: tokio::sync::Mutex<()>,
}

impl Agent {
    /// Construieste agentul; identitatea lipsa nu declanseaza reinrolare.
    pub async fn new(cfg: AgentConfig) -> Result<Arc<Self>> {
        let identity = identity::DeviceIdentity::load(&cfg.private_dir)?;
        std::fs::create_dir_all(&cfg.state_dir)?;
        let store = store::Store::open(&cfg.state_dir.join("queue.db")).await?;
        let blocklist = url_check::Blocklist::load(&cfg.url_blocklist)?;
        Ok(Arc::new(Self {
            cfg,
            identity,
            store,
            blocklist,
            observed_root: Mutex::new(None),
            link: Mutex::new(LinkStatus::default()),
            wake: Notify::new(),
            rescan: Notify::new(),
            dir_lock: tokio::sync::Mutex::new(()),
        }))
    }

    /// `device_id`.
    #[must_use]
    pub fn device_id(&self) -> Uuid {
        self.identity.device_id
    }

    /// Director de lucru in starea agentului.
    #[must_use]
    pub fn state_path(&self, name: &str) -> PathBuf {
        self.cfg.state_dir.join(name)
    }

    /// Pune un eveniment in coada persistenta (cu `event_id` stabil) si
    /// trezeste trimiterea.
    pub async fn raise(&self, event: EventKind) -> Result<Uuid> {
        let ev = SecurityEvent {
            event_id: Uuid::new_v4(),
            event,
        };
        self.store.report_drops().await?;
        self.store.enqueue(&ev, Utc::now()).await?;
        self.wake.notify_one();
        Ok(ev.event_id)
    }

    /// Radacina observata curent.
    #[must_use]
    pub fn root(&self) -> Option<Hex32> {
        *self
            .observed_root
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn set_root(&self, root: Option<Hex32>) {
        *self
            .observed_root
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = root;
    }

    /// Copie a starii legaturii.
    #[must_use]
    pub fn link_status(&self) -> LinkStatus {
        self.link
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn update_link(&self, f: impl FnOnce(&mut LinkStatus)) {
        f(&mut self.link.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    }
}

/// Ruleaza toate componentele agentului.
pub async fn run(agent: Arc<Agent>) -> Result<()> {
    fault::announce();
    let listener = security_common::admin::bind_private(&agent.cfg.local_socket())?;
    tokio::spawn(local::serve(Arc::clone(&agent), listener));
    tokio::spawn(fim::run(Arc::clone(&agent)));
    if agent.cfg.usb_monitor {
        usb::spawn_monitor(Arc::clone(&agent));
    }
    tracing::info!(device = %agent.device_id(), agent = %agent.cfg.name, "ready");
    session::run(agent).await;
    Ok(())
}
