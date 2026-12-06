//! # endpoint-agent
//!
//! Agentul de endpoint (Alice): identitate stabila persistata, conexiune
//! mTLS + AHPQ catre unul din cele doua noduri autorizate, coada locala
//! persistenta, monitorizarea directorului demo (Merkle) cu analiza fisierelor
//! noi (OWASP, reputatia hash-ului, YARA, entropie), detectii comportamentale
//! (EDR-lite: ransomware T1486; senzorul de procese cu regulile de executie,
//! shell pornit dintr-un document si persistenta; senzorul de retea cu regulile
//! C2 si beaconing si izolarea de retea simulata), snapshot/restore, senzori
//! USB si URL, administrare locala prin socket Unix privat.

#![forbid(unsafe_code)]

pub mod backoff;
pub mod behavior;
pub mod edr;
pub mod error;
pub mod fault;
pub mod fim;
pub mod identity;
pub mod local;
pub mod media;
pub mod netmon;
pub mod persistence;
pub mod proc_rules;
pub mod procmon;
pub mod scan;
pub mod session;
pub mod store;
pub mod transfer;
pub mod url_check;
pub mod usb;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use security_common::admin::{LinkMode, NetIsolation, UsbLockdown};
use security_common::config::AgentConfig;
use security_common::msg::{EventKind, Hex32, SecurityEvent};
use tokio::sync::{Notify, watch};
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
    /// Nodul la care se incearca acum conectarea (pana la lease sau esec).
    pub connecting_to: Option<String>,
    /// Ultima eroare de conectare; se sterge la sesiunea urmatoare.
    pub last_error: Option<String>,
}

/// Fisierul din `state_dir` care pastreaza modul legaturii intre reporniri.
const LINK_MODE_FILE: &str = "link-mode";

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
    /// Analiza fisierelor noi sau modificate (OWASP, hash, YARA).
    pub scanner: Arc<scan::Scanner>,
    /// Inventarul hardware (stick-urile simulate conectate).
    pub hardware: tokio::sync::Mutex<media::Inventory>,
    /// Lockdown-ul USB in vigoare (copie a starii persistate in `store`).
    pub usb_lockdown: Mutex<Option<UsbLockdown>>,
    /// Izolarea de retea simulata in vigoare (faza 3; copie a starii persistate in `store`).
    pub net_isolation: Mutex<Option<NetIsolation>>,
    /// Radacina Merkle observata.
    pub observed_root: Mutex<Option<Hex32>>,
    /// Regula comportamentala de ransomware (fereastra glisanta peste observatiile FIM).
    pub behavior: Mutex<behavior::Detector>,
    /// Senzorul de procese si home-ul de laborator (EDR-lite, faza 2).
    pub procmon: tokio::sync::Mutex<procmon::Monitor>,
    /// Ultimele analize ale fisierelor din directorul monitorizat (dupa cale).
    pub recent_files: Mutex<HashMap<String, edr::RecentFile>>,
    /// Procese semnalate care inca ruleaza (raportat in heartbeat).
    pub flagged_running: AtomicU32,
    /// Artefacte de persistenta neindepartate (raportat in heartbeat).
    pub persistence_pending: AtomicU32,
    /// Legatura curenta.
    pub link: Mutex<LinkStatus>,
    /// Trezeste trimiterea cozii.
    pub wake: Notify,
    /// Cere o scanare imediata.
    pub rescan: Notify,
    /// Serializeaza scanarea, snapshot-ul si restaurarea directorului.
    pub dir_lock: tokio::sync::Mutex<()>,
    /// Modul cerut legaturii; bucla de sesiune il urmareste.
    link_mode: watch::Sender<LinkMode>,
}

impl Agent {
    /// Construieste agentul; identitatea lipsa nu declanseaza reinrolare.
    ///
    /// Modul legaturii: `standby = true` porneste neconectat (si retine asta);
    /// altfel se reia modul retinut la ultima rulare, implicit `connect`.
    pub async fn new(cfg: AgentConfig, standby: bool) -> Result<Arc<Self>> {
        let identity = identity::DeviceIdentity::load(&cfg.private_dir)?;
        std::fs::create_dir_all(&cfg.state_dir)?;
        let store = store::Store::open(&cfg.state_dir.join("queue.db")).await?;
        let blocklist = url_check::Blocklist::load(&cfg.url_blocklist)?;
        let scanner = Arc::new(scan::Scanner::load(&cfg.scan_dir)?);
        tracing::info!(ruleset = %scanner.ruleset(), "file analysis ready");
        // Lockdown-ul USB supravietuieste repornirii: numai nodul il ridica.
        let usb_lockdown = store.usb_lockdown().await?;
        if let Some(l) = &usb_lockdown {
            tracing::warn!(since = %l.since, device = %l.device, "USB lockdown in force: new devices are refused");
        }
        // La fel izolarea de retea: numai nodul o ridica.
        let net_isolation = store.net_isolation().await?;
        if let Some(i) = &net_isolation {
            tracing::warn!(since = %i.since, rule = %i.rule_id, "network isolation in force: lab processes may reach only the Security Nodes");
        }
        let intel = netmon::ThreatIntel::load(cfg.threat_intel.as_deref())?;
        tracing::info!(intel = %intel.describe(), "network sensor ready");
        let mode = if standby {
            LinkMode::Standby
        } else {
            read_link_mode(&cfg.state_dir.join(LINK_MODE_FILE))?.unwrap_or(LinkMode::Connect)
        };
        write_link_mode(&cfg.state_dir.join(LINK_MODE_FILE), mode)?;
        let roots = procmon::Roots::new(&cfg.name, &cfg.monitored_dir, &cfg.media_dir);
        if roots.lab_dir.is_none() {
            // Fail-closed: fara director de laborator confirmat, senzorul de procese nu ia
            // nimic in perimetru si nu opreste nimic (marcajul singur nu ajunge).
            tracing::error!(
                monitored = %roots.monitored.display(),
                "monitored folder is not inside .../<endpoint>/: process sensor, kills and the persistence rule are disabled (fail-closed)"
            );
        }
        let mut monitor = procmon::Monitor::new(&cfg.name, roots);
        monitor.net = netmon::NetMonitor::new(intel, cfg.nodes.iter().map(|n| n.addr).collect());
        Ok(Arc::new(Self {
            cfg,
            identity,
            store,
            blocklist,
            scanner,
            hardware: tokio::sync::Mutex::new(media::Inventory::new()),
            usb_lockdown: Mutex::new(usb_lockdown),
            net_isolation: Mutex::new(net_isolation),
            observed_root: Mutex::new(None),
            behavior: Mutex::new(behavior::Detector::default()),
            procmon: tokio::sync::Mutex::new(monitor),
            recent_files: Mutex::new(HashMap::new()),
            flagged_running: AtomicU32::new(0),
            persistence_pending: AtomicU32::new(0),
            link: Mutex::new(LinkStatus::default()),
            wake: Notify::new(),
            rescan: Notify::new(),
            dir_lock: tokio::sync::Mutex::new(()),
            link_mode: watch::Sender::new(mode),
        }))
    }

    /// Modul cerut acum legaturii.
    #[must_use]
    pub fn link_mode(&self) -> LinkMode {
        *self.link_mode.borrow()
    }

    /// Schimba modul legaturii: il retine pe disc, apoi il anunta buclei de
    /// sesiune. Fara efect daca modul este deja acesta.
    pub fn set_link_mode(&self, mode: LinkMode) -> Result<()> {
        if self.link_mode() == mode {
            return Ok(());
        }
        write_link_mode(&self.state_path(LINK_MODE_FILE), mode)?;
        tracing::info!(mode = mode.as_str(), "link mode changed");
        self.link_mode.send_replace(mode);
        Ok(())
    }

    /// Urmareste modul legaturii.
    #[must_use]
    pub fn watch_link_mode(&self) -> watch::Receiver<LinkMode> {
        self.link_mode.subscribe()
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
        self.raise_with_id(Uuid::new_v4(), event).await
    }

    /// Ca [`Agent::raise`], cu un `event_id` ales dinainte (izolarea de retea se
    /// leaga de evenimentul detectiei inainte ca acesta sa intre in coada).
    pub async fn raise_with_id(&self, event_id: Uuid, event: EventKind) -> Result<Uuid> {
        let ev = SecurityEvent { event_id, event };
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

    /// Regula comportamentala (fereastra glisanta).
    pub fn behavior(&self) -> std::sync::MutexGuard<'_, behavior::Detector> {
        self.behavior.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Ultima analiza a unui fisier din directorul monitorizat.
    #[must_use]
    pub fn recent_file(&self, path: &str) -> Option<edr::RecentFile> {
        self.recent_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(path)
            .cloned()
    }

    /// Retine analiza unui fisier (cele mai vechi se uita peste [`edr::MAX_RECENT`]).
    pub fn remember_file(&self, path: &str, file: edr::RecentFile) {
        let mut m = self
            .recent_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        m.insert(path.to_string(), file);
        while m.len() > edr::MAX_RECENT {
            let Some(oldest) = m.iter().min_by_key(|(_, f)| f.at).map(|(p, _)| p.clone()) else {
                break;
            };
            m.remove(&oldest);
        }
    }

    /// Lockdown-ul USB in vigoare.
    #[must_use]
    pub fn lockdown(&self) -> Option<UsbLockdown> {
        self.usb_lockdown
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Persista, apoi aplica, lockdown-ul USB (`None` il ridica).
    pub async fn set_lockdown(&self, lockdown: Option<UsbLockdown>) -> Result<()> {
        self.store.set_usb_lockdown(lockdown.as_ref()).await?;
        *self
            .usb_lockdown
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = lockdown;
        Ok(())
    }

    /// Izolarea de retea in vigoare.
    #[must_use]
    pub fn isolation(&self) -> Option<NetIsolation> {
        self.net_isolation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Aplica, apoi persista, izolarea de retea (`None` o ridica). Aplicarea in
    /// memorie vine intai (fail-closed): o eroare a starii locale nu o anuleaza.
    pub async fn set_isolation(&self, isolation: Option<NetIsolation>) -> Result<()> {
        isolation.clone_into(
            &mut self
                .net_isolation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        self.store.set_net_isolation(isolation.as_ref()).await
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

fn read_link_mode(path: &std::path::Path) -> Result<Option<LinkMode>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(LinkMode::parse(&text).or_else(|| {
            tracing::warn!(path = %path.display(), "unreadable link mode; using connect");
            None
        })),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Scriere atomica (fisier temporar + rename) in directorul privat de stare.
fn write_link_mode(path: &std::path::Path, mode: LinkMode) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, format!("{}\n", mode.as_str()))?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Ruleaza toate componentele agentului.
pub async fn run(agent: Arc<Agent>) -> Result<()> {
    fault::announce();
    let listener = security_common::admin::bind_private(&agent.cfg.local_socket())?;
    tokio::spawn(local::serve(Arc::clone(&agent), listener));
    tokio::spawn(fim::run(Arc::clone(&agent)));
    tokio::spawn(edr::run(Arc::clone(&agent)));
    if agent.cfg.usb_monitor {
        usb::spawn_monitor(Arc::clone(&agent));
    }
    tracing::info!(device = %agent.device_id(), agent = %agent.cfg.name, link = agent.link_mode().as_str(), "ready");
    session::run(agent).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_mode_survives_a_restart_and_defaults_to_connect() {
        let dir = std::env::temp_dir().join(format!("agent-link-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(LINK_MODE_FILE);
        assert_eq!(read_link_mode(&path).unwrap(), None);
        write_link_mode(&path, LinkMode::Standby).unwrap();
        assert_eq!(read_link_mode(&path).unwrap(), Some(LinkMode::Standby));
        write_link_mode(&path, LinkMode::Connect).unwrap();
        assert_eq!(read_link_mode(&path).unwrap(), Some(LinkMode::Connect));
        assert!(!path.with_extension("tmp").exists());
        // Un continut necunoscut nu blocheaza pornirea: se revine la `connect`.
        std::fs::write(&path, "sideways\n").unwrap();
        assert_eq!(read_link_mode(&path).unwrap(), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
