//! Configuratiile demo (fara secrete). Caile relative se rezolva fata de
//! directorul curent (radacina workspace-ului `backend/`). URL-ul bazei de
//! date se citeste din variabila de mediu numita in configuratie.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use ahpq_transport::pki::{self, Credentials};
use ahpq_transport::{AuthorizedPeer, TlsSettings};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::msg::Hex32;

/// Fisierele TLS ale unui proces.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsFiles {
    /// Certificatul propriu (PEM).
    pub cert: PathBuf,
    /// Cheia privata (PEM, 0600).
    pub key: PathBuf,
    /// CA-ul de laborator (PEM).
    pub ca: PathBuf,
}

impl TlsFiles {
    /// Construieste setarile mTLS.
    pub fn settings(&self, authorized_peer: AuthorizedPeer, peer_name: &str) -> Result<TlsSettings> {
        Ok(TlsSettings {
            credentials: Credentials::from_pem_files(&self.cert, &self.key)?,
            roots: pki::load_roots(&self.ca)?,
            authorized_peer,
            peer_name: peer_name.to_string(),
        })
    }
}

/// Configuratia unui Security Node.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    /// Numele nodului (`node-a`).
    pub name: String,
    /// Adresa de ascultare AHPQ (numai loopback in demo).
    pub listen: SocketAddr,
    /// Socket-ul Unix de administrare (0600).
    pub admin_socket: PathBuf,
    /// Fisierele TLS.
    pub tls: TlsFiles,
    /// Variabila de mediu cu URL-ul PostgreSQL.
    pub database_url_env: String,
    /// Conexiuni simultane maxime.
    pub max_connections: usize,
    /// Interval minim intre acceptari.
    pub accept_min_interval_ms: u64,
}

/// Un nod din allowlist-ul agentului.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeEndpoint {
    /// Numele nodului; amprenta autorizata se ia din fisierul de pin-uri.
    pub name: String,
    /// Adresa.
    pub addr: SocketAddr,
    /// Numele TLS asteptat.
    pub tls_name: String,
}

/// Identificatori USB permisi.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsbId {
    /// Vendor ID hex.
    pub vendor_id: String,
    /// Product ID hex.
    pub product_id: String,
}

/// Un dispozitiv USB de incredere declarat in configuratia endpoint-ului
/// (inventarul dispozitivelor gestionate livrat odata cu endpoint-ul).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsbTrustSeed {
    /// Identificatorul stick-ului simulat.
    pub stick: String,
    /// Eticheta.
    pub label: String,
    /// Vendor ID hex.
    pub vendor_id: String,
    /// Product ID hex.
    pub product_id: String,
    /// Seria.
    pub serial: String,
}

/// Configuratia unui agent.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Eticheta (`a1`).
    pub name: String,
    /// Director privat (0700): `device_id`, cheie, certificat.
    pub private_dir: PathBuf,
    /// Starea agentului: coada SQLite, socket local, staging, copii de incident.
    pub state_dir: PathBuf,
    /// Singurul director monitorizat.
    pub monitored_dir: PathBuf,
    /// CA-ul de laborator.
    pub ca: PathBuf,
    /// Fisierul cu amprentele autorizate ale nodurilor.
    pub pins_file: PathBuf,
    /// Cele doua noduri, in ordinea preferintei.
    pub nodes: Vec<NodeEndpoint>,
    /// Allowlist-ul USB local (modele: vendor si product).
    pub usb_allowlist: Vec<UsbId>,
    /// Dispozitivele USB de incredere din configuratie (identitate completa,
    /// cu serie). Restul stocului de incredere vine de la nod.
    #[serde(default)]
    pub usb_trusted: Vec<UsbTrustSeed>,
    /// Blocklist-ul URL local versionat.
    pub url_blocklist: PathBuf,
    /// Porneste ascultatorul real de evenimente udev/uevent.
    pub usb_monitor: bool,
    /// Analiza fisierelor: `policy.json` (OWASP), `hash-reputation.json` si
    /// `rules/*.yar` (YARA).
    pub scan_dir: PathBuf,
    /// Unde apar stick-urile simulate ("montate"): `<id>.json` si `<id>/`.
    pub media_dir: PathBuf,
    /// Lista locala de threat intel (EDR-lite, faza 3: regula `c2_connection`);
    /// fara ea regula nu are ce potrivi.
    #[serde(default)]
    pub threat_intel: Option<PathBuf>,
    /// Adresa sursa locala pentru conexiunile catre noduri (optional; gazde
    /// cu mai multe adrese). Identitatea nu depinde de ea.
    #[serde(default)]
    pub source_ip: Option<IpAddr>,
}

impl AgentConfig {
    /// Socket-ul local privat al agentului.
    #[must_use]
    pub fn local_socket(&self) -> PathBuf {
        self.state_dir.join("agent.sock")
    }
}

/// Configuratia resursei protejate.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceConfig {
    /// Numele (`demo-resource`).
    pub name: String,
    /// Adresa HTTPS (numai loopback).
    pub listen: SocketAddr,
    /// Fisierele TLS.
    pub tls: TlsFiles,
    /// Variabila de mediu cu URL-ul PostgreSQL.
    pub database_url_env: String,
}

/// Amprentele autorizate ale serverelor (generate la `demo init`, nesecrete).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pins {
    /// Noduri: nume -> SHA-256(leaf DER).
    pub nodes: BTreeMap<String, Hex32>,
    /// Resursa protejata.
    pub resource: Option<Hex32>,
}

/// Incarca un fisier JSON de configuratie.
pub fn load<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let text = std::fs::read_to_string(path).map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))?;
    serde_json::from_str(&text).map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))
}

/// Demo-ul se leaga numai de loopback.
pub fn require_loopback(addr: &SocketAddr) -> Result<()> {
    if addr.ip().is_loopback() {
        Ok(())
    } else {
        Err(Error::Invalid(format!("{addr}: demo listeners must bind to loopback")))
    }
}

/// URL-ul PostgreSQL din mediu (niciodata din fisiere de configuratie).
pub fn database_url(var: &str) -> Result<String> {
    std::env::var(var).map_err(|_| Error::Invalid(format!("environment variable {var} is not set")))
}
