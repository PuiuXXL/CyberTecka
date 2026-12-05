//! Administrare locala prin socket Unix (etapa 2).
//!
//! Socket-ul are permisiuni 0600 intr-un director 0700, iar fiecare conexiune
//! este acceptata numai daca utilizatorul OS al peer-ului (`SO_PEERCRED`)
//! coincide cu cel al procesului. Nu exista API admin public si nici parole
//! implicite. Protocolul: o linie JSON cerere, o linie JSON raspuns.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::merkle::ManifestEntry;
use crate::msg::{Hex32, UrlVerdict, UsbVerdict};

const MAX_LINE: u64 = 4 * 1024 * 1024;

/// Cereri catre un Security Node.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum NodeRequest {
    /// Inscrie (sau, cu `rotate`, actualizeaza certificatul) unui dispozitiv.
    Enroll {
        /// UUID-ul generat o singura data.
        device_id: Uuid,
        /// Eticheta.
        name: String,
        /// SHA-256 al certificatului autorizat.
        fingerprint: Hex32,
        /// Rotatie administrativa: aceeasi identitate, certificat nou.
        rotate: bool,
    },
    /// Starea tuturor dispozitivelor.
    Status,
    /// Cere agentului un snapshot propus.
    RequestSnapshot {
        /// Dispozitivul (eticheta sau UUID).
        device: String,
    },
    /// Ultimul snapshot complet propus.
    LatestSnapshot {
        /// Dispozitivul.
        device: String,
    },
    /// Aproba explicit un snapshot ca baseline.
    ApproveBaseline {
        /// Dispozitivul.
        device: String,
        /// Snapshot-ul afisat administratorului.
        snapshot_id: Uuid,
        /// Radacina asteptata (refuz la orice diferenta).
        expected_root: Hex32,
    },
    /// Restaureaza ultima versiune aprobata.
    Restore {
        /// Dispozitivul.
        device: String,
    },
    /// Cere agentului o sesiune noua.
    Reconnect {
        /// Dispozitivul.
        device: String,
    },
    /// Rekey administrativ (agentul apeleaza initiatorul AHPQ).
    Rekey {
        /// Dispozitivul.
        device: String,
    },
    /// Marcheaza remedierea demo a incidentelor deschise.
    ResolveIncidents {
        /// Dispozitivul.
        device: String,
    },
    /// Reintegrare administrativa (cu preconditii).
    Reintegrate {
        /// Dispozitivul.
        device: String,
    },
    /// Revocare: blocheaza sesiunile existente si conexiunile noi.
    Revoke {
        /// Dispozitivul.
        device: String,
    },
    /// Comenzile unui dispozitiv.
    Commands {
        /// Dispozitivul.
        device: String,
    },
}

/// Starea unui dispozitiv, asa cum o vede baza de date.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceStatus {
    /// UUID.
    pub device_id: Uuid,
    /// Eticheta.
    pub name: String,
    /// `active` / `revoked`.
    pub enrollment: String,
    /// Starea de securitate.
    pub security_state: String,
    /// `online` / `offline` (separat de starea de securitate).
    pub connectivity: String,
    /// Proprietarul lease-ului activ.
    pub owner_node: Option<String>,
    /// Generatia lease-ului.
    pub generation: Option<i64>,
    /// Inceputul sesiunii curente.
    pub session_started_at: Option<DateTime<Utc>>,
    /// Adresa TCP a agentului in sesiunea curenta (identitatea nu depinde de ea).
    pub peer_addr: Option<String>,
    /// Ultimul heartbeat.
    pub last_heartbeat_at: Option<DateTime<Utc>>,
    /// Radacina observata.
    pub observed_root: Option<Hex32>,
    /// Versiunea baseline aprobata.
    pub baseline_version: Option<i32>,
    /// Radacina aprobata.
    pub baseline_root: Option<Hex32>,
    /// Incidente nerezolvate.
    pub open_incidents: i64,
    /// Ultima restaurare verificata.
    pub restore_verified_at: Option<DateTime<Utc>>,
    /// Coada locala raportata.
    pub queue_depth: Option<i64>,
    /// Epoca AHPQ raportata.
    pub ahpq_epoch: Option<i64>,
}

/// O comanda persistata.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandInfo {
    /// Identificator.
    pub command_id: Uuid,
    /// Actiunea.
    pub action: String,
    /// `pending/sent/acked/failed/expired`.
    pub status: String,
    /// Generatia ultimei trimiteri.
    pub generation: Option<i64>,
    /// Detaliile rezultatului.
    pub detail: Option<String>,
    /// Crearea.
    pub created_at: DateTime<Utc>,
}

/// Raspunsuri ale nodului.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum NodeResponse {
    /// Operatie reusita.
    Done {
        /// Descriere.
        message: String,
        /// Comanda creata, daca exista.
        command_id: Option<Uuid>,
    },
    /// Refuz sau eroare (motiv explicit).
    Refused {
        /// Motivul.
        message: String,
    },
    /// Starea dispozitivelor.
    Status {
        /// Nodul care raspunde.
        node: String,
        /// Dispozitivele.
        devices: Vec<DeviceStatus>,
    },
    /// Snapshot propus.
    Snapshot {
        /// Identificator.
        snapshot_id: Uuid,
        /// Radacina recalculata de server.
        root: Hex32,
        /// Manifestul.
        entries: Vec<ManifestEntry>,
        /// Crearea.
        completed_at: DateTime<Utc>,
    },
    /// Comenzi.
    Commands {
        /// Lista.
        commands: Vec<CommandInfo>,
    },
}

/// Cereri catre socket-ul local al agentului.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentRequest {
    /// Verificare locala a unui URL (fara DNS, fara descarcare).
    UrlCheck {
        /// URL-ul furnizat explicit.
        url: String,
    },
    /// Eveniment USB simulat prin aceeasi normalizare si politica.
    UsbSimulate {
        /// Fixture-ul: `unknown` sau `allowed`.
        fixture: String,
    },
    /// Starea agentului.
    Status,
}

/// Raspunsuri ale agentului.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentResponse {
    /// Verdict URL.
    Url {
        /// Verdictul.
        verdict: UrlVerdict,
        /// Hostname normalizat (gol daca URL-ul este invalid).
        host: String,
        /// Evenimentul pus in coada (raportat prin AHPQ).
        event_id: Uuid,
    },
    /// Verdict USB.
    Usb {
        /// Verdictul.
        verdict: UsbVerdict,
        /// Evenimentul pus in coada.
        event_id: Uuid,
    },
    /// Starea agentului.
    Status {
        /// Identitatea stabila.
        device_id: Uuid,
        /// Nodul conectat.
        node: Option<String>,
        /// Generatia conexiunii.
        generation: Option<i64>,
        /// Radacina observata.
        observed_root: Option<Hex32>,
        /// Evenimente neconfirmate.
        queue_depth: u64,
        /// Evenimente pierdute.
        dropped_events: u64,
        /// Epoca AHPQ.
        ahpq_epoch: u64,
    },
    /// Eroare.
    Error {
        /// Motivul.
        message: String,
    },
}

/// Leaga un socket privat: director 0700, socket 0600.
pub fn bind_private(path: &Path) -> Result<UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()) => std::fs::remove_file(path)?,
        Ok(_) => return Err(Error::Invalid(format!("{} exists and is not a socket", path.display()))),
        Err(_) => {}
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Accepta numai conexiuni de la acelasi utilizator OS.
pub async fn accept_same_user(listener: &UnixListener) -> Result<UnixStream> {
    let me = rustix::process::getuid().as_raw();
    loop {
        let (stream, _) = listener.accept().await?;
        match stream.peer_cred() {
            Ok(cred) if cred.uid() == me => return Ok(stream),
            _ => tracing::warn!("admin socket: rejected connection from another OS user"),
        }
    }
}

async fn read_line<T: DeserializeOwned>(stream: &mut UnixStream) -> Result<T> {
    let mut line = String::new();
    BufReader::new(stream.take(MAX_LINE)).read_line(&mut line).await?;
    if line.is_empty() {
        return Err(Error::Invalid("empty admin message".into()));
    }
    Ok(serde_json::from_str(&line)?)
}

async fn write_line<T: Serialize>(stream: &mut UnixStream, value: &T) -> Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    write_bytes(stream, bytes).await
}

async fn write_bytes(stream: &mut UnixStream, bytes: Vec<u8>) -> Result<()> {
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}

/// Serveste cereri, una per conexiune, numai pentru acelasi utilizator.
pub async fn serve<Req, Resp, H, Fut>(listener: UnixListener, handler: H) -> Result<()>
where
    Req: DeserializeOwned + Send + 'static,
    Resp: Serialize + Send + 'static,
    H: Fn(Req) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = Resp> + Send + 'static,
{
    loop {
        let mut stream = accept_same_user(&listener).await?;
        let handler = handler.clone();
        tokio::spawn(async move {
            let Ok(req) = tokio::time::timeout(Duration::from_secs(5), read_line::<Req>(&mut stream)).await else {
                return;
            };
            match req {
                Ok(req) => {
                    let resp = handler(req).await;
                    if let Ok(mut bytes) = serde_json::to_vec(&resp) {
                        bytes.push(b'\n');
                        let _ = write_bytes(&mut stream, bytes).await;
                    }
                }
                Err(e) => tracing::warn!(error = %e, "admin socket: invalid request"),
            }
        });
    }
}

/// Client: o cerere, un raspuns, cu termen.
pub async fn call<Req: Serialize, Resp: DeserializeOwned>(path: &Path, req: &Req, timeout: Duration) -> Result<Resp> {
    tokio::time::timeout(timeout, async {
        let mut stream = UnixStream::connect(path).await?;
        write_line(&mut stream, req).await?;
        read_line(&mut stream).await
    })
    .await
    .map_err(|_| Error::Timeout("admin request"))?
}
