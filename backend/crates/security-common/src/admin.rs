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
use crate::merkle::{ChangeKind, FileChange};
use crate::msg::{BehaviorVerdict, FileVerdict, Hex32, ProcessRef, ScanCheck, TrustedUsb, UrlVerdict, UsbVerdict};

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
    /// Fluxul numai-citire: jurnalul de audit si telemetria, dupa cursoare.
    /// Fara cursor se intorc cele mai recente intrari.
    Feed {
        /// Ultimul `audit_log.id` vazut.
        after_audit: Option<i64>,
        /// Ultimul `telemetry.id` vazut.
        after_telemetry: Option<i64>,
        /// Numarul maxim de intrari per flux (cel mult [`MAX_FEED`]).
        limit: Option<u32>,
    },
    /// Detaliile unui dispozitiv: conexiune, baseline, incidente, restaurare.
    Detail {
        /// Dispozitivul.
        device: String,
    },
    /// Numai pentru laborator: inchide incidentele deschise, expira comenzile
    /// in asteptare si readuce dispozitivul in `pending`. Nu declara `trusted`:
    /// nodul il promoveaza singur la primul heartbeat cu radacina egala cu
    /// baseline-ul aprobat. Auditat ca `lab_reset`.
    LabReset {
        /// Dispozitivul.
        device: String,
    },
    /// Decizia administratorului: un stick analizat `clean` devine dispozitiv
    /// de incredere pe acest endpoint. Nodul ia identitatea si radacina
    /// continutului din ultimul eveniment `UsbScan` al stick-ului (nu din cerere),
    /// o inregistreaza auditat si trimite agentului lista completa.
    TrustUsb {
        /// Dispozitivul (endpoint-ul).
        device: String,
        /// Identificatorul stick-ului (`[a-z0-9_]`, cel mult 32).
        stick: String,
    },
    /// Ridica lockdown-ul USB al endpoint-ului; refuzat cat timp incidentul
    /// USB malitios este deschis. Numai nodul il poate ridica.
    UsbUnlock {
        /// Dispozitivul.
        device: String,
    },
    /// EDR-lite (faza 2): ordona agentului oprirea unui proces. Numai un proces
    /// numit (`process` sau `lineage`) de o detectie comportamentala a acestui
    /// dispozitiv, de la ultima resetare de laborator; agentul reverifica tot.
    KillProcess {
        /// Dispozitivul.
        device: String,
        /// PID-ul.
        pid: u32,
        /// `starttime` raportat de agent (protectie la reutilizarea PID-ului).
        start_time: u64,
    },
    /// EDR-lite (faza 2): ordona agentului mutarea artefactelor de persistenta
    /// raportate de incidentele `behavior_persistence` deschise in seiful lui.
    RemovePersistence {
        /// Dispozitivul.
        device: String,
    },
    /// EDR-lite (faza 3): ridica izolarea de retea a endpoint-ului; refuzat cat
    /// timp incidentul care a declansat-o este deschis. Numai nodul o poate ridica.
    NetRelease {
        /// Dispozitivul.
        device: String,
    },
}

/// Limita unui raspuns `Feed`, per flux.
pub const MAX_FEED: u32 = 500;

/// O intrare din `audit_log` (decizii si tranzitii persistate).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    /// Identificator monoton.
    pub id: i64,
    /// Timpul bazei de date.
    pub at: DateTime<Utc>,
    /// Cine a produs intrarea (nod sau administrator).
    pub actor: String,
    /// Dispozitivul, daca exista.
    pub device_id: Option<Uuid>,
    /// Actiunea.
    pub action: String,
    /// Detalii structurate.
    pub detail: serde_json::Value,
}

/// O observatie din `telemetry` (operatii reale, metadate publice).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryEntry {
    /// Identificator monoton.
    pub id: i64,
    /// Momentul observarii.
    pub at: DateTime<Utc>,
    /// Procesul care a observat.
    pub node: String,
    /// Dispozitivul.
    pub device_id: Option<Uuid>,
    /// Conexiunea (corelare cu sesiunea).
    pub connection_id: Option<Uuid>,
    /// Tipul observatiei.
    pub kind: String,
    /// Detalii structurate.
    pub detail: serde_json::Value,
}

/// Conexiunea care detine lease-ul activ.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionInfo {
    /// Identificator.
    pub connection_id: Uuid,
    /// Nodul.
    pub node: String,
    /// Generatia lease-ului.
    pub generation: i64,
    /// Inceputul.
    pub started_at: DateTime<Utc>,
    /// Adresa agentului.
    pub peer_addr: Option<String>,
    /// Epoca AHPQ raportata.
    pub ahpq_epoch: i64,
    /// Prefixul identificatorului public al sesiunii AHPQ.
    pub ahpq_session: Option<String>,
    /// Suita TLS negociata.
    pub tls_suite: Option<String>,
    /// Grupul de schimb de chei TLS negociat.
    pub tls_group: Option<String>,
    /// Generatia ratchet-ului agent -> nod, in epoca curenta.
    pub gen_agent_to_node: Option<i64>,
    /// Generatia ratchet-ului nod -> agent, in epoca curenta.
    pub gen_node_to_agent: Option<i64>,
}

/// Baseline-ul aprobat curent, cu manifestul complet.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineInfo {
    /// Versiunea.
    pub version: i32,
    /// Snapshot-ul aprobat.
    pub snapshot_id: Uuid,
    /// Radacina aprobata.
    pub root: Hex32,
    /// Aprobarea.
    pub approved_at: DateTime<Utc>,
    /// Cine a aprobat.
    pub approved_by: String,
    /// Dimensiunea totala.
    pub total_size: i64,
    /// Manifestul.
    pub entries: Vec<ManifestEntry>,
}

/// Un incident, cu evenimentul care l-a deschis.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentInfo {
    /// Identificator.
    pub incident_id: Uuid,
    /// Tipul (`unapproved_change`, `unsafe_entry`, `usb_unknown`, `url_blocked`).
    pub kind: String,
    /// Deschiderea.
    pub created_at: DateTime<Utc>,
    /// Remedierea.
    pub resolved_at: Option<DateTime<Utc>>,
    /// Cine a marcat remedierea.
    pub resolved_by: Option<String>,
    /// Evenimentul sursa.
    pub event_id: Uuid,
    /// Momentul evenimentului la agent.
    pub occurred_at: DateTime<Utc>,
    /// Continutul evenimentului (`EventKind`).
    pub event: serde_json::Value,
}

/// Ultima comanda de restaurare.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreInfo {
    /// Comanda.
    pub command_id: Uuid,
    /// `pending/sent/acked/failed/expired`.
    pub status: String,
    /// Rezultatul raportat.
    pub detail: Option<String>,
    /// Versiunea baseline restaurata.
    pub version: i32,
    /// Fisiere in baseline.
    pub file_count: u32,
    /// Octeti in baseline.
    pub total_size: u64,
    /// Crearea comenzii.
    pub created_at: DateTime<Utc>,
    /// Ultima trimitere catre agent.
    pub sent_at: Option<DateTime<Utc>>,
    /// Rezultatul final.
    pub completed_at: Option<DateTime<Utc>>,
    /// Fisierele neaprobate sterse (din audit).
    pub removed: Vec<String>,
}

/// Detaliile unui dispozitiv.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceDetail {
    /// UUID.
    pub device_id: Uuid,
    /// Eticheta.
    pub name: String,
    /// Starea de securitate.
    pub security_state: String,
    /// Ultima schimbare de stare.
    pub state_changed_at: DateTime<Utc>,
    /// Conexiunea lease-ului activ.
    pub connection: Option<ConnectionInfo>,
    /// Baseline-ul aprobat.
    pub baseline: Option<BaselineInfo>,
    /// Incidentele (cele mai recente intai).
    pub incidents: Vec<IncidentInfo>,
    /// Ultima restaurare.
    pub restore: Option<RestoreInfo>,
    /// Preconditiile de reintegrare neindeplinite; `None` daca dispozitivul
    /// nu este blocat.
    pub reintegration_blockers: Option<Vec<String>>,
    /// Ultimele analize de fisiere (cele mai recente intai), de la ultima
    /// resetare de laborator.
    #[serde(default)]
    pub file_scans: Vec<FileScanInfo>,
    /// Versiunile baseline-ului (cele mai recente intai), cu caile aprobate.
    #[serde(default)]
    pub baseline_history: Vec<BaselineVersionInfo>,
    /// Lockdown-ul USB inregistrat de nod, daca este in vigoare.
    #[serde(default)]
    pub usb_lockdown: Option<UsbLockdownInfo>,
    /// Stocul de incredere USB decis pe nod.
    #[serde(default)]
    pub usb_trusted: Vec<TrustedUsb>,
    /// Ultimele detectii comportamentale (`EventKind::Behavior`), cele mai recente
    /// intai, de la ultima resetare de laborator.
    #[serde(default)]
    pub behaviors: Vec<FileScanInfo>,
    /// Izolarea de retea inregistrata de nod, daca este in vigoare (faza 3).
    #[serde(default)]
    pub net_isolation: Option<NetIsolationInfo>,
    /// Conexiunile refuzate in timpul izolarii (`EventKind::NetRefused`), cele mai
    /// recente intai, de la ultima resetare de laborator.
    #[serde(default)]
    pub net_refused: Vec<FileScanInfo>,
}

/// Izolarea de retea a gazdei, asa cum o vede nodul (simulata: agentul opreste
/// procesele din perimetru care deschid alte conexiuni decat catre noduri).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetIsolationInfo {
    /// Momentul declansarii (la agent).
    pub since: DateTime<Utc>,
    /// Evenimentul `Behavior` care a declansat-o.
    pub event_id: Uuid,
    /// Regula detectiei (`c2_connection`, `beaconing`).
    pub rule_id: Option<String>,
    /// Ce a raportat agentul in ultimul heartbeat (`None` = inca nimic).
    pub reported_by_agent: Option<bool>,
    /// O cerere de ridicare asteapta agentul.
    pub release_pending: bool,
}

/// Lockdown-ul USB, asa cum il vede nodul.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsbLockdownInfo {
    /// Momentul declansarii (la agent).
    pub since: DateTime<Utc>,
    /// Evenimentul `UsbScan` care l-a declansat.
    pub event_id: Uuid,
    /// Ce a raportat agentul in ultimul heartbeat (`None` = inca nimic).
    pub reported_by_agent: Option<bool>,
    /// O cerere de ridicare asteapta agentul.
    pub unlock_pending: bool,
}

/// O versiune aprobata a baseline-ului.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineVersionInfo {
    /// Versiunea.
    pub version: i32,
    /// Radacina aprobata.
    pub root: Hex32,
    /// Aprobarea.
    pub approved_at: DateTime<Utc>,
    /// Administratorul sau politica.
    pub approved_by: String,
    /// Caile fisierelor aprobate.
    pub paths: Vec<String>,
}

/// Un eveniment raportat de agent, asa cum l-a inregistrat nodul: analiza unui
/// fisier (`EventKind::FileScan`) sau o detectie comportamentala (`EventKind::Behavior`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileScanInfo {
    /// Evenimentul.
    pub event_id: Uuid,
    /// Momentul analizei la agent.
    pub occurred_at: DateTime<Utc>,
    /// Primirea pe nod.
    pub received_at: DateTime<Utc>,
    /// Continutul evenimentului.
    pub event: serde_json::Value,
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
    /// Ultima schimbare a starii de securitate.
    pub state_changed_at: DateTime<Utc>,
    /// Conexiunea lease-ului activ.
    pub connection_id: Option<Uuid>,
    /// Generatia ratchet-ului agent -> nod, in epoca curenta.
    pub gen_agent_to_node: Option<i64>,
    /// Generatia ratchet-ului nod -> agent, in epoca curenta.
    pub gen_node_to_agent: Option<i64>,
    /// EDR-lite: procese semnalate care inca ruleaza, din ultimul heartbeat.
    #[serde(default)]
    pub flagged_processes: Option<i64>,
    /// EDR-lite: artefacte de persistenta semnalate si neindepartate, din ultimul heartbeat.
    #[serde(default)]
    pub persistence_pending: Option<i64>,
    /// EDR-lite (faza 3): izolarea de retea inregistrata de nod, de cand (`None` = neizolat).
    #[serde(default)]
    pub net_isolated_since: Option<DateTime<Utc>>,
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
    /// Fluxul numai-citire.
    Feed {
        /// Nodul care raspunde.
        node: String,
        /// Audit, crescator dupa `id`.
        audit: Vec<AuditEntry>,
        /// Telemetrie, crescator dupa `id`.
        telemetry: Vec<TelemetryEntry>,
    },
    /// Detaliile unui dispozitiv.
    Detail {
        /// Detaliile.
        detail: Box<DeviceDetail>,
    },
}

/// Ce i s-a cerut agentului: sa tina o sesiune cu un nod sau sa ramana
/// neconectat. Decizia apartine operatorului endpoint-ului (socket-ul local)
/// si se pastreaza la repornirea procesului.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkMode {
    /// Deschide si mentine o sesiune mTLS + AHPQ (cu failover intre noduri).
    Connect,
    /// Nicio conexiune; monitorizarea locala continua, evenimentele asteapta in coada.
    Standby,
}

impl LinkMode {
    /// Numele folosit in fisierul de stare si in raspunsuri.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            LinkMode::Connect => "connect",
            LinkMode::Standby => "standby",
        }
    }

    /// Inversul lui [`LinkMode::as_str`].
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "connect" => Some(LinkMode::Connect),
            "standby" => Some(LinkMode::Standby),
            _ => None,
        }
    }
}

/// Cereri catre socket-ul local al agentului.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentRequest {
    /// Deschide sesiunea cu primul nod care raspunde (idempotent).
    Connect,
    /// Inchide sesiunea (CLOSE AHPQ) si ramane neconectat (idempotent).
    Disconnect,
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
    /// Manifestul observat la ultima scanare reusita (cai, dimensiuni, hash-uri).
    Manifest,
    /// Numai pentru laborator: ramane neconectat, rescaneaza directorul si
    /// goleste coada locala (evenimentele de dinaintea resetarii nu mai pleaca).
    LabReset,
    /// Ultimele scanari care au schimbat directorul, cu tot rationamentul.
    ScanTraces,
    /// Un stick simulat a fost "conectat": descriptorul `<media_dir>/<stick>.json`
    /// si continutul `<media_dir>/<stick>/`, citite fara executie.
    UsbAttach {
        /// Identificatorul stick-ului (`[a-z0-9_]`, cel mult 32).
        stick: String,
    },
    /// Stick-ul simulat a fost scos.
    UsbDetach {
        /// Identificatorul stick-ului.
        stick: String,
    },
    /// Inventarul hardware curent si arborele lui Merkle.
    Hardware,
    /// EDR-lite (faza 2): tabela proceselor din perimetrul endpoint-ului, cu
    /// procesele semnalate, oprirea lor si artefactele de persistenta.
    Processes,
}

/// Un manifest si radacina lui Merkle.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestView {
    /// Radacina calculata de agent.
    pub root: Hex32,
    /// Intrarile (cale, dimensiune, hash).
    pub entries: Vec<ManifestEntry>,
}

/// Analiza unui fisier, asa cum a facut-o agentul (acelasi continut ca
/// evenimentul `FileScan` trimis nodului).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceAnalysis {
    /// Evenimentul `FileScan` pus in coada.
    pub event_id: Uuid,
    /// Calea.
    pub path: String,
    /// Adaugat sau modificat.
    pub change: ChangeKind,
    /// Dimensiunea.
    pub size: u64,
    /// `SHA256(continut)`.
    pub sha256: Hex32,
    /// Verdictul.
    pub verdict: FileVerdict,
    /// Verificarile, in ordinea etapelor.
    pub checks: Vec<ScanCheck>,
    /// Mutat in seiful de carantina.
    pub contained: bool,
    /// Durata analizei (citire, OWASP, hash, YARA, izolare), in microsecunde.
    pub duration_us: u64,
}

/// Un dispozitiv din inventarul hardware al agentului.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareDevice {
    /// Identificatorul stick-ului simulat.
    pub id: String,
    /// Eticheta afisata.
    pub label: String,
    /// Vendor ID.
    pub vendor_id: String,
    /// Product ID.
    pub product_id: String,
    /// Seria.
    pub serial: Option<String>,
    /// Producatorul declarat.
    pub manufacturer: String,
    /// Produsul declarat.
    pub product: String,
    /// Interfetele declarate.
    pub interfaces: Vec<String>,
    /// Calea frunzei in inventar.
    pub leaf_path: String,
    /// Radacina Merkle a continutului.
    pub content_root: Hex32,
    /// Fisierele.
    pub files: u32,
    /// Verdictul analizei.
    pub verdict: FileVerdict,
    /// Conectarea.
    pub attached_at: DateTime<Utc>,
    /// Identitatea este in stocul de incredere al endpoint-ului.
    #[serde(default)]
    pub known: bool,
}

/// Lockdown-ul USB al agentului ("comunicarea USB taiata"). Simulat: o stare
/// persistata a agentului; pe o gazda reala ar corespunde dezautorizarii
/// porturilor (`authorized=0`) sau unei reguli USBGuard `block`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsbLockdown {
    /// Momentul declansarii.
    pub since: DateTime<Utc>,
    /// Evenimentul `UsbScan` care l-a declansat.
    pub event_id: Uuid,
    /// Dispozitivul malitios (eticheta).
    pub device: String,
    /// Motivul (verificarile esuate).
    pub reason: String,
}

/// Ce s-a intamplat cu un stick conectat.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbOutcome {
    /// Analizat si ramas conectat.
    #[default]
    Attached,
    /// Malitios: scos automat de agent; lockdown USB.
    Ejected,
    /// Refuzat: lockdown USB in vigoare; doar identificat.
    Refused,
    /// Scos la cerere.
    Detached,
}

/// Partea specifica USB a unei urme: dispozitivul, continutul si verificarile lui.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaTrace {
    /// Dispozitivul.
    pub device: HardwareDevice,
    /// Continutul (manifestul si radacina lui).
    pub content: ManifestView,
    /// Verificarile dispozitivului (identitate, interfete, structura).
    pub device_checks: Vec<ScanCheck>,
    /// Ultima data cand acelasi dispozitiv (vid, pid, serie) a fost vazut si radacina continutului atunci.
    pub seen_before: Option<(DateTime<Utc>, Hex32)>,
    /// Evenimentul `UsbScan` (sau `UsbRefused`).
    pub event_id: Uuid,
    /// Identitatea este in stocul de incredere al endpoint-ului.
    #[serde(default)]
    pub known: bool,
    /// Ultima radacina a continutului analizata `clean` pentru acest dispozitiv.
    #[serde(default)]
    pub verified: Option<(DateTime<Utc>, Hex32)>,
    /// Continut egal cu cel verificat: fisierele nu au mai fost analizate.
    #[serde(default)]
    pub fast_path: bool,
    /// Scos automat de agent (verdict `malicious`); `after_containment` este inventarul de dupa.
    #[serde(default)]
    pub ejected: bool,
    /// Lockdown-ul USB declansat de acest dispozitiv sau care l-a refuzat.
    #[serde(default)]
    pub lockdown: Option<UsbLockdown>,
}

/// Ce a produs o urma de scanare.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceCause {
    /// O schimbare vazuta in directorul monitorizat.
    #[default]
    Change,
    /// O restaurare aplicata de agent (continutul aprobat, verificat dupa hash).
    Restore,
    /// Un dispozitiv USB conectat (inventarul hardware si continutul lui).
    UsbAttached,
    /// Un dispozitiv USB deconectat.
    UsbDetached,
    /// Un dispozitiv USB refuzat in timpul lockdown-ului (doar identificat).
    UsbRefused,
    /// O schimbare in directorul monitorizat dupa care o regula comportamentala
    /// (EDR-lite) a raportat o detectie; `behavior` descrie rationamentul.
    Behavior,
    /// O conexiune deschisa in timpul izolarii de retea: procesul a fost oprit
    /// (faza 3); `refused` descrie conexiunea si oprirea.
    NetRefused,
}

/// Rationamentul unei detectii comportamentale, pentru consola: regula, verdictul,
/// dovezile, raspunsul local si, pentru regulile de tip val (ransomware), fisierele
/// vazute in fereastra. Limitat: cel mult [`crate::limits::MAX_REPORTED_CHANGES`] fisiere.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BehaviorTrace {
    /// Evenimentul `Behavior` pus in coada.
    pub event_id: Uuid,
    /// Regula (`ransomware`).
    pub rule_id: String,
    /// Titlul regulii.
    pub title: String,
    /// Tehnicile MITRE ATT&CK.
    pub mitre: Vec<String>,
    /// Verdictul.
    pub verdict: BehaviorVerdict,
    /// Dovezile (acelasi text ca in eveniment).
    pub evidence: Vec<String>,
    /// Ce a facut agentul local (acelasi text ca in eveniment).
    pub response: Vec<String>,
    /// Procesul atribuit (`None` = neatribuit).
    #[serde(default)]
    pub process: Option<ProcessRef>,
    /// Pentru regulile de tip val: fereastra, pragurile si fisierele vazute.
    #[serde(default)]
    pub burst: Option<BurstTrace>,
    /// Faza 2: procesul (linia lui), tinta executata, verificarile regulii una cate
    /// una, atribuirea, oprirea locala si artefactele de persistenta.
    #[serde(default)]
    pub activity: Option<ProcessActivity>,
}

/// Starea unui proces din tabela agentului.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcState {
    /// Ruleaza.
    Running,
    /// A iesit singur.
    Exited,
    /// Oprit cu SIGKILL de agent (local sau la ordinul nodului).
    Killed,
}

/// Rolul unui proces intr-o detectie.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlagRole {
    /// Procesul pe care s-a declansat regula (shell-ul, scriptul rulat, scriitorul fisierelor criptate).
    Actor,
    /// Un stramos din perimetru al procesului semnalat (de exemplu vizualizatorul de documente).
    Parent,
    /// Procesul atribuit ca autor al fisierelor (persistenta).
    Writer,
}

/// O regula care a semnalat procesul.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessFlag {
    /// Regula.
    pub rule_id: String,
    /// Verdictul.
    pub verdict: BehaviorVerdict,
    /// Tehnicile MITRE ATT&CK.
    pub mitre: Vec<String>,
    /// Evenimentul `Behavior`.
    pub event_id: Uuid,
    /// Rolul procesului.
    pub role: FlagRole,
    /// Momentul detectiei.
    pub at: DateTime<Utc>,
}

/// Oprirea unui proces.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillRecord {
    /// Momentul.
    pub at: DateTime<Utc>,
    /// `agent` (prevenire locala) sau `node` (comanda nodului).
    pub by: String,
    /// Regula care a cerut oprirea.
    pub rule_id: Option<String>,
    /// Semnalul (`SIGKILL`).
    pub signal: String,
    /// Detalii.
    pub detail: String,
}

/// Un proces din perimetrul endpoint-ului (laborator: marcat cu
/// `CYBERTECKA_ENDPOINT=<endpoint>`, acelasi utilizator OS, plus descendentii).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessInfo {
    /// PID-ul.
    pub pid: u32,
    /// PID-ul parintelui (la ultima observatie).
    pub ppid: u32,
    /// `starttime` din `/proc/<pid>/stat` (tick-uri de la boot).
    pub start_time: u64,
    /// Pornirea, calculata din `btime` si `starttime`.
    pub started_at: Option<DateTime<Utc>>,
    /// Utilizatorul OS (real).
    pub uid: u32,
    /// Numele: `argv[0]` fara director (altfel `comm`).
    pub name: String,
    /// `readlink /proc/<pid>/exe`.
    pub exe: Option<String>,
    /// `SHA256` al executabilului (`None` cat se calculeaza sau daca e prea mare).
    pub exe_sha256: Option<Hex32>,
    /// Linia de comanda (NUL -> spatiu), trunchiata.
    pub cmdline: Option<String>,
    /// Directorul curent.
    pub cwd: Option<String>,
    /// Poarta el insusi marcajul endpoint-ului (altfel: numai descendent al unui proces marcat).
    pub marked: bool,
    /// Starea.
    pub state: ProcState,
    /// Iesirea sau oprirea.
    pub ended_at: Option<DateTime<Utc>>,
    /// Regulile care l-au semnalat.
    #[serde(default)]
    pub flags: Vec<ProcessFlag>,
    /// Oprirea, daca agentul l-a oprit.
    #[serde(default)]
    pub kill: Option<KillRecord>,
    /// Faza 3: conexiunile procesului vazute de senzorul de retea (cele deschise
    /// intai, apoi cele mai recente; cel mult [`MAX_PROC_CONNECTIONS`]).
    #[serde(default)]
    pub connections: Vec<NetConnection>,
    /// Faza 3: destinatiile conexiunilor iesite, cu numaratoarea lor (cel mult
    /// [`MAX_PROC_CONNECTIONS`], cele mai recente intai).
    #[serde(default)]
    pub destinations: Vec<NetDestination>,
}

/// Conexiuni (si destinatii) afisate per proces.
pub const MAX_PROC_CONNECTIONS: usize = 8;

/// O conexiune a unui proces din perimetru, vazuta in `/proc/net/{tcp,tcp6,udp,udp6}`
/// si atribuita dupa inode-ul socket-ului din `/proc/<pid>/fd` (faza 3).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetConnection {
    /// `tcp`, `tcp6`, `udp` sau `udp6`.
    pub proto: String,
    /// Adresa locala (`ip:port`).
    pub local: String,
    /// Adresa de la distanta (`ip:port`; `0.0.0.0:0` pentru un socket in ascultare).
    pub remote: String,
    /// Starea TCP (`established`, `syn_sent`, `listen`...) sau `bound`/`connected` pentru UDP.
    pub state: String,
    /// `outbound` (deschisa de proces), `inbound` (acceptata) sau `listen`.
    pub direction: String,
    /// Inode-ul socket-ului (distinge conexiunile succesive).
    pub inode: u64,
    /// Prima observare.
    pub first_seen: DateTime<Utc>,
    /// Ultima observare.
    pub last_seen: DateTime<Utc>,
    /// Inca deschisa la ultima esantionare.
    pub open: bool,
    /// Eticheta intrarii din lista de threat intel, daca destinatia (sau, pentru
    /// un socket in ascultare, adresa locala) se potriveste.
    #[serde(default)]
    pub ioc: Option<String>,
    /// Destinatia este un Security Node (permis si in izolare).
    #[serde(default)]
    pub node: bool,
    /// Deschisa in timpul izolarii: procesul a fost oprit.
    #[serde(default)]
    pub refused: bool,
}

/// O destinatie a conexiunilor iesite ale unui proces, cu numaratoarea in timp.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetDestination {
    /// `ip:port`.
    pub remote: String,
    /// Conexiuni distincte vazute (socket-uri diferite).
    pub connections: u32,
    /// Prima conexiune.
    pub first_seen: DateTime<Utc>,
    /// Ultima conexiune.
    pub last_seen: DateTime<Utc>,
    /// Eticheta threat intel, daca exista.
    #[serde(default)]
    pub ioc: Option<String>,
    /// Intervalul mediu dintre conexiuni, in milisecunde (cel putin doua conexiuni).
    #[serde(default)]
    pub mean_interval_ms: Option<u64>,
    /// Jitter-ul (abaterea standard / media), daca exista cel putin trei conexiuni.
    #[serde(default)]
    pub jitter: Option<f64>,
}

/// O intrare din lista de threat intel a laboratorului care s-a potrivit.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IocMatch {
    /// Indicatorul (`ip:port` sau `ip`).
    pub indicator: String,
    /// Eticheta (`lab C2 (inert)`).
    pub label: String,
    /// Tehnicile MITRE ATT&CK declarate de intrare.
    pub mitre: Vec<String>,
    /// Nota intrarii.
    #[serde(default)]
    pub note: Option<String>,
    /// Sursa listei si versiunea ei.
    pub source: String,
    /// Intrarile verificate.
    pub entries: u32,
}

/// Statisticile intervalelor dintre conexiunile unui proces catre aceeasi
/// destinatie (regula `beaconing`), cu pragurile regulii.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeaconStats {
    /// Conexiuni distincte in fereastra.
    pub connections: u32,
    /// Pragul: conexiuni cerute.
    pub min_connections: u32,
    /// Fereastra, in milisecunde.
    pub window_ms: u64,
    /// Intervalele dintre conexiuni (prima observare a fiecarui socket), in milisecunde.
    pub intervals_ms: Vec<u64>,
    /// Media intervalelor.
    pub mean_ms: u64,
    /// Abaterea standard a intervalelor.
    pub stddev_ms: u64,
    /// Jitter-ul: abaterea standard / media.
    pub jitter: f64,
    /// Pragul jitter-ului.
    pub max_jitter: f64,
    /// Intervalul mediu minim acceptat.
    pub min_interval_ms: u64,
    /// Intervalul mediu maxim acceptat.
    pub max_interval_ms: u64,
    /// Rezolutia masurarii (intervalul de esantionare al senzorului).
    pub resolution_ms: u64,
    /// Toate conditiile sunt indeplinite.
    pub regular: bool,
}

/// Izolarea de retea simulata a gazdei, asa cum o aplica agentul: o stare
/// persistata; cat dureaza, orice proces din perimetru care deschide o conexiune
/// catre altceva decat Security Nodes este oprit si raportat. Pe o gazda reala ar
/// corespunde unor reguli de firewall (nftables, WFP) care permit numai nodurile;
/// aici nimic din firewall-ul sistemului nu se atinge (fara root).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetIsolation {
    /// Momentul declansarii.
    pub since: DateTime<Utc>,
    /// Evenimentul `Behavior` care a declansat-o.
    pub event_id: Uuid,
    /// Regula detectiei.
    pub rule_id: String,
    /// Motivul (destinatia, eticheta).
    pub reason: String,
    /// Destinatiile permise in continuare (Security Nodes, `ip:port`).
    pub allowed: Vec<String>,
}

/// Partea de retea a unei detectii (regulile `c2_connection`, `beaconing`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetActivity {
    /// Destinatia (`ip:port`).
    pub destination: String,
    /// Conexiunile procesului catre ea (cele mai vechi intai; cel mult 16).
    pub connections: Vec<NetConnection>,
    /// Intrarea de threat intel potrivita (`None` = nicio intrare).
    pub ioc: Option<IocMatch>,
    /// Lista verificata: sursa, versiunea, intrarile.
    pub intel: String,
    /// Statisticile intervalelor (regula `beaconing`, sau pentru context).
    pub beacon: Option<BeaconStats>,
    /// Izolarea de retea angajata (sau deja in vigoare) de aceasta detectie.
    pub isolation: Option<NetIsolation>,
}

/// Senzorul de retea, pentru consola: esantionarea si lista de threat intel.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetSensorInfo {
    /// Intervalul de esantionare, in milisecunde.
    pub poll_ms: u64,
    /// Sursa listei de threat intel si versiunea ei.
    pub intel: String,
    /// Intrarile (`indicator · eticheta`; cel mult 16).
    pub entries: Vec<String>,
    /// Perimetrul si limitele senzorului, explicate (engleza).
    pub scope: String,
}

/// O conexiune refuzata in timpul izolarii: conexiunea, procesul, oprirea.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetRefusedTrace {
    /// Evenimentul `NetRefused`.
    pub event_id: Uuid,
    /// Conexiunea.
    pub connection: NetConnection,
    /// Linia procesului: cel mai vechi stramos intai, procesul ultimul.
    pub lineage: Vec<ProcessInfo>,
    /// Izolarea in vigoare.
    pub isolation: NetIsolation,
    /// Oprirea.
    pub kill: KillOutcome,
}

/// Starea unui artefact de persistenta semnalat.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactState {
    /// Inca in directorul home de laborator.
    Present,
    /// Mutat in seiful de carantina (un fisier de pornire modificat a revenit la continutul initial).
    Removed,
}

/// Un artefact de persistenta (relativ la directorul home de laborator al endpoint-ului).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistenceItem {
    /// Calea relativa (`.bashrc`, `.config/autostart/x.desktop`).
    pub path: String,
    /// Mecanismul (`Shell startup file`, `XDG autostart entry`, `systemd user unit`, `Cron table`).
    pub mechanism: String,
    /// Tehnica MITRE ATT&CK.
    pub mitre: String,
    /// Adaugat sau modificat.
    pub change: ChangeKind,
    /// `SHA256(continut)`.
    pub sha256: Hex32,
    /// Dimensiunea.
    pub size: u64,
    /// Primele linii semnificative (cel mult 200 de caractere).
    pub excerpt: Option<String>,
    /// Momentul observarii.
    pub seen_at: DateTime<Utc>,
    /// Evenimentul `Behavior` care l-a raportat.
    pub event_id: Option<Uuid>,
    /// Starea.
    pub state: ArtifactState,
    /// Mutarea in seif.
    pub removed_at: Option<DateTime<Utc>>,
}

/// Tabela proceselor unui endpoint.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessTable {
    /// Endpoint-ul (marcajul cautat).
    pub endpoint: String,
    /// Ultima esantionare.
    pub sampled_at: DateTime<Utc>,
    /// Intervalul de esantionare, in milisecunde.
    pub poll_ms: u64,
    /// Perimetrul si limitele, explicate (text in engleza).
    pub scope: String,
    /// Procesele: cele care ruleaza intai (dupa pornire), apoi cele incheiate (cele mai noi intai).
    pub processes: Vec<ProcessInfo>,
    /// Artefactele de persistenta semnalate.
    #[serde(default)]
    pub persistence: Vec<PersistenceItem>,
    /// Faza 3: izolarea de retea aplicata acum de agent.
    #[serde(default)]
    pub isolation: Option<NetIsolation>,
    /// Faza 3: senzorul de retea (esantionarea, lista de threat intel).
    #[serde(default)]
    pub network: Option<NetSensorInfo>,
    /// Senzorul oprit (fail-closed), cu motivul: de exemplu directorul de laborator
    /// neconfirmat, deci nicio oprire si niciun perimetru de procese.
    #[serde(default)]
    pub error: Option<String>,
}

/// Fisierul executat de un proces (regula `exec_from_writable`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecTarget {
    /// Calea absoluta.
    pub path: String,
    /// `monitored`, `media` sau `other`.
    pub location: String,
    /// Calea relativa la acel director.
    pub relative: Option<String>,
    /// `executable` sau `interpreter argument`.
    pub via: String,
    /// Interpretorul (pentru un script).
    pub interpreter: Option<String>,
    /// `SHA256(continut)`.
    pub sha256: Option<Hex32>,
    /// Dimensiunea.
    pub size: Option<u64>,
    /// Secunde de la aparitia sau ultima schimbare a fisierului.
    pub age_s: Option<f64>,
    /// Verdictul analizei fisierului.
    pub analysis: Option<FileVerdict>,
    /// Mutat in seiful de carantina.
    pub contained: bool,
    /// Stick-ul (pentru mediu amovibil).
    #[serde(default)]
    pub stick: Option<String>,
    /// Verdictul stick-ului.
    #[serde(default)]
    pub stick_verdict: Option<FileVerdict>,
}

/// O verificare a regulii, in ordine.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleCheck {
    /// Identificator (`exec.location`, `doc.parent`...).
    pub id: String,
    /// Titlul.
    pub title: String,
    /// Conditia este indeplinita.
    pub matched: bool,
    /// Ce s-a vazut.
    pub detail: String,
    /// Tehnicile MITRE ATT&CK legate de conditie.
    #[serde(default)]
    pub mitre: Vec<String>,
}

/// Un proces vizat de o oprire.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillTarget {
    /// PID-ul.
    pub pid: u32,
    /// `starttime`.
    pub start_time: u64,
    /// Numele.
    pub name: String,
    /// `killed`, `refused` sau `gone`.
    pub outcome: String,
    /// Motivul.
    pub detail: String,
}

/// Raspunsul local: oprirea unui proces si a descendentilor lui marcati.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillOutcome {
    /// Momentul.
    pub at: DateTime<Utc>,
    /// `agent` sau `node`.
    pub by: String,
    /// Semnalul.
    pub signal: String,
    /// Procesele vizate (radacina intai).
    pub targets: Vec<KillTarget>,
    /// Rezumat.
    pub summary: String,
}

/// Partea de proces a unei urme comportamentale.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessActivity {
    /// Linia procesului: cel mai vechi stramos din perimetru intai, procesul ultimul.
    pub lineage: Vec<ProcessInfo>,
    /// Fisierul executat (regula `exec_from_writable`).
    pub target: Option<ExecTarget>,
    /// Verificarile regulii, una cate una.
    pub checks: Vec<RuleCheck>,
    /// Cum a fost atribuit procesul (regulile pe fisiere).
    pub attribution: Option<String>,
    /// Oprirea locala (`None`: fara oprire, de exemplu un verdict `suspicious`).
    pub kill: Option<KillOutcome>,
    /// Artefactele de persistenta (regula `persistence`).
    #[serde(default)]
    pub persistence: Vec<PersistenceItem>,
    /// Faza 3: conexiunile, threat intel, intervalele si izolarea (regulile de retea).
    #[serde(default)]
    pub network: Option<NetActivity>,
}

/// Valul de schimbari vazut de o regula cu fereastra glisanta.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BurstTrace {
    /// Fereastra regulii, in milisecunde.
    pub window_ms: u64,
    /// Fisiere existente afectate (rescrise, redenumite sau sterse) cerute pentru un val.
    pub min_files: u32,
    /// Fisiere scrise cu dovezi de criptare cerute pentru verdictul `malicious`.
    pub min_evidence: u32,
    /// Pragul entropiei, in biti pe octet.
    pub entropy_threshold: f64,
    /// Dimensiunea minima pentru care entropia se judeca.
    pub entropy_min_bytes: u64,
    /// Prima schimbare din fereastra.
    pub first_at: DateTime<Utc>,
    /// Ultima schimbare din fereastra.
    pub last_at: DateTime<Utc>,
    /// Fisiere existente afectate in fereastra.
    pub affected: u32,
    /// Fisiere scrise cu dovezi de criptare (entropie sau extensie de ransomware).
    pub evidence_files: u32,
    /// Fisierele vazute in fereastra, in ordinea observarii (cel mult [`crate::limits::MAX_REPORTED_CHANGES`]).
    pub files: Vec<BurstFile>,
}

/// Un fisier vazut de regula de tip val.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BurstFile {
    /// Calea relativa.
    pub path: String,
    /// Adaugat, modificat sau sters.
    pub change: ChangeKind,
    /// Scanarea care l-a vazut.
    pub at: DateTime<Utc>,
    /// Dimensiunea continutului nou.
    pub size: Option<u64>,
    /// Entropia continutului nou, in biti pe octet.
    pub entropy: Option<f64>,
    /// Continutul pare criptat (entropie peste prag, fara o semnatura de format comprimat).
    pub encrypted: bool,
    /// Semnatura de format comprimat sau media care a scutit fisierul de judecata entropiei.
    pub container: Option<String>,
    /// Fisierul existent din care pare redenumit (aceeasi cale plus o extensie, sau alta extensie).
    pub renamed_from: Option<String>,
    /// Extensie tipica de ransomware (`.locked`, `.enc`, ...).
    pub ransom_extension: bool,
    /// Nume tipic de nota de rascumparare (`README_DECRYPT*`, `HOW_TO_RECOVER*`, ...).
    pub ransom_note: bool,
    /// Verdictul analizei fisierului (OWASP, hash, YARA, entropie), daca a fost analizat.
    pub verdict: Option<FileVerdict>,
    /// Mutat in seiful de carantina al agentului.
    pub contained: bool,
}

/// O scanare care a schimbat directorul monitorizat: datele pe care consola
/// le reda pas cu pas (manifeste si verificari, niciodata continutul fisierelor).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanTrace {
    /// Identificator.
    pub id: Uuid,
    /// Inceputul scanarii.
    pub at: DateTime<Utc>,
    /// Manifestul scanarii anterioare (`None` la inventarul initial).
    pub previous: Option<ManifestView>,
    /// Manifestul observat acum, inainte de izolare.
    pub observed: ManifestView,
    /// Manifestul dupa izolare, daca agentul a mutat fisiere in seif.
    pub after_containment: Option<ManifestView>,
    /// Diferenta fata de scanarea anterioara.
    pub changes: Vec<FileChange>,
    /// Analizele fisierelor adaugate sau modificate.
    pub analyses: Vec<TraceAnalysis>,
    /// Evenimentul `FileIntegrity`, daca radacina finala difera de cea anterioara.
    pub integrity_event: Option<Uuid>,
    /// Durata calculului manifestului si a radacinii, in microsecunde.
    pub manifest_us: u64,
    /// Ce a produs urma.
    #[serde(default)]
    pub cause: TraceCause,
    /// Pentru USB: dispozitivul si continutul lui (manifestele urmei sunt inventarul hardware).
    #[serde(default)]
    pub media: Option<MediaTrace>,
    /// Pentru o detectie comportamentala (`cause = behavior`): rationamentul regulii.
    #[serde(default)]
    pub behavior: Option<BehaviorTrace>,
    /// Pentru o conexiune refuzata in izolare (`cause = net_refused`).
    #[serde(default)]
    pub refused: Option<NetRefusedTrace>,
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
        /// Ce i s-a cerut legaturii (`connect` / `standby`).
        #[serde(default = "default_link_mode")]
        link_mode: LinkMode,
        /// Nodul la care incearca acum sa se conecteze (inainte de lease).
        #[serde(default)]
        connecting_to: Option<String>,
        /// Ultima eroare de conectare, pana la urmatoarea sesiune stabilita.
        #[serde(default)]
        last_error: Option<String>,
    },
    /// Raspunsul la `Connect` / `Disconnect`: modul cerut si nodul curent.
    Link {
        /// Modul in vigoare.
        mode: LinkMode,
        /// Nodul conectat acum (o conectare noua apare abia dupa handshake).
        node: Option<String>,
    },
    /// Manifestul observat.
    Manifest {
        /// Radacina observata curent (`None` daca ultima scanare a esuat).
        root: Option<Hex32>,
        /// Intrarile ultimei scanari reusite.
        entries: Vec<ManifestEntry>,
    },
    /// Inventarul hardware.
    Hardware {
        /// Radacina Merkle a inventarului.
        root: Hex32,
        /// Frunzele inventarului (cale `usb/<vid>-<pid>/<serie>`, hash-ul descriptorului si al continutului).
        entries: Vec<ManifestEntry>,
        /// Dispozitivele conectate.
        devices: Vec<HardwareDevice>,
        /// Lockdown-ul USB in vigoare, daca exista.
        #[serde(default)]
        lockdown: Option<UsbLockdown>,
        /// Dispozitivele cunoscute: configuratia agentului plus lista primita de la nod.
        #[serde(default)]
        known: Vec<TrustedUsb>,
    },
    /// Rezultatul analizei unui stick conectat sau scos.
    UsbScan {
        /// Verdictul.
        verdict: FileVerdict,
        /// Evenimentul pus in coada.
        event_id: Uuid,
        /// Ce s-a intamplat cu stick-ul.
        #[serde(default)]
        outcome: UsbOutcome,
        /// Identitatea era in stocul de incredere.
        #[serde(default)]
        known: bool,
        /// Continut egal cu cel verificat: fisierele nu au mai fost analizate.
        #[serde(default)]
        fast_path: bool,
    },
    /// Ultimele scanari care au schimbat directorul (cele mai recente intai).
    ScanTraces {
        /// Urmele.
        traces: Vec<ScanTrace>,
    },
    /// Tabela proceselor (EDR-lite, faza 2).
    Processes {
        /// Tabela.
        table: Box<ProcessTable>,
    },
    /// Raspunsul la `LabReset`.
    LabReset {
        /// Evenimentele aruncate din coada locala.
        discarded_events: u64,
        /// Radacina observata dupa rescanare.
        observed_root: Option<Hex32>,
    },
    /// Eroare.
    Error {
        /// Motivul.
        message: String,
    },
}

fn default_link_mode() -> LinkMode {
    LinkMode::Connect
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

#[cfg(test)]
mod link_tests {
    use super::*;

    #[test]
    fn connect_and_disconnect_requests_and_link_mode_round_trip() {
        let req: AgentRequest = serde_json::from_str(r#"{"op":"connect"}"#).unwrap();
        assert!(matches!(req, AgentRequest::Connect));
        let req: AgentRequest = serde_json::from_str(r#"{"op":"disconnect"}"#).unwrap();
        assert!(matches!(req, AgentRequest::Disconnect));
        // Fara tinta: agentul alege singur nodul din configuratia lui.
        assert!(serde_json::from_str::<AgentRequest>(r#"{"op":"connect_to"}"#).is_err());
        for m in [LinkMode::Connect, LinkMode::Standby] {
            assert_eq!(LinkMode::parse(m.as_str()), Some(m));
            assert_eq!(serde_json::to_string(&m).unwrap(), format!("\"{}\"", m.as_str()));
        }
        assert_eq!(LinkMode::parse("other"), None);
        // Un raspuns `status` fara campurile noi ramane valid (agent mai vechi).
        let old = r#"{"result":"status","device_id":"9e494770-92fc-45c2-901f-347e95338cda","node":null,"generation":null,
            "observed_root":null,"queue_depth":0,"dropped_events":0,"ahpq_epoch":0}"#;
        match serde_json::from_str::<AgentResponse>(old).unwrap() {
            AgentResponse::Status {
                link_mode,
                connecting_to,
                ..
            } => {
                assert_eq!(link_mode, LinkMode::Connect);
                assert_eq!(connecting_to, None);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
