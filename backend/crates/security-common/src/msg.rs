//! Contractul de aplicatie agent <-> nod (etapa 2), transportat exclusiv prin
//! mesajele de aplicatie AHPQ.
//!
//! Envelope: `schema_version`, `message_id`, `device_id`, `occurred_at`, tip
//! si payload limitat. Serializare JSON la ambele capete; un tip necunoscut
//! sau un camp in plus este o eroare controlata. Dimensiunile se verifica
//! inainte de deserializare.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::limits::{
    MAX_ACKS, MAX_CHUNK, MAX_FILE_SIZE, MAX_FILES, MAX_MESSAGE, MAX_REPORTED_CHANGES, MAX_SCAN_CHECKS,
    MAX_SNAPSHOT_SIZE, MAX_TEXT, SCHEMA_VERSION,
};
use crate::merkle::{ChangeKind, FileChange};
use crate::paths;

/// 32 de octeti serializati ca hex (hash-uri, radacini, amprente).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hex32(pub [u8; 32]);

impl Hex32 {
    /// Reprezentarea hex.
    #[must_use]
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Parseaza exact 64 de cifre hex.
    pub fn from_hex(s: &str) -> Result<Self> {
        if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(Error::Invalid("expected 64 hex digits".into()));
        }
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| Error::Invalid("hex".into()))?;
        }
        Ok(Self(out))
    }
}

impl std::fmt::Debug for Hex32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl std::fmt::Display for Hex32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for Hex32 {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Hex32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Hex32::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// Date binare ale unui chunk, serializate base64; maximum [`MAX_CHUNK`] octeti.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ChunkData(pub Vec<u8>);

impl std::fmt::Debug for ChunkData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ChunkData({} bytes)", self.0.len())
    }
}

impl Serialize for ChunkData {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&B64.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for ChunkData {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        // Dimensiunea codificata se verifica inainte de decodare.
        if s.len() > MAX_CHUNK.div_ceil(3) * 4 {
            return Err(serde::de::Error::custom("chunk too large"));
        }
        B64.decode(s.as_bytes())
            .map(ChunkData)
            .map_err(serde::de::Error::custom)
    }
}

/// Starea de securitate (separata de conectivitate).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityState {
    /// Initiala: fara baseline aprobat si validat.
    Pending,
    /// Baseline aprobat, validat, fara incidente nerezolvate.
    Trusted,
    /// Indicii (USB necunoscut, URL blocat): acces refuzat, fara carantina.
    Suspicious,
    /// Modificare neaprobata: carantina.
    Quarantined,
    /// Restaurare in curs sau verificata, in asteptarea reintegrarii.
    Recovering,
}

impl SecurityState {
    /// Numele din baza de date.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            SecurityState::Pending => "pending",
            SecurityState::Trusted => "trusted",
            SecurityState::Suspicious => "suspicious",
            SecurityState::Quarantined => "quarantined",
            SecurityState::Recovering => "recovering",
        }
    }

    /// Parseaza numele din baza de date.
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "pending" => SecurityState::Pending,
            "trusted" => SecurityState::Trusted,
            "suspicious" => SecurityState::Suspicious,
            "quarantined" => SecurityState::Quarantined,
            "recovering" => SecurityState::Recovering,
            _ => return Err(Error::Invalid(format!("unknown security state {s}"))),
        })
    }
}

/// Mesajul de aplicatie.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    /// Versiunea schemei.
    pub schema_version: u16,
    /// Identificator unic al mesajului.
    pub message_id: Uuid,
    /// Dispozitivul (trebuie sa coincida cu identitatea autentificata).
    pub device_id: Uuid,
    /// Momentul producerii la expeditor (timpul de receptie se inregistreaza separat).
    pub occurred_at: DateTime<Utc>,
    /// Tipul si payload-ul.
    pub body: Body,
}

/// Tipurile de mesaje.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", deny_unknown_fields)]
pub enum Body {
    /// Agent -> nod: primul mesaj al unei sesiuni.
    Hello(Hello),
    /// Agent -> nod, la 5 s.
    Heartbeat(Heartbeat),
    /// Agent -> nod: eveniment cu `event_id` stabil.
    SecurityEvent(SecurityEvent),
    /// Nod -> agent: evenimente confirmate dupa commit in PostgreSQL.
    EventAck(EventAck),
    /// Nod -> agent: comanda persistata.
    Command(Command),
    /// Agent -> nod: rezultatul unei comenzi.
    CommandResult(CommandResult),
    /// Agent -> nod: propunerea unui snapshot.
    BaselineProposal(BaselineProposal),
    /// Agent -> nod: date de snapshot.
    SnapshotChunk(SnapshotChunk),
    /// Agent -> nod: sfarsitul snapshot-ului.
    SnapshotCommit(SnapshotCommit),
    /// Nod -> agent: date de restaurare dintr-o versiune aprobata.
    RestoreChunk(RestoreChunk),
    /// Agent -> nod: rezultatul restaurarii (manifest recalculat).
    RestoreResult(RestoreResult),
    /// Nod -> agent: lease, generatie si stare.
    ProtectedStatus(ProtectedStatus),
}

impl Body {
    /// `true` pentru mesajele pe care le poate trimite un agent.
    #[must_use]
    pub fn sent_by_agent(&self) -> bool {
        matches!(
            self,
            Body::Hello(_)
                | Body::Heartbeat(_)
                | Body::SecurityEvent(_)
                | Body::CommandResult(_)
                | Body::BaselineProposal(_)
                | Body::SnapshotChunk(_)
                | Body::SnapshotCommit(_)
                | Body::RestoreResult(_)
        )
    }

    /// Numele tipului (pentru loguri).
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Body::Hello(_) => "Hello",
            Body::Heartbeat(_) => "Heartbeat",
            Body::SecurityEvent(_) => "SecurityEvent",
            Body::EventAck(_) => "EventAck",
            Body::Command(_) => "Command",
            Body::CommandResult(_) => "CommandResult",
            Body::BaselineProposal(_) => "BaselineProposal",
            Body::SnapshotChunk(_) => "SnapshotChunk",
            Body::SnapshotCommit(_) => "SnapshotCommit",
            Body::RestoreChunk(_) => "RestoreChunk",
            Body::RestoreResult(_) => "RestoreResult",
            Body::ProtectedStatus(_) => "ProtectedStatus",
        }
    }
}

/// `Hello`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    /// Versiunea agentului.
    pub agent_version: String,
    /// Radacina Merkle observata curent.
    pub observed_root: Option<Hex32>,
}

/// `Heartbeat`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Heartbeat {
    /// Radacina Merkle observata curent.
    pub observed_root: Option<Hex32>,
    /// Evenimente neconfirmate in coada locala.
    pub queue_depth: u64,
    /// Evenimente pierdute la umplerea cozii (raportare explicita).
    pub dropped_events: u64,
    /// Epoca AHPQ curenta a sesiunii.
    pub ahpq_epoch: u64,
    /// `true` daca agentul aplica acum lockdown-ul USB (nodul il poate reimpune).
    #[serde(default)]
    pub usb_lockdown: bool,
}

/// `SecurityEvent`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityEvent {
    /// Identificator stabil, generat inainte de stocarea locala.
    pub event_id: Uuid,
    /// Continutul.
    pub event: EventKind,
}

/// Tipurile de evenimente.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EventKind {
    /// Radacina directorului monitorizat s-a schimbat.
    FileIntegrity {
        /// Radacina noua.
        root: Hex32,
        /// Modificarile (cel mult [`MAX_REPORTED_CHANGES`]).
        changes: Vec<FileChange>,
        /// `true` daca lista a fost trunchiata.
        truncated: bool,
    },
    /// Scanarea a esuat (fisier instabil, intrare nesigura, limita).
    ScanFailed {
        /// Motivul.
        reason: String,
        /// `true` pentru intrari nesigure sau limite depasite (symlink,
        /// fisier special, prea multe fisiere): o modificare neaprobata, nu
        /// o instabilitate trecatoare.
        violation: bool,
    },
    /// Eveniment USB normalizat.
    Usb {
        /// Conectare sau deconectare.
        action: UsbAction,
        /// Identificatorii (indicii, nu identitati imposibil de falsificat).
        device: UsbDevice,
        /// Verdictul allowlist-ului local.
        verdict: UsbVerdict,
        /// `true` pentru fixture-ul demo.
        simulated: bool,
    },
    /// Verdictul local pentru un URL furnizat explicit.
    Url {
        /// Hostname normalizat.
        host: String,
        /// URL fara userinfo/query/fragment.
        sanitized_url: String,
        /// Verdictul.
        verdict: UrlVerdict,
        /// Versiunea blocklist-ului.
        list_version: u32,
    },
    /// Analiza unui fisier nou sau modificat din directorul monitorizat:
    /// verificari OWASP, reputatia hash-ului si reguli YARA, cu verdictul.
    FileScan {
        /// Calea relativa.
        path: String,
        /// Adaugat sau modificat.
        change: ChangeKind,
        /// Dimensiunea analizata.
        size: u64,
        /// `SHA256(continut)`.
        sha256: Hex32,
        /// Verdictul (cea mai mare severitate a verificarilor esuate).
        verdict: FileVerdict,
        /// Verificarile, in ordinea etapelor (cel mult [`MAX_SCAN_CHECKS`]).
        checks: Vec<ScanCheck>,
        /// `true` daca agentul a mutat fisierul in seiful lui de carantina.
        contained: bool,
        /// Setul de reguli folosit (versiuni).
        ruleset: String,
    },
    /// Analiza unui dispozitiv USB de stocare (simulat in laborator): identitatea,
    /// interfetele declarate, structura si fiecare fisier, cu verdictul.
    UsbScan {
        /// Conectare sau deconectare.
        action: UsbAction,
        /// Identificatorii (in `Box`: pastreaza mic tipul mesajelor).
        device: Box<UsbDevice>,
        /// Interfetele declarate (`clasa/subclasa/protocol`, hex).
        interfaces: Vec<String>,
        /// Radacina Merkle a continutului (`None` la deconectare).
        content_root: Option<Hex32>,
        /// Fisierele de pe dispozitiv.
        files: u32,
        /// Verdictul (cea mai mare severitate a verificarilor esuate).
        verdict: FileVerdict,
        /// Verificarile dispozitivului si rezumatul fisierelor (cel mult [`MAX_SCAN_CHECKS`]).
        checks: Vec<ScanCheck>,
        /// Radacina Merkle a inventarului hardware dupa schimbare.
        inventory_root: Hex32,
        /// `true` pentru dispozitivele simulate de laborator.
        simulated: bool,
        /// Eticheta declarata (pentru stocul de incredere al nodului).
        #[serde(default)]
        label: Option<String>,
        /// Identitatea (vendor, product, serie) este in stocul de incredere al endpoint-ului.
        #[serde(default)]
        known: bool,
        /// Dispozitiv cunoscut cu radacina continutului egala cu cea verificata:
        /// fisierele nu au mai fost analizate din nou.
        #[serde(default)]
        fast_path: bool,
        /// Agentul l-a scos automat (verdict `malicious`).
        #[serde(default)]
        ejected: bool,
        /// Agentul a intrat in lockdown USB din cauza acestui dispozitiv.
        #[serde(default)]
        lockdown: bool,
    },
    /// Un dispozitiv USB conectat in timpul lockdown-ului: refuzat, doar
    /// identificat (nici montat, nici citit).
    UsbRefused {
        /// Identificatorii declarati.
        device: Box<UsbDevice>,
        /// Interfetele declarate.
        interfaces: Vec<String>,
        /// Eticheta declarata.
        label: Option<String>,
        /// De cand este in vigoare lockdown-ul.
        lockdown_since: DateTime<Utc>,
        /// Evenimentul `UsbScan` care a declansat lockdown-ul.
        lockdown_event: Uuid,
        /// `true` pentru dispozitivele simulate de laborator.
        simulated: bool,
    },
    /// Coada locala a fost plina; evenimente pierdute.
    QueueOverflow {
        /// Numarul pierdut de la ultima raportare.
        dropped: u64,
    },
}

/// Verdictul analizei unui fisier, in ordinea severitatii.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileVerdict {
    /// Nicio verificare esuata.
    Clean,
    /// Indicii (de exemplu extensie dubla, continut care nu corespunde extensiei).
    Suspicious,
    /// Detectie (hash cunoscut sau regula YARA de severitate maxima).
    Malicious,
}

/// Etapa unei verificari.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStage {
    /// OWASP File Upload Cheat Sheet: nume, extensie, semnatura, continut executabil.
    Owasp,
    /// Reputatia SHA-256 dintr-o lista locala.
    Hash,
    /// Reguli YARA.
    Yara,
    /// Dispozitivul hardware: identitate, interfete declarate, structura continutului.
    Device,
}

/// O verificare din analiza unui fisier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanCheck {
    /// Etapa.
    pub stage: ScanStage,
    /// Identificator stabil (`owasp.double_extension`, `yara.Linux_Reverse_Shell`).
    pub id: String,
    /// Ce se verifica.
    pub title: String,
    /// `true` daca verificarea a trecut.
    pub passed: bool,
    /// Severitatea daca esueaza (`clean` = numai informativ).
    pub severity: FileVerdict,
    /// Sursa regulii (framework, sectiune).
    pub reference: String,
    /// Tehnica MITRE ATT&CK, daca exista.
    pub mitre: Option<String>,
    /// Ce s-a observat.
    pub detail: Option<String>,
}

/// Actiunea USB.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbAction {
    /// Conectare.
    Attached,
    /// Deconectare.
    Detached,
}

/// Verdictul USB.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbVerdict {
    /// In allowlist.
    Allowed,
    /// `USB_UNKNOWN`.
    Unknown,
}

/// Identificatorii unui dispozitiv USB.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsbDevice {
    /// Vendor ID (4 cifre hex).
    pub vendor_id: String,
    /// Product ID (4 cifre hex).
    pub product_id: String,
    /// Tip/clasa (de exemplu `usb_device`, `08/06/50`).
    pub device_type: String,
    /// Seria, daca este disponibila.
    pub serial: Option<String>,
    /// Calea sysfs.
    pub devpath: String,
}

/// Verdictul URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UrlVerdict {
    /// Domeniu (sau subdomeniu) in blocklist.
    Blocked,
    /// In lista explicita de domenii permise.
    Allowed,
    /// Necunoscut: nu inseamna sigur.
    Unknown,
    /// Nu este un URL HTTP/HTTPS valid.
    Malformed,
}

/// `EventAck`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventAck {
    /// Evenimente confirmate (cel mult [`MAX_ACKS`]).
    pub event_ids: Vec<Uuid>,
}

/// `Command`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    /// Identificatorul (acelasi la retransmitere).
    pub command_id: Uuid,
    /// Expirarea.
    pub expires_at: DateTime<Utc>,
    /// Versiunea politicii.
    pub policy_version: i32,
    /// Generatia conexiunii pe care este trimisa.
    pub generation: i64,
    /// Actiunea (restransa, fara executie arbitrara).
    pub action: CommandAction,
}

/// Actiunile permise.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum CommandAction {
    /// Propune un snapshot al directorului monitorizat.
    RequestSnapshot,
    /// Restaureaza o versiune aprobata.
    Restore {
        /// Snapshot-ul aprobat.
        snapshot_id: Uuid,
        /// Versiunea baseline.
        version: i32,
        /// Radacina asteptata.
        root: Hex32,
        /// Fisiere.
        file_count: u32,
        /// Octeti.
        total_size: u64,
    },
    /// Inchide sesiunea si creeaza una noua (mTLS + AHPQ noi).
    Reconnect,
    /// Rekey administrativ: Alice apeleaza initiatorul AHPQ existent.
    Rekey,
    /// Notificare de carantina (aplicarea este externa agentului).
    Quarantine,
    /// Stocul de incredere USB al endpoint-ului, decis de administrator pe nod
    /// (lista completa; inlocuieste copia agentului).
    UsbTrustList {
        /// Dispozitivele de incredere (cel mult [`MAX_TRUSTED_USB`]).
        devices: Vec<TrustedUsb>,
    },
    /// Ridica lockdown-ul USB: numai nodul o cere, dupa remedierea incidentului.
    UsbUnlock {
        /// Evenimentul care a declansat lockdown-ul (altul = refuz).
        event_id: Uuid,
    },
    /// Reimpune lockdown-ul USB inregistrat de nod (agentul raporteaza ca nu il aplica).
    UsbLock {
        /// Evenimentul care l-a declansat.
        event_id: Uuid,
        /// Momentul declansarii.
        since: DateTime<Utc>,
    },
}

/// Numarul maxim de dispozitive USB de incredere per endpoint.
pub const MAX_TRUSTED_USB: usize = 64;

/// Un dispozitiv USB de incredere pe un endpoint: identitatea (vendor, product,
/// serie) si radacina continutului analizat `clean` cand a fost adaugat.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedUsb {
    /// Identificatorul stick-ului simulat (`[a-z0-9_]`).
    pub stick: String,
    /// Eticheta.
    pub label: String,
    /// Vendor ID (4 cifre hex, litere mici).
    pub vendor_id: String,
    /// Product ID (4 cifre hex, litere mici).
    pub product_id: String,
    /// Seria (obligatorie: identitatea nu se reduce la model).
    pub serial: String,
    /// Radacina continutului verificat `clean` la adaugare (`None` pentru cele din configuratie).
    pub content_root: Option<Hex32>,
    /// Cine a decis (administratorul nodului sau configuratia agentului).
    pub approved_by: String,
    /// Momentul deciziei (`None` pentru cele din configuratie).
    pub approved_at: Option<DateTime<Utc>>,
}

impl TrustedUsb {
    /// Aceeasi identitate (vendor, product, serie)?
    #[must_use]
    pub fn matches(&self, vendor_id: &str, product_id: &str, serial: Option<&str>) -> bool {
        self.vendor_id.eq_ignore_ascii_case(vendor_id)
            && self.product_id.eq_ignore_ascii_case(product_id)
            && serial == Some(self.serial.as_str())
    }
}

impl CommandAction {
    /// Numele actiunii.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            CommandAction::RequestSnapshot => "request_snapshot",
            CommandAction::Restore { .. } => "restore",
            CommandAction::Reconnect => "reconnect",
            CommandAction::Rekey => "rekey",
            CommandAction::Quarantine => "quarantine",
            CommandAction::UsbTrustList { .. } => "usb_trust_list",
            CommandAction::UsbUnlock { .. } => "usb_unlock",
            CommandAction::UsbLock { .. } => "usb_lock",
        }
    }
}

/// Rezultatul unei comenzi.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandOutcome {
    /// Executata.
    Ok,
    /// Refuzata (expirata, alta generatie, preconditie).
    Rejected,
    /// Esuata.
    Failed,
}

/// `CommandResult`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandResult {
    /// Comanda.
    pub command_id: Uuid,
    /// Rezultatul.
    pub outcome: CommandOutcome,
    /// Detalii (fara secrete).
    pub detail: String,
}

/// `BaselineProposal`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineProposal {
    /// Snapshot-ul propus.
    pub snapshot_id: Uuid,
    /// Comanda care l-a cerut.
    pub command_id: Uuid,
    /// Radacina Merkle.
    pub root: Hex32,
    /// Fisiere.
    pub file_count: u32,
    /// Octeti.
    pub total_size: u64,
}

/// O bucata dintr-un fisier transferat (snapshot sau restaurare).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileChunk {
    /// Cale relativa.
    pub path: String,
    /// Dimensiunea fisierului.
    pub size: u64,
    /// `SHA256(continut)`.
    pub file_hash: Hex32,
    /// Pozitia datelor.
    pub offset: u64,
    /// Datele (cel mult 32 KiB).
    pub data: ChunkData,
}

impl FileChunk {
    fn validate(&self) -> Result<()> {
        paths::validate(&self.path)?;
        let end = self
            .offset
            .checked_add(self.data.0.len() as u64)
            .ok_or_else(|| Error::Invalid("offset".into()))?;
        if self.data.0.len() > MAX_CHUNK || self.size > MAX_FILE_SIZE || end > self.size {
            return Err(Error::Limit("chunk bounds".into()));
        }
        Ok(())
    }
}

/// `SnapshotChunk`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotChunk {
    /// Snapshot-ul.
    pub snapshot_id: Uuid,
    /// Bucata.
    pub chunk: FileChunk,
}

/// `SnapshotCommit`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotCommit {
    /// Snapshot-ul.
    pub snapshot_id: Uuid,
    /// Radacina Merkle.
    pub root: Hex32,
    /// Fisiere.
    pub file_count: u32,
}

/// `RestoreChunk`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreChunk {
    /// Comanda de restaurare.
    pub command_id: Uuid,
    /// Bucata.
    pub chunk: FileChunk,
}

/// `RestoreResult`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreResult {
    /// Comanda de restaurare.
    pub command_id: Uuid,
    /// Radacina recalculata a intregului director dupa restaurare.
    pub root: Hex32,
    /// `true` daca radacina coincide cu cea aprobata.
    pub verified: bool,
    /// Fisierele suplimentare sterse din directorul demo (cel mult
    /// [`MAX_REPORTED_CHANGES`]; fiecare primeste o intrare de audit).
    pub removed: Vec<String>,
    /// Numarul total de fisiere sterse (poate depasi lista raportata).
    pub removed_total: u32,
    /// Detalii (fara secrete).
    pub detail: String,
}

/// Starea lease-ului comunicata agentului.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "lease", rename_all = "snake_case", deny_unknown_fields)]
pub enum LeaseStatus {
    /// Nodul este proprietarul activ.
    Granted,
    /// Alt nod detine un lease valid; agentul reincearca.
    Busy {
        /// Sugestie de reincercare.
        retry_after_s: u32,
    },
}

/// `ProtectedStatus`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedStatus {
    /// Lease-ul.
    pub lease: LeaseStatus,
    /// Starea de securitate curenta.
    pub security_state: SecurityState,
    /// Generatia conexiunii (comenzile o poarta).
    pub generation: i64,
    /// Versiunea politicii.
    pub policy_version: i32,
}

fn check_scan_checks(checks: &[ScanCheck]) -> Result<()> {
    for c in checks {
        for s in [&c.id, &c.title, &c.reference] {
            check_text(s)?;
        }
        c.mitre.as_deref().map_or(Ok(()), check_text)?;
        c.detail.as_deref().map_or(Ok(()), check_text)?;
    }
    Ok(())
}

fn check_text(s: &str) -> Result<()> {
    if s.len() > MAX_TEXT {
        return Err(Error::Limit("text field too long".into()));
    }
    Ok(())
}

impl Envelope {
    /// Envelope nou pentru `device_id`.
    #[must_use]
    pub fn new(device_id: Uuid, body: Body) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            message_id: Uuid::new_v4(),
            device_id,
            occurred_at: Utc::now(),
            body,
        }
    }

    /// Validarea semantica a limitelor si cailor.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(Error::Invalid(format!(
                "unsupported schema version {}",
                self.schema_version
            )));
        }
        match &self.body {
            Body::Hello(h) => check_text(&h.agent_version),
            Body::Heartbeat(_) | Body::ProtectedStatus(_) => Ok(()),
            Body::Command(c) => match &c.action {
                CommandAction::UsbTrustList { devices } => {
                    if devices.len() > MAX_TRUSTED_USB {
                        return Err(Error::Limit("too many trusted USB devices".into()));
                    }
                    for d in devices {
                        for s in [
                            &d.stick,
                            &d.label,
                            &d.vendor_id,
                            &d.product_id,
                            &d.serial,
                            &d.approved_by,
                        ] {
                            check_text(s)?;
                        }
                    }
                    Ok(())
                }
                _ => Ok(()),
            },
            Body::SecurityEvent(e) => match &e.event {
                EventKind::FileIntegrity { changes, .. } => {
                    if changes.len() > MAX_REPORTED_CHANGES {
                        return Err(Error::Limit("too many reported changes".into()));
                    }
                    changes.iter().try_for_each(|c| paths::validate(&c.path))
                }
                EventKind::ScanFailed { reason, .. } => check_text(reason),
                EventKind::Usb { device, .. } => {
                    for s in [
                        &device.vendor_id,
                        &device.product_id,
                        &device.device_type,
                        &device.devpath,
                    ] {
                        check_text(s)?;
                    }
                    device.serial.as_deref().map_or(Ok(()), check_text)
                }
                EventKind::Url {
                    host, sanitized_url, ..
                } => {
                    if host.len() > 253 {
                        return Err(Error::Limit("hostname too long".into()));
                    }
                    check_text(sanitized_url)
                }
                EventKind::UsbScan {
                    device,
                    interfaces,
                    checks,
                    label,
                    ..
                } => {
                    for s in [
                        &device.vendor_id,
                        &device.product_id,
                        &device.device_type,
                        &device.devpath,
                    ] {
                        check_text(s)?;
                    }
                    device.serial.as_deref().map_or(Ok(()), check_text)?;
                    if interfaces.len() > 16 || checks.len() > MAX_SCAN_CHECKS {
                        return Err(Error::Limit("too many interfaces or checks".into()));
                    }
                    interfaces.iter().try_for_each(|i| check_text(i))?;
                    label.as_deref().map_or(Ok(()), check_text)?;
                    check_scan_checks(checks)
                }
                EventKind::UsbRefused {
                    device,
                    interfaces,
                    label,
                    ..
                } => {
                    for s in [
                        &device.vendor_id,
                        &device.product_id,
                        &device.device_type,
                        &device.devpath,
                    ] {
                        check_text(s)?;
                    }
                    device.serial.as_deref().map_or(Ok(()), check_text)?;
                    if interfaces.len() > 16 {
                        return Err(Error::Limit("too many interfaces".into()));
                    }
                    interfaces.iter().try_for_each(|i| check_text(i))?;
                    label.as_deref().map_or(Ok(()), check_text)
                }
                EventKind::FileScan {
                    path, checks, ruleset, ..
                } => {
                    paths::validate(path)?;
                    check_text(ruleset)?;
                    if checks.len() > MAX_SCAN_CHECKS {
                        return Err(Error::Limit("too many scan checks".into()));
                    }
                    check_scan_checks(checks)
                }
                EventKind::QueueOverflow { .. } => Ok(()),
            },
            Body::EventAck(a) => {
                if a.event_ids.len() > MAX_ACKS {
                    return Err(Error::Limit("too many acks".into()));
                }
                Ok(())
            }
            Body::CommandResult(r) => check_text(&r.detail),
            Body::BaselineProposal(p) => {
                if p.file_count as usize > MAX_FILES || p.total_size > MAX_SNAPSHOT_SIZE {
                    return Err(Error::Limit("snapshot bounds".into()));
                }
                Ok(())
            }
            Body::SnapshotChunk(c) => c.chunk.validate(),
            Body::RestoreChunk(c) => c.chunk.validate(),
            Body::SnapshotCommit(c) => {
                if c.file_count as usize > MAX_FILES {
                    return Err(Error::Limit("snapshot bounds".into()));
                }
                Ok(())
            }
            Body::RestoreResult(r) => {
                if r.removed.len() > MAX_REPORTED_CHANGES || (r.removed.len() as u64) > u64::from(r.removed_total) {
                    return Err(Error::Limit("removed file list bounds".into()));
                }
                r.removed.iter().try_for_each(|p| paths::validate(p))?;
                check_text(&r.detail)
            }
        }
    }

    /// Serializeaza un mesaj valid de cel mult [`MAX_MESSAGE`] octeti.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > MAX_MESSAGE {
            return Err(Error::Limit("message larger than 64 KiB".into()));
        }
        Ok(bytes)
    }

    /// Deserializeaza si valideaza; dimensiunea se verifica intai.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_MESSAGE {
            return Err(Error::Limit("message larger than 64 KiB".into()));
        }
        let env: Envelope = serde_json::from_slice(bytes)?;
        env.validate()?;
        Ok(env)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(size: u64, offset: u64, len: usize) -> FileChunk {
        FileChunk {
            path: "a.txt".into(),
            size,
            file_hash: Hex32([1; 32]),
            offset,
            data: ChunkData(vec![7; len]),
        }
    }

    #[test]
    fn roundtrip_and_unknown_type() {
        let env = Envelope::new(
            Uuid::new_v4(),
            Body::Heartbeat(Heartbeat {
                observed_root: Some(Hex32([9; 32])),
                queue_depth: 1,
                dropped_events: 0,
                ahpq_epoch: 2,
                usb_lockdown: true,
            }),
        );
        let bytes = env.encode().unwrap();
        assert_eq!(Envelope::decode(&bytes).unwrap(), env);
        let text = String::from_utf8(bytes).unwrap().replace("Heartbeat", "SelfDestruct");
        assert!(Envelope::decode(text.as_bytes()).is_err());
        let extra = r#"{"schema_version":1,"message_id":"00000000-0000-0000-0000-000000000000","device_id":"00000000-0000-0000-0000-000000000000","occurred_at":"2026-01-01T00:00:00Z","body":{"type":"EventAck","payload":{"event_ids":[]}},"x":1}"#;
        assert!(Envelope::decode(extra.as_bytes()).is_err());
    }

    #[test]
    fn limits_are_enforced() {
        let id = Uuid::new_v4();
        let ok = Envelope::new(
            id,
            Body::SnapshotChunk(SnapshotChunk {
                snapshot_id: id,
                chunk: chunk(MAX_CHUNK as u64, 0, MAX_CHUNK),
            }),
        );
        assert!(ok.encode().is_ok());
        for bad in [
            chunk(10, 5, 6),
            chunk(MAX_CHUNK as u64 + 1, 0, MAX_CHUNK + 1),
            chunk(MAX_FILE_SIZE + 1, 0, 0),
        ] {
            let env = Envelope::new(
                id,
                Body::SnapshotChunk(SnapshotChunk {
                    snapshot_id: id,
                    chunk: bad,
                }),
            );
            assert!(env.encode().is_err());
        }
        let mut traversal = chunk(1, 0, 1);
        traversal.path = "../etc/passwd".into();
        let env = Envelope::new(
            id,
            Body::RestoreChunk(RestoreChunk {
                command_id: id,
                chunk: traversal,
            }),
        );
        assert!(env.encode().is_err());
        assert!(Envelope::decode(&vec![b' '; MAX_MESSAGE + 1]).is_err());
        let restore = |removed: Vec<String>, total| {
            Envelope::new(
                id,
                Body::RestoreResult(RestoreResult {
                    command_id: id,
                    root: Hex32([0; 32]),
                    verified: true,
                    removed,
                    removed_total: total,
                    detail: String::new(),
                }),
            )
        };
        assert!(restore(vec!["extra.sh".into()], 1).encode().is_ok());
        assert!(restore(vec!["../etc/passwd".into()], 1).encode().is_err());
        assert!(restore(vec!["a".into(), "b".into()], 1).encode().is_err());
        assert!(
            restore(vec!["x".into(); MAX_REPORTED_CHANGES + 1], 1000)
                .encode()
                .is_err()
        );
        let acks = Envelope::new(
            id,
            Body::EventAck(EventAck {
                event_ids: vec![id; MAX_ACKS + 1],
            }),
        );
        assert!(acks.encode().is_err());
    }

    #[test]
    fn usb_trust_and_lockdown_messages_are_bounded_and_backward_compatible() {
        // Evenimente si heartbeat-uri dinaintea campurilor noi (coada locala a unui agent vechi).
        let old_hb: Heartbeat =
            serde_json::from_str(r#"{"observed_root":null,"queue_depth":0,"dropped_events":0,"ahpq_epoch":0}"#)
                .unwrap();
        assert!(!old_hb.usb_lockdown);
        let old_scan = r#"{"kind":"usb_scan","action":"attached","device":{"vendor_id":"1209","product_id":"0001",
            "device_type":"08/06/50","serial":"S","devpath":"media/x"},"interfaces":["08/06/50"],"content_root":null,
            "files":0,"verdict":"clean","checks":[],"inventory_root":"0000000000000000000000000000000000000000000000000000000000000000",
            "simulated":true}"#;
        match serde_json::from_str::<EventKind>(old_scan).unwrap() {
            EventKind::UsbScan {
                known,
                ejected,
                lockdown,
                ..
            } => assert!(!known && !ejected && !lockdown),
            other => panic!("unexpected {other:?}"),
        }
        let id = Uuid::new_v4();
        let trusted = TrustedUsb {
            stick: "unknown_stick".into(),
            label: "Unknown stick".into(),
            vendor_id: "1209".into(),
            product_id: "0002".into(),
            serial: "FD-1".into(),
            content_root: Some(Hex32([1; 32])),
            approved_by: "admin".into(),
            approved_at: None,
        };
        assert!(trusted.matches("1209", "0002", Some("FD-1")));
        assert!(!trusted.matches("1209", "0002", Some("FD-2")));
        assert!(!trusted.matches("1209", "0002", None));
        let list = |n: usize| {
            Envelope::new(
                id,
                Body::Command(Command {
                    command_id: id,
                    expires_at: Utc::now(),
                    policy_version: 4,
                    generation: 1,
                    action: CommandAction::UsbTrustList {
                        devices: vec![trusted.clone(); n],
                    },
                }),
            )
        };
        assert!(list(2).encode().is_ok());
        assert!(list(MAX_TRUSTED_USB + 1).encode().is_err());
        let unlock = CommandAction::UsbUnlock { event_id: id };
        assert_eq!(unlock.name(), "usb_unlock");
        let back: CommandAction = serde_json::from_str(&serde_json::to_string(&unlock).unwrap()).unwrap();
        assert_eq!(back, unlock);
    }
}
