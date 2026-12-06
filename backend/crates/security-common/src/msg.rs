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
    MAX_ACKS, MAX_BEHAVIOR_EVENT, MAX_BEHAVIOR_EVIDENCE, MAX_BEHAVIOR_LINEAGE, MAX_BEHAVIOR_MITRE,
    MAX_BEHAVIOR_RESPONSE, MAX_CHUNK, MAX_FILE_SIZE, MAX_FILES, MAX_MESSAGE, MAX_REPORTED_CHANGES, MAX_SCAN_CHECKS,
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
    /// EDR-lite (faza 2): procese semnalate de o regula comportamentala care inca ruleaza.
    #[serde(default)]
    pub flagged_processes: u32,
    /// EDR-lite (faza 2): artefacte de persistenta semnalate si inca neindepartate.
    #[serde(default)]
    pub persistence_pending: u32,
    /// EDR-lite (faza 3): `true` daca agentul aplica acum izolarea de retea
    /// simulata a gazdei (nodul o poate reimpune).
    #[serde(default)]
    pub net_isolated: bool,
    /// EDR-lite (revizie): izolarea aplicata acum de agent, cu evenimentul ei. Nodul
    /// adopta o izolare pe care nu o are inregistrata (detectia s-a pierdut) si o
    /// aliniaza pe a lui daca agentul o leaga de alt eveniment; numai nodul o ridica.
    #[serde(default)]
    pub net_isolation: Option<IsolationRef>,
}

/// Izolarea de retea aplicata de agent, asa cum o raporteaza in heartbeat.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsolationRef {
    /// Evenimentul `Behavior` de care este legata.
    pub event_id: Uuid,
    /// Momentul declansarii.
    pub since: DateTime<Utc>,
    /// Regula detectiei (`[a-z][a-z0-9_]{0,31}`).
    pub rule_id: String,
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
    /// Detectie comportamentala (EDR-lite): o regula, mapata pe MITRE ATT&CK, a
    /// recunoscut o secventa de activitate pe endpoint (de exemplu un val de
    /// fisiere criptate si redenumite, T1486). Evenimentul este generic: regulile
    /// urmatoare il refolosesc. Se construieste numai prin [`BehaviorDraft`], care
    /// il limiteaza la creare.
    Behavior {
        /// Identificatorul regulii (`[a-z][a-z0-9_]{0,31}`, de exemplu `ransomware`).
        rule_id: String,
        /// Titlul regulii.
        title: String,
        /// Tehnicile MITRE ATT&CK (`T1486`, `T1059.004`; cel mult [`MAX_BEHAVIOR_MITRE`]).
        mitre: Vec<String>,
        /// Verdictul regulii.
        verdict: BehaviorVerdict,
        /// Ce a vazut regula (cel mult [`MAX_BEHAVIOR_EVIDENCE`] texte).
        evidence: Vec<String>,
        /// Fisierele implicate, relative la directorul monitorizat (cel mult
        /// [`MAX_REPORTED_CHANGES`]; nodul le coreleaza cu analizele lor).
        #[serde(default)]
        paths: Vec<String>,
        /// Procesul atribuit, daca agentul il cunoaste (`None` = neatribuit).
        #[serde(default)]
        process: Option<Box<ProcessRef>>,
        /// Stramosii procesului din perimetrul endpoint-ului, cel mai vechi intai
        /// (cel mult [`MAX_BEHAVIOR_LINEAGE`]); nodul poate ordona oprirea lor.
        #[serde(default)]
        lineage: Vec<ProcessRef>,
        /// Ce a facut deja agentul local (cel mult [`MAX_BEHAVIOR_RESPONSE`] texte).
        #[serde(default)]
        response: Vec<String>,
    },
    /// EDR-lite (faza 3): o conexiune noua deschisa de un proces din perimetru in
    /// timpul izolarii de retea a gazdei, catre altceva decat Security Nodes.
    /// Agentul a oprit procesul (izolarea simulata, fara root); nodul doar o
    /// inregistreaza, ca pe un stick refuzat in lockdown.
    NetRefused {
        /// Procesul care a deschis conexiunea.
        process: Box<ProcessRef>,
        /// Protocolul (`tcp`, `tcp6`, `udp`, `udp6`).
        proto: String,
        /// Adresa locala (`ip:port`).
        local: String,
        /// Destinatia (`ip:port`).
        remote: String,
        /// Starea socket-ului la observare (`established`, `syn_sent`...).
        state: String,
        /// De cand este in vigoare izolarea.
        isolation_since: DateTime<Utc>,
        /// Evenimentul `Behavior` care a declansat izolarea.
        isolation_event: Uuid,
        /// Rezultatul opririi: `killed`, `refused` sau `gone`.
        outcome: String,
        /// Rezumatul opririi.
        detail: String,
    },
}

/// EDR-lite (faza 3): regulile de retea care, cu verdict `malicious`, izoleaza
/// gazda (agentul imediat, nodul o inregistreaza si o reimpune).
pub const NETWORK_ISOLATION_RULES: [&str; 2] = ["c2_connection", "beaconing"];

/// O detectie care izoleaza gazda de retea: regula de retea, verdict `malicious`.
#[must_use]
pub fn isolating_rule(rule_id: &str, verdict: BehaviorVerdict) -> bool {
    verdict == BehaviorVerdict::Malicious && NETWORK_ISOLATION_RULES.contains(&rule_id)
}

/// Verdictul unei detectii comportamentale; o regula care nu a gasit nimic nu raporteaza.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BehaviorVerdict {
    /// Indicii partiale: endpoint-ul devine `suspicious`.
    Suspicious,
    /// Comportament recunoscut: endpoint-ul intra in carantina.
    Malicious,
}

impl BehaviorVerdict {
    /// Acelasi nivel pe scala analizei de fisiere.
    #[must_use]
    pub fn as_file_verdict(self) -> FileVerdict {
        match self {
            BehaviorVerdict::Suspicious => FileVerdict::Suspicious,
            BehaviorVerdict::Malicious => FileVerdict::Malicious,
        }
    }
}

/// Procesul caruia i se atribuie un comportament. `(pid, start_time)` identifica
/// procesul si dupa reutilizarea PID-ului. Textele sunt limitate la [`MAX_TEXT`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessRef {
    /// PID-ul.
    pub pid: u32,
    /// `starttime` din `/proc/<pid>/stat` (tick-uri de ceas de la boot).
    pub start_time: u64,
    /// Calea executabilului (`/proc/<pid>/exe`), daca a putut fi citita.
    pub exe: Option<String>,
    /// `SHA256` al executabilului, daca a fost calculat.
    pub exe_sha256: Option<Hex32>,
    /// Linia de comanda, argumentele separate prin spatiu, trunchiata.
    pub cmdline: Option<String>,
    /// PID-ul parintelui.
    pub ppid: Option<u32>,
}

/// Trunchiaza un text la cel mult `max` octeti, pe o limita de caracter UTF-8.
#[must_use]
pub fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// O detectie comportamentala inainte de limitare. [`BehaviorDraft::into_event`]
/// produce evenimentul [`EventKind::Behavior`] care trece mereu validarea.
#[derive(Clone, Debug)]
pub struct BehaviorDraft {
    /// Identificatorul regulii.
    pub rule_id: String,
    /// Titlul regulii.
    pub title: String,
    /// Tehnicile MITRE ATT&CK.
    pub mitre: Vec<String>,
    /// Verdictul.
    pub verdict: BehaviorVerdict,
    /// Dovezile.
    pub evidence: Vec<String>,
    /// Fisierele implicate.
    pub paths: Vec<String>,
    /// Procesul atribuit.
    pub process: Option<ProcessRef>,
    /// Stramosii procesului din perimetrul endpoint-ului, cel mai vechi intai.
    pub lineage: Vec<ProcessRef>,
    /// Ce a facut deja agentul.
    pub response: Vec<String>,
}

/// `[a-z][a-z0-9_]{0,31}`: identificatorul unei reguli (si sufixul tipului de incident).
#[must_use]
pub fn valid_rule_id(id: &str) -> bool {
    let mut chars = id.chars();
    id.len() <= 32
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// `T` + 4 cifre, optional `.` + 3 cifre (tehnica sau sub-tehnica MITRE ATT&CK).
#[must_use]
pub fn valid_mitre(id: &str) -> bool {
    let b = id.as_bytes();
    let digits = |s: &[u8]| s.iter().all(u8::is_ascii_digit);
    match b.len() {
        5 => b[0] == b'T' && digits(&b[1..]),
        9 => b[0] == b'T' && digits(&b[1..5]) && b[5] == b'.' && digits(&b[6..]),
        _ => false,
    }
}

impl BehaviorDraft {
    /// Evenimentul, limitat la creare: textele se trunchiaza la [`MAX_TEXT`] pe o
    /// limita de caracter, listele la maximele lor, caile invalide se omit, iar
    /// evenimentul serializat ramane sub [`MAX_BEHAVIOR_EVENT`] (se renunta intai
    /// la caile de la coada listei, apoi la dovezile de la coada). Astfel un
    /// eveniment prea mare nu poate bloca niciodata coada agentului. Eroare numai
    /// pentru o regula sau o tehnica invalida (constante ale agentului, nu date).
    pub fn into_event(self) -> Result<EventKind> {
        if !valid_rule_id(&self.rule_id) {
            return Err(Error::Invalid(format!("invalid behavior rule id {:?}", self.rule_id)));
        }
        if self.mitre.len() > MAX_BEHAVIOR_MITRE || !self.mitre.iter().all(|m| valid_mitre(m)) {
            return Err(Error::Invalid("invalid MITRE ATT&CK technique list".into()));
        }
        let texts = |v: Vec<String>, n: usize| v.iter().take(n).map(|s| clip(s, MAX_TEXT)).collect::<Vec<_>>();
        let bounded = |p: ProcessRef| ProcessRef {
            exe: p.exe.as_deref().map(|s| clip(s, MAX_TEXT)),
            cmdline: p.cmdline.as_deref().map(|s| clip(s, MAX_TEXT)),
            ..p
        };
        let process = self.process.map(|p| Box::new(bounded(p)));
        // Cei mai apropiati stramosi raman (se taie de la cel mai vechi).
        let skip = self.lineage.len().saturating_sub(MAX_BEHAVIOR_LINEAGE);
        let lineage: Vec<ProcessRef> = self.lineage.into_iter().skip(skip).map(bounded).collect();
        let mut event = EventKind::Behavior {
            rule_id: self.rule_id,
            title: clip(&self.title, MAX_TEXT),
            mitre: self.mitre,
            verdict: self.verdict,
            evidence: texts(self.evidence, MAX_BEHAVIOR_EVIDENCE),
            paths: self
                .paths
                .into_iter()
                .filter(|p| paths::validate(p).is_ok())
                .take(MAX_REPORTED_CHANGES)
                .collect(),
            process,
            lineage,
            response: texts(self.response, MAX_BEHAVIOR_RESPONSE),
        };
        loop {
            if serde_json::to_vec(&event)?.len() <= MAX_BEHAVIOR_EVENT {
                return Ok(event);
            }
            let EventKind::Behavior { paths, evidence, .. } = &mut event else {
                unreachable!("constructed above");
            };
            if paths.pop().is_none() && evidence.pop().is_none() {
                return Err(Error::Limit("behavior event too large".into()));
            }
        }
    }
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
    /// Continutul insusi: entropia octetilor (date care par criptate).
    Content,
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
    /// EDR-lite (faza 2): opreste (SIGKILL) un proces raportat de agent intr-o
    /// detectie comportamentala, cu descendentii lui marcati. Agentul reverifica
    /// inainte: acelasi utilizator, marcajul endpoint-ului, `start_time` neschimbat
    /// (fara reutilizarea PID-ului), niciodata PID 1, el insusi sau parintele lui.
    KillProcess {
        /// PID-ul.
        pid: u32,
        /// `starttime` din `/proc/<pid>/stat`, asa cum l-a raportat agentul.
        start_time: u64,
        /// Evenimentul `Behavior` care l-a numit.
        event_id: Uuid,
    },
    /// EDR-lite (faza 2): muta artefactele de persistenta raportate in seiful de
    /// carantina al agentului (un fisier de pornire modificat revine la continutul initial).
    RemovePersistence {
        /// Evenimentul `Behavior` (regula `persistence`) care le-a raportat.
        event_id: Uuid,
        /// Caile, relative la directorul home de laborator al endpoint-ului
        /// (cel mult [`MAX_REPORTED_CHANGES`]).
        paths: Vec<String>,
    },
    /// EDR-lite (faza 3): reimpune izolarea de retea inregistrata de nod (agentul
    /// raporteaza ca nu o aplica).
    NetIsolate {
        /// Evenimentul `Behavior` care a declansat-o.
        event_id: Uuid,
        /// Momentul declansarii.
        since: DateTime<Utc>,
        /// Regula detectiei.
        rule_id: String,
    },
    /// EDR-lite (faza 3): ridica izolarea de retea; numai nodul o cere, dupa
    /// remedierea incidentului care a declansat-o.
    NetRelease {
        /// Evenimentul care a declansat izolarea (altul = refuz).
        event_id: Uuid,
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
            CommandAction::KillProcess { .. } => "kill_process",
            CommandAction::RemovePersistence { .. } => "remove_persistence",
            CommandAction::NetIsolate { .. } => "net_isolate",
            CommandAction::NetRelease { .. } => "net_release",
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

fn check_behavior(
    rule_id: &str,
    title: &str,
    mitre: &[String],
    evidence: &[String],
    files: &[String],
    response: &[String],
) -> Result<()> {
    if !valid_rule_id(rule_id) {
        return Err(Error::Invalid("behavior rule id".into()));
    }
    if mitre.len() > MAX_BEHAVIOR_MITRE || !mitre.iter().all(|m| valid_mitre(m)) {
        return Err(Error::Invalid("behavior MITRE techniques".into()));
    }
    if evidence.len() > MAX_BEHAVIOR_EVIDENCE
        || response.len() > MAX_BEHAVIOR_RESPONSE
        || files.len() > MAX_REPORTED_CHANGES
    {
        return Err(Error::Limit("behavior event lists too long".into()));
    }
    check_text(title)?;
    evidence.iter().chain(response).try_for_each(|s| check_text(s))?;
    files.iter().try_for_each(|p| paths::validate(p))?;
    Ok(())
}

/// Procesul atribuit si stramosii lui: lista limitata, texte limitate.
fn check_processes(process: Option<&ProcessRef>, lineage: &[ProcessRef]) -> Result<()> {
    if lineage.len() > MAX_BEHAVIOR_LINEAGE {
        return Err(Error::Limit("behavior lineage too long".into()));
    }
    for p in process.into_iter().chain(lineage) {
        p.exe.as_deref().map_or(Ok(()), check_text)?;
        p.cmdline.as_deref().map_or(Ok(()), check_text)?;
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
            Body::Heartbeat(h) => match &h.net_isolation {
                Some(i) if !valid_rule_id(&i.rule_id) => Err(Error::Invalid("isolation rule id".into())),
                _ => Ok(()),
            },
            Body::ProtectedStatus(_) => Ok(()),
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
                CommandAction::RemovePersistence { paths, .. } => {
                    if paths.len() > MAX_REPORTED_CHANGES {
                        return Err(Error::Limit("too many persistence paths".into()));
                    }
                    paths.iter().try_for_each(|p| paths::validate(p))
                }
                CommandAction::NetIsolate { rule_id, .. } => {
                    if valid_rule_id(rule_id) {
                        Ok(())
                    } else {
                        Err(Error::Invalid("isolation rule id".into()))
                    }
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
                EventKind::Behavior {
                    rule_id,
                    title,
                    mitre,
                    evidence,
                    paths,
                    process,
                    lineage,
                    response,
                    ..
                } => {
                    check_behavior(rule_id, title, mitre, evidence, paths, response)?;
                    check_processes(process.as_deref(), lineage)
                }
                EventKind::NetRefused {
                    process,
                    proto,
                    local,
                    remote,
                    state,
                    outcome,
                    detail,
                    ..
                } => {
                    for s in [proto, local, remote, state, outcome, detail] {
                        check_text(s)?;
                    }
                    check_processes(Some(process), &[])
                }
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
                flagged_processes: 1,
                persistence_pending: 2,
                net_isolated: true,
                net_isolation: Some(IsolationRef {
                    event_id: Uuid::new_v4(),
                    since: Utc::now(),
                    rule_id: "c2_connection".into(),
                }),
            }),
        );
        let bytes = env.encode().unwrap();
        assert_eq!(Envelope::decode(&bytes).unwrap(), env);
        // O regula invalida in izolarea raportata: refuzata.
        let mut bad = env.clone();
        if let Body::Heartbeat(h) = &mut bad.body {
            h.net_isolation.as_mut().unwrap().rule_id = "C2; DROP".into();
        }
        assert!(bad.encode().is_err());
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

    fn draft() -> BehaviorDraft {
        BehaviorDraft {
            rule_id: "ransomware".into(),
            title: "Ransomware behavior".into(),
            mitre: vec!["T1486".into()],
            verdict: BehaviorVerdict::Malicious,
            evidence: vec!["3 files rewritten in 0.2 s".into()],
            paths: vec!["data/records.csv".into(), "data/records.csv.locked".into()],
            process: None,
            lineage: vec![],
            response: vec!["process attribution: not available".into()],
        }
    }

    fn event(kind: EventKind) -> Envelope {
        Envelope::new(
            Uuid::new_v4(),
            Body::SecurityEvent(SecurityEvent {
                event_id: Uuid::new_v4(),
                event: kind,
            }),
        )
    }

    #[test]
    fn clip_truncates_on_a_char_boundary() {
        assert_eq!(clip("abc", 5), "abc");
        assert_eq!(clip("abcdef", 3), "abc");
        // "ă" are 2 octeti: taietura nu cade in mijlocul lui.
        assert_eq!(clip("aăb", 2), "a");
        assert_eq!(clip("aăb", 3), "aă");
        let long = "ș".repeat(MAX_TEXT);
        let c = clip(&long, MAX_TEXT);
        assert!(c.len() <= MAX_TEXT && c.chars().all(|ch| ch == 'ș'));
    }

    #[test]
    fn rule_and_mitre_identifiers_are_strict() {
        for ok in ["ransomware", "r", "rule_2", &"a".repeat(32)] {
            assert!(valid_rule_id(ok), "{ok}");
        }
        for bad in ["", "Ransomware", "2rule", "rule-x", "rule x", &"a".repeat(33)] {
            assert!(!valid_rule_id(bad), "{bad}");
        }
        for ok in ["T1486", "T1059.004"] {
            assert!(valid_mitre(ok));
        }
        for bad in ["T148", "t1486", "T1486.4", "T1486.0040", "X1486", "T14a6"] {
            assert!(!valid_mitre(bad), "{bad}");
        }
    }

    #[test]
    fn behavior_events_are_bounded_at_creation_and_always_encode() {
        let ok = draft().into_event().unwrap();
        assert!(event(ok.clone()).encode().is_ok());
        // Round trip prin JSON, ca in coada agentului si in PostgreSQL.
        let back: EventKind = serde_json::from_str(&serde_json::to_string(&ok).unwrap()).unwrap();
        assert_eq!(back, ok);

        // Texte si liste prea lungi, cai invalide, cai foarte lungi: limitate, nu refuzate.
        let mut big = draft();
        big.title = "ă".repeat(2 * MAX_TEXT);
        big.evidence = vec!["e".repeat(10 * MAX_TEXT); 3 * MAX_BEHAVIOR_EVIDENCE];
        big.response = vec!["r".repeat(MAX_TEXT + 1); 2 * MAX_BEHAVIOR_RESPONSE];
        big.paths = (0..200)
            .map(|i| format!("data/{}{i}.locked", "x".repeat(900)))
            .collect();
        big.paths.insert(0, "../etc/passwd".into());
        big.process = Some(ProcessRef {
            pid: 42,
            start_time: 7,
            exe: Some("/x".repeat(MAX_TEXT)),
            exe_sha256: None,
            cmdline: Some("c".repeat(4 * MAX_TEXT)),
            ppid: Some(1),
        });
        let ev = big.into_event().unwrap();
        assert!(serde_json::to_vec(&ev).unwrap().len() <= MAX_BEHAVIOR_EVENT);
        assert!(
            event(ev.clone()).encode().is_ok(),
            "a bounded event never blocks the queue"
        );
        let EventKind::Behavior {
            title,
            evidence,
            response,
            paths,
            process,
            ..
        } = ev
        else {
            panic!()
        };
        assert!(title.len() <= MAX_TEXT);
        assert!(evidence.len() <= MAX_BEHAVIOR_EVIDENCE && response.len() == MAX_BEHAVIOR_RESPONSE);
        assert!(!paths.is_empty() && paths.len() < 200 && !paths.iter().any(|p| p.contains("..")));
        let p = process.unwrap();
        assert!(p.exe.unwrap().len() <= MAX_TEXT && p.cmdline.unwrap().len() <= MAX_TEXT);

        // O regula sau o tehnica invalida este o eroare a agentului, nu date de limitat.
        let mut bad = draft();
        bad.rule_id = "Ransom Ware".into();
        assert!(bad.into_event().is_err());
        let mut bad = draft();
        bad.mitre = vec!["T1486; DROP".into()];
        assert!(bad.into_event().is_err());
    }

    /// Modifica rule_id, title, mitre, evidence, paths, response.
    type Mutate = fn(&mut String, &mut String, &mut Vec<String>, &mut Vec<String>, &mut Vec<String>, &mut Vec<String>);

    #[test]
    fn behavior_validation_refuses_what_a_peer_could_send_unbounded() {
        // Un peer poate trimite orice: validarea refuza ce depaseste limitele.
        let make = |f: Mutate| {
            let mut ev = draft().into_event().unwrap();
            if let EventKind::Behavior {
                rule_id,
                title,
                mitre,
                evidence,
                paths,
                response,
                ..
            } = &mut ev
            {
                f(rule_id, title, mitre, evidence, paths, response);
            }
            event(ev)
        };
        assert!(make(|_, _, _, _, _, _| {}).encode().is_ok());
        assert!(make(|r, _, _, _, _, _| *r = "BAD".into()).encode().is_err());
        assert!(make(|_, t, _, _, _, _| *t = "t".repeat(MAX_TEXT + 1)).encode().is_err());
        assert!(
            make(|_, _, m, _, _, _| *m = vec!["T1486".into(); MAX_BEHAVIOR_MITRE + 1])
                .encode()
                .is_err()
        );
        assert!(
            make(|_, _, _, e, _, _| *e = vec![String::new(); MAX_BEHAVIOR_EVIDENCE + 1])
                .encode()
                .is_err()
        );
        assert!(
            make(|_, _, _, _, p, _| *p = vec!["../../etc/shadow".into()])
                .encode()
                .is_err()
        );
        assert!(
            make(|_, _, _, _, _, r| *r = vec!["r".repeat(MAX_TEXT + 1)])
                .encode()
                .is_err()
        );
        // Un eveniment fara campurile optionale (agent mai vechi sau regula fara fisiere) ramane valid.
        let minimal = r#"{"kind":"behavior","rule_id":"ransomware","title":"t","mitre":["T1486"],"verdict":"suspicious","evidence":[]}"#;
        let ev: EventKind = serde_json::from_str(minimal).unwrap();
        assert!(event(ev).encode().is_ok());
        assert_eq!(BehaviorVerdict::Malicious.as_file_verdict(), FileVerdict::Malicious);
        assert!(BehaviorVerdict::Malicious > BehaviorVerdict::Suspicious);
    }

    fn proc_ref(pid: u32, cmdline: &str) -> ProcessRef {
        ProcessRef {
            pid,
            start_time: u64::from(pid) * 10,
            exe: Some("/usr/bin/x".into()),
            exe_sha256: None,
            cmdline: Some(cmdline.into()),
            ppid: Some(pid.saturating_sub(1)),
        }
    }

    #[test]
    fn lineage_is_bounded_keeping_the_nearest_ancestors() {
        let mut d = draft();
        d.process = Some(proc_ref(100, "sh -c sleep"));
        d.lineage = (1..=10).map(|i| proc_ref(i, &"c".repeat(4 * MAX_TEXT))).collect();
        let ev = d.into_event().unwrap();
        assert!(event(ev.clone()).encode().is_ok());
        let EventKind::Behavior { lineage, .. } = &ev else {
            panic!()
        };
        assert_eq!(lineage.len(), MAX_BEHAVIOR_LINEAGE);
        // Cel mai vechi intai; se pastreaza cei mai apropiati de proces (7..=10).
        assert_eq!(lineage.iter().map(|p| p.pid).collect::<Vec<_>>(), [7, 8, 9, 10]);
        assert!(lineage.iter().all(|p| p.cmdline.as_ref().unwrap().len() <= MAX_TEXT));
        // Un peer care trimite o linie prea lunga sau texte nelimitate este refuzat.
        let mut raw = ev;
        if let EventKind::Behavior { lineage, .. } = &mut raw {
            lineage.push(proc_ref(11, "x"));
        }
        assert!(event(raw.clone()).encode().is_err());
        if let EventKind::Behavior { lineage, .. } = &mut raw {
            lineage.truncate(1);
            lineage[0].cmdline = Some("c".repeat(MAX_TEXT + 1));
        }
        assert!(event(raw).encode().is_err());
    }

    #[test]
    fn process_and_persistence_commands_round_trip_and_are_bounded() {
        let id = Uuid::new_v4();
        let cmd = |action: CommandAction| {
            Envelope::new(
                id,
                Body::Command(Command {
                    command_id: id,
                    expires_at: Utc::now(),
                    policy_version: 5,
                    generation: 1,
                    action,
                }),
            )
        };
        let kill = CommandAction::KillProcess {
            pid: 4242,
            start_time: 99,
            event_id: id,
        };
        assert_eq!(kill.name(), "kill_process");
        let back: CommandAction = serde_json::from_str(&serde_json::to_string(&kill).unwrap()).unwrap();
        assert_eq!(back, kill);
        assert!(cmd(kill).encode().is_ok());
        let remove = |paths: Vec<String>| CommandAction::RemovePersistence { event_id: id, paths };
        assert_eq!(remove(vec![]).name(), "remove_persistence");
        assert!(
            cmd(remove(vec![".bashrc".into(), ".config/autostart/x.desktop".into()]))
                .encode()
                .is_ok()
        );
        assert!(cmd(remove(vec!["../.bashrc".into()])).encode().is_err());
        assert!(cmd(remove(vec!["/etc/crontab".into()])).encode().is_err());
        assert!(
            cmd(remove(vec!["x".into(); MAX_REPORTED_CHANGES + 1]))
                .encode()
                .is_err()
        );
        // Un heartbeat fara campurile fazei 2 (agent mai vechi) ramane valid.
        let hb: Heartbeat =
            serde_json::from_str(r#"{"observed_root":null,"queue_depth":0,"dropped_events":0,"ahpq_epoch":0}"#)
                .unwrap();
        assert_eq!((hb.flagged_processes, hb.persistence_pending), (0, 0));
        assert!(!hb.net_isolated && hb.net_isolation.is_none());
    }

    #[test]
    fn network_isolation_commands_and_refusals_are_bounded() {
        let id = Uuid::new_v4();
        let cmd = |action: CommandAction| {
            Envelope::new(
                id,
                Body::Command(Command {
                    command_id: id,
                    expires_at: Utc::now(),
                    policy_version: 5,
                    generation: 1,
                    action,
                }),
            )
        };
        let isolate = |rule: &str| CommandAction::NetIsolate {
            event_id: id,
            since: Utc::now(),
            rule_id: rule.into(),
        };
        assert_eq!(isolate("c2_connection").name(), "net_isolate");
        assert!(cmd(isolate("c2_connection")).encode().is_ok());
        assert!(cmd(isolate("C2; rm -rf")).encode().is_err());
        let release = CommandAction::NetRelease { event_id: id };
        assert_eq!(release.name(), "net_release");
        let back: CommandAction = serde_json::from_str(&serde_json::to_string(&release).unwrap()).unwrap();
        assert_eq!(back, release);
        // Numai regulile de retea cu verdict malitios izoleaza gazda.
        assert!(isolating_rule("c2_connection", BehaviorVerdict::Malicious));
        assert!(isolating_rule("beaconing", BehaviorVerdict::Malicious));
        assert!(!isolating_rule("beaconing", BehaviorVerdict::Suspicious));
        assert!(!isolating_rule("ransomware", BehaviorVerdict::Malicious));
        let refused = |remote: String| {
            event(EventKind::NetRefused {
                process: Box::new(proc_ref(4242, "cybertecka-beacon")),
                proto: "tcp".into(),
                local: "127.0.0.1:49964".into(),
                remote,
                state: "established".into(),
                isolation_since: Utc::now(),
                isolation_event: id,
                outcome: "killed".into(),
                detail: "killed 1 process with SIGKILL".into(),
            })
        };
        let env = refused("127.0.0.67:47445".into());
        let bytes = env.encode().unwrap();
        assert_eq!(Envelope::decode(&bytes).unwrap(), env);
        assert!(refused("x".repeat(MAX_TEXT + 1)).encode().is_err());
    }
}
