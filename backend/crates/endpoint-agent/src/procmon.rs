//! Senzorul de procese (EDR-lite, faza 2), fara privilegii.
//!
//! La fiecare [`POLL`] agentul citeste `/proc` si tine tabela si arborele
//! proceselor endpoint-ului: pid, ppid, `starttime` (campul 22 din
//! `/proc/<pid>/stat`: impreuna cu PID-ul identifica procesul si dupa
//! reutilizarea PID-ului), executabilul (`/proc/<pid>/exe`), linia de comanda
//! trunchiata, directorul curent, utilizatorul si SHA-256 al executabilului
//! (cache dupa dispozitiv, inode, dimensiune si mtime; executabilele mari se
//! calculeaza in fundal).
//!
//! Perimetrul de laborator (critic): trei endpoint-uri impart aceeasi masina,
//! iar procesele utilizatorului (browser, editor) sunt si ele vizibile. Agentul
//! ia in calcul numai procesele aceluiasi utilizator OS al caror
//! `/proc/<pid>/environ` contine exact `CYBERTECKA_ENDPOINT=<numele lui>` si
//! al caror director curent este in directorul de laborator al agentului
//! (`.../agents/<endpoint>`; harness-ul si laboratorul obisnuit au aceleasi nume
//! de endpoint pe aceeasi masina), plus descendentii lor. Nimic altceva nu se
//! raporteaza si nu se opreste. Oprirea (SIGKILL) cere in plus, reverificat
//! chiar inainte de semnal, prin `pidfd`: acelasi utilizator, marcajul si
//! directorul de laborator pe procesul insusi, `starttime` neschimbat,
//! niciodata PID 1, agentul sau parintele lui.
//!
//! Limite, spuse onest: o implementare reala urmareste toata gazda, cu
//! privilegii (eBPF, auditd, fanotify), si vede fiecare `exec`; esantionarea la
//! 400 ms poate rata procesele care traiesc mai putin; `environ` arata mediul de
//! la `exec`; numele unui proces (`argv[0]`) poate fi ales de proces.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use security_common::admin::{
    FlagRole, KillOutcome, KillRecord, KillTarget, ProcState, ProcessFlag, ProcessInfo, ProcessTable,
};
use security_common::limits::{MAX_BEHAVIOR_LINEAGE, MAX_TEXT};
use security_common::msg::{BehaviorVerdict, Hex32, ProcessRef, clip};

/// Intervalul de esantionare.
pub const POLL: Duration = Duration::from_millis(400);
/// Variabila care marcheaza procesele de laborator ale unui endpoint.
pub const MARKER_ENV: &str = "CYBERTECKA_ENDPOINT";
/// Un proces mai tanar de atat poate fi intre `fork` si `exec`: mediul lui se
/// reciteste la fiecare esantionare, nu se tine minte.
const YOUNG_SECS: f64 = 1.0;
/// Procese urmarite cel mult (in perimetru, active si incheiate).
const MAX_TRACKED: usize = 128;
/// Cat raman in tabela procesele incheiate nesemnalate, respectiv semnalate.
const KEEP_ENDED: TimeDelta = TimeDelta::minutes(5);
const KEEP_FLAGGED: TimeDelta = TimeDelta::minutes(30);
/// Executabilele mai mari nu se hash-uiesc; cele mici se hash-uiesc pe loc.
const MAX_EXE_HASH: u64 = 128 * 1024 * 1024;
const INLINE_HASH: u64 = 8 * 1024 * 1024;
/// Argumente retinute din linia de comanda.
const MAX_ARGS: usize = 64;

/// Identitatea unui proces: `(pid, starttime)`.
pub type Key = (u32, u64);

/// Ce se citeste din `/proc/<pid>/stat`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stat {
    /// PID-ul.
    pub pid: u32,
    /// `comm` (cel mult 15 caractere, numele executabilului).
    pub comm: String,
    /// Starea (`R`, `S`, `Z`...).
    pub state: char,
    /// PID-ul parintelui.
    pub ppid: u32,
    /// `starttime`, campul 22, in tick-uri de la boot.
    pub start_time: u64,
}

/// Parseaza `/proc/<pid>/stat`. `comm` poate contine spatii si paranteze: se
/// ia ultima `)`. Campul N (numerotat de la 1) este `rest[N - 3]` dupa ea.
#[must_use]
pub fn parse_stat(s: &str) -> Option<Stat> {
    let open = s.find('(')?;
    let close = s.rfind(')')?;
    if close < open {
        return None;
    }
    let pid = s[..open].trim().parse().ok()?;
    let rest: Vec<&str> = s[close + 1..].split_whitespace().collect();
    Some(Stat {
        pid,
        comm: s[open + 1..close].to_string(),
        state: rest.first()?.chars().next()?,
        ppid: rest.get(1)?.parse().ok()?,
        start_time: rest.get(19)?.parse().ok()?,
    })
}

/// `environ` (variabile separate prin NUL) contine exact `CYBERTECKA_ENDPOINT=<endpoint>`?
#[must_use]
pub fn has_marker(environ: &[u8], endpoint: &str) -> bool {
    let want = format!("{MARKER_ENV}={endpoint}");
    !endpoint.is_empty() && environ.split(|b| *b == 0).any(|v| v == want.as_bytes())
}

/// UID-ul real si efectiv din `/proc/<pid>/status`.
#[must_use]
pub fn parse_uids(status: &str) -> Option<(u32, u32)> {
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    let mut it = line[4..].split_whitespace();
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

/// Argumentele din `/proc/<pid>/cmdline` (separate prin NUL), limitate.
#[must_use]
pub fn split_cmdline(raw: &[u8]) -> Vec<String> {
    let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split(|b| *b == 0)
        .take(MAX_ARGS)
        .map(|a| clip(&String::from_utf8_lossy(a), 1024))
        .collect()
}

/// Ultima componenta a unei cai.
#[must_use]
pub fn base_name(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Normalizare lexicala (fara a urma symlink-uri): `.` si `..` rezolvate.
#[must_use]
pub fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Calea relativa a lui `path` in `dir` (`None` daca nu este strict inauntru).
#[must_use]
pub fn inside(path: &Path, dir: &Path) -> Option<String> {
    let rel = normalize(path).strip_prefix(dir).ok()?.to_str()?.to_string();
    (!rel.is_empty()).then_some(rel)
}

/// `path` este `dir` sau in el?
#[must_use]
pub fn within(path: &Path, dir: &Path) -> bool {
    normalize(path).starts_with(dir)
}

/// Un proces vazut la esantionare (acelasi utilizator, inca viu).
#[derive(Clone, Debug)]
pub struct RawProc {
    /// `/proc/<pid>/stat`.
    pub stat: Stat,
}

impl RawProc {
    fn key(&self) -> Key {
        (self.stat.pid, self.stat.start_time)
    }
}

/// Perimetrul: procesele marcate, cele deja in perimetru (aceeasi identitate,
/// inca vii) si descendentii lor. Un copil intra numai daca a pornit dupa parinte.
#[must_use]
pub fn in_scope(procs: &[RawProc], marked: &HashSet<Key>, tracked: &HashSet<Key>) -> HashSet<Key> {
    let by_pid: HashMap<u32, Key> = procs.iter().map(|p| (p.stat.pid, p.key())).collect();
    let mut scope: HashSet<Key> = procs
        .iter()
        .map(RawProc::key)
        .filter(|k| marked.contains(k) || tracked.contains(k))
        .collect();
    loop {
        let before = scope.len();
        for p in procs {
            let k = p.key();
            if scope.contains(&k) {
                continue;
            }
            if let Some(parent) = by_pid.get(&p.stat.ppid)
                && scope.contains(parent)
                && parent.1 <= k.1
            {
                scope.insert(k);
            }
        }
        if scope.len() == before {
            return scope;
        }
    }
}

/// De ce nu se opreste un proces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// PID 0 sau 1.
    Reserved(u32),
    /// Agentul insusi sau parintele lui.
    SelfOrParent,
    /// Procesul nu mai exista (sau este zombie).
    Gone,
    /// Alt proces are acum acest PID.
    PidReused {
        /// `starttime` gasit.
        found: u64,
    },
    /// Alt utilizator OS.
    OtherUser(u32),
    /// Procesul nu poarta marcajul acestui endpoint.
    NoMarker,
    /// Marcat, dar directorul lui curent nu este in directorul de laborator al agentului.
    OutsideLab,
    /// Directorul de laborator al agentului nu este confirmat: nicio oprire (fail-closed).
    NoLabDir,
    /// Eroare a sistemului.
    Os(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Reserved(p) => write!(f, "refused: pid {p} is never signalled"),
            Refusal::SelfOrParent => write!(f, "refused: the agent never signals itself or its parent"),
            Refusal::Gone => write!(f, "the process is no longer running"),
            Refusal::PidReused { found } => write!(
                f,
                "refused: the pid now belongs to another process (start time {found}); pid reuse protection"
            ),
            Refusal::OtherUser(u) => write!(f, "refused: the process runs as uid {u}, not as the agent's user"),
            Refusal::NoMarker => write!(f, "refused: the process does not carry this endpoint's lab marker"),
            Refusal::OutsideLab => write!(
                f,
                "refused: the process carries the marker but does not run in this agent's lab directory"
            ),
            Refusal::NoLabDir => write!(
                f,
                "refused: this agent's lab directory is not confirmed, so no process is ever signalled"
            ),
            Refusal::Os(e) => write!(f, "signal failed: {e}"),
        }
    }
}

/// Sursa citirilor din `/proc` (inlocuita in teste).
pub trait ProcSource {
    /// `/proc/<pid>/stat`.
    fn stat(&self, pid: u32) -> Option<String>;
    /// `/proc/<pid>/status`.
    fn status(&self, pid: u32) -> Option<String>;
    /// `/proc/<pid>/environ`.
    fn environ(&self, pid: u32) -> Option<Vec<u8>>;
    /// `/proc/<pid>/cwd`.
    fn cwd(&self, pid: u32) -> Option<PathBuf>;
}

/// `/proc` real.
pub struct LiveProc;

impl ProcSource for LiveProc {
    fn stat(&self, pid: u32) -> Option<String> {
        std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()
    }
    fn status(&self, pid: u32) -> Option<String> {
        std::fs::read_to_string(format!("/proc/{pid}/status")).ok()
    }
    fn environ(&self, pid: u32) -> Option<Vec<u8>> {
        std::fs::read(format!("/proc/{pid}/environ")).ok()
    }
    fn cwd(&self, pid: u32) -> Option<PathBuf> {
        std::fs::read_link(format!("/proc/{pid}/cwd")).ok()
    }
}

/// Marcat pentru acest agent: marcajul exact si directorul curent in directorul
/// de laborator. Fara un director de laborator confirmat nimic nu este marcat
/// (fail-closed): marcajul singur nu deosebeste laboratorul de harness, iar un
/// proces nu se opreste niciodata numai dupa mediul lui.
pub fn marked_by(src: &impl ProcSource, pid: u32, endpoint: &str, lab_dir: Option<&Path>) -> Result<(), Refusal> {
    let lab = lab_dir.ok_or(Refusal::NoLabDir)?;
    let environ = src.environ(pid).ok_or(Refusal::NoMarker)?;
    if !has_marker(&environ, endpoint) {
        return Err(Refusal::NoMarker);
    }
    if src.cwd(pid).is_some_and(|c| within(&c, lab)) {
        Ok(())
    } else {
        Err(Refusal::OutsideLab)
    }
}

/// Regulile de siguranta ale opririi unui proces.
#[derive(Clone, Debug)]
pub struct Guard {
    /// Marcajul cerut (`CYBERTECKA_ENDPOINT=<endpoint>`).
    pub endpoint: String,
    /// Utilizatorul agentului.
    pub uid: u32,
    /// PID-ul agentului.
    pub own_pid: u32,
    /// PID-ul parintelui agentului.
    pub parent_pid: u32,
    /// Directorul de laborator al agentului (`.../agents/<endpoint>`); `None` = neconfirmat,
    /// deci nicio oprire.
    pub lab_dir: Option<PathBuf>,
}

impl Guard {
    /// Garda procesului curent.
    #[must_use]
    pub fn current(endpoint: &str, lab_dir: Option<PathBuf>) -> Self {
        Self {
            lab_dir,
            endpoint: endpoint.to_string(),
            uid: rustix::process::getuid().as_raw(),
            own_pid: rustix::process::getpid().as_raw_nonzero().get().unsigned_abs(),
            parent_pid: rustix::process::getppid().map_or(0, |p| p.as_raw_nonzero().get().unsigned_abs()),
        }
    }

    /// Reverificarea dinaintea semnalului.
    pub fn verify(&self, src: &impl ProcSource, pid: u32, start_time: u64) -> Result<(), Refusal> {
        if pid <= 1 {
            return Err(Refusal::Reserved(pid));
        }
        if pid == self.own_pid || pid == self.parent_pid {
            return Err(Refusal::SelfOrParent);
        }
        let stat = src.stat(pid).and_then(|s| parse_stat(&s)).ok_or(Refusal::Gone)?;
        if stat.state == 'Z' || stat.state == 'X' {
            return Err(Refusal::Gone);
        }
        if stat.start_time != start_time {
            return Err(Refusal::PidReused { found: stat.start_time });
        }
        let (real, effective) = src.status(pid).as_deref().and_then(parse_uids).ok_or(Refusal::Gone)?;
        if real != self.uid || effective != self.uid {
            return Err(Refusal::OtherUser(effective));
        }
        marked_by(src, pid, &self.endpoint, self.lab_dir.as_deref())
    }

    /// SIGKILL fara cursa cu reutilizarea PID-ului: `pidfd_open` fixeaza
    /// procesul, apoi se reverifica totul, apoi semnalul pleaca prin descriptor.
    pub fn kill(&self, pid: u32, start_time: u64) -> Result<(), Refusal> {
        if pid <= 1 {
            return Err(Refusal::Reserved(pid));
        }
        if pid == self.own_pid || pid == self.parent_pid {
            return Err(Refusal::SelfOrParent);
        }
        let raw = i32::try_from(pid).map_err(|_| Refusal::Gone)?;
        let target = Pid::from_raw(raw).ok_or(Refusal::Reserved(pid))?;
        let fd = pidfd_open(target, PidfdFlags::empty()).map_err(|e| match e {
            Errno::SRCH => Refusal::Gone,
            other => Refusal::Os(other.to_string()),
        })?;
        self.verify(&LiveProc, pid, start_time)?;
        pidfd_send_signal(&fd, Signal::KILL).map_err(|e| match e {
            Errno::SRCH => Refusal::Gone,
            other => Refusal::Os(other.to_string()),
        })
    }
}

/// Identitatea fisierului executabil, pentru cache-ul hash-urilor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ExeKey {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
}

/// Un executabil de hash-uit in afara lacatului senzorului (`spawn_blocking`).
#[derive(Debug)]
pub struct HashJob {
    key: ExeKey,
    file: std::fs::File,
}

/// Hash-urile calculate, aplicate cu [`Monitor::apply_hashes`].
#[derive(Debug, Default)]
pub struct HashDone(Vec<(ExeKey, Option<Hex32>)>);

/// Calculeaza hash-urile executabilelor (blocant: se apeleaza din `spawn_blocking`).
#[must_use]
pub fn run_hash_jobs(jobs: Vec<HashJob>) -> HashDone {
    HashDone(jobs.into_iter().map(|j| (j.key, hash_file(j.file))).collect())
}

/// `/proc/<pid>/exe` (cu ` (deleted)` daca fisierul a fost sters intre timp).
fn exe_link(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|e| clip(&e.to_string_lossy(), MAX_TEXT))
}

/// Procesul a rulat alt program de la descriere (`exec` dupa `fork`): alt
/// executabil sau alta linie de comanda. Un executabil sters intre timp
/// (` (deleted)`) nu este un `exec` nou.
fn exec_changed(pid: u32, t: &Tracked) -> bool {
    let Some(exe) = exe_link(pid) else {
        return false;
    };
    let plain = |e: &str| e.strip_suffix(" (deleted)").unwrap_or(e).to_string();
    if t.info.exe.as_deref().map(plain) != Some(plain(&exe)) {
        return true;
    }
    let args = split_cmdline(&std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default());
    !args.is_empty() && args != t.args
}

/// Un proces din tabela.
#[derive(Clone, Debug)]
pub struct Tracked {
    /// Ce vede consola.
    pub info: ProcessInfo,
    /// Argumentele (pentru reguli).
    pub args: Vec<String>,
    /// Directorul curent.
    pub cwd: Option<PathBuf>,
    exe_key: Option<ExeKey>,
}

impl Tracked {
    /// Referinta pentru evenimentul `Behavior`.
    #[must_use]
    pub fn proc_ref(&self) -> ProcessRef {
        ProcessRef {
            pid: self.info.pid,
            start_time: self.info.start_time,
            exe: self.info.exe.clone(),
            exe_sha256: self.info.exe_sha256,
            cmdline: self.info.cmdline.clone(),
            ppid: Some(self.info.ppid),
        }
    }

    /// Ruleaza inca (dupa ultima esantionare)?
    #[must_use]
    pub fn running(&self) -> bool {
        self.info.state == ProcState::Running
    }
}

/// Directoarele de laborator ale endpoint-ului (canonice).
#[derive(Clone, Debug)]
pub struct Roots {
    /// Directorul monitorizat.
    pub monitored: PathBuf,
    /// Unde apar stick-urile simulate.
    pub media: Option<PathBuf>,
    /// `.demo/agents/<endpoint>` (parintele directorului monitorizat), daca structura o confirma.
    pub lab_dir: Option<PathBuf>,
    /// `.demo/agents/<endpoint>/home`: directorul home de laborator (persistenta).
    pub home: Option<PathBuf>,
}

impl Roots {
    /// Din configuratie; directorul de laborator numai daca se numeste ca endpoint-ul.
    #[must_use]
    pub fn new(endpoint: &str, monitored: &Path, media: &Path) -> Self {
        let monitored = std::fs::canonicalize(monitored).unwrap_or_else(|_| normalize(monitored));
        let media = std::fs::canonicalize(media).ok();
        let lab_dir = monitored
            .parent()
            .filter(|p| p.file_name().and_then(|n| n.to_str()) == Some(endpoint))
            .map(Path::to_path_buf);
        let home = lab_dir.as_ref().map(|d| d.join(crate::persistence::HOME_DIR));
        Self {
            monitored,
            media,
            lab_dir,
            home,
        }
    }
}

/// Tabela proceselor endpoint-ului si starea senzorului.
pub struct Monitor {
    /// Garda opririi (marcajul, utilizatorul, agentul).
    pub guard: Guard,
    /// Directoarele de laborator.
    pub roots: Roots,
    hz: u64,
    btime: Option<i64>,
    /// Decizia "marcat" pentru procesele mai vechi de [`YOUNG_SECS`].
    marked: HashMap<Key, bool>,
    table: BTreeMap<Key, Tracked>,
    hashes: Arc<Mutex<HashMap<ExeKey, Option<Hex32>>>>,
    hashing: Arc<Mutex<HashSet<ExeKey>>>,
    /// Hash-uri de calculat in afara lacatului (vezi [`run_hash_jobs`]).
    pending_hashes: Vec<HashJob>,
    /// Senzorul oprit (fail-closed), cu motivul.
    pub error: Option<String>,
    /// Ultima esantionare.
    pub sampled_at: DateTime<Utc>,
    /// Directorul home de laborator: locurile de persistenta urmarite.
    pub persistence: crate::persistence::Watch,
    /// Senzorul de retea (faza 3): conexiunile proceselor din perimetru.
    pub net: crate::netmon::NetMonitor,
}

fn boot_time() -> Option<i64> {
    std::fs::read_to_string("/proc/stat")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok())
}

fn uptime() -> Option<f64> {
    std::fs::read_to_string("/proc/uptime")
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// SHA-256 al executabilului deschis (fisierul real, chiar sters sau inlocuit).
fn hash_file(file: std::fs::File) -> Option<Hex32> {
    security_common::merkle::hash_reader(std::io::BufReader::new(file))
        .ok()
        .map(Hex32)
}

impl Monitor {
    /// Senzorul pentru endpoint-ul dat.
    #[must_use]
    pub fn new(endpoint: &str, roots: Roots) -> Self {
        let home = roots.home.clone();
        let error = roots.lab_dir.is_none().then(|| {
            format!(
                "Process sensor disabled (fail-closed): the monitored folder {} is not inside a lab directory named \
                 after this endpoint (.../{endpoint}/monitored), so no process is in scope, none is ever signalled \
                 and the persistence rule is off. Fix the agent configuration and restart it.",
                roots.monitored.display()
            )
        });
        Self {
            guard: Guard::current(endpoint, roots.lab_dir.clone()),
            roots,
            hz: rustix::param::clock_ticks_per_second().max(1),
            btime: boot_time(),
            marked: HashMap::new(),
            table: BTreeMap::new(),
            hashes: Arc::default(),
            hashing: Arc::default(),
            pending_hashes: Vec::new(),
            error,
            sampled_at: Utc::now(),
            persistence: crate::persistence::Watch::new(home),
            net: crate::netmon::NetMonitor::default(),
        }
    }

    /// Procesele din perimetru care rulau la ultima esantionare.
    #[must_use]
    pub fn running_keys(&self) -> Vec<Key> {
        self.table
            .iter()
            .filter(|(_, t)| t.running())
            .map(|(k, _)| *k)
            .collect()
    }

    /// Toate procesele din tabela (active si incheiate).
    #[must_use]
    pub fn keys(&self) -> HashSet<Key> {
        self.table.keys().copied().collect()
    }

    /// Endpoint-ul (marcajul).
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.guard.endpoint
    }

    /// Intrarea unui proces.
    #[must_use]
    pub fn get(&self, k: &Key) -> Option<&Tracked> {
        self.table.get(k)
    }

    fn started_at(&self, start_time: u64) -> Option<DateTime<Utc>> {
        let ms = i64::try_from(start_time.checked_mul(1000)? / self.hz).ok()?;
        DateTime::from_timestamp(self.btime?, 0).map(|b| b + TimeDelta::milliseconds(ms))
    }

    /// Hash-ul din cache; altfel il programeaza: cele mici in afara lacatului
    /// ([`Monitor::take_hash_jobs`], pe `spawn_blocking`), cele mari pe un fir separat.
    fn exe_hash(&mut self, pid: u32, key: Option<ExeKey>) -> Option<Hex32> {
        let key = key?;
        if let Some(h) = self.hashes.lock().unwrap_or_else(PoisonError::into_inner).get(&key) {
            return *h;
        }
        if key.size > MAX_EXE_HASH {
            self.hashes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(key, None);
            return None;
        }
        // Acelasi executabil pentru mai multe procese: un singur calcul.
        if !self.hashing.lock().unwrap_or_else(PoisonError::into_inner).insert(key) {
            return None;
        }
        // Fisierul se deschide acum (procesul poate iesi intre timp).
        let Ok(file) = std::fs::File::open(format!("/proc/{pid}/exe")) else {
            self.hashing.lock().unwrap_or_else(PoisonError::into_inner).remove(&key);
            return None;
        };
        if key.size <= INLINE_HASH {
            self.pending_hashes.push(HashJob { key, file });
            return None;
        }
        let (hashes, hashing) = (Arc::clone(&self.hashes), Arc::clone(&self.hashing));
        std::thread::spawn(move || {
            let h = hash_file(file);
            hashes.lock().unwrap_or_else(PoisonError::into_inner).insert(key, h);
            hashing.lock().unwrap_or_else(PoisonError::into_inner).remove(&key);
        });
        None
    }

    /// Hash-urile de calculat in afara lacatului (dupa [`Monitor::sample`]).
    pub fn take_hash_jobs(&mut self) -> Vec<HashJob> {
        std::mem::take(&mut self.pending_hashes)
    }

    /// Retine hash-urile calculate si le completeaza in tabela.
    pub fn apply_hashes(&mut self, done: HashDone) {
        {
            let mut cache = self.hashes.lock().unwrap_or_else(PoisonError::into_inner);
            let mut busy = self.hashing.lock().unwrap_or_else(PoisonError::into_inner);
            for (k, h) in done.0 {
                cache.insert(k, h);
                busy.remove(&k);
            }
        }
        self.fill_hashes();
    }

    /// Hash-urile calculate intre timp (in fundal sau in afara lacatului).
    fn fill_hashes(&mut self) {
        let missing: Vec<(Key, ExeKey)> = self
            .table
            .iter()
            .filter(|(_, t)| t.info.exe_sha256.is_none())
            .filter_map(|(k, t)| Some((*k, t.exe_key?)))
            .collect();
        if missing.is_empty() {
            return;
        }
        let cache = self.hashes.lock().unwrap_or_else(PoisonError::into_inner).clone();
        for (k, ek) in missing {
            if let (Some(Some(h)), Some(t)) = (cache.get(&ek), self.table.get_mut(&k)) {
                t.info.exe_sha256 = Some(*h);
            }
        }
    }

    fn describe(&mut self, p: &RawProc, marked: bool) -> Tracked {
        let pid = p.stat.pid;
        let args = split_cmdline(&std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default());
        let exe = exe_link(pid);
        let cwd = std::fs::read_link(format!("/proc/{pid}/cwd")).ok();
        let uid = std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .as_deref()
            .and_then(parse_uids)
            .map_or(self.guard.uid, |u| u.0);
        let exe_key = std::fs::metadata(format!("/proc/{pid}/exe")).ok().map(|m| ExeKey {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            mtime: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
        });
        let name = args
            .first()
            .map(|a| base_name(a).to_string())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| p.stat.comm.clone());
        let cmdline = (!args.is_empty()).then(|| clip(&args.join(" "), MAX_TEXT));
        Tracked {
            info: ProcessInfo {
                pid,
                ppid: p.stat.ppid,
                start_time: p.stat.start_time,
                started_at: self.started_at(p.stat.start_time),
                uid,
                name: clip(&name, 128),
                exe,
                exe_sha256: self.exe_hash(pid, exe_key),
                cmdline,
                cwd: cwd.as_ref().map(|c| clip(&c.to_string_lossy(), MAX_TEXT)),
                marked,
                state: ProcState::Running,
                ended_at: None,
                flags: Vec::new(),
                kill: None,
                connections: Vec::new(),
                destinations: Vec::new(),
            },
            args,
            cwd,
            exe_key,
        }
    }

    /// O esantionare a `/proc`: actualizeaza tabela si intoarce procesele noi din
    /// perimetru, plus cele care au rulat alt program (`exec`) de la descriere:
    /// regulile de executie se evalueaza din nou pe programul real.
    pub fn sample(&mut self) -> Vec<Key> {
        let now = Utc::now();
        self.sampled_at = now;
        // Fail-closed: fara director de laborator confirmat, niciun perimetru (nici `environ` citit).
        if self.guard.lab_dir.is_none() {
            return Vec::new();
        }
        let up = uptime();
        let mut procs = Vec::new();
        if let Ok(dir) = std::fs::read_dir("/proc") {
            for entry in dir.flatten() {
                let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
                    continue;
                };
                // Numai procesele utilizatorului agentului (`/proc/<pid>` apartine uid-ului efectiv).
                match entry.metadata() {
                    Ok(m) if m.uid() == self.guard.uid => {}
                    _ => continue,
                }
                let Some(stat) = LiveProc.stat(pid).as_deref().and_then(parse_stat) else {
                    continue;
                };
                if stat.state == 'Z' || stat.state == 'X' {
                    continue;
                }
                procs.push(RawProc { stat });
            }
        }
        let alive: HashSet<Key> = procs.iter().map(RawProc::key).collect();
        self.marked.retain(|k, _| alive.contains(k));
        let mut marked_now = HashSet::new();
        for p in &procs {
            let k = p.key();
            let age = up.map_or(f64::MAX, |u| u - p.stat.start_time as f64 / self.hz as f64);
            let young = age < YOUNG_SECS;
            let marked = match self.marked.get(&k) {
                Some(m) if !young => *m,
                _ => {
                    let m = marked_by(
                        &LiveProc,
                        p.stat.pid,
                        &self.guard.endpoint,
                        self.guard.lab_dir.as_deref(),
                    )
                    .is_ok();
                    if !young {
                        self.marked.insert(k, m);
                    }
                    m
                }
            };
            if marked {
                marked_now.insert(k);
            }
        }
        let tracked: HashSet<Key> = self
            .table
            .iter()
            .filter(|(_, t)| t.running())
            .map(|(k, _)| *k)
            .collect();
        let scope = in_scope(&procs, &marked_now, &tracked);
        let mut fresh = Vec::new();
        let mut new = Vec::new();
        let mut execed = Vec::new();
        for p in procs.iter().filter(|p| scope.contains(&p.key())) {
            let k = p.key();
            match self.table.get_mut(&k) {
                Some(t) => {
                    t.info.ppid = p.stat.ppid;
                    t.info.marked |= marked_now.contains(&k);
                    // Vazut intre `fork` si `exec` (sau un `exec` ulterior): programul real se descrie din nou.
                    if t.running() && exec_changed(k.0, t) {
                        execed.push(p.clone());
                    }
                }
                None => new.push(p.clone()),
            }
        }
        let mut room = MAX_TRACKED.saturating_sub(self.table.values().filter(|t| t.running()).count());
        for p in new {
            if room == 0 {
                break;
            }
            room -= 1;
            let k = p.key();
            let t = self.describe(&p, marked_now.contains(&k));
            self.table.insert(k, t);
            fresh.push(k);
        }
        for p in execed {
            let k = p.key();
            let mut t = self.describe(&p, marked_now.contains(&k));
            if let Some(old) = self.table.get(&k) {
                t.info.marked |= old.info.marked;
                t.info.flags.clone_from(&old.info.flags);
                t.info.kill.clone_from(&old.info.kill);
            }
            tracing::info!(pid = k.0, exe = ?t.info.exe, "lab process runs a new program: described again, exec rules re-run");
            self.table.insert(k, t);
            fresh.push(k);
        }
        // Hash-urile calculate in fundal intre timp.
        self.fill_hashes();
        for (k, t) in &mut self.table {
            if t.running() && !scope.contains(k) {
                t.info.state = ProcState::Exited;
                t.info.ended_at = Some(now);
            }
        }
        self.prune(now);
        fresh.sort_by_key(|k| k.1);
        fresh
    }

    fn prune(&mut self, now: DateTime<Utc>) {
        self.table.retain(|_, t| {
            let keep = if t.info.flags.is_empty() && t.info.kill.is_none() {
                KEEP_ENDED
            } else {
                KEEP_FLAGGED
            };
            t.running() || t.info.ended_at.is_none_or(|e| now - e < keep)
        });
        while self.table.len() > MAX_TRACKED {
            let oldest = self
                .table
                .iter()
                .filter(|(_, t)| !t.running())
                .min_by_key(|(_, t)| t.info.ended_at)
                .map(|(k, _)| *k);
            match oldest {
                Some(k) => {
                    self.table.remove(&k);
                }
                None => break,
            }
        }
    }

    /// Parintele din tabela (acelasi PID, pornit inainte).
    #[must_use]
    pub fn parent(&self, k: &Key) -> Option<Key> {
        let t = self.table.get(k)?;
        self.table
            .iter()
            .filter(|(pk, _)| pk.0 == t.info.ppid && pk.1 <= k.1 && *pk != k)
            .max_by_key(|(pk, _)| pk.1)
            .map(|(pk, _)| *pk)
    }

    /// Stramosii din perimetru, cel mai vechi intai (fara procesul insusi), cel
    /// mult [`MAX_BEHAVIOR_LINEAGE`]: exact linia raportata in evenimentul `Behavior`.
    #[must_use]
    pub fn ancestors(&self, k: &Key) -> Vec<Key> {
        let mut out = Vec::new();
        let mut cur = *k;
        // Cel mult cati raporteaza evenimentul (cei mai apropiati): semnalat = raportat.
        while let Some(p) = self.parent(&cur) {
            if out.contains(&p) || out.len() >= MAX_BEHAVIOR_LINEAGE {
                break;
            }
            out.push(p);
            cur = p;
        }
        out.reverse();
        out
    }

    /// Descendentii activi, in latime (din ultima esantionare).
    #[must_use]
    pub fn descendants(&self, root: &Key) -> Vec<Key> {
        let mut out: Vec<Key> = Vec::new();
        let mut frontier = vec![*root];
        while let Some(cur) = frontier.pop() {
            for (k, t) in &self.table {
                if t.running() && t.info.ppid == cur.0 && k.1 >= cur.1 && *k != cur && !out.contains(k) {
                    out.push(*k);
                    frontier.push(*k);
                }
            }
        }
        out
    }

    /// Procesele active din perimetru care tin deschis un descriptor in `dir`
    /// (sau au directorul curent acolo).
    #[must_use]
    pub fn holders(&self, dir: &Path) -> Vec<(Key, String)> {
        let mut out = Vec::new();
        for (k, t) in self.table.iter().filter(|(_, t)| t.running()) {
            let fds = std::fs::read_dir(format!("/proc/{}/fd", k.0))
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| std::fs::read_link(e.path()).ok());
            let mut how = None;
            for target in fds {
                if within(&target, dir) {
                    how = Some(format!(
                        "holds an open descriptor on {}",
                        if normalize(&target) == dir {
                            "the folder itself".to_string()
                        } else {
                            format!("{} in the folder", base_name(&target.to_string_lossy()))
                        }
                    ));
                    break;
                }
            }
            if how.is_none() && t.cwd.as_deref().is_some_and(|c| within(c, dir)) {
                how = Some("its current directory is inside the folder".to_string());
            }
            if let Some(how) = how {
                out.push((*k, how));
            }
        }
        out
    }

    /// Procesele marcate din perimetru active dupa `from`, cu directorul curent
    /// in directorul de laborator (atribuire dedusa din timp, mai slaba).
    #[must_use]
    pub fn active_since(&self, from: DateTime<Utc>) -> Vec<Key> {
        let Some(lab) = &self.roots.lab_dir else {
            return Vec::new();
        };
        self.table
            .iter()
            .filter(|(_, t)| t.info.marked && t.info.ended_at.is_none_or(|e| e >= from))
            .filter(|(_, t)| t.cwd.as_deref().is_some_and(|c| within(c, lab)))
            .map(|(k, _)| *k)
            .collect()
    }

    /// Semnaleaza un proces (o singura data per regula si rol).
    pub fn flag(&mut self, k: &Key, flag: ProcessFlag) {
        if let Some(t) = self.table.get_mut(k)
            && !t
                .info
                .flags
                .iter()
                .any(|f| f.rule_id == flag.rule_id && f.event_id == flag.event_id)
        {
            t.info.flags.push(flag);
        }
    }

    /// Arborele de oprit: radacina se reverifica intai (PID, `starttime`,
    /// utilizator, marcaj, laborator); numai apoi descendentii, fiecare legat de un
    /// parinte deja verificat prin `ppid`-ul si `starttime`-ul citite acum din
    /// `/proc`. Cu PID-ul radacinii reutilizat (sau radacina iesita) nu se atinge
    /// niciun descendent: tabela poate fi veche cu o esantionare.
    pub fn plan_tree(&self, src: &impl ProcSource, root: &Key) -> Result<Vec<Key>, Refusal> {
        self.guard.verify(src, root.0, root.1)?;
        let mut tree = vec![*root];
        let mut i = 0;
        while i < tree.len() {
            let parent = tree[i];
            i += 1;
            for (k, t) in &self.table {
                if !t.running() || k.1 < parent.1 || tree.contains(k) {
                    continue;
                }
                let child = src
                    .stat(k.0)
                    .and_then(|s| parse_stat(&s))
                    .is_some_and(|s| s.ppid == parent.0 && s.start_time == k.1 && s.state != 'Z' && s.state != 'X');
                if child {
                    tree.push(*k);
                }
            }
        }
        Ok(tree)
    }

    /// Rezultatul unei tinte, retinut in tabela.
    fn settle(
        &mut self,
        k: Key,
        result: Result<(), Refusal>,
        now: DateTime<Utc>,
        by: &str,
        rule: Option<&str>,
        why: &str,
    ) -> KillTarget {
        let name = self
            .table
            .get(&k)
            .map_or_else(|| "?".to_string(), |t| t.info.name.clone());
        let (outcome, detail) = match result {
            Ok(()) => {
                if let Some(t) = self.table.get_mut(&k) {
                    t.info.state = ProcState::Killed;
                    t.info.ended_at = Some(now);
                    t.info.kill = Some(KillRecord {
                        at: now,
                        by: by.to_string(),
                        rule_id: rule.map(str::to_string),
                        signal: "SIGKILL".into(),
                        detail: clip(why, MAX_TEXT),
                    });
                }
                tracing::warn!(pid = k.0, name = %name, by, rule, "process killed (SIGKILL)");
                (
                    "killed",
                    "SIGKILL sent through a pidfd after re-checking user, marker and start time".to_string(),
                )
            }
            Err(Refusal::Gone) => {
                if let Some(t) = self.table.get_mut(&k)
                    && t.running()
                {
                    t.info.state = ProcState::Exited;
                    t.info.ended_at = Some(now);
                }
                ("gone", Refusal::Gone.to_string())
            }
            Err(r) => {
                tracing::warn!(pid = k.0, name = %name, reason = %r, "kill refused");
                ("refused", r.to_string())
            }
        };
        KillTarget {
            pid: k.0,
            start_time: k.1,
            name,
            outcome: outcome.into(),
            detail,
        }
    }

    /// Opreste `root` si descendentii lui marcati (radacina intai: nu mai poate
    /// porni altii). Arborele se verifica inainte ([`Monitor::plan_tree`]), iar
    /// fiecare proces se reverifica separat, prin `pidfd`, chiar inainte de semnal.
    pub fn kill_tree(&mut self, root: &Key, by: &str, rule: Option<&str>, why: &str) -> KillOutcome {
        let now = Utc::now();
        let mut targets = Vec::new();
        match self.plan_tree(&LiveProc, root) {
            Ok(keys) => {
                for k in keys {
                    let r = self.guard.kill(k.0, k.1);
                    targets.push(self.settle(k, r, now, by, rule, why));
                }
            }
            // Radacina nu se verifica: niciun descendent nu se atinge.
            Err(r) => targets.push(self.settle(*root, Err(r), now, by, rule, why)),
        }
        let killed: Vec<String> = targets
            .iter()
            .filter(|t| t.outcome == "killed")
            .map(|t| format!("{} (pid {})", t.name, t.pid))
            .collect();
        let summary = if killed.is_empty() {
            format!(
                "nothing killed: {}",
                targets.first().map_or("no target".to_string(), |t| t.detail.clone())
            )
        } else {
            format!(
                "killed {} process{} with SIGKILL: {}",
                killed.len(),
                if killed.len() == 1 { "" } else { "es" },
                killed.join(", ")
            )
        };
        KillOutcome {
            at: now,
            by: by.to_string(),
            signal: "SIGKILL".into(),
            targets,
            summary,
        }
    }

    /// Procesele semnalate care inca ruleaza.
    #[must_use]
    pub fn flagged_running(&self) -> Vec<Key> {
        self.table
            .iter()
            .filter(|(_, t)| t.running() && !t.info.flags.is_empty())
            .map(|(k, _)| *k)
            .collect()
    }

    /// Procesul a fost semnalat de acest agent pentru detectia `event_id` (ca
    /// proces sau in linia lui)? Numai atunci se executa ordinul de oprire al nodului.
    #[must_use]
    pub fn flagged_for(&self, k: &Key, event_id: uuid::Uuid) -> bool {
        self.table
            .get(k)
            .is_some_and(|t| t.info.flags.iter().any(|f| f.event_id == event_id))
    }

    /// Tabela pentru consola: cele active intai (dupa pornire), apoi cele incheiate.
    #[must_use]
    pub fn view(&self) -> ProcessTable {
        let mut running: Vec<&Tracked> = self.table.values().filter(|t| t.running()).collect();
        running.sort_by_key(|t| t.info.start_time);
        let mut ended: Vec<&Tracked> = self.table.values().filter(|t| !t.running()).collect();
        ended.sort_by_key(|t| std::cmp::Reverse(t.info.ended_at));
        ProcessTable {
            endpoint: self.guard.endpoint.clone(),
            sampled_at: self.sampled_at,
            poll_ms: POLL.as_millis() as u64,
            scope: format!(
                "Lab scope: only processes of this OS user started with {MARKER_ENV}={} and their descendants; \
                 the user's own programs and the other endpoints' processes are never reported or signalled. \
                 /proc is sampled every {} ms without privileges, so a process that lives shorter can be missed. \
                 A real deployment monitors the whole host with a privileged sensor (eBPF, auditd or fanotify).",
                self.guard.endpoint,
                POLL.as_millis()
            ),
            processes: running
                .into_iter()
                .chain(ended)
                .map(|t| {
                    let mut info = t.info.clone();
                    (info.connections, info.destinations) = self.net.view_for(&(info.pid, info.start_time));
                    info
                })
                .collect(),
            persistence: self.persistence.items.clone(),
            isolation: None,
            network: None,
            error: self.error.clone(),
        }
    }

    /// Resetarea de laborator: opreste procesele marcate ale endpoint-ului si uita tabela.
    pub fn lab_reset(&mut self) -> usize {
        let marked: Vec<Key> = self
            .table
            .iter()
            .filter(|(_, t)| t.running() && t.info.marked)
            .map(|(k, _)| *k)
            .collect();
        let mut killed = 0;
        for k in marked {
            if self.guard.kill(k.0, k.1).is_ok() {
                killed += 1;
            }
        }
        self.table.clear();
        self.net.clear();
        killed
    }

    /// Marcheaza ca semnalat un rol (pentru teste si pentru reguli).
    #[must_use]
    pub fn flag_for(
        rule_id: &str,
        verdict: BehaviorVerdict,
        mitre: &[String],
        event_id: uuid::Uuid,
        role: FlagRole,
    ) -> ProcessFlag {
        ProcessFlag {
            rule_id: rule_id.to_string(),
            verdict,
            mitre: mitre.to_vec(),
            event_id,
            role,
            at: Utc::now(),
        }
    }

    #[cfg(test)]
    pub(crate) fn insert_for_test(&mut self, t: Tracked) {
        self.table.insert((t.info.pid, t.info.start_time), t);
    }
}

#[cfg(test)]
pub(crate) fn tracked_for_test(pid: u32, ppid: u32, start: u64, name: &str, args: &[&str], cwd: &str) -> Tracked {
    Tracked {
        info: ProcessInfo {
            pid,
            ppid,
            start_time: start,
            started_at: None,
            uid: 1000,
            name: name.into(),
            exe: Some(format!("/usr/bin/{name}")),
            exe_sha256: None,
            cmdline: Some(args.join(" ")),
            cwd: Some(cwd.into()),
            marked: true,
            state: ProcState::Running,
            ended_at: None,
            flags: Vec::new(),
            kill: None,
            connections: Vec::new(),
            destinations: Vec::new(),
        },
        args: args.iter().map(|a| (*a).to_string()).collect(),
        cwd: Some(PathBuf::from(cwd)),
        exe_key: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT: &str = "4242 (cybertecka-lab-) S 4000 4242 4000 0 -1 4194304 120 0 0 0 1 0 0 0 20 0 1 0 987654 1234567 300 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0";

    #[test]
    fn start_time_is_field_22_even_with_odd_names() {
        let s = parse_stat(STAT).unwrap();
        assert_eq!((s.pid, s.ppid, s.start_time, s.state), (4242, 4000, 987_654, 'S'));
        assert_eq!(s.comm, "cybertecka-lab-");
        // Un `comm` cu spatii si paranteze nu deplaseaza campurile.
        let odd = STAT.replace("(cybertecka-lab-)", "(a) b (c) d)");
        let s = parse_stat(&odd).unwrap();
        assert_eq!((s.pid, s.ppid, s.start_time), (4242, 4000, 987_654));
        assert_eq!(s.comm, "a) b (c) d");
        assert!(parse_stat("4242 (x) S 1").is_none());
        assert!(parse_stat("garbage").is_none());
    }

    #[test]
    fn marker_must_match_exactly() {
        let env = b"PATH=/usr/bin\0CYBERTECKA_ENDPOINT=a1\0CYBERTECKA_SAMPLE=dropper\0";
        assert!(has_marker(env, "a1"));
        assert!(!has_marker(env, "a2"));
        assert!(!has_marker(b"CYBERTECKA_ENDPOINT=a10\0", "a1"));
        assert!(!has_marker(b"XCYBERTECKA_ENDPOINT=a1\0", "a1"));
        assert!(!has_marker(b"CYBERTECKA_ENDPOINT=\0", ""));
        assert_eq!(
            parse_uids("Name:\tx\nUid:\t1000\t1001\t1000\t1000\n"),
            Some((1000, 1001))
        );
        assert_eq!(
            split_cmdline(b"/bin/sh\0monitored/x.sh\0\0last\0"),
            ["/bin/sh", "monitored/x.sh", "", "last"]
        );
        assert!(split_cmdline(b"").is_empty());
    }

    fn raw(pid: u32, ppid: u32, start: u64) -> RawProc {
        RawProc {
            stat: Stat {
                pid,
                comm: "x".into(),
                state: 'S',
                ppid,
                start_time: start,
            },
        }
    }

    #[test]
    fn scope_is_the_marked_processes_and_their_descendants_only() {
        // 10 = shell-ul utilizatorului; 20 = proba marcata (copil al lui 10); 21, 22 = descendenti;
        // 30 = browserul utilizatorului; 40 = proba altui endpoint (nemarcata pentru acesta).
        let procs = vec![
            raw(10, 1, 100),
            raw(20, 10, 200),
            raw(21, 20, 210),
            raw(22, 21, 220),
            raw(30, 1, 50),
            raw(31, 30, 60),
            raw(40, 10, 300),
            raw(41, 40, 310),
        ];
        let marked: HashSet<Key> = [(20, 200)].into();
        let scope = in_scope(&procs, &marked, &HashSet::new());
        let mut pids: Vec<u32> = scope.iter().map(|k| k.0).collect();
        pids.sort_unstable();
        assert_eq!(
            pids,
            [20, 21, 22],
            "never the parent shell, the browser or another endpoint's sample"
        );
        // Un copil "mai vechi" decat parintele (PID reutilizat) nu intra.
        let procs = vec![raw(20, 10, 200), raw(23, 20, 150)];
        assert_eq!(in_scope(&procs, &marked, &HashSet::new()).len(), 1);
        // Un proces deja urmarit ramane in perimetru dupa ce parintele marcat a iesit (reparentat).
        let procs = vec![raw(21, 1, 210), raw(22, 21, 220)];
        let tracked: HashSet<Key> = [(21, 210)].into();
        assert_eq!(in_scope(&procs, &HashSet::new(), &tracked).len(), 2);
    }

    /// `/proc` simulat.
    #[derive(Default)]
    struct FakeProc(HashMap<u32, (String, String, Vec<u8>, PathBuf)>);
    impl FakeProc {
        fn add(&mut self, pid: u32, start: u64, uid: u32, env: &[u8]) {
            self.add_in(pid, start, uid, env, "/lab/agents/a1");
        }
        fn add_in(&mut self, pid: u32, start: u64, uid: u32, env: &[u8], cwd: &str) {
            self.add_child(pid, 4000, start, uid, env, cwd);
        }
        fn add_child(&mut self, pid: u32, ppid: u32, start: u64, uid: u32, env: &[u8], cwd: &str) {
            self.0.insert(
                pid,
                (
                    STAT.replace("4242 (", &format!("{pid} ("))
                        .replace(" S 4000 ", &format!(" S {ppid} "))
                        .replace("987654", &start.to_string()),
                    format!("Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
                    env.to_vec(),
                    PathBuf::from(cwd),
                ),
            );
        }
    }
    impl ProcSource for FakeProc {
        fn stat(&self, pid: u32) -> Option<String> {
            self.0.get(&pid).map(|p| p.0.clone())
        }
        fn status(&self, pid: u32) -> Option<String> {
            self.0.get(&pid).map(|p| p.1.clone())
        }
        fn environ(&self, pid: u32) -> Option<Vec<u8>> {
            self.0.get(&pid).map(|p| p.2.clone())
        }
        fn cwd(&self, pid: u32) -> Option<PathBuf> {
            self.0.get(&pid).map(|p| p.3.clone())
        }
    }

    fn guard() -> Guard {
        Guard {
            endpoint: "a1".into(),
            uid: 1000,
            own_pid: 500,
            parent_pid: 400,
            lab_dir: Some(PathBuf::from("/lab/agents/a1")),
        }
    }

    #[test]
    fn kill_guard_refuses_everything_but_a_live_marked_process_of_this_user() {
        let mut src = FakeProc::default();
        let marker = b"CYBERTECKA_ENDPOINT=a1\0";
        src.add(1, 1, 1000, marker);
        src.add(400, 5, 1000, marker);
        src.add(500, 6, 1000, marker);
        src.add(600, 700, 1000, marker);
        src.add(601, 701, 1000, b"HOME=/home/user\0");
        src.add(602, 702, 0, marker);
        src.add(603, 703, 1000, b"CYBERTECKA_ENDPOINT=a2\0");
        // Acelasi marcaj, alt laborator (harness-ul `.demo-test` are tot un endpoint `a1`).
        src.add_in(604, 704, 1000, marker, "/other-lab/agents/a1");
        src.add_in(605, 705, 1000, marker, "/lab/agents/a1/monitored");
        let g = guard();
        assert_eq!(g.verify(&src, 600, 700), Ok(()));
        assert_eq!(g.verify(&src, 1, 1), Err(Refusal::Reserved(1)));
        assert_eq!(g.verify(&src, 0, 0), Err(Refusal::Reserved(0)));
        assert_eq!(g.verify(&src, 500, 6), Err(Refusal::SelfOrParent));
        assert_eq!(g.verify(&src, 400, 5), Err(Refusal::SelfOrParent));
        // PID reutilizat: acelasi PID, alt `starttime`.
        assert_eq!(g.verify(&src, 600, 699), Err(Refusal::PidReused { found: 700 }));
        assert_eq!(g.verify(&src, 601, 701), Err(Refusal::NoMarker));
        assert_eq!(g.verify(&src, 602, 702), Err(Refusal::OtherUser(0)));
        assert_eq!(g.verify(&src, 603, 703), Err(Refusal::NoMarker));
        assert_eq!(g.verify(&src, 604, 704), Err(Refusal::OutsideLab));
        assert_eq!(g.verify(&src, 605, 705), Ok(()));
        assert_eq!(g.verify(&src, 999, 1), Err(Refusal::Gone));
        // Kill-ul real refuza PID 1 si agentul insusi inainte de orice apel de sistem.
        let me = Guard::current("a1", None);
        assert_eq!(me.kill(1, 1), Err(Refusal::Reserved(1)));
        assert_eq!(me.kill(me.own_pid, 0), Err(Refusal::SelfOrParent));
    }

    #[test]
    fn without_a_confirmed_lab_dir_nothing_is_marked_or_signalled() {
        let mut src = FakeProc::default();
        src.add(600, 700, 1000, b"CYBERTECKA_ENDPOINT=a1\0");
        assert_eq!(marked_by(&src, 600, "a1", None), Err(Refusal::NoLabDir));
        assert_eq!(marked_by(&src, 600, "a1", Some(Path::new("/lab/agents/a1"))), Ok(()));
        let g = Guard {
            lab_dir: None,
            ..guard()
        };
        assert_eq!(g.verify(&src, 600, 700), Err(Refusal::NoLabDir));
        // Senzorul: oprit, cu motivul afisat in tabela; nicio esantionare a `/proc`.
        let roots = Roots::new(
            "a1",
            Path::new("/nonexistent/somewhere/monitored"),
            Path::new("/nonexistent/media"),
        );
        assert!(roots.lab_dir.is_none() && roots.home.is_none());
        let mut m = Monitor::new("a1", roots);
        assert!(m.sample().is_empty());
        let view = m.view();
        assert!(view.processes.is_empty());
        assert!(
            view.error.as_deref().is_some_and(|e| e.contains("fail-closed")),
            "{view:?}"
        );
    }

    fn lab_monitor() -> Monitor {
        let roots = Roots {
            monitored: PathBuf::from("/lab/agents/a1/monitored"),
            media: None,
            lab_dir: Some(PathBuf::from("/lab/agents/a1")),
            home: None,
        };
        let mut m = Monitor::new("a1", roots);
        m.guard = guard();
        m
    }

    #[test]
    fn the_root_is_verified_before_any_descendant_is_walked() {
        let marker: &[u8] = b"CYBERTECKA_ENDPOINT=a1\0";
        let lab = "/lab/agents/a1";
        let mut m = lab_monitor();
        for (pid, ppid, start) in [(20, 10, 200), (21, 20, 210), (22, 21, 220), (23, 20, 230)] {
            m.insert_for_test(tracked_for_test(pid, ppid, start, "x", &["x"], lab));
        }
        // `/proc` acum: 21 si 22 sunt copiii verificati; 23 a fost reparentat (alt parinte).
        let mut src = FakeProc::default();
        src.add_child(20, 10, 200, 1000, marker, lab);
        src.add_child(21, 20, 210, 1000, marker, lab);
        src.add_child(22, 21, 220, 1000, marker, lab);
        src.add_child(23, 1, 230, 1000, marker, lab);
        assert_eq!(m.plan_tree(&src, &(20, 200)), Ok(vec![(20, 200), (21, 210), (22, 220)]));
        // PID-ul radacinii reutilizat de alt proces de laborator (cu copii marcati): nimic.
        let mut reused = FakeProc::default();
        reused.add_child(20, 10, 250, 1000, marker, lab);
        reused.add_child(21, 20, 210, 1000, marker, lab);
        reused.add_child(22, 21, 220, 1000, marker, lab);
        assert_eq!(m.plan_tree(&reused, &(20, 200)), Err(Refusal::PidReused { found: 250 }));
        // Radacina iesita: nimic (copiii ei nu mai pot fi legati de ea).
        let mut gone = FakeProc::default();
        gone.add_child(21, 20, 210, 1000, marker, lab);
        assert_eq!(m.plan_tree(&gone, &(20, 200)), Err(Refusal::Gone));
        // Un descendent cu `starttime` schimbat (PID reutilizat) nu e luat.
        let mut swapped = FakeProc::default();
        swapped.add_child(20, 10, 200, 1000, marker, lab);
        swapped.add_child(21, 20, 299, 1000, marker, lab);
        assert_eq!(m.plan_tree(&swapped, &(20, 200)), Ok(vec![(20, 200)]));
    }

    #[test]
    fn lineage_is_capped_like_the_event_and_orders_need_the_event_flag() {
        let lab = "/lab/agents/a1";
        let mut m = lab_monitor();
        for i in 0..8u32 {
            m.insert_for_test(tracked_for_test(20 + i, 19 + i, 200 + u64::from(i), "x", &["x"], lab));
        }
        let leaf = (27, 207);
        let a = m.ancestors(&leaf);
        assert_eq!(a.len(), MAX_BEHAVIOR_LINEAGE);
        assert_eq!(
            a,
            [(23, 203), (24, 204), (25, 205), (26, 206)],
            "the nearest ancestors, oldest first"
        );
        let event = uuid::Uuid::new_v4();
        m.flag(
            &leaf,
            Monitor::flag_for(
                "exec_from_writable",
                BehaviorVerdict::Malicious,
                &[],
                event,
                FlagRole::Actor,
            ),
        );
        assert!(m.flagged_for(&leaf, event));
        assert!(!m.flagged_for(&leaf, uuid::Uuid::new_v4()), "another event");
        assert!(!m.flagged_for(&(26, 206), event), "not flagged at all");
        assert!(!m.flagged_for(&(99, 1), event), "not in the table");
    }

    fn sleeper(env: Option<&str>, cwd: &Path) -> std::process::Child {
        let mut c = std::process::Command::new("sleep");
        c.arg("30").env_remove(MARKER_ENV).current_dir(cwd);
        if let Some(e) = env {
            c.env(MARKER_ENV, e);
        }
        c.spawn().expect("sleep")
    }

    fn start_of(pid: u32) -> u64 {
        // `environ` apare dupa `exec`: se asteapta pana cand copilul e chiar `sleep` si
        // mediul lui se poate citi (`comm` se schimba putin inaintea mediului; sub
        // incarcare fereastra se vede).
        for _ in 0..200 {
            let exec_done = LiveProc
                .stat(pid)
                .and_then(|s| parse_stat(&s))
                .is_some_and(|s| s.comm == "sleep");
            if exec_done && LiveProc.environ(pid).is_some_and(|e| !e.is_empty()) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        parse_stat(&LiveProc.stat(pid).unwrap()).unwrap().start_time
    }

    #[test]
    fn real_kill_only_hits_the_marked_child_with_the_right_start_time() {
        let endpoint = format!("t{}", std::process::id());
        let lab = std::env::temp_dir().join(format!("procmon-{}/agents/{endpoint}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&lab).unwrap();
        let lab = std::fs::canonicalize(&lab).unwrap();
        let g = Guard::current(&endpoint, Some(lab.clone()));
        let mut marked = sleeper(Some(&endpoint), &lab);
        let mut unmarked = sleeper(None, &lab);
        let mut other = sleeper(Some("someone-else"), &lab);
        let mut elsewhere = sleeper(Some(&endpoint), Path::new("/"));
        let (pm, pu, po, pe) = (marked.id(), unmarked.id(), other.id(), elsewhere.id());
        let (sm, su, so, se) = (start_of(pm), start_of(pu), start_of(po), start_of(pe));
        assert_eq!(g.kill(pu, su), Err(Refusal::NoMarker));
        assert_eq!(g.kill(po, so), Err(Refusal::NoMarker));
        assert_eq!(g.kill(pe, se), Err(Refusal::OutsideLab));
        assert_eq!(g.kill(pm, sm + 1), Err(Refusal::PidReused { found: sm }));
        assert_eq!(g.kill(pm, sm), Ok(()));
        let status = marked.wait().unwrap();
        assert_eq!(std::os::unix::process::ExitStatusExt::signal(&status), Some(9));
        assert_eq!(g.kill(pm, sm), Err(Refusal::Gone));
        for c in [&mut unmarked, &mut other, &mut elsewhere] {
            assert!(c.try_wait().unwrap().is_none(), "unmarked processes keep running");
            c.kill().unwrap();
            c.wait().unwrap();
        }
        let _ = std::fs::remove_dir_all(lab.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn lineage_descendants_and_paths() {
        let roots = Roots {
            monitored: PathBuf::from("/lab/agents/a1/monitored"),
            media: None,
            lab_dir: Some(PathBuf::from("/lab/agents/a1")),
            home: None,
        };
        let mut m = Monitor::new("a1", roots);
        m.insert_for_test(tracked_for_test(
            20,
            10,
            200,
            "cybertecka-lab-sample",
            &["x"],
            "/lab/agents/a1",
        ));
        m.insert_for_test(tracked_for_test(
            21,
            20,
            210,
            "invoice-viewer",
            &["x"],
            "/lab/agents/a1",
        ));
        m.insert_for_test(tracked_for_test(
            22,
            21,
            220,
            "sh",
            &["sh", "-c", "sleep 1"],
            "/lab/agents/a1",
        ));
        m.insert_for_test(tracked_for_test(
            23,
            22,
            230,
            "sleep",
            &["sleep", "1"],
            "/lab/agents/a1",
        ));
        assert_eq!(m.ancestors(&(22, 220)), [(20, 200), (21, 210)]);
        assert_eq!(m.descendants(&(21, 210)), [(22, 220), (23, 230)]);
        assert!(m.descendants(&(23, 230)).is_empty());
        assert_eq!(
            inside(Path::new("/lab/agents/a1/monitored/./data/../x.sh"), &m.roots.monitored).as_deref(),
            Some("x.sh")
        );
        assert_eq!(inside(Path::new("/lab/agents/a1/monitored"), &m.roots.monitored), None);
        assert_eq!(
            inside(Path::new("/lab/agents/a1/monitored-2/x"), &m.roots.monitored),
            None
        );
        assert!(within(Path::new("/lab/agents/a1/monitored"), &m.roots.monitored));
        let since = Utc::now() - TimeDelta::seconds(5);
        assert_eq!(m.active_since(since).len(), 4);
    }
}
