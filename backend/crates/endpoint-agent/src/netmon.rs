//! Senzorul de retea (EDR-lite, faza 3), fara privilegii.
//!
//! La fiecare [`NET_POLL`] agentul citeste `/proc/net/{tcp,tcp6,udp,udp6}` si
//! atribuie socket-urile proceselor din perimetrul endpoint-ului dupa inode:
//! `/proc/<pid>/fd/*` -> `socket:[<inode>]`. Se citesc numai descriptorii
//! proceselor din perimetru (aceleasi ca in senzorul de procese, cu `starttime`
//! reverificat); un socket al oricarui alt proces nu se atribuie, nu se retine
//! si nu se raporteaza.
//!
//! Formatul `/proc/net/tcp`: `local_address` si `rem_address` sunt `IP:PORT` in
//! hex. IPv4 este un `u32` tiparit in ordinea octetilor gazdei (pe x86
//! `0100007F` = 127.0.0.1), IPv6 sunt patru astfel de cuvinte; portul este in
//! ordinea retelei (`1CF1` = 7409). `st` este starea TCP (`0A` = LISTEN). Un
//! socket in `TIME_WAIT` nu mai are proprietar (inode 0).
//!
//! Regulile (evaluate in `edr`):
//! - `c2_connection`: o conexiune iesita catre o destinatie din lista de threat
//!   intel a laboratorului (`config/demo/threat-intel.json`);
//! - `beaconing`: acelasi proces, aceeasi destinatie (`ip:port`), cel putin
//!   [`BEACON_MIN_CONNECTIONS`] conexiuni distincte in [`BEACON_WINDOW`], la un
//!   interval regulat: media intre [`BEACON_MIN_INTERVAL`] si
//!   [`BEACON_MAX_INTERVAL`], jitter (abaterea standard / media) cel mult
//!   [`BEACON_MAX_JITTER`]. Prima observare are rezolutia esantionarii
//!   ([`NET_POLL`]): pentru un interval de 1 s eroarea maxima este de ~20%.
//!
//! In izolarea de retea (simulata), orice conexiune iesita noua a unui proces
//! din perimetru catre altceva decat Security Nodes este o incalcare: procesul
//! se opreste (`edr`). Agentul insusi nu este in perimetru, deci canalul lui
//! AHPQ catre noduri functioneaza in continuare.
//!
//! Limite, spuse onest: esantionarea poate rata o conexiune care traieste mai
//! putin de un interval (un senzor real vede fiecare `connect()` prin eBPF sau
//! ETW si poate bloca inainte de handshake); agentul vede adrese si porturi, nu
//! continutul conexiunilor; un socket mostenit de mai multe procese se atribuie
//! celui mai tanar.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use security_common::admin::{BeaconStats, IocMatch, MAX_PROC_CONNECTIONS, NetConnection, NetDestination};
use security_common::limits::MAX_BEHAVIOR_MITRE;
use security_common::msg::valid_mitre;
use serde::Deserialize;

use crate::error::{AgentError, Result};
use crate::procmon::Key;

/// Intervalul de esantionare al senzorului de retea.
pub const NET_POLL: Duration = Duration::from_millis(200);
/// `beaconing`: conexiuni distincte cerute (deci cel putin trei intervale).
pub const BEACON_MIN_CONNECTIONS: usize = 4;
/// `beaconing`: numai conexiunile din aceasta fereastra se iau in calcul.
pub const BEACON_WINDOW: TimeDelta = TimeDelta::seconds(120);
/// `beaconing`: jitter-ul maxim (abaterea standard / media intervalelor).
pub const BEACON_MAX_JITTER: f64 = 0.25;
/// `beaconing`: intervalul mediu minim (sub el, esantionarea nu mai masoara).
pub const BEACON_MIN_INTERVAL: TimeDelta = TimeDelta::milliseconds(500);
/// `beaconing`: intervalul mediu maxim.
pub const BEACON_MAX_INTERVAL: TimeDelta = TimeDelta::seconds(300);
/// Conexiuni retinute per proces (cele inchise mai vechi se uita intai).
const MAX_CONNS: usize = 64;
/// Destinatii retinute per proces.
const MAX_DESTS: usize = 32;
/// Primele observari retinute per destinatie.
const MAX_SEEN: usize = 32;
/// Intrari de threat intel citite cel mult.
const MAX_INTEL: usize = 256;
/// Tehnici MITRE ATT&CK declarate de o intrare de threat intel, cel mult:
/// regulile de retea adauga cel mult doua (`T1571`, `T1071`), iar evenimentul
/// `Behavior` are cel mult [`MAX_BEHAVIOR_MITRE`]. Verificat la incarcare, deci
/// detectia (si izolarea legata de ea) nu poate esua la construirea evenimentului.
pub const MAX_INTEL_MITRE: usize = MAX_BEHAVIOR_MITRE - 2;
/// In izolare, o incalcare a aceluiasi proces catre aceeasi destinatie se
/// raporteaza cel mult o data in acest interval (un proces care nu poate fi
/// oprit nu inunda coada cu cate un eveniment per conexiune).
pub const VIOLATION_REPEAT: TimeDelta = TimeDelta::seconds(60);
/// Starea TCP `LISTEN`.
const TCP_LISTEN: u8 = 0x0A;
/// Porturi de serviciu cunoscute: o destinatie in afara lor este "non-standard" (T1571).
const STANDARD_PORTS: [u16; 18] = [
    20, 21, 22, 23, 25, 53, 80, 110, 123, 143, 443, 465, 587, 993, 995, 3389, 8080, 8443,
];

/// Tabelele din `/proc/net`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Proto {
    /// `/proc/net/tcp`.
    Tcp,
    /// `/proc/net/tcp6`.
    Tcp6,
    /// `/proc/net/udp`.
    Udp,
    /// `/proc/net/udp6`.
    Udp6,
}

impl Proto {
    /// Toate tabelele.
    pub const ALL: [Proto; 4] = [Proto::Tcp, Proto::Tcp6, Proto::Udp, Proto::Udp6];

    /// Numele (`tcp`, `tcp6`, `udp`, `udp6`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Tcp6 => "tcp6",
            Proto::Udp => "udp",
            Proto::Udp6 => "udp6",
        }
    }

    /// TCP (are stari si socket-uri in ascultare)?
    #[must_use]
    pub fn tcp(self) -> bool {
        matches!(self, Proto::Tcp | Proto::Tcp6)
    }
}

/// Un rand din `/proc/net/*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socket {
    /// Tabela.
    pub proto: Proto,
    /// Adresa locala.
    pub local: SocketAddr,
    /// Adresa de la distanta.
    pub remote: SocketAddr,
    /// Starea (`st`).
    pub state: u8,
    /// Utilizatorul proprietar.
    pub uid: u32,
    /// Inode-ul socket-ului (0 = fara proprietar, de exemplu `TIME_WAIT`).
    pub inode: u64,
}

/// `IP:PORT` din `/proc/net/*`: IPv4 (8 cifre hex) sau IPv6 (32), in ordinea
/// octetilor gazdei pe cuvinte de 32 de biti; portul in ordinea retelei.
#[must_use]
pub fn parse_addr(hex: &str) -> Option<SocketAddr> {
    let (ip, port) = hex.split_once(':')?;
    if !ip.is_ascii() || port.len() != 4 {
        return None;
    }
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |s: &str| u32::from_str_radix(s, 16).ok().map(u32::to_ne_bytes);
    let ip = match ip.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(ip)?)),
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&word(&ip[i * 8..i * 8 + 8])?);
            }
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// Randurile unei tabele `/proc/net/{tcp,tcp6,udp,udp6}` (antetul si randurile
/// de nerecunoscut se ignora).
#[must_use]
pub fn parse_table(text: &str, proto: Proto) -> Vec<Socket> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            Some(Socket {
                proto,
                local: parse_addr(f.get(1)?)?,
                remote: parse_addr(f.get(2)?)?,
                state: u8::from_str_radix(f.get(3)?, 16).ok()?,
                uid: f.get(7)?.parse().ok()?,
                inode: f.get(9)?.parse().ok()?,
            })
        })
        .collect()
}

/// Numele starii unui socket.
#[must_use]
pub fn state_name(proto: Proto, state: u8) -> &'static str {
    if !proto.tcp() {
        return match state {
            0x01 => "connected",
            0x07 => "bound",
            _ => "udp",
        };
    }
    match state {
        0x01 => "established",
        0x02 => "syn_sent",
        0x03 => "syn_recv",
        0x04 => "fin_wait1",
        0x05 => "fin_wait2",
        0x06 => "time_wait",
        0x07 => "close",
        0x08 => "close_wait",
        0x09 => "last_ack",
        TCP_LISTEN => "listen",
        0x0B => "closing",
        0x0C => "new_syn_recv",
        _ => "unknown",
    }
}

/// Inode-ul unui descriptor `socket:[<inode>]` (`readlink /proc/<pid>/fd/N`).
#[must_use]
pub fn socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

/// Adresa in forma canonica: o adresa IPv4 mapata in IPv6 (`::ffff:a.b.c.d`) devine IPv4.
#[must_use]
pub fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// Un port de serviciu cunoscut?
#[must_use]
pub fn standard_port(port: u16) -> bool {
    STANDARD_PORTS.contains(&port)
}

/// Sursa citirilor (inlocuita in teste).
pub trait NetSource {
    /// Continutul `/proc/net/<proto>`.
    fn table(&self, proto: Proto) -> Option<String>;
    /// Tintele descriptorilor deschisi ai procesului (`readlink /proc/<pid>/fd/*`).
    fn fds(&self, pid: u32) -> Vec<String>;
    /// `starttime` din `/proc/<pid>/stat` (identitatea procesului).
    fn start_time(&self, pid: u32) -> Option<u64>;
}

/// `/proc` real.
pub struct LiveNet;

impl NetSource for LiveNet {
    fn table(&self, proto: Proto) -> Option<String> {
        std::fs::read_to_string(format!("/proc/net/{}", proto.as_str())).ok()
    }
    fn fds(&self, pid: u32) -> Vec<String> {
        std::fs::read_dir(format!("/proc/{pid}/fd"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| std::fs::read_link(e.path()).ok())
            .map(|p| p.to_string_lossy().into_owned())
            .collect()
    }
    fn start_time(&self, pid: u32) -> Option<u64> {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| crate::procmon::parse_stat(&s))
            .map(|s| s.start_time)
    }
}

// --- Threat intel ---

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IntelFile {
    version: u32,
    source: String,
    entries: Vec<IntelFileEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IntelFileEntry {
    indicator: String,
    label: String,
    #[serde(default)]
    mitre: Vec<String>,
    #[serde(default)]
    note: Option<String>,
}

/// O intrare din lista de threat intel: o adresa, optional cu port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IocEntry {
    /// Adresa (canonica).
    pub ip: IpAddr,
    /// Portul (`None` = orice port).
    pub port: Option<u16>,
    /// Indicatorul, asa cum e scris in lista.
    pub indicator: String,
    /// Eticheta.
    pub label: String,
    /// Tehnicile MITRE ATT&CK declarate de intrare.
    pub mitre: Vec<String>,
    /// Nota.
    pub note: Option<String>,
}

/// Lista de threat intel locala (fara retea, fara DNS).
#[derive(Clone, Debug, Default)]
pub struct ThreatIntel {
    /// Versiunea listei.
    pub version: u32,
    /// Sursa.
    pub source: String,
    /// Intrarile.
    pub entries: Vec<IocEntry>,
}

impl ThreatIntel {
    /// Lista din configuratie; fara cale, o lista goala (regula `c2_connection` nu are ce potrivi).
    pub fn load(path: Option<&Path>) -> Result<Self> {
        match path {
            None => Ok(Self::default()),
            Some(p) => {
                let text =
                    std::fs::read_to_string(p).map_err(|e| AgentError::Protocol(format!("{}: {e}", p.display())))?;
                Self::parse(&text).map_err(|e| AgentError::Protocol(format!("{}: {e}", p.display())))
            }
        }
    }

    /// Parseaza si valideaza lista: indicatori `ip`, `ip:port` sau `[ipv6]:port`,
    /// tehnici MITRE valide (fara duplicate, cel mult [`MAX_INTEL_MITRE`] per
    /// intrare), cel mult [`MAX_INTEL`] intrari.
    pub fn parse(text: &str) -> std::result::Result<Self, String> {
        let file: IntelFile = serde_json::from_str(text).map_err(|e| e.to_string())?;
        if file.entries.len() > MAX_INTEL {
            return Err(format!("more than {MAX_INTEL} entries"));
        }
        let mut entries = Vec::new();
        for e in file.entries {
            let (ip, port) = if let Ok(sa) = e.indicator.parse::<SocketAddr>() {
                (sa.ip(), Some(sa.port()))
            } else if let Ok(ip) = e.indicator.parse::<IpAddr>() {
                (ip, None)
            } else {
                return Err(format!("{}: not an ip or ip:port indicator", e.indicator));
            };
            if let Some(m) = e.mitre.iter().find(|m| !valid_mitre(m)) {
                return Err(format!("{}: invalid MITRE ATT&CK technique {m}", e.indicator));
            }
            let mut mitre: Vec<String> = Vec::new();
            for m in e.mitre {
                if !mitre.contains(&m) {
                    mitre.push(m);
                }
            }
            if mitre.len() > MAX_INTEL_MITRE {
                return Err(format!(
                    "{}: more than {MAX_INTEL_MITRE} MITRE ATT&CK techniques",
                    e.indicator
                ));
            }
            entries.push(IocEntry {
                ip: ip.to_canonical(),
                port,
                indicator: e.indicator,
                label: e.label,
                mitre,
                note: e.note,
            });
        }
        Ok(Self {
            version: file.version,
            source: file.source,
            entries,
        })
    }

    /// Intrarea pentru o destinatie: aceeasi adresa (canonica) si acelasi port, daca intrarea are port.
    #[must_use]
    pub fn lookup(&self, addr: SocketAddr) -> Option<&IocEntry> {
        let a = canonical(addr);
        self.entries
            .iter()
            .find(|e| e.ip == a.ip() && e.port.is_none_or(|p| p == a.port()))
    }

    /// `sursa vN (M entries)`.
    #[must_use]
    pub fn describe(&self) -> String {
        if self.source.is_empty() {
            return "no threat-intel list configured".into();
        }
        format!(
            "{} v{} ({} entr{})",
            self.source,
            self.version,
            self.entries.len(),
            if self.entries.len() == 1 { "y" } else { "ies" }
        )
    }

    /// Potrivirea, pentru eveniment si urma.
    #[must_use]
    pub fn matched(&self, e: &IocEntry) -> IocMatch {
        IocMatch {
            indicator: e.indicator.clone(),
            label: e.label.clone(),
            mitre: e.mitre.clone(),
            note: e.note.clone(),
            source: format!("{} v{}", self.source, self.version),
            entries: self.entries.len() as u32,
        }
    }
}

// --- Intervalele (beaconing) ---

/// Statisticile intervalelor dintre primele observari ale conexiunilor din fereastra.
#[must_use]
pub fn beacon_stats(seen: &[DateTime<Utc>], now: DateTime<Utc>) -> BeaconStats {
    let recent: Vec<DateTime<Utc>> = seen.iter().copied().filter(|t| now - *t <= BEACON_WINDOW).collect();
    let intervals: Vec<f64> = recent
        .windows(2)
        .map(|w| (w[1] - w[0]).num_milliseconds().max(0) as f64)
        .collect();
    let n = intervals.len() as f64;
    let mean = if intervals.is_empty() {
        0.0
    } else {
        intervals.iter().sum::<f64>() / n
    };
    let stddev = if intervals.is_empty() {
        0.0
    } else {
        (intervals.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n).sqrt()
    };
    let jitter = if mean > 0.0 { stddev / mean } else { 0.0 };
    let regular = recent.len() >= BEACON_MIN_CONNECTIONS
        && mean >= BEACON_MIN_INTERVAL.num_milliseconds() as f64
        && mean <= BEACON_MAX_INTERVAL.num_milliseconds() as f64
        && jitter <= BEACON_MAX_JITTER;
    let skip = intervals.len().saturating_sub(16);
    BeaconStats {
        connections: recent.len() as u32,
        min_connections: BEACON_MIN_CONNECTIONS as u32,
        window_ms: BEACON_WINDOW.num_milliseconds() as u64,
        intervals_ms: intervals.iter().skip(skip).map(|x| x.round() as u64).collect(),
        mean_ms: mean.round() as u64,
        stddev_ms: stddev.round() as u64,
        jitter: (jitter * 1000.0).round() / 1000.0,
        max_jitter: BEACON_MAX_JITTER,
        min_interval_ms: BEACON_MIN_INTERVAL.num_milliseconds() as u64,
        max_interval_ms: BEACON_MAX_INTERVAL.num_milliseconds() as u64,
        resolution_ms: NET_POLL.as_millis() as u64,
        regular,
    }
}

// --- Starea senzorului ---

/// Directia unei conexiuni.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Deschisa de proces (`connect`).
    Outbound,
    /// Acceptata de un socket in ascultare.
    Inbound,
    /// Socket in ascultare (TCP) sau UDP legat, fara destinatie.
    Listen,
}

impl Direction {
    fn as_str(self) -> &'static str {
        match self {
            Direction::Outbound => "outbound",
            Direction::Inbound => "inbound",
            Direction::Listen => "listen",
        }
    }
}

#[derive(Clone, Debug)]
struct Conn {
    proto: Proto,
    local: SocketAddr,
    remote: SocketAddr,
    state: u8,
    direction: Direction,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    open: bool,
    ioc: Option<String>,
    node: bool,
    refused: bool,
}

#[derive(Clone, Debug)]
struct Dest {
    seen: VecDeque<DateTime<Utc>>,
    total: u32,
    first: DateTime<Utc>,
    last: DateTime<Utc>,
    ioc: Option<String>,
    c2: bool,
    beacon: bool,
    /// Ultima incalcare raportata (in izolare) catre aceasta destinatie.
    violation_at: Option<DateTime<Utc>>,
    /// Incalcari neraportate din nou (in [`VIOLATION_REPEAT`] de la ultima).
    suppressed: u32,
}

#[derive(Clone, Debug, Default)]
struct ProcNet {
    conns: BTreeMap<u64, Conn>,
    dests: HashMap<SocketAddr, Dest>,
}

/// Ce a gasit o esantionare.
#[derive(Clone, Debug, PartialEq)]
pub enum Finding {
    /// Conexiune iesita noua catre o destinatie din lista de threat intel.
    C2 {
        /// Procesul.
        key: Key,
        /// Socket-ul.
        inode: u64,
    },
    /// Conexiuni repetate, la interval regulat, catre aceeasi destinatie.
    Beacon {
        /// Procesul.
        key: Key,
        /// Destinatia.
        remote: SocketAddr,
        /// Statisticile intervalelor.
        stats: BeaconStats,
    },
    /// In izolare: conexiune iesita noua catre altceva decat Security Nodes.
    Violation {
        /// Procesul.
        key: Key,
        /// Socket-ul.
        inode: u64,
    },
}

/// Conexiunile proceselor din perimetru si destinatiile lor.
#[derive(Debug, Default)]
pub struct NetMonitor {
    /// Lista de threat intel.
    pub intel: ThreatIntel,
    /// Security Nodes (permise si in izolare).
    pub allowed: Vec<SocketAddr>,
    procs: HashMap<Key, ProcNet>,
    /// Ultima esantionare cu procese in perimetru.
    pub sampled_at: Option<DateTime<Utc>>,
}

fn direction(s: &Socket, listening: &HashSet<(IpAddr, u16)>) -> Direction {
    let remote = canonical(s.remote);
    if s.proto.tcp() && s.state == TCP_LISTEN {
        return Direction::Listen;
    }
    if !s.proto.tcp() && remote.port() == 0 && remote.ip().is_unspecified() {
        return Direction::Listen;
    }
    let port = s.local.port();
    let local = canonical(s.local).ip();
    let accepted = s.proto.tcp()
        && [
            local,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ]
        .iter()
        .any(|ip| listening.contains(&(*ip, port)));
    if accepted {
        Direction::Inbound
    } else {
        Direction::Outbound
    }
}

impl NetMonitor {
    /// Senzorul, cu lista de threat intel si nodurile permise.
    #[must_use]
    pub fn new(intel: ThreatIntel, allowed: Vec<SocketAddr>) -> Self {
        Self {
            intel,
            allowed: allowed.into_iter().map(canonical).collect(),
            procs: HashMap::new(),
            sampled_at: None,
        }
    }

    /// Destinatia este un Security Node?
    #[must_use]
    pub fn is_node(&self, addr: SocketAddr) -> bool {
        self.allowed.contains(&canonical(addr))
    }

    /// O esantionare. `scope` = procesele din perimetru care ruleaza (din senzorul de
    /// procese); numai descriptorii lor se citesc, si numai daca `starttime` coincide.
    pub fn poll(&mut self, src: &impl NetSource, scope: &[Key], now: DateTime<Utc>, isolated: bool) -> Vec<Finding> {
        let mut owner: HashMap<u64, Key> = HashMap::new();
        for k in scope {
            if src.start_time(k.0) != Some(k.1) {
                continue;
            }
            for link in src.fds(k.0) {
                if let Some(ino) = socket_inode(&link) {
                    // Un socket mostenit se atribuie celui mai tanar proces care il tine.
                    owner
                        .entry(ino)
                        .and_modify(|o| {
                            if k.1 > o.1 {
                                *o = *k;
                            }
                        })
                        .or_insert(*k);
                }
            }
        }
        let sockets: Vec<Socket> = if owner.is_empty() {
            Vec::new()
        } else {
            self.sampled_at = Some(now);
            Proto::ALL
                .iter()
                .filter_map(|p| src.table(*p).map(|t| parse_table(&t, *p)))
                .flatten()
                .collect()
        };
        let listening: HashSet<(IpAddr, u16)> = sockets
            .iter()
            .filter(|s| s.proto.tcp() && s.state == TCP_LISTEN)
            .map(|s| (canonical(s.local).ip(), s.local.port()))
            .collect();
        let mut open_now: HashSet<(Key, u64)> = HashSet::new();
        let mut findings = Vec::new();
        let mut violated: HashSet<Key> = HashSet::new();
        let mut touched: Vec<(Key, SocketAddr)> = Vec::new();
        for s in sockets {
            if s.inode == 0 {
                continue;
            }
            let Some(k) = owner.get(&s.inode).copied() else {
                continue;
            };
            open_now.insert((k, s.inode));
            let dir = direction(&s, &listening);
            let remote = canonical(s.remote);
            let local = canonical(s.local);
            let ioc = match dir {
                Direction::Outbound => self.intel.lookup(remote),
                // Un socket in ascultare (sau acceptat) pe o adresa din lista: informativ.
                Direction::Listen | Direction::Inbound => self.intel.lookup(local),
            }
            .map(|e| e.label.clone());
            let node = dir == Direction::Outbound && self.is_node(remote);
            let pn = self.procs.entry(k).or_default();
            if let Some(c) = pn.conns.get_mut(&s.inode) {
                c.last_seen = now;
                c.state = s.state;
                c.open = true;
                continue;
            }
            pn.conns.insert(
                s.inode,
                Conn {
                    proto: s.proto,
                    local,
                    remote,
                    state: s.state,
                    direction: dir,
                    first_seen: now,
                    last_seen: now,
                    open: true,
                    ioc: ioc.clone(),
                    node,
                    refused: false,
                },
            );
            if dir != Direction::Outbound {
                continue;
            }
            let d = pn.dests.entry(remote).or_insert_with(|| Dest {
                seen: VecDeque::new(),
                total: 0,
                first: now,
                last: now,
                ioc: ioc.clone(),
                c2: false,
                beacon: false,
                violation_at: None,
                suppressed: 0,
            });
            d.seen.push_back(now);
            while d.seen.len() > MAX_SEEN {
                d.seen.pop_front();
            }
            d.total = d.total.saturating_add(1);
            d.last = now;
            if ioc.is_some() && !d.c2 {
                // Prima conexiune catre un IOC: detectia (care opreste procesul si izoleaza gazda).
                d.c2 = true;
                findings.push(Finding::C2 { key: k, inode: s.inode });
            } else if isolated && !node {
                // In izolare orice alta conexiune noua (si una repetata catre acelasi IOC) e o
                // incalcare: o data per proces si esantionare, o data per destinatie in
                // [`VIOLATION_REPEAT`] (restul se numara, fara eveniment nou).
                let first_now = violated.insert(k);
                if first_now && d.violation_at.is_none_or(|t| now - t >= VIOLATION_REPEAT) {
                    d.violation_at = Some(now);
                    findings.push(Finding::Violation { key: k, inode: s.inode });
                } else {
                    d.suppressed = d.suppressed.saturating_add(1);
                }
            }
            touched.push((k, remote));
        }
        for (k, pn) in &mut self.procs {
            for (ino, c) in &mut pn.conns {
                if c.open && !open_now.contains(&(*k, *ino)) {
                    c.open = false;
                }
            }
        }
        touched.sort_unstable();
        touched.dedup();
        for (k, remote) in touched {
            if violated.contains(&k) {
                continue;
            }
            let Some(d) = self.procs.get_mut(&k).and_then(|p| p.dests.get_mut(&remote)) else {
                continue;
            };
            if d.c2 || d.beacon {
                continue;
            }
            let stats = beacon_stats(d.seen.make_contiguous(), now);
            if stats.regular {
                d.beacon = true;
                findings.push(Finding::Beacon { key: k, remote, stats });
            }
        }
        self.bound();
        findings
    }

    fn bound(&mut self) {
        for pn in self.procs.values_mut() {
            while pn.conns.len() > MAX_CONNS {
                let oldest = pn
                    .conns
                    .iter()
                    .filter(|(_, c)| !c.open)
                    .min_by_key(|(_, c)| c.last_seen)
                    .map(|(i, _)| *i);
                match oldest {
                    Some(i) => {
                        pn.conns.remove(&i);
                    }
                    None => break,
                }
            }
            while pn.dests.len() > MAX_DESTS {
                let Some(oldest) = pn.dests.iter().min_by_key(|(_, d)| d.last).map(|(a, _)| *a) else {
                    break;
                };
                pn.dests.remove(&oldest);
            }
        }
    }

    /// Uita procesele care nu mai sunt in tabela senzorului de procese.
    pub fn retain(&mut self, alive: &HashSet<Key>) {
        self.procs.retain(|k, _| alive.contains(k));
    }

    /// Uita tot (resetarea de laborator).
    pub fn clear(&mut self) {
        self.procs.clear();
        self.sampled_at = None;
    }

    /// Marcheaza o conexiune deschisa in izolare (procesul a fost oprit).
    pub fn mark_refused(&mut self, k: &Key, inode: u64) {
        if let Some(c) = self.procs.get_mut(k).and_then(|p| p.conns.get_mut(&inode)) {
            c.refused = true;
        }
    }

    fn view(c: &Conn, inode: u64) -> NetConnection {
        NetConnection {
            proto: c.proto.as_str().into(),
            local: c.local.to_string(),
            remote: c.remote.to_string(),
            state: state_name(c.proto, c.state).into(),
            direction: c.direction.as_str().into(),
            inode,
            first_seen: c.first_seen,
            last_seen: c.last_seen,
            open: c.open,
            ioc: c.ioc.clone(),
            node: c.node,
            refused: c.refused,
        }
    }

    /// O conexiune a unui proces.
    #[must_use]
    pub fn connection(&self, k: &Key, inode: u64) -> Option<NetConnection> {
        self.procs
            .get(k)
            .and_then(|p| p.conns.get(&inode))
            .map(|c| Self::view(c, inode))
    }

    /// Conexiunile iesite ale unui proces catre o destinatie, cele mai vechi intai (cel mult 16).
    #[must_use]
    pub fn connections_to(&self, k: &Key, remote: SocketAddr) -> Vec<NetConnection> {
        let remote = canonical(remote);
        let Some(p) = self.procs.get(k) else {
            return Vec::new();
        };
        let mut v: Vec<NetConnection> = p
            .conns
            .iter()
            .filter(|(_, c)| c.direction == Direction::Outbound && c.remote == remote)
            .map(|(i, c)| Self::view(c, *i))
            .collect();
        v.sort_by_key(|c| c.first_seen);
        let skip = v.len().saturating_sub(16);
        v.into_iter().skip(skip).collect()
    }

    /// Statisticile intervalelor unei destinatii (pentru context, si sub prag).
    #[must_use]
    pub fn stats(&self, k: &Key, remote: SocketAddr, now: DateTime<Utc>) -> Option<BeaconStats> {
        let d = self.procs.get(k)?.dests.get(&canonical(remote))?;
        let seen: Vec<DateTime<Utc>> = d.seen.iter().copied().collect();
        (seen.len() >= 2).then(|| beacon_stats(&seen, now))
    }

    /// Pentru tabela consolei: conexiunile procesului (deschise intai, apoi cele mai
    /// recente) si destinatiile (cele mai recente intai), cel mult [`MAX_PROC_CONNECTIONS`].
    #[must_use]
    pub fn view_for(&self, k: &Key) -> (Vec<NetConnection>, Vec<NetDestination>) {
        let Some(p) = self.procs.get(k) else {
            return (Vec::new(), Vec::new());
        };
        let mut conns: Vec<(u64, &Conn)> = p.conns.iter().map(|(i, c)| (*i, c)).collect();
        conns.sort_by_key(|(_, c)| (std::cmp::Reverse(c.open), std::cmp::Reverse(c.last_seen)));
        let connections = conns
            .into_iter()
            .take(MAX_PROC_CONNECTIONS)
            .map(|(i, c)| Self::view(c, i))
            .collect();
        let mut dests: Vec<(&SocketAddr, &Dest)> = p.dests.iter().collect();
        dests.sort_by_key(|(_, d)| std::cmp::Reverse(d.last));
        let now = self.sampled_at.unwrap_or_else(Utc::now);
        let destinations = dests
            .into_iter()
            .take(MAX_PROC_CONNECTIONS)
            .map(|(a, d)| {
                let seen: Vec<DateTime<Utc>> = d.seen.iter().copied().collect();
                let stats = (seen.len() >= 2).then(|| beacon_stats(&seen, now));
                NetDestination {
                    remote: a.to_string(),
                    connections: d.total,
                    first_seen: d.first,
                    last_seen: d.last,
                    ioc: d.ioc.clone(),
                    mean_interval_ms: stats.as_ref().filter(|s| s.connections >= 2).map(|s| s.mean_ms),
                    jitter: stats.as_ref().filter(|s| s.connections >= 3).map(|s| s.jitter),
                }
            })
            .collect();
        (connections, destinations)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Forma din `/proc/net/tcp` a unei adrese IPv4, independenta de ordinea octetilor masinii.
    fn hex4(ip: [u8; 4], port: u16) -> String {
        format!("{:08X}:{port:04X}", u32::from_ne_bytes(ip))
    }

    fn row(i: usize, local: &str, remote: &str, st: u8, inode: u64) -> String {
        format!(
            "{i:4}: {local} {remote} {st:02X} 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0000000000000000 100 0 0 10 0"
        )
    }

    const HEADER: &str =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";

    #[test]
    fn addresses_are_host_order_words_and_network_order_ports() {
        // Pe o masina little-endian, 127.0.0.1 apare ca `0100007F`; portul 7409 ca `1CF1`.
        #[cfg(target_endian = "little")]
        assert_eq!(parse_addr("0100007F:1CF1"), Some("127.0.0.1:7409".parse().unwrap()));
        assert_eq!(
            parse_addr(&hex4([127, 0, 0, 66], 47444)),
            Some("127.0.0.66:47444".parse().unwrap())
        );
        assert_eq!(hex4([127, 0, 0, 66], 47444).split(':').nth(1), Some("B954"));
        // IPv6: patru cuvinte de 32 de biti in ordinea gazdei.
        let v6 = |b: [u8; 16], port: u16| {
            let w: Vec<String> = b
                .chunks(4)
                .map(|c| format!("{:08X}", u32::from_ne_bytes([c[0], c[1], c[2], c[3]])))
                .collect();
            format!("{}:{port:04X}", w.concat())
        };
        let mut loopback = [0u8; 16];
        loopback[15] = 1;
        assert_eq!(parse_addr(&v6(loopback, 443)), Some("[::1]:443".parse().unwrap()));
        #[cfg(target_endian = "little")]
        assert_eq!(
            parse_addr("00000000000000000000000001000000:01BB"),
            Some("[::1]:443".parse().unwrap())
        );
        // IPv4 mapat: canonic devine IPv4 (aceeasi destinatie pentru threat intel).
        let mapped: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 66];
        let a = parse_addr(&v6(mapped, 47444)).unwrap();
        assert!(a.is_ipv6());
        assert_eq!(canonical(a), "127.0.0.66:47444".parse().unwrap());
        for bad in [
            "",
            "0100007F",
            "0100007F:1CF",
            "XYZ0007F:1CF1",
            "0100007F:1CF1:00",
            "ÿÿÿÿÿÿÿÿ:0050",
        ] {
            assert_eq!(parse_addr(bad), None, "{bad}");
        }
        assert_eq!(socket_inode("socket:[123456]"), Some(123_456));
        assert_eq!(socket_inode("pipe:[1]"), None);
        assert_eq!(socket_inode("/dev/null"), None);
    }

    #[test]
    fn tables_parse_rows_states_and_inodes() {
        let text = [
            HEADER.to_string(),
            row(0, &hex4([127, 0, 0, 66], 47444), &hex4([0, 0, 0, 0], 0), 0x0A, 111),
            row(
                1,
                &hex4([127, 0, 0, 1], 49964),
                &hex4([127, 0, 0, 66], 47444),
                0x01,
                222,
            ),
            row(2, &hex4([127, 0, 0, 1], 49000), &hex4([127, 0, 0, 66], 47444), 0x06, 0),
            "   3: garbage".to_string(),
        ]
        .join("\n");
        let rows = parse_table(&text, Proto::Tcp);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].state, TCP_LISTEN);
        assert_eq!(state_name(Proto::Tcp, rows[0].state), "listen");
        assert_eq!(rows[1].remote, "127.0.0.66:47444".parse().unwrap());
        assert_eq!((rows[1].inode, rows[1].uid), (222, 1000));
        assert_eq!(state_name(Proto::Tcp, rows[2].state), "time_wait");
        assert_eq!(state_name(Proto::Udp, 7), "bound");
        assert_eq!(state_name(Proto::Udp6, 1), "connected");
    }

    const INTEL: &str = r#"{
        "version": 1,
        "source": "test intel",
        "entries": [
            { "indicator": "127.0.0.66:47444", "label": "lab C2 (inert)", "mitre": ["T1071.001", "T1571"] },
            { "indicator": "127.0.0.70", "label": "any port" }
        ]
    }"#;

    #[test]
    fn threat_intel_matches_address_and_port_canonically() {
        let intel = ThreatIntel::parse(INTEL).unwrap();
        assert_eq!(intel.entries.len(), 2);
        assert_eq!(
            intel
                .lookup("127.0.0.66:47444".parse().unwrap())
                .map(|e| e.label.as_str()),
            Some("lab C2 (inert)")
        );
        // Aceeasi adresa, alt port: nu e intrarea (indicatorul are port).
        assert!(intel.lookup("127.0.0.66:80".parse().unwrap()).is_none());
        // Mapata in IPv6.
        assert!(intel.lookup("[::ffff:127.0.0.66]:47444".parse().unwrap()).is_some());
        // Fara port: orice port.
        assert!(intel.lookup("127.0.0.70:1".parse().unwrap()).is_some());
        assert!(intel.lookup("127.0.0.67:47445".parse().unwrap()).is_none());
        let m = intel.matched(&intel.entries[0]);
        assert_eq!((m.entries, m.source.as_str()), (2, "test intel v1"));
        assert!(ThreatIntel::parse(&INTEL.replace("T1571", "T15")).is_err());
        // Tehnicile unei intrari: fara duplicate si cel mult `MAX_INTEL_MITRE` (evenimentul ramane valid).
        let many = |n: usize| {
            let ids: Vec<String> = (0..n).map(|i| format!("\"T{:04}\"", 1000 + i)).collect();
            INTEL.replace(r#"["T1071.001", "T1571"]"#, &format!("[{}]", ids.join(", ")))
        };
        assert_eq!(
            ThreatIntel::parse(&many(MAX_INTEL_MITRE)).unwrap().entries[0]
                .mitre
                .len(),
            MAX_INTEL_MITRE
        );
        assert!(ThreatIntel::parse(&many(MAX_INTEL_MITRE + 1)).is_err());
        let dup = INTEL.replace(r#"["T1071.001", "T1571"]"#, r#"["T1571", "T1571", "T1071.001"]"#);
        assert_eq!(
            ThreatIntel::parse(&dup).unwrap().entries[0].mitre,
            ["T1571", "T1071.001"]
        );
        assert!(ThreatIntel::parse(&INTEL.replace("127.0.0.70", "c2.example")).is_err());
        assert!(ThreatIntel::load(None).unwrap().entries.is_empty());
        assert!(standard_port(443) && !standard_port(47444));
    }

    fn at(base: DateTime<Utc>, ms: &[i64]) -> Vec<DateTime<Utc>> {
        ms.iter().map(|m| base + TimeDelta::milliseconds(*m)).collect()
    }

    #[test]
    fn beaconing_needs_enough_regular_connections_in_the_window() {
        let t0 = Utc::now();
        // 1 s, cu eroarea de esantionare de 200 ms: regulat.
        let s = beacon_stats(&at(t0, &[0, 1000, 2200, 3000, 4000]), t0 + TimeDelta::seconds(5));
        assert!(s.regular, "{s:?}");
        assert_eq!((s.connections, s.intervals_ms.len(), s.mean_ms), (5, 4, 1000));
        assert!(s.jitter <= BEACON_MAX_JITTER);
        // Trei conexiuni nu ajung (doua intervale).
        assert!(!beacon_stats(&at(t0, &[0, 1000, 2000]), t0 + TimeDelta::seconds(3)).regular);
        // Neregulat: jitter mare.
        let s = beacon_stats(&at(t0, &[0, 300, 4000, 4400, 9000]), t0 + TimeDelta::seconds(10));
        assert!(!s.regular && s.jitter > BEACON_MAX_JITTER, "{s:?}");
        // Prea des (sub rezolutia senzorului): nu se judeca.
        assert!(!beacon_stats(&at(t0, &[0, 200, 400, 600, 800]), t0 + TimeDelta::seconds(1)).regular);
        // Conexiunile vechi ies din fereastra.
        let s = beacon_stats(
            &at(t0, &[0, 1000, 2000, 3000]),
            t0 + BEACON_WINDOW + TimeDelta::milliseconds(1500),
        );
        assert_eq!(s.connections, 2);
        assert!(!s.regular);
    }

    /// `/proc` simulat: tabelele, descriptorii si `starttime` per PID.
    #[derive(Default)]
    struct FakeNet {
        tcp: Vec<String>,
        fds: HashMap<u32, Vec<String>>,
        start: HashMap<u32, u64>,
    }
    impl NetSource for FakeNet {
        fn table(&self, proto: Proto) -> Option<String> {
            (proto == Proto::Tcp).then(|| {
                std::iter::once(HEADER.to_string())
                    .chain(self.tcp.clone())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
        }
        fn fds(&self, pid: u32) -> Vec<String> {
            self.fds.get(&pid).cloned().unwrap_or_default()
        }
        fn start_time(&self, pid: u32) -> Option<u64> {
            self.start.get(&pid).copied()
        }
    }

    fn monitor() -> NetMonitor {
        NetMonitor::new(
            ThreatIntel::parse(INTEL).unwrap(),
            vec!["127.0.0.1:7401".parse().unwrap(), "127.0.0.1:7402".parse().unwrap()],
        )
    }

    const BEACON: Key = (40, 400);
    const SERVER: Key = (41, 410);
    const USER: u32 = 99;

    /// Procesele: beacon-ul (40) si serverul de laborator (41) in perimetru; 99 e un
    /// proces al utilizatorului, in afara perimetrului, cu propriile conexiuni.
    fn lab(conns: &[(u32, u64, [u8; 4], u16, u8)]) -> FakeNet {
        let mut src = FakeNet::default();
        src.start.insert(40, 400);
        src.start.insert(41, 410);
        src.start.insert(USER, 990);
        src.tcp
            .push(row(0, &hex4([127, 0, 0, 66], 47444), &hex4([0; 4], 0), 0x0A, 5000));
        src.fds.entry(41).or_default().push("socket:[5000]".into());
        // Proprietarul unui socket se stie numai din descriptorii proceselor din perimetru.
        src.tcp.push(row(
            1,
            &hex4([10, 0, 0, 5], 50000),
            &hex4([93, 184, 216, 34], 443),
            0x01,
            9000,
        ));
        src.fds.entry(USER).or_default().push("socket:[9000]".into());
        for (i, (pid, inode, ip, port, st)) in conns.iter().enumerate() {
            src.tcp.push(row(
                i + 2,
                &hex4([127, 0, 0, 1], 50000 + i as u16),
                &hex4(*ip, *port),
                *st,
                *inode,
            ));
            src.fds.entry(*pid).or_default().push(format!("socket:[{inode}]"));
            src.fds.entry(*pid).or_default().push("/dev/null".into());
        }
        src
    }

    #[test]
    fn only_in_scope_processes_are_attributed_by_socket_inode() {
        let mut m = monitor();
        let src = lab(&[(40, 1001, [127, 0, 0, 67], 47445, 0x01)]);
        let t0 = Utc::now();
        assert!(m.poll(&src, &[BEACON, SERVER], t0, false).is_empty());
        let (conns, dests) = m.view_for(&BEACON);
        assert_eq!(conns.len(), 1);
        assert_eq!(
            (conns[0].direction.as_str(), conns[0].remote.as_str()),
            ("outbound", "127.0.0.67:47445")
        );
        assert_eq!(dests[0].connections, 1);
        let (server, _) = m.view_for(&SERVER);
        assert_eq!(server[0].direction, "listen");
        assert_eq!(
            server[0].ioc.as_deref(),
            Some("lab C2 (inert)"),
            "a lab listener on the IOC address is labelled"
        );
        // Procesul utilizatorului nu e in perimetru: conexiunea lui nu apare nicaieri.
        assert!(m.view_for(&(USER, 990)).0.is_empty());
        assert!(m.procs.values().all(|p| !p.conns.contains_key(&9000)));
        // PID reutilizat: alt `starttime` => descriptorii nu se citesc.
        let mut reused = lab(&[(40, 1002, [127, 0, 0, 67], 47445, 0x01)]);
        reused.start.insert(40, 401);
        let mut m = monitor();
        m.poll(&reused, &[BEACON], t0, false);
        assert!(m.view_for(&BEACON).0.is_empty());
        // Nimic in perimetru: tabelele nici nu se citesc.
        let mut m = monitor();
        assert!(m.poll(&src, &[], t0, false).is_empty() && m.sampled_at.is_none());
    }

    #[test]
    fn a_connection_to_an_ioc_is_reported_once_and_accepted_sockets_are_inbound() {
        let mut m = monitor();
        let t0 = Utc::now();
        let mut src = lab(&[(40, 1001, [127, 0, 0, 66], 47444, 0x01)]);
        // Socket-ul acceptat de server: local = adresa IOC, remote = clientul (inbound).
        src.tcp.push(row(
            9,
            &hex4([127, 0, 0, 66], 47444),
            &hex4([127, 0, 0, 1], 50002),
            0x01,
            5001,
        ));
        src.fds.entry(41).or_default().push("socket:[5001]".into());
        let f = m.poll(&src, &[BEACON, SERVER], t0, false);
        assert_eq!(
            f,
            vec![Finding::C2 {
                key: BEACON,
                inode: 1001
            }]
        );
        let accepted = m.connection(&SERVER, 5001).unwrap();
        assert_eq!(accepted.direction, "inbound");
        // Aceeasi conexiune, observata din nou: nicio detectie noua.
        assert!(
            m.poll(&src, &[BEACON, SERVER], t0 + TimeDelta::milliseconds(200), false)
                .is_empty()
        );
        // Inchisa: ramane in istoric, marcata inchisa.
        let src = lab(&[]);
        m.poll(&src, &[BEACON, SERVER], t0 + TimeDelta::milliseconds(400), false);
        assert!(!m.connection(&BEACON, 1001).unwrap().open);
        // O conexiune noua catre acelasi IOC nu repeta detectia.
        let src = lab(&[(40, 1003, [127, 0, 0, 66], 47444, 0x01)]);
        assert!(
            m.poll(&src, &[BEACON, SERVER], t0 + TimeDelta::seconds(1), false)
                .is_empty()
        );
        assert_eq!(m.view_for(&BEACON).1[0].connections, 2);
    }

    #[test]
    fn regular_repeated_connections_become_a_beacon_finding() {
        let mut m = monitor();
        let t0 = Utc::now();
        let mut found = Vec::new();
        for i in 0..6u64 {
            let src = lab(&[(40, 2000 + i, [127, 0, 0, 67], 47445, 0x01)]);
            let t = t0 + TimeDelta::milliseconds(i as i64 * 1000 + if i % 2 == 0 { 0 } else { 200 });
            found.extend(m.poll(&src, &[BEACON], t, false));
            // Fiecare conexiune se inchide inainte de urmatoarea.
            m.poll(&lab(&[]), &[BEACON], t + TimeDelta::milliseconds(600), false);
        }
        assert_eq!(found.len(), 1, "{found:?}");
        let Finding::Beacon { key, remote, stats } = &found[0] else {
            panic!("{found:?}");
        };
        assert_eq!((*key, remote.to_string().as_str()), (BEACON, "127.0.0.67:47445"));
        assert_eq!(
            stats.connections, 4,
            "reported as soon as the fourth connection is seen"
        );
        assert!(stats.regular && stats.jitter <= BEACON_MAX_JITTER);
        let d = &m.view_for(&BEACON).1[0];
        assert_eq!(d.connections, 6);
        assert!(d.mean_interval_ms.is_some() && d.jitter.is_some());
        assert_eq!(m.connections_to(&BEACON, *remote).len(), 6);
    }

    #[test]
    fn isolation_turns_any_new_non_node_connection_into_a_violation() {
        let mut m = monitor();
        let t0 = Utc::now();
        // Inainte de izolare: o conexiune obisnuita nu e incalcare.
        let src = lab(&[(40, 3000, [127, 0, 0, 67], 47445, 0x02)]);
        assert!(m.poll(&src, &[BEACON], t0, false).is_empty());
        // In izolare: o conexiune noua catre altceva decat nodurile => incalcare, o data per proces.
        let src = lab(&[
            (40, 3000, [127, 0, 0, 67], 47445, 0x01),
            (40, 3001, [127, 0, 0, 68], 80, 0x02),
            (40, 3002, [127, 0, 0, 69], 80, 0x02),
        ]);
        let f = m.poll(&src, &[BEACON], t0 + TimeDelta::milliseconds(200), true);
        assert_eq!(
            f,
            vec![Finding::Violation {
                key: BEACON,
                inode: 3001
            }]
        );
        m.mark_refused(&BEACON, 3001);
        assert!(m.connection(&BEACON, 3001).unwrap().refused);
        // Catre un Security Node: permis.
        let src = lab(&[(40, 3003, [127, 0, 0, 1], 7401, 0x01)]);
        assert!(
            m.poll(&src, &[BEACON], t0 + TimeDelta::milliseconds(400), true)
                .is_empty()
        );
        assert!(m.connection(&BEACON, 3003).unwrap().node);
        // Catre un IOC, in izolare: detectia C2 (care opreste oricum procesul).
        let src = lab(&[(40, 3004, [127, 0, 0, 66], 47444, 0x02)]);
        assert_eq!(
            m.poll(&src, &[BEACON], t0 + TimeDelta::milliseconds(600), true),
            vec![Finding::C2 {
                key: BEACON,
                inode: 3004
            }]
        );
        // Aceeasi destinatie IOC din nou (procesul n-a putut fi oprit): acum o incalcare, nu o tacere.
        let src = lab(&[(40, 3005, [127, 0, 0, 66], 47444, 0x02)]);
        assert_eq!(
            m.poll(&src, &[BEACON], t0 + TimeDelta::milliseconds(800), true),
            vec![Finding::Violation {
                key: BEACON,
                inode: 3005
            }]
        );
        // Un proces care nu poate fi oprit si se reconecteaza la aceeasi destinatie: o singura
        // incalcare raportata per destinatie in `VIOLATION_REPEAT`, restul numarate.
        for (i, inode) in (3006..3016u64).enumerate() {
            let src = lab(&[(40, inode, [127, 0, 0, 68], 80, 0x01)]);
            let at = t0 + TimeDelta::seconds(1) + TimeDelta::milliseconds(200 * i as i64);
            let f = m.poll(&src, &[BEACON], at, true);
            assert!(f.is_empty(), "already reported for 127.0.0.68:80: {f:?}");
        }
        let d = &m.procs[&BEACON].dests[&"127.0.0.68:80".parse().unwrap()];
        assert_eq!(d.suppressed, 10);
        // O alta destinatie: raportata; aceeasi destinatie dupa interval: raportata din nou.
        let src = lab(&[(40, 3020, [127, 0, 0, 71], 80, 0x01)]);
        assert_eq!(
            m.poll(&src, &[BEACON], t0 + TimeDelta::seconds(4), true),
            vec![Finding::Violation {
                key: BEACON,
                inode: 3020
            }]
        );
        let src = lab(&[(40, 3021, [127, 0, 0, 68], 80, 0x01)]);
        let later = t0 + TimeDelta::milliseconds(200) + VIOLATION_REPEAT;
        assert_eq!(
            m.poll(&src, &[BEACON], later, true),
            vec![Finding::Violation {
                key: BEACON,
                inode: 3021
            }]
        );
        // Procesele iesite din tabela se uita.
        m.retain(&HashSet::new());
        assert!(m.view_for(&BEACON).0.is_empty());
    }
}
