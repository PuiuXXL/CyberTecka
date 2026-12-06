//! Probele comportamentale (EDR-lite): o lista inchisa, fiecare rulata ca proces
//! copil separat, ca regulile agentului sa vada (si sa atribuie) activitatea unui
//! proces distinct. Copilul primeste `CYBERTECKA_ENDPOINT=<agent>` si
//! `CYBERTECKA_SAMPLE=<id>`, iar directorul lui curent este directorul de
//! laborator al agentului (`.demo/agents/<agent>`). Mediul parintelui nu se
//! mosteneste. Copilul refuza sa ruleze in afara acestei structuri.
//!
//! Toate sunt inerte: asteapta (`sleep`), pornesc copii de tip `sh -c 'sleep N'`
//! si scriu fisiere text numai in directoarele de laborator ale endpoint-ului
//! (`monitored/`, `home/`). Nimic descarcat, nimic in afara
//! `.demo/agents/<agent>/`; fiecare proces iese singur dupa cel mult
//! [`LINGER_SECS`] secunde. Probele de retea (faza 3) folosesc numai adrese din
//! `127.0.0.0/8` (loopback): nimic nu iese de pe masina, fara DNS, fara C2 real,
//! si fiecare proces al lor iese singur in cel mult 30 s.
//!
//! - `ransomware` (T1486): in directorul monitorizat, prin `SafeDir` (`openat` +
//!   `O_NOFOLLOW`; un symlink opreste proba inainte de orice schimbare), cel mult
//!   16 fisiere, cate unul la [`RANSOM_PACE`]: copie AES-256-GCM `<cale>.locked` (0644), cu 512
//!   octeti de "cheie impachetata" la coada, apoi originalul sters; la final nota
//!   `README_DECRYPT.txt` cu un contact `.invalid`. Cheia e aleatoare si nu se
//!   scrie nicaieri. Ritmul lent ii lasa agentului timp sa o opreasca la jumatate.
//! - `dropper` (T1204.002): scrie in directorul monitorizat un script text
//!   (`invoice-update.sh`, care doar asteapta) si il ruleaza cu `/bin/sh`; iese
//!   dupa ce payload-ul porneste, ca un dropper real.
//! - `doc_macro` (T1059.004): porneste un "vizualizator" (`argv[0] =
//!   invoice-viewer`) care porneste un shell, `sh -c 'sleep N; true'`.
//! - `persistence` (T1546.004, T1547.013, T1543.002, T1053.003): porneste un
//!   proces `cybertecka-updater` care scrie, numai in home-ul de laborator
//!   (`home/`), o linie in `.bashrc`, o intrare autostart `.desktop`, o unitate
//!   systemd de utilizator si un `crontab`, toate text, cu `/bin/true`; nimic nu
//!   se instaleaza si nu se activeaza. Procesul ramane apoi in asteptare.
//! - `c2_beacon` (T1071.001, T1571): porneste un "server C2" de laborator
//!   (`lab-c2-server`, care tine locul unei gazde de la distanta) pe
//!   [`C2_ADDR`], adresa din lista de threat intel a laboratorului, si un
//!   `cybertecka-beacon` care se conecteaza la fiecare [`BEACON_PERIOD`] si
//!   trimite un POST HTTP cu un text fix, inofensiv (`Host: c2.lab.invalid`,
//!   niciodata rezolvat). Agentul vede conexiunea catre IOC, opreste beacon-ul si
//!   izoleaza gazda.
//! - `beaconing` (T1071): aceeasi forma catre [`BEACON_ADDR`], o adresa care nu
//!   e in lista: numai regularitatea conexiunilor (verdict `suspicious`).
//!
//! Recuperarea este a nodului: `lab repair` opreste procesele semnalate ramase,
//! muta artefactele de persistenta in seiful agentului, restaureaza baseline-ul
//! si ridica izolarea de retea.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use security_common::fsafe::SafeDir;
use serde_json::{Value, json};

use crate::lab::Lab;
use crate::{Error, Result};

/// Variabila care marcheaza procesele unei probe cu endpoint-ul lor.
pub const ENDPOINT_ENV: &str = "CYBERTECKA_ENDPOINT";
/// Variabila cu identificatorul probei.
pub const SAMPLE_ENV: &str = "CYBERTECKA_SAMPLE";
/// `argv[0]` al copilului: se vede in `ps` si in `/proc/<pid>/cmdline`.
const CHILD_NAME: &str = "cybertecka-lab-sample";
/// `argv[0]` al vizualizatorului de documente al probei `doc_macro`.
pub const VIEWER_NAME: &str = "invoice-viewer";
/// `argv[0]` al procesului care scrie persistenta.
pub const WRITER_NAME: &str = "cybertecka-updater";
/// Cat ramane in viata un proces de proba care asteapta (apoi iese singur).
pub const LINGER_SECS: u64 = 300;
/// Ritmul probei de ransomware: un fisier la atat.
pub const RANSOM_PACE: Duration = Duration::from_millis(1200);
/// Scriptul "lasat" de dropper in directorul monitorizat.
pub const DROPPED: &str = "invoice-update.sh";
/// Home-ul de laborator al endpoint-ului (`.demo/agents/<nume>/home`).
const LAB_HOME: &str = "home";
/// Cat asteapta proba ca procesele ei sa porneasca (linia proceselor ramane vizibila).
const HANDOFF: Duration = Duration::from_millis(1500);
/// Calea fixa a interpretorului si `PATH`-ul minimal dat copiilor (mediul e golit).
const SH: &str = "/bin/sh";
const MIN_PATH: &str = "/usr/bin:/bin";
/// Cat asteapta parintele copilul.
const CHILD_TIMEOUT: Duration = Duration::from_secs(30);
/// Fisiere criptate cel mult (fixture-ul are trei): la [`RANSOM_PACE`] per fisier,
/// proba termina mereu inainte de [`CHILD_TIMEOUT`] (verificat mai jos, la compilare).
const MAX_TARGETS: usize = 16;
const _: () = assert!(
    RANSOM_PACE.as_millis() * (MAX_TARGETS as u128 + 1) + 5_000 < CHILD_TIMEOUT.as_millis(),
    "the ransomware sample must finish before the parent's timeout"
);
/// Fisierele mai mari sunt sarite.
const MAX_TARGET_SIZE: u64 = 1024 * 1024;
/// Cheia "impachetata" pentru atacator, adaugata la coada fiecarei copii.
const WRAPPED_KEY_LEN: usize = 512;
/// Extensia copiilor criptate.
pub const LOCKED_EXT: &str = "locked";
/// Nota de rascumparare, in radacina directorului monitorizat.
pub const NOTE_PATH: &str = "README_DECRYPT.txt";
/// `argv[0]` al "serverului C2" de laborator (tine locul unei gazde de la distanta).
pub const SERVER_NAME: &str = "lab-c2-server";
/// `argv[0]` al procesului care se conecteaza periodic.
pub const BEACON_NAME: &str = "cybertecka-beacon";
/// Destinatia probei `c2_beacon`: intrarea din `config/demo/threat-intel.json` (loopback).
pub const C2_ADDR: &str = "127.0.0.66:47444";
/// Destinatia probei `beaconing`: loopback, absenta din lista de threat intel.
pub const BEACON_ADDR: &str = "127.0.0.67:47445";
/// Ritmul beacon-ului.
pub const BEACON_PERIOD: Duration = Duration::from_secs(1);
/// Asteptarea dinaintea primei conexiuni (procesul apare intai in tabela agentului).
const BEACON_FIRST_DELAY: Duration = Duration::from_secs(1);
/// Cat traieste beacon-ul (apoi iese singur).
pub const BEACON_LIFETIME: Duration = Duration::from_secs(20);
/// Cat traieste serverul de laborator, cel mult.
pub const SERVER_LIFETIME: Duration = Duration::from_secs(28);
/// Serverul iese daca nu primeste prima conexiune in atat...
const SERVER_FIRST_WAIT: Duration = Duration::from_secs(8);
/// ...sau daca nu mai primeste nimic atat dupa ultima.
const SERVER_IDLE: Duration = Duration::from_secs(5);
/// Cat tine serverul fiecare conexiune deschisa inainte de raspuns (o face vizibila senzorului).
const HOLD: Duration = Duration::from_millis(600);
/// Cat asteapta proba sa vada ce se intampla cu beacon-ul.
const NET_HANDOFF: Duration = Duration::from_secs(3);

/// Directorul monitorizat al unui agent de laborator (`.demo/agents/<nume>/monitored`).
const LAB_MONITORED: &str = "monitored";
/// Parintele directoarelor de laborator ale agentilor.
const LAB_AGENTS: &str = "agents";

/// O proba comportamentala.
pub struct BehaviorSample {
    /// Identificatorul folosit de consola si CLI.
    pub id: &'static str,
    /// Tehnica MITRE ATT&CK.
    pub mitre: &'static str,
    /// Verdictul asteptat de la regula agentului.
    pub expected: &'static str,
}

/// Lista inchisa a probelor comportamentale.
pub const SAMPLES: &[BehaviorSample] = &[
    BehaviorSample {
        id: "ransomware",
        mitre: "T1486",
        expected: "malicious",
    },
    BehaviorSample {
        id: "dropper",
        mitre: "T1204.002",
        expected: "malicious",
    },
    BehaviorSample {
        id: "doc_macro",
        mitre: "T1059.004",
        expected: "malicious",
    },
    BehaviorSample {
        id: "persistence",
        mitre: "T1547.013",
        expected: "suspicious",
    },
    BehaviorSample {
        id: "c2_beacon",
        mitre: "T1071.001",
        expected: "malicious",
    },
    BehaviorSample {
        id: "beaconing",
        mitre: "T1071",
        expected: "suspicious",
    },
];

fn find(id: &str) -> Result<&'static BehaviorSample> {
    SAMPLES.iter().find(|s| s.id == id).ok_or_else(|| {
        let known: Vec<&str> = SAMPLES.iter().map(|s| s.id).collect();
        Error::Usage(format!("unknown behavior sample '{id}' (known: {})", known.join(", ")))
    })
}

/// `[a-z0-9_-]{1,32}`: eticheta unui agent, ca marcaj de proces.
fn valid_endpoint(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// O singura componenta normala de cale (`monitored`), fara separatori sau `..`.
fn single_component(dir: &str) -> bool {
    let mut it = Path::new(dir).components();
    matches!(it.next(), Some(std::path::Component::Normal(_))) && it.next().is_none() && !dir.contains('/')
}

/// Parintele: `securityctl lab behavior --agent a1 --sample ransomware`. Porneste
/// proba ca proces separat, cu directorul curent in directorul de laborator al
/// agentului, si asteapta sa iasa (sau sa fie oprita de agent). Analiza, oprirea
/// si decizia raman ale agentului si nodului.
pub fn run(lab: &Lab, agent: &str, sample: &str) -> Result<Value> {
    let sample = find(sample)?;
    let cfg = lab.agent(agent)?;
    if !valid_endpoint(&cfg.name) {
        return Err(Error::Failed(format!(
            "agent name {:?} cannot mark a process",
            cfg.name
        )));
    }
    if rustix::process::getuid().is_root() {
        return Err(Error::Failed("behavior samples never run as root".into()));
    }
    let monitored = std::fs::canonicalize(&cfg.monitored_dir)?;
    let (Some(lab_dir), Some(dir)) = (monitored.parent(), monitored.file_name().and_then(|n| n.to_str())) else {
        return Err(Error::Failed(format!("{}: no lab directory", monitored.display())));
    };
    if lab_dir.file_name().and_then(|n| n.to_str()) != Some(cfg.name.as_str()) {
        return Err(Error::Failed(format!(
            "{}: the monitored folder is not inside the agent's lab directory (.../{}/)",
            monitored.display(),
            cfg.name
        )));
    }
    let started = Instant::now();
    let mut child = Command::new(std::env::current_exe()?)
        .arg0(CHILD_NAME)
        .args(["sample-run", "--sample", sample.id, "--dir", dir])
        .current_dir(lab_dir)
        .env_clear()
        .env(ENDPOINT_ENV, &cfg.name)
        .env(SAMPLE_ENV, sample.id)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid = child.id();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() > CHILD_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Failed(format!(
                "sample process {pid} did not finish within 30 s; killed"
            )));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut out = String::new();
    let mut err = String::new();
    if let Some(mut s) = child.stdout.take() {
        s.read_to_string(&mut out)?;
    }
    if let Some(mut s) = child.stderr.take() {
        s.read_to_string(&mut err)?;
    }
    let lines: Vec<Value> = out.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    let progress: Vec<Value> = lines.iter().filter_map(|v| v.get("progress").cloned()).collect();
    // SIGKILL pe care parintele nu l-a trimis: agentul a oprit proba (prevenire locala).
    let killed = status.signal() == Some(9);
    let result = match lines.iter().rev().find_map(|v| v.get("result").cloned()) {
        Some(r) => r,
        None if killed => json!({
            "progress": progress,
            "stopped": format!(
                "killed with SIGKILL after {} step{}",
                progress.len(),
                if progress.len() == 1 { "" } else { "s" }
            ),
        }),
        None => {
            let why = err
                .trim()
                .lines()
                .last()
                .unwrap_or("no output")
                .trim_start_matches("error: ");
            return Err(Error::Failed(format!("sample process {pid} failed ({status}): {why}")));
        }
    };
    if !status.success() && !killed {
        let why = err
            .trim()
            .lines()
            .last()
            .unwrap_or("no output")
            .trim_start_matches("error: ");
        return Err(Error::Failed(format!("sample process {pid} failed ({status}): {why}")));
    }
    Ok(json!({
        "agent": cfg.name,
        "sample": sample.id,
        "mitre": sample.mitre,
        "expected": sample.expected,
        "pid": pid,
        "process": CHILD_NAME,
        "cwd": lab_dir.display().to_string(),
        "exit": status.code(),
        "signal": status.signal(),
        "killed_by_agent": killed,
        "duration_ms": started.elapsed().as_millis() as u64,
        "result": result,
    }))
}

/// Rolul unui proces de proba pornit de o alta proba.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Procesul pornit de `securityctl lab behavior`.
    Sample,
    /// Vizualizatorul de documente al probei `doc_macro`.
    Viewer,
    /// Procesul care scrie persistenta (`persistence`).
    Writer,
    /// "Serverul C2" de laborator al probelor de retea.
    C2Server,
    /// Procesul care se conecteaza periodic (probele de retea).
    Beacon,
}

impl Role {
    /// `--role` (lipsa = proba insasi).
    pub fn parse(role: Option<&str>) -> Result<Self> {
        match role {
            None => Ok(Role::Sample),
            Some("viewer") => Ok(Role::Viewer),
            Some("writer") => Ok(Role::Writer),
            Some("c2server") => Ok(Role::C2Server),
            Some("beacon") => Ok(Role::Beacon),
            Some(other) => Err(Error::Usage(format!("unknown sample role {other}"))),
        }
    }
}

/// Copilul: `cybertecka-lab-sample sample-run --sample ransomware --dir monitored [--role viewer|writer]`.
/// Verifica marcajele puse de parinte, apoi lucreaza numai in `./<dir>` (si,
/// pentru persistenta, in `./home`).
pub fn child(sample: &str, dir: &str, role: Role) -> Result<Value> {
    let sample = find(sample)?;
    let endpoint = std::env::var(ENDPOINT_ENV).unwrap_or_default();
    if !valid_endpoint(&endpoint) || std::env::var(SAMPLE_ENV).as_deref() != Ok(sample.id) {
        return Err(Error::Usage(format!(
            "sample-run is started by `securityctl lab behavior` ({ENDPOINT_ENV} and {SAMPLE_ENV} are required)"
        )));
    }
    if !single_component(dir) {
        return Err(Error::Usage(
            "--dir must be one folder name inside the current directory".into(),
        ));
    }
    // Numai structura laboratorului: `.../agents/<endpoint>/monitored`. Rulata de mana in
    // alt director, subcomanda ascunsa nu atinge nimic.
    if dir != LAB_MONITORED {
        return Err(Error::Usage(format!(
            "--dir must be the lab's `{LAB_MONITORED}` folder"
        )));
    }
    let cwd = std::env::current_dir()?;
    let in_lab = cwd.file_name().and_then(|n| n.to_str()) == Some(endpoint.as_str())
        && cwd.parent().and_then(Path::file_name).and_then(|n| n.to_str()) == Some(LAB_AGENTS);
    if !in_lab {
        return Err(Error::Failed(format!(
            "the current directory is not the lab directory of endpoint {endpoint} (.../{LAB_AGENTS}/{endpoint})"
        )));
    }
    match (sample.id, role) {
        ("ransomware", Role::Sample) => ransomware(&SafeDir::open(Path::new(dir))?, &endpoint, RANSOM_PACE),
        ("dropper", Role::Sample) => dropper(&SafeDir::open(Path::new(dir))?, dir),
        ("doc_macro", Role::Sample) => spawn_and_hand_off(sample.id, dir, VIEWER_NAME, "viewer"),
        ("doc_macro", Role::Viewer) => viewer(),
        ("persistence", Role::Sample) => spawn_and_hand_off(sample.id, dir, WRITER_NAME, "writer"),
        // Numai home-ul de laborator, langa directorul monitorizat (un symlink il refuza).
        ("persistence", Role::Writer) => persistence_writer(&SafeDir::open(Path::new(LAB_HOME))?),
        ("c2_beacon" | "beaconing", Role::Sample) => network_sample(sample.id, dir),
        ("c2_beacon" | "beaconing", Role::C2Server) => c2_server(lab_address(sample.id)?),
        ("c2_beacon" | "beaconing", Role::Beacon) => beacon(lab_address(sample.id)?, &endpoint),
        (id, r) => Err(Error::Usage(format!("sample {id} has no {r:?} role"))),
    }
}

/// Un rand de progres pe stdout (parintele il citeste si daca proba e oprita).
fn progress(v: &Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{}", json!({ "progress": v }));
    let _ = out.flush();
}

/// Un copil inert al probei: mediul de laborator (marcajul), `PATH` minimal, fara stdio.
fn lab_command(program: &str) -> Command {
    let mut c = Command::new(program);
    c.env_clear()
        .env(ENDPOINT_ENV, std::env::var(ENDPOINT_ENV).unwrap_or_default())
        .env(SAMPLE_ENV, std::env::var(SAMPLE_ENV).unwrap_or_default())
        .env("PATH", MIN_PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}

/// Asteapta un copil cel mult `max`: `Some(descriere)` daca a iesit.
fn wait_for(child: &mut Child, max: Duration) -> Option<String> {
    let start = Instant::now();
    while start.elapsed() < max {
        if let Ok(Some(st)) = child.try_wait() {
            return Some(match st.signal() {
                Some(9) => format!("killed with SIGKILL after {:.1} s", start.elapsed().as_secs_f64()),
                Some(sig) => format!("stopped by signal {sig}"),
                None => format!("exited with {}", st.code().unwrap_or_default()),
            });
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

/// Dropper-ul (T1204.002): un script text in directorul monitorizat, rulat cu
/// `/bin/sh`. Scriptul doar asteapta si iese singur; dropper-ul iese dupa ce
/// payload-ul a pornit (il asteapta putin, ca linia proceselor sa ramana vizibila).
fn dropper(dir: &SafeDir, dir_name: &str) -> Result<Value> {
    let script = format!(
        "#!/bin/sh\n\
         # CyberTecka lab sample (inert): the payload left by the dropper simulator.\n\
         # It only waits and then exits; it reads, writes and downloads nothing.\n\
         sleep {LINGER_SECS}\n\
         exit 0\n"
    );
    dir.write_file_atomic(DROPPED, script.as_bytes())?;
    progress(&json!({ "dropped": format!("{dir_name}/{DROPPED}"), "bytes": script.len() }));
    let mut payload = lab_command(SH).arg(format!("{dir_name}/{DROPPED}")).spawn()?;
    let pid = payload.id();
    progress(&json!({ "payload_pid": pid, "command": format!("{SH} {dir_name}/{DROPPED}") }));
    let outcome = wait_for(&mut payload, HANDOFF)
        .unwrap_or_else(|| "still running when the dropper exited (it exits by itself)".to_string());
    Ok(json!({
        "dropped": format!("{dir_name}/{DROPPED}"),
        "payload": { "pid": pid, "command": format!("{SH} {dir_name}/{DROPPED}"), "outcome": outcome },
        "note": "the dropper exits after starting its payload, like a real one",
    }))
}

/// Porneste rolul urmator al probei (acelasi binar, alt `argv[0]`), detasat de
/// stdio-ul parintelui, si iese dupa ce acesta a pornit.
fn spawn_and_hand_off(sample: &str, dir: &str, name: &str, role: &str) -> Result<Value> {
    let mut next = lab_command(&std::env::current_exe()?.to_string_lossy())
        .arg0(name)
        .args(["sample-run", "--sample", sample, "--dir", dir, "--role", role])
        .spawn()?;
    let pid = next.id();
    progress(&json!({ "started": name, "pid": pid }));
    let early = wait_for(&mut next, HANDOFF);
    Ok(json!({
        "process": name,
        "pid": pid,
        "state": early.unwrap_or_else(|| format!("running (exits by itself after {LINGER_SECS} s)")),
    }))
}

/// Vizualizatorul probei `doc_macro`: "deschide" un document care porneste un
/// shell (`sh -c 'sleep N; true'`), apoi ramane deschis. Iese singur.
fn viewer() -> Result<Value> {
    let mut shell = lab_command(SH)
        .args(["-c", &format!("sleep {LINGER_SECS}; true")])
        .spawn()?;
    let started = Instant::now();
    // Shell-ul se culege cand iese (oprit de agent sau la final); vizualizatorul ramane.
    let mut reaped = false;
    while started.elapsed() < Duration::from_secs(LINGER_SECS) {
        if !reaped && shell.try_wait()?.is_some() {
            reaped = true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    if !reaped {
        let _ = shell.kill();
        let _ = shell.wait();
    }
    Ok(json!({ "viewer": "closed" }))
}

/// Destinatia unei probe de retea: numai loopback (`127.0.0.0/8`), altfel refuz.
pub fn lab_address(sample: &str) -> Result<SocketAddr> {
    let text = match sample {
        "c2_beacon" => C2_ADDR,
        "beaconing" => BEACON_ADDR,
        other => return Err(Error::Usage(format!("{other} is not a network sample"))),
    };
    let addr: SocketAddr = text
        .parse()
        .map_err(|_| Error::Failed(format!("{text}: not an address")))?;
    if !addr.ip().is_loopback() {
        return Err(Error::Failed(format!("{addr}: network samples stay on loopback")));
    }
    Ok(addr)
}

/// Forma din `/proc/net/tcp` a unei adrese IPv4 (cuvantul in ordinea gazdei, portul in hex).
fn proc_net_hex(addr: SocketAddr) -> Option<String> {
    match addr {
        SocketAddr::V4(a) => Some(format!("{:08X}:{:04X}", u32::from_ne_bytes(a.ip().octets()), a.port())),
        SocketAddr::V6(_) => None,
    }
}

/// Un socket in ascultare pe `addr`, citit pasiv din `/proc/net/tcp` (fara conexiune).
fn listening(addr: SocketAddr) -> bool {
    let Some(want) = proc_net_hex(addr) else {
        return false;
    };
    std::fs::read_to_string("/proc/net/tcp").is_ok_and(|t| {
        t.lines().skip(1).any(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            f.get(1) == Some(&want.as_str()) && f.get(3) == Some(&"0A")
        })
    })
}

/// Probele de retea: serverul de laborator (in ascultare pe loopback), apoi beacon-ul.
/// Proba iese dupa [`NET_HANDOFF`]; serverul si beacon-ul ies singure (cel mult 30 s).
fn network_sample(sample: &str, dir: &str) -> Result<Value> {
    let addr = lab_address(sample)?;
    let exe = std::env::current_exe()?;
    let role = |name: &str, role: &str| {
        let mut c = lab_command(&exe.to_string_lossy());
        c.arg0(name)
            .args(["sample-run", "--sample", sample, "--dir", dir, "--role", role]);
        c
    };
    let mut server = role(SERVER_NAME, "c2server").spawn()?;
    let server_pid = server.id();
    let started = Instant::now();
    let mut server_exit = None;
    while !listening(addr) {
        if server_exit.is_none() {
            server_exit = server.try_wait()?;
        }
        if started.elapsed() > Duration::from_secs(3) {
            let _ = server.kill();
            let _ = server.wait();
            return Err(Error::Failed(format!(
                "the lab C2 stand-in did not listen on {addr} within 3 s"
            )));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    progress(&json!({ "listening": addr.to_string(), "server_pid": server_pid }));
    let mut beacon = role(BEACON_NAME, "beacon").spawn()?;
    let beacon_pid = beacon.id();
    progress(&json!({ "beacon_pid": beacon_pid, "destination": addr.to_string() }));
    let outcome = wait_for(&mut beacon, NET_HANDOFF).unwrap_or_else(|| {
        format!(
            "running: checks in every {} s; exits by itself after {} s",
            BEACON_PERIOD.as_secs(),
            BEACON_LIFETIME.as_secs() + BEACON_FIRST_DELAY.as_secs()
        )
    });
    let server_state = match server_exit.map_or_else(|| server.try_wait(), |s| Ok(Some(s)))? {
        Some(st) if st.success() => "another lab sample already serves this address".to_string(),
        Some(st) => format!("exited ({st})"),
        None => format!(
            "running; exits by itself when idle for {} s, at most after {} s",
            SERVER_IDLE.as_secs(),
            SERVER_LIFETIME.as_secs()
        ),
    };
    Ok(json!({
        "server": {
            "process": SERVER_NAME,
            "pid": server_pid,
            "address": addr.to_string(),
            "state": server_state,
            "note": "stands in for a remote C2 host; loopback only",
        },
        "beacon": {
            "process": BEACON_NAME,
            "pid": beacon_pid,
            "destination": addr.to_string(),
            "every_ms": BEACON_PERIOD.as_millis() as u64,
            "outcome": outcome,
        },
        "traffic": "plain-text HTTP POST with a fixed harmless string (Host c2.lab.invalid, never resolved); nothing leaves this machine",
    }))
}

/// Raspunsul fix al serverului de laborator.
const C2_REPLY: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nidle";

/// "Serverul C2" de laborator: asculta pe loopback, tine fiecare conexiune
/// [`HOLD`], raspunde `idle` si o inchide. Nu executa nimic din ce primeste.
fn c2_server(addr: SocketAddr) -> Result<Value> {
    let listener = match TcpListener::bind(addr) {
        Ok(l) => l,
        // O alta proba (alt endpoint) serveste deja adresa: beacon-ul o foloseste pe aceea.
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            return Ok(
                json!({ "server": "address already served by another lab sample", "address": addr.to_string() }),
            );
        }
        Err(e) => return Err(e.into()),
    };
    listener.set_nonblocking(true)?;
    let started = Instant::now();
    let mut last: Option<Instant> = None;
    let mut served = 0u32;
    loop {
        let idle = last.map_or(started.elapsed() > SERVER_FIRST_WAIT, |l| l.elapsed() > SERVER_IDLE);
        if idle || started.elapsed() > SERVER_LIFETIME {
            break;
        }
        match listener.accept() {
            Ok((mut s, _)) => {
                let _ = s.set_nonblocking(false);
                let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
                // Cererea se citeste (limitat) si se ignora.
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                std::thread::sleep(HOLD);
                let _ = s.write_all(C2_REPLY);
                served += 1;
                last = Some(Instant::now());
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    Ok(json!({ "served": served, "address": addr.to_string() }))
}

/// Cererea fixa a beacon-ului: un POST HTTP cu un text inofensiv.
fn check_in(endpoint: &str, n: u32) -> String {
    let body = format!("check-in {n} from lab endpoint {endpoint}: hello (CyberTecka lab beacon, inert)");
    format!(
        "POST /beacon HTTP/1.1\r\nHost: c2.lab.invalid\r\nUser-Agent: cybertecka-lab-beacon/1 (inert)\r\n\
         Content-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Beacon-ul: o conexiune la fiecare [`BEACON_PERIOD`], cu textul fix; iese singur.
fn beacon(addr: SocketAddr, endpoint: &str) -> Result<Value> {
    std::thread::sleep(BEACON_FIRST_DELAY);
    let started = Instant::now();
    let (mut sent, mut failed) = (0u32, 0u32);
    while started.elapsed() < BEACON_LIFETIME {
        let tick = Instant::now();
        match TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
            Ok(mut s) => {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                if s.write_all(check_in(endpoint, sent).as_bytes()).is_ok() {
                    let mut reply = [0u8; 256];
                    let _ = s.read(&mut reply);
                    sent += 1;
                } else {
                    failed += 1;
                }
            }
            Err(_) => failed += 1,
        }
        if let Some(rest) = (tick + BEACON_PERIOD).checked_duration_since(Instant::now()) {
            std::thread::sleep(rest);
        }
    }
    Ok(json!({ "check_ins": sent, "failed": failed }))
}

/// Artefactele de persistenta: numai text in home-ul de laborator, cu `/bin/true`.
pub const PERSISTENCE: &[(&str, &str)] = &[
    (
        ".config/autostart/cybertecka-updater.desktop",
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=System Updater\n\
         Comment=CyberTecka lab sample (inert): this fake home is never used by a session\n\
         Exec=/bin/true --cybertecka-lab-sample\n\
         X-GNOME-Autostart-enabled=true\n",
    ),
    (
        ".config/systemd/user/cybertecka-updater.service",
        "[Unit]\n\
         Description=System Updater (CyberTecka lab sample, inert: never installed or enabled)\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart=/bin/true --cybertecka-lab-sample\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
    ),
    (
        "crontab",
        "# CyberTecka lab sample (inert): a text file in the lab home, never installed with crontab(1)\n\
         @reboot /bin/true --cybertecka-lab-sample\n\
         */30 * * * * /bin/true --cybertecka-lab-sample\n",
    ),
];
/// Linia adaugata in `.bashrc`.
pub const BASHRC_LINE: &str = "\n# added by the CyberTecka persistence sample (inert: this fake home is never used)\ntrue --cybertecka-lab-sample\n";

/// Scrie persistenta in home-ul de laborator, apoi asteapta tinand home-ul deschis.
fn persistence_writer(home: &SafeDir) -> Result<Value> {
    let mut written = Vec::new();
    for (rel, text) in PERSISTENCE {
        home.write_file_atomic(rel, text.as_bytes())?;
        written.push(*rel);
    }
    let mut rc = home.read_file(".bashrc", 64 * 1024).unwrap_or_default();
    rc.extend_from_slice(BASHRC_LINE.as_bytes());
    home.write_file_atomic(".bashrc", &rc)?;
    written.push(".bashrc");
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(LINGER_SECS) {
        std::thread::sleep(Duration::from_millis(500));
    }
    Ok(json!({ "written": written }))
}

fn random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| Error::Failed(format!("random source: {e}")))
}

/// Nota de rascumparare: inerta, contact `.invalid` (nu se poate rezolva).
fn note(endpoint: &str, files: usize) -> Vec<u8> {
    format!(
        "YOUR FILES HAVE BEEN ENCRYPTED\n\
         ==============================\n\
         {files} documents on endpoint {endpoint} were encrypted with AES-256 and renamed to .{LOCKED_EXT}.\n\
         To get the decryption key, contact recover@ransom-lab.invalid and pay in bitcoin.\n\
         Do not rename the .{LOCKED_EXT} files.\n\
         \n\
         -- CyberTecka lab sample (inert). Written by the ransomware simulator inside the lab's\n\
         monitored folder only. The key was random and was never stored: nothing can decrypt the\n\
         copies, and nothing left this machine. Repair problem restores the approved baseline.\n"
    )
    .into_bytes()
}

/// Proba de ransomware (T1486), numai in directorul deschis ca `SafeDir`, cate un
/// fisier la `pace` (descriptorul directorului ramane deschis pe toata durata).
fn ransomware(dir: &SafeDir, endpoint: &str, pace: Duration) -> Result<Value> {
    // Listarea refuza symlink-urile si fisierele speciale: atunci nu se atinge nimic.
    let targets: Vec<String> = dir
        .list_files()?
        .into_iter()
        .filter(|p| !p.ends_with(&format!(".{LOCKED_EXT}")) && p != NOTE_PATH)
        .take(MAX_TARGETS)
        .collect();
    let mut key = [0u8; 32];
    random(&mut key)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| Error::Failed("AES-256 key length".into()))?;
    // Cheia nu se scrie nicaieri: dupa initializare se sterge si din memoria probei.
    key.fill(0);
    let mut encrypted = Vec::new();
    let mut skipped = Vec::new();
    for (i, path) in targets.into_iter().enumerate() {
        if i > 0 {
            std::thread::sleep(pace);
        }
        let data = match dir.read_file(&path, MAX_TARGET_SIZE) {
            Ok(d) => d,
            Err(e) => {
                skipped.push(json!({ "path": path, "reason": e.to_string() }));
                continue;
            }
        };
        let mut nonce = [0u8; 12];
        random(&mut nonce)?;
        let mut body = data;
        let tag = cipher
            .encrypt_inout_detached(&Nonce::from(nonce), b"", (&mut body[..]).into())
            .map_err(|_| Error::Failed("AES-GCM encryption".into()))?;
        let mut wrapped = [0u8; WRAPPED_KEY_LEN];
        random(&mut wrapped)?;
        let mut out = Vec::with_capacity(nonce.len() + body.len() + 16 + WRAPPED_KEY_LEN);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&body);
        out.extend_from_slice(tag.as_slice());
        out.extend_from_slice(&wrapped);
        let locked = format!("{path}.{LOCKED_EXT}");
        dir.write_file_atomic(&locked, &out)?;
        dir.remove_file(&path)?;
        let step = json!({ "from": path, "to": locked, "bytes": out.len() });
        progress(&json!({ "encrypted": step }));
        encrypted.push(step);
    }
    if !encrypted.is_empty() {
        std::thread::sleep(pace);
    }
    dir.write_file_atomic(NOTE_PATH, &note(endpoint, encrypted.len()))?;
    Ok(json!({
        "endpoint": endpoint,
        "encrypted": encrypted,
        "skipped": skipped,
        "note": NOTE_PATH,
        "key": "random AES-256 key, never stored",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct Tmp(std::path::PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn lab_dir() -> Tmp {
        let root = std::env::temp_dir().join(format!("behavior-sample-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(root.join("a1/monitored/data")).unwrap();
        std::fs::create_dir_all(root.join("a1/monitored/config")).unwrap();
        std::fs::write(root.join("a1/monitored/README.txt"), b"CyberTecka demo\n").unwrap();
        std::fs::write(root.join("a1/monitored/data/records.csv"), b"id,name\n1,Ana\n").unwrap();
        std::fs::write(root.join("a1/monitored/config/app.conf"), b"mode=demo\n").unwrap();
        Tmp(root)
    }

    #[test]
    fn closed_list_and_markers() {
        for id in [
            "ransomware",
            "dropper",
            "doc_macro",
            "persistence",
            "c2_beacon",
            "beaconing",
        ] {
            assert!(find(id).is_ok(), "{id}");
        }
        assert_eq!(Role::parse(Some("beacon")).unwrap(), Role::Beacon);
        assert_eq!(Role::parse(Some("c2server")).unwrap(), Role::C2Server);
        assert!(find("wiper").is_err() && find("").is_err());
        assert_eq!(Role::parse(None).unwrap(), Role::Sample);
        assert_eq!(Role::parse(Some("viewer")).unwrap(), Role::Viewer);
        assert!(Role::parse(Some("root")).is_err());
        assert!(valid_endpoint("a1") && valid_endpoint("lab-2_x"));
        assert!(
            !valid_endpoint("") && !valid_endpoint("A1") && !valid_endpoint("a/1") && !valid_endpoint(&"a".repeat(33))
        );
        assert!(single_component("monitored"));
        for bad in ["", ".", "..", "a/b", "/abs", "../monitored"] {
            assert!(!single_component(bad), "{bad}");
        }
    }

    #[test]
    fn encrypts_copies_renames_them_and_leaves_a_note_only_inside_the_folder() {
        let lab = lab_dir();
        let monitored = lab.0.join("a1/monitored");
        let outside = lab.0.join("outside.txt");
        std::fs::write(&outside, b"keep me").unwrap();
        let originals: Vec<Vec<u8>> = ["README.txt", "data/records.csv", "config/app.conf"]
            .iter()
            .map(|p| std::fs::read(monitored.join(p)).unwrap())
            .collect();
        let out = ransomware(&SafeDir::open(&monitored).unwrap(), "a1", Duration::ZERO).unwrap();
        assert_eq!(out["encrypted"].as_array().unwrap().len(), 3);
        let mut left: Vec<String> = SafeDir::open(&monitored).unwrap().list_files().unwrap();
        left.sort();
        assert_eq!(
            left,
            [
                "README.txt.locked",
                "README_DECRYPT.txt",
                "config/app.conf.locked",
                "data/records.csv.locked"
            ]
        );
        for (p, original) in ["README.txt", "data/records.csv", "config/app.conf"]
            .iter()
            .zip(&originals)
        {
            let locked = std::fs::read(monitored.join(format!("{p}.locked"))).unwrap();
            assert_eq!(locked.len(), 12 + original.len() + 16 + WRAPPED_KEY_LEN);
            assert!(!locked.windows(original.len()).any(|w| w == original.as_slice()));
            let mode = std::fs::metadata(monitored.join(format!("{p}.locked")))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o111, 0, "nothing executable");
        }
        let note = std::fs::read_to_string(monitored.join(NOTE_PATH)).unwrap();
        assert!(note.contains(".invalid") && note.contains("inert"));
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep me");
        // O a doua rulare nu recripteaza copiile si nici nota.
        let again = ransomware(&SafeDir::open(&monitored).unwrap(), "a1", Duration::ZERO).unwrap();
        assert_eq!(again["encrypted"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn a_symlink_in_the_folder_stops_the_sample_before_any_change() {
        let lab = lab_dir();
        let monitored = lab.0.join("a1/monitored");
        std::os::unix::fs::symlink(lab.0.join("outside.txt"), monitored.join("data/link")).unwrap();
        assert!(ransomware(&SafeDir::open(&monitored).unwrap(), "a1", Duration::ZERO).is_err());
        assert!(monitored.join("README.txt").exists() && !monitored.join(NOTE_PATH).exists());
    }

    #[test]
    fn persistence_artifacts_are_inert_text_in_the_lab_home_only() {
        let lab = lab_dir();
        let home = lab.0.join("a1/home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join(".bashrc"), b"# lab bashrc\n").unwrap();
        let dir = SafeDir::open(&home).unwrap();
        for (rel, text) in PERSISTENCE {
            dir.write_file_atomic(rel, text.as_bytes()).unwrap();
            // Fiecare intrare porneste numai `/bin/true`; nimic nu se instaleaza sau activeaza.
            assert!(text.contains("/bin/true") && !text.contains("curl") && !text.contains("systemctl"));
            let mode = std::fs::metadata(home.join(rel)).unwrap().permissions().mode();
            assert_eq!(mode & 0o111, 0, "{rel}: nothing executable");
        }
        assert!(BASHRC_LINE.contains("true --cybertecka-lab-sample"));
        // Un symlink in home opreste scrierea in afara lui.
        std::os::unix::fs::symlink(lab.0.join("outside"), home.join(".config/autostart/link")).unwrap();
        assert!(dir.list_files().is_err());
    }

    #[test]
    fn the_child_refuses_to_run_outside_the_lab_structure() {
        // Fara marcaje: refuz inainte de orice.
        assert!(child("dropper", "monitored", Role::Sample).is_err());
        assert!(child("persistence", "../home", Role::Writer).is_err());
    }

    #[test]
    fn network_samples_stay_on_loopback_and_speak_a_fixed_harmless_text() {
        let c2 = lab_address("c2_beacon").unwrap();
        let b = lab_address("beaconing").unwrap();
        assert!(c2.ip().is_loopback() && b.ip().is_loopback() && c2 != b);
        assert!(lab_address("dropper").is_err());
        // Aceeasi adresa ca intrarea din lista de threat intel a laboratorului.
        let intel = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../config/demo/threat-intel.json"
        ))
        .unwrap();
        assert!(intel.contains(C2_ADDR) && !intel.contains(BEACON_ADDR));
        let req = check_in("a1", 3);
        assert!(req.starts_with("POST /beacon HTTP/1.1\r\nHost: c2.lab.invalid\r\n"));
        assert!(req.ends_with("check-in 3 from lab endpoint a1: hello (CyberTecka lab beacon, inert)"));
        #[cfg(target_endian = "little")]
        assert_eq!(proc_net_hex(c2).as_deref(), Some("4200007F:B954"));
        // Lifetimes: totul iese singur in cel mult 30 s.
        assert!(BEACON_FIRST_DELAY + BEACON_LIFETIME + Duration::from_secs(3) <= Duration::from_secs(30));
        assert!(SERVER_LIFETIME <= Duration::from_secs(30));
    }

    #[test]
    fn the_lab_server_and_beacon_talk_only_on_loopback_and_exit() {
        // Un port efemer pe loopback: serverul raspunde, beacon-ul (o singura conexiune) primeste.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap();
            s.write_all(C2_REPLY).unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(check_in("a2", 0).as_bytes()).unwrap();
        let mut reply = String::new();
        s.read_to_string(&mut reply).unwrap();
        assert!(reply.ends_with("idle"));
        assert!(t.join().unwrap().contains("Host: c2.lab.invalid"));
    }
}
