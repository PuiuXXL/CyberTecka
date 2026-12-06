//! Scenariile demo reproductibile (etapa 7). Fiecare pas afiseaza `PASS` sau
//! `FAIL`; orice esec intoarce exit code nenul.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::Utc;
use security_common::admin::{AgentRequest, AgentResponse, DeviceStatus, NodeRequest, NodeResponse, UsbOutcome};
use security_common::fsafe::SafeDir;
use security_common::limits::MAX_FILE_SIZE;
use security_common::msg::Hex32;
use security_common::snapshot;

use crate::lab::Lab;
use crate::{Error, Result, client, pki};

/// Fisierul fixture modificat de scenariul de integritate.
pub const TAMPER_PATH: &str = "config/app.conf";

/// Asteapta o conditie (erorile intermediare, de exemplu un nod oprit, se reincearca).
pub async fn wait_until<T, F, Fut>(what: &str, timeout: Duration, mut f: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Option<T>>>,
{
    let start = Instant::now();
    let mut last = String::new();
    loop {
        match f().await {
            Ok(Some(v)) => return Ok(v),
            Ok(None) => {}
            Err(e) => last = e.to_string(),
        }
        if start.elapsed() > timeout {
            return Err(Error::Failed(format!(
                "timeout after {timeout:?} waiting for {what} {last}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

fn pass(msg: impl AsRef<str>) {
    println!("[PASS] {}", msg.as_ref());
}

fn check(ok: bool, msg: impl AsRef<str>) -> Result<()> {
    if ok {
        pass(msg);
        Ok(())
    } else {
        println!("[FAIL] {}", msg.as_ref());
        Err(Error::Failed(msg.as_ref().to_string()))
    }
}

fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        let ft = entry.file_type()?;
        if ft.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else if ft.is_file() {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// `demo init`: PKI, directoarele agentilor si fixture-urile curate (numai daca lipsesc).
pub fn init(lab: &Lab) -> Result<()> {
    pki::init(lab)?;
    for a in &lab.agents {
        std::fs::create_dir_all(&a.state_dir)?;
        let empty = std::fs::read_dir(&a.monitored_dir)
            .map(|mut d| d.next().is_none())
            .unwrap_or(true);
        if empty {
            copy_tree(&lab.fixtures_dir, &a.monitored_dir)?;
            println!("{}: clean fixture copied into {}", a.name, a.monitored_dir.display());
        }
    }
    Ok(())
}

/// `enroll`: identitate locala + inregistrare in allowlist prin nod.
pub async fn enroll(lab: &Lab, name: &str, rotate: bool) -> Result<()> {
    let (device_id, fingerprint) = pki::agent_identity(lab, name, rotate)?;
    let msg = client::node_done(
        lab,
        &NodeRequest::Enroll {
            device_id,
            name: name.into(),
            fingerprint,
            rotate,
        },
    )
    .await?;
    println!("{msg}");
    Ok(())
}

/// `demo wait-ready`: toti agentii online.
pub async fn wait_ready(lab: &Lab, timeout: Duration, standby: bool) -> Result<()> {
    let names: Vec<String> = lab.agents.iter().map(|a| a.name.clone()).collect();
    if standby {
        // Agentii pornesc neconectati: e suficient ca fiecare sa raspunda pe socket-ul local.
        wait_until("all agents answering locally", timeout, || async {
            for n in &names {
                match client::agent(lab, n, &AgentRequest::Status).await {
                    Ok(AgentResponse::Status { .. }) => {}
                    _ => return Ok(None),
                }
            }
            Ok(Some(()))
        })
        .await?;
        tokio::net::TcpStream::connect(lab.resource.listen)
            .await
            .map_err(|e| Error::Failed(format!("demo-resource: {e}")))?;
        pass(format!(
            "{} agents running in standby (not connected); demo-resource listening",
            names.len()
        ));
        return Ok(());
    }
    wait_until("all agents online", timeout, || async {
        let (_, devices) = client::status(lab).await?;
        let online = names
            .iter()
            .all(|n| devices.iter().any(|d| &d.name == n && d.connectivity == "online"));
        Ok(online.then_some(()))
    })
    .await?;
    tokio::net::TcpStream::connect(lab.resource.listen)
        .await
        .map_err(|e| Error::Failed(format!("demo-resource: {e}")))?;
    pass(format!("{} agents online; demo-resource listening", names.len()));
    Ok(())
}

fn short(h: &Option<Hex32>) -> String {
    h.map(|h| h.to_hex()[..12].to_string()).unwrap_or_else(|| "-".into())
}

/// `connect` / `disconnect` pe socket-ul local al agentilor ceruti (`all` = toti).
pub async fn link(lab: &Lab, target: &str, connect: bool) -> Result<serde_json::Value> {
    let names: Vec<String> = if target == "all" {
        lab.agents.iter().map(|a| a.name.clone()).collect()
    } else {
        vec![lab.agent(target)?.name.clone()]
    };
    let req = if connect {
        AgentRequest::Connect
    } else {
        AgentRequest::Disconnect
    };
    let mut out = Vec::new();
    for n in names {
        match client::agent(lab, &n, &req).await? {
            AgentResponse::Link { mode, node } => {
                out.push(serde_json::json!({ "agent": n, "mode": mode, "node": node }));
            }
            AgentResponse::Error { message } => return Err(Error::Failed(format!("{n}: {message}"))),
            other => return Err(Error::Failed(format!("{n}: unexpected answer {other:?}"))),
        }
    }
    Ok(serde_json::Value::Array(out))
}

/// Tabel de stare.
pub fn print_status(node: &str, devices: &[DeviceStatus]) {
    println!("status from {node}:");
    println!(
        "{:<5} {:<36} {:<11} {:<12} {:<8} {:<7} {:<4} {:<13} {:<13} {:<5} {:<5}",
        "name", "device_id", "state", "connectivity", "owner", "gen", "base", "observed", "baseline", "inc", "queue"
    );
    for d in devices {
        println!(
            "{:<5} {:<36} {:<11} {:<12} {:<8} {:<7} {:<4} {:<13} {:<13} {:<5} {:<5}",
            d.name,
            d.device_id,
            d.security_state,
            d.connectivity,
            d.owner_node.as_deref().unwrap_or("-"),
            d.generation.map_or("-".into(), |g| g.to_string()),
            d.baseline_version.map_or("-".into(), |v| format!("v{v}")),
            short(&d.observed_root),
            short(&d.baseline_root),
            d.open_incidents,
            d.queue_depth.map_or("-".into(), |q| q.to_string()),
        );
    }
}

/// `demo status`.
pub async fn status(lab: &Lab) -> Result<()> {
    let (node, devices) = client::status(lab).await?;
    print_status(&node, &devices);
    Ok(())
}

/// `demo approve-clean-baselines`: snapshot propus, manifest afisat, aprobare
/// explicita numai daca manifestul este exact cel al fixture-ului curat.
pub async fn approve_clean_baselines(lab: &Lab) -> Result<()> {
    let fixtures = lab.fixtures_dir.clone();
    let expected = tokio::task::spawn_blocking(move || snapshot::manifest(&SafeDir::open(&fixtures)?))
        .await
        .map_err(|e| Error::Failed(e.to_string()))??;
    let expected_root = Hex32(expected.root());
    println!("expected clean fixture: {} files, root {expected_root}", expected.len());
    for a in &lab.agents {
        let requested = Utc::now();
        client::node_done(lab, &NodeRequest::RequestSnapshot { device: a.name.clone() }).await?;
        let (snapshot_id, root, entries) =
            wait_until(&format!("{} snapshot", a.name), Duration::from_secs(60), || async {
                match client::node(lab, &NodeRequest::LatestSnapshot { device: a.name.clone() }).await? {
                    NodeResponse::Snapshot {
                        snapshot_id,
                        root,
                        entries,
                        completed_at,
                    } if completed_at > requested => Ok(Some((snapshot_id, root, entries))),
                    _ => Ok(None),
                }
            })
            .await?;
        println!("{}: proposed snapshot {snapshot_id}, root {root}", a.name);
        for e in &entries {
            println!("    {:>8} B  {}  {}", e.size, &e.file_hash.to_hex()[..16], e.path);
        }
        if entries != expected.entries() || root != expected_root {
            println!(
                "[FAIL] {}: manifest differs from the clean fixture; approval refused",
                a.name
            );
            return Err(Error::Failed(format!(
                "{} manifest differs from the expected fixture",
                a.name
            )));
        }
        let msg = client::node_done(
            lab,
            &NodeRequest::ApproveBaseline {
                device: a.name.clone(),
                snapshot_id,
                expected_root,
            },
        )
        .await?;
        pass(msg);
    }
    for a in &lab.agents {
        wait_until(&format!("{} trusted", a.name), Duration::from_secs(20), || async {
            Ok((client::device(lab, &a.name).await?.security_state == "trusted").then_some(()))
        })
        .await?;
        pass(format!("{} trusted", a.name));
    }
    status(lab).await
}

async fn expect_access(lab: &Lab, agent: &str, want: u16) -> Result<()> {
    let (code, body) = client::access(lab, agent).await?;
    check(
        code == want,
        format!("access {agent} -> /protected: HTTP {code} (expected {want}) {body}"),
    )
}

async fn wait_state(lab: &Lab, agent: &str, state: &str, timeout: Duration) -> Result<DeviceStatus> {
    let d = wait_until(&format!("{agent} {state}"), timeout, || async {
        let d = client::device(lab, agent).await?;
        Ok((d.security_state == state).then_some(d))
    })
    .await?;
    pass(format!("{agent} is {state}"));
    Ok(d)
}

/// Fisierul suplimentar adaugat de scenariul de restaurare intrerupta.
pub const EXTRA_PATH: &str = "dropper.sh";

async fn starts_trusted(lab: &Lab, agent: &str) -> Result<()> {
    let d = client::device(lab, agent).await?;
    check(
        d.security_state == "trusted",
        format!("{agent} starts trusted ({})", d.security_state),
    )?;
    expect_access(lab, agent, 200).await
}

/// Etapa individuala: modificare neaprobata, inofensiva, a fisierului fixture
/// din directorul demo al agentului. Calea este fixa; nu se accepta cai externe.
pub fn inject_tamper(lab: &Lab, agent: &str) -> Result<&'static str> {
    let target = lab.agent(agent)?.monitored_dir.join(TAMPER_PATH);
    let mut content = std::fs::read(&target)?;
    content.extend_from_slice(b"\n# unauthorized change injected by the demo\n");
    std::fs::write(&target, content)?;
    Ok(TAMPER_PATH)
}

/// Etapa individuala: un fisier neaprobat, inert, in directorul demo al agentului.
pub fn inject_extra_file(lab: &Lab, agent: &str) -> Result<&'static str> {
    std::fs::write(
        lab.agent(agent)?.monitored_dir.join(EXTRA_PATH),
        b"#!/bin/sh\necho inert demo payload\n",
    )?;
    Ok(EXTRA_PATH)
}

/// Etapa individuala: o proba din lista inchisa (`samples`), scrisa atomic,
/// cu mod 0644, in directorul demo al agentului. Analiza o face agentul.
pub fn inject_sample(lab: &Lab, agent: &str, id: &str) -> Result<(&'static crate::samples::Sample, String)> {
    let sample = crate::samples::find(id).ok_or_else(|| {
        let known: Vec<&str> = crate::samples::SAMPLES.iter().map(|s| s.id).collect();
        Error::Usage(format!("unknown sample '{id}' (known: {})", known.join(", ")))
    })?;
    let dir = SafeDir::open(&lab.agent(agent)?.monitored_dir)?;
    // Cale noua la fiecare apasare: vezi `Sample::unique_path`.
    let path = sample.unique_path();
    dir.write_file_atomic(&path, &sample.content())?;
    Ok((sample, path))
}

/// "Conecteaza" un stick simulat: descriptorul `<media_dir>/<id>.json` si
/// continutul `<media_dir>/<id>/` (rescris de la zero), apoi analiza agentului.
/// Un stick scos automat (malitios) sau refuzat (lockdown) dispare din `media_dir`.
pub async fn insert_stick(
    lab: &Lab,
    agent: &str,
    id: &str,
    content: crate::sticks::Content,
) -> Result<(&'static crate::sticks::Stick, serde_json::Value)> {
    let stick = crate::sticks::find(id).ok_or_else(|| {
        let known: Vec<&str> = crate::sticks::STICKS.iter().map(|s| s.id).collect();
        Error::Usage(format!("unknown stick '{id}' (known: {})", known.join(", ")))
    })?;
    let media = lab.agent(agent)?.media_dir.clone();
    let root = media.join(stick.id);
    if root.exists() {
        std::fs::remove_dir_all(&root)?;
    }
    let dir = SafeDir::create(&root)?;
    for (path, data) in stick.files_with(content) {
        dir.write_file_atomic(path, &data)?;
    }
    std::fs::write(
        media.join(format!("{}.json", stick.id)),
        serde_json::to_vec_pretty(&stick.descriptor()).map_err(|e| Error::Failed(e.to_string()))?,
    )?;
    let reply = client::agent(lab, agent, &AgentRequest::UsbAttach { stick: stick.id.into() }).await;
    let remove = || {
        let _ = std::fs::remove_dir_all(media.join(stick.id));
        let _ = std::fs::remove_file(media.join(format!("{}.json", stick.id)));
    };
    match reply? {
        AgentResponse::UsbScan {
            verdict,
            event_id,
            outcome,
            known,
            fast_path,
        } => {
            // Scos automat sau refuzat: stick-ul nu mai este montat.
            if matches!(outcome, UsbOutcome::Ejected | UsbOutcome::Refused) {
                remove();
            }
            let verdict = (outcome != UsbOutcome::Refused).then_some(verdict);
            Ok((
                stick,
                serde_json::json!({
                    "verdict": verdict,
                    "event_id": event_id,
                    "outcome": outcome,
                    "known": known,
                    "fast_path": fast_path,
                    "content": content.as_str(),
                    "lockdown": matches!(outcome, UsbOutcome::Ejected | UsbOutcome::Refused),
                }),
            ))
        }
        AgentResponse::Error { message } => {
            remove();
            Err(Error::Failed(format!("{agent}: {message}")))
        }
        other => {
            remove();
            Err(Error::Failed(format!("{agent}: unexpected answer {other:?}")))
        }
    }
}

/// Inventarul hardware al agentului: dispozitivele, lockdown-ul si dispozitivele cunoscute.
pub async fn hardware(lab: &Lab, agent: &str) -> Result<AgentResponse> {
    match client::agent(lab, agent, &AgentRequest::Hardware).await? {
        r @ AgentResponse::Hardware { .. } => Ok(r),
        AgentResponse::Error { message } => Err(Error::Failed(format!("{agent}: {message}"))),
        other => Err(Error::Failed(format!("{agent}: unexpected answer {other:?}"))),
    }
}

/// Reconecteaza un dispozitiv cunoscut. Identificatorul trebuie sa fie in
/// stocul de incredere al agentului (configuratie sau lista primita de la nod).
pub async fn reconnect_stick(
    lab: &Lab,
    agent: &str,
    id: &str,
    content: crate::sticks::Content,
) -> Result<(&'static crate::sticks::Stick, serde_json::Value)> {
    let AgentResponse::Hardware { known, .. } = hardware(lab, agent).await? else {
        return Err(Error::Failed(format!("{agent}: no hardware inventory")));
    };
    let stick = crate::sticks::find(id).ok_or_else(|| Error::Usage(format!("unknown stick '{id}'")))?;
    if !known.iter().any(|k| k.stick == stick.id) {
        let ids: Vec<&str> = known.iter().map(|k| k.stick.as_str()).collect();
        return Err(Error::Failed(format!(
            "{id} is not a known device on {agent} (known: {})",
            if ids.is_empty() {
                "none".to_string()
            } else {
                ids.join(", ")
            }
        )));
    }
    insert_stick(lab, agent, id, content).await
}

/// Scoate un stick simulat: agentul il scoate din inventar, apoi fisierele lui dispar.
pub async fn eject(lab: &Lab, agent: &str, id: &str) -> Result<()> {
    let stick = crate::sticks::find(id).ok_or_else(|| Error::Usage(format!("unknown stick '{id}'")))?;
    match client::agent(lab, agent, &AgentRequest::UsbDetach { stick: stick.id.into() }).await? {
        AgentResponse::UsbScan { .. } => {}
        AgentResponse::Error { message } => return Err(Error::Failed(format!("{agent}: {message}"))),
        other => return Err(Error::Failed(format!("{agent}: unexpected answer {other:?}"))),
    }
    let media = lab.agent(agent)?.media_dir.clone();
    let _ = std::fs::remove_dir_all(media.join(stick.id));
    let _ = std::fs::remove_file(media.join(format!("{}.json", stick.id)));
    Ok(())
}

/// Lockdown-ul USB raportat acum de agent.
pub async fn agent_lockdown(lab: &Lab, agent: &str) -> Result<Option<security_common::admin::UsbLockdown>> {
    match hardware(lab, agent).await? {
        AgentResponse::Hardware { lockdown, .. } => Ok(lockdown),
        _ => Ok(None),
    }
}

/// Cere nodului ridicarea lockdown-ului USB si asteapta ca agentul sa o aplice.
pub async fn usb_unlock(lab: &Lab, agent: &str) -> Result<String> {
    let message = client::node_done(lab, &NodeRequest::UsbUnlock { device: agent.into() }).await?;
    // Comanda pleaca prin canalul AHPQ: un agent neconectat o primeste la urmatoarea sesiune.
    if client::device(lab, agent).await?.connectivity == "online" {
        wait_until(
            &format!("{agent} USB lockdown lifted"),
            Duration::from_secs(30),
            || async { Ok(agent_lockdown(lab, agent).await?.is_none().then_some(())) },
        )
        .await?;
        return Ok(format!("{message}; the agent lifted it"));
    }
    Ok(format!("{message}; delivered when the agent connects"))
}

/// Izolarea de retea aplicata acum de agent (din tabela proceselor).
pub async fn agent_isolation(lab: &Lab, agent: &str) -> Result<Option<security_common::admin::NetIsolation>> {
    match client::agent(lab, agent, &AgentRequest::Processes).await? {
        AgentResponse::Processes { table } => Ok(table.isolation),
        AgentResponse::Error { message } => Err(Error::Failed(format!("{agent}: {message}"))),
        _ => Ok(None),
    }
}

/// Cere nodului ridicarea izolarii de retea si asteapta ca agentul sa o aplice.
pub async fn net_release(lab: &Lab, agent: &str) -> Result<String> {
    let message = client::node_done(lab, &NodeRequest::NetRelease { device: agent.into() }).await?;
    // Comanda pleaca prin canalul AHPQ: un agent neconectat o primeste la urmatoarea sesiune.
    if client::device(lab, agent).await?.connectivity == "online" {
        wait_until(
            &format!("{agent} network isolation lifted"),
            Duration::from_secs(30),
            || async { Ok(agent_isolation(lab, agent).await?.is_none().then_some(())) },
        )
        .await?;
        return Ok(format!("{message}; the agent lifted it"));
    }
    Ok(format!("{message}; delivered when the agent connects"))
}

/// Decizia administratorului: stick-ul devine de incredere pe acest endpoint;
/// agentul il primeste prin AHPQ (asteptat cand agentul este conectat).
pub async fn usb_trust(lab: &Lab, agent: &str, id: &str) -> Result<String> {
    let stick = crate::sticks::find(id).ok_or_else(|| Error::Usage(format!("unknown stick '{id}'")))?;
    let message = client::node_done(
        lab,
        &NodeRequest::TrustUsb {
            device: agent.into(),
            stick: stick.id.into(),
        },
    )
    .await?;
    if client::device(lab, agent).await?.connectivity == "online" {
        wait_until(&format!("{agent} knows {id}"), Duration::from_secs(30), || async {
            Ok(match hardware(lab, agent).await? {
                AgentResponse::Hardware { known, .. } => known.iter().any(|k| k.stick == stick.id).then_some(()),
                _ => None,
            })
        })
        .await?;
        return Ok(format!("{message}; the agent stored it"));
    }
    Ok(format!("{message}; delivered when the agent connects"))
}

/// Sterge stick-urile simulate ale unui agent (numai continutul `media_dir`, creat de laborator).
fn clear_media(media: &Path) -> Result<()> {
    if media.exists() {
        std::fs::remove_dir_all(media)?;
    }
    std::fs::create_dir_all(media)?;
    Ok(())
}

/// Fisierele unui fixture: (cale relativa, continut).
type FixtureFiles = Vec<(String, Vec<u8>)>;

/// Fisierele fixture-ului curat si radacina lor Merkle.
fn clean_fixture(fixtures: &Path) -> Result<(FixtureFiles, Hex32)> {
    let dir = SafeDir::open(fixtures)?;
    let root = Hex32(snapshot::manifest(&dir)?.root());
    let files = dir
        .list_files()?
        .into_iter()
        .map(|p| {
            let data = dir.read_file(&p, MAX_FILE_SIZE)?;
            Ok((p, data))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((files, root))
}

/// Intrarile de sub `root/rel`, fara a urma symlink-uri: frunzele (cu `true`
/// pentru fisier regulat) si directoarele, in post-ordine.
fn walk(root: &Path, rel: &str, leaves: &mut Vec<(String, bool)>, dirs: &mut Vec<String>) -> Result<()> {
    for e in std::fs::read_dir(root.join(rel))? {
        let e = e?;
        let name = e
            .file_name()
            .into_string()
            .map_err(|n| Error::Failed(format!("non-UTF-8 name {n:?} in the demo directory")))?;
        let path = if rel.is_empty() { name } else { format!("{rel}/{name}") };
        // `file_type` nu urmeaza symlink-urile: un symlink spre director ramane frunza.
        let ft = e.file_type()?;
        if ft.is_dir() {
            walk(root, &path, leaves, dirs)?;
            dirs.push(path);
        } else {
            leaves.push((path, ft.is_file()));
        }
    }
    Ok(())
}

/// Readuce un director demo la fixture-ul curat: sterge orice intrare in plus
/// (inclusiv symlink-uri si fisiere speciale, fara a le urma) si rescrie numai
/// fisierele care difera. Intoarce `(rescrise, sterse)`.
fn reset_files(monitored: &Path, fixture: &[(String, Vec<u8>)]) -> Result<(Vec<String>, Vec<String>)> {
    let dir = SafeDir::create(monitored)?;
    let wanted: BTreeMap<&str, &[u8]> = fixture.iter().map(|(p, d)| (p.as_str(), d.as_slice())).collect();
    let (mut leaves, mut dirs) = (Vec::new(), Vec::new());
    walk(monitored, "", &mut leaves, &mut dirs)?;
    let mut removed = Vec::new();
    for (path, regular) in leaves {
        if !(regular && wanted.contains_key(path.as_str())) {
            dir.remove_file(&path)?;
            removed.push(path);
        }
    }
    // Directoarele goale care nu tin fisiere din fixture (post-ordine: copiii primii).
    let keep: BTreeSet<&str> = wanted
        .keys()
        .flat_map(|p| p.match_indices('/').map(move |(i, _)| &p[..i]))
        .collect();
    for d in dirs.iter().filter(|d| !keep.contains(d.as_str())) {
        let _ = std::fs::remove_dir(monitored.join(d));
    }
    let mut written = Vec::new();
    for (path, data) in wanted {
        if dir.read_file(path, MAX_FILE_SIZE).ok().as_deref() != Some(data) {
            dir.write_file_atomic(path, data)?;
            written.push(path.to_string());
        }
    }
    Ok((written, removed))
}

/// `lab reset`: readuce laboratorul la starea de dupa `demo-up`. Pentru fiecare
/// agent: sesiunea inchisa (standby), directorul demo egal cu fixture-ul curat,
/// coada locala golita; pe nod, incidentele inchise, comenzile expirate si
/// starea `pending`. `trusted` revine numai dupa ce nodul vede din nou
/// baseline-ul aprobat, la primul heartbeat dupa `connect`.
pub async fn lab_reset(lab: &Lab) -> Result<serde_json::Value> {
    let fixtures = lab.fixtures_dir.clone();
    let (fixture, expected) = tokio::task::spawn_blocking(move || clean_fixture(&fixtures))
        .await
        .map_err(|e| Error::Failed(e.to_string()))??;
    let mut out = Vec::new();
    for a in &lab.agents {
        let name = a.name.clone();
        match client::agent(lab, &name, &AgentRequest::Disconnect).await? {
            AgentResponse::Link { .. } => {}
            AgentResponse::Error { message } => return Err(Error::Failed(format!("{name}: {message}"))),
            other => return Err(Error::Failed(format!("{name}: unexpected answer {other:?}"))),
        }
        // Sesiunea se inchide inainte de orice schimbare: nimic nu mai pleaca spre nod.
        wait_until(&format!("{name} disconnected"), Duration::from_secs(20), || async {
            match client::agent(lab, &name, &AgentRequest::Status).await? {
                AgentResponse::Status {
                    node: None,
                    connecting_to: None,
                    ..
                } => Ok(Some(())),
                _ => Ok(None),
            }
        })
        .await?;
        let (monitored, files): (PathBuf, _) = (a.monitored_dir.clone(), fixture.clone());
        let (written, removed) = tokio::task::spawn_blocking(move || reset_files(&monitored, &files))
            .await
            .map_err(|e| Error::Failed(e.to_string()))??;
        clear_media(&a.media_dir)?;
        let (discarded, root) = match client::agent(lab, &name, &AgentRequest::LabReset).await? {
            AgentResponse::LabReset {
                discarded_events,
                observed_root,
            } => (discarded_events, observed_root),
            AgentResponse::Error { message } => return Err(Error::Failed(format!("{name}: {message}"))),
            other => return Err(Error::Failed(format!("{name}: unexpected answer {other:?}"))),
        };
        if root != Some(expected) {
            return Err(Error::Failed(format!(
                "{name}: the agent observes root {} after the reset, expected the clean fixture {}",
                short(&root),
                short(&Some(expected))
            )));
        }
        let node = client::node_done(lab, &NodeRequest::LabReset { device: name.clone() }).await?;
        out.push(serde_json::json!({
            "agent": name,
            "written": written,
            "removed": removed,
            "discarded_events": discarded,
            "node": node,
        }));
    }
    Ok(serde_json::Value::Array(out))
}

/// Modificare neaprobata (si, optional, un fisier in plus) -> carantina si acces refuzat.
async fn tamper(lab: &Lab, agent: &str, add_extra: bool) -> Result<()> {
    let path = inject_tamper(lab, agent)?;
    pass(format!(
        "tampered {}",
        lab.agent(agent)?.monitored_dir.join(path).display()
    ));
    if add_extra {
        pass(format!("added unapproved file {}", inject_extra_file(lab, agent)?));
    }
    let q = wait_state(lab, agent, "quarantined", Duration::from_secs(40)).await?;
    check(
        q.open_incidents > 0,
        format!("incident opened ({} open)", q.open_incidents),
    )?;
    expect_access(lab, agent, 403).await
}

async fn local_root(lab: &Lab, agent: &str) -> Result<Hex32> {
    let monitored = lab.agent(agent)?.monitored_dir.clone();
    let m = tokio::task::spawn_blocking(move || snapshot::manifest(&SafeDir::open(&monitored)?))
        .await
        .map_err(|e| Error::Failed(e.to_string()))??;
    Ok(Hex32(m.root()))
}

/// Restaurarea verificata: radacina intregului director egala cu baseline-ul,
/// fisierul suplimentar sters, dispozitivul inca blocat.
async fn verify_restored(lab: &Lab, agent: &str) -> Result<()> {
    // Cererea de restore sterge `restore_verified_at`; o valoare noua inseamna aceasta restaurare.
    let restored = wait_until("verified restore", Duration::from_secs(60), || async {
        let d = client::device(lab, agent).await?;
        Ok(d.restore_verified_at.map(|_| d))
    })
    .await?;
    check(
        restored.security_state == "recovering",
        format!("{agent} stays blocked as recovering after restore"),
    )?;
    check(
        Some(local_root(lab, agent).await?) == restored.baseline_root,
        format!(
            "Merkle root of the restored directory equals approved baseline {}",
            short(&restored.baseline_root)
        ),
    )?;
    check(
        !lab.agent(agent)?.monitored_dir.join(EXTRA_PATH).exists(),
        "no unapproved extra file left in the demo directory",
    )?;
    expect_access(lab, agent, 403).await
}

/// Reintegrare: refuzata fara preconditii, apoi sesiune noua, remediere, reintegrare, acces.
async fn reintegrate_after_incident(lab: &Lab, agent: &str) -> Result<()> {
    match client::node_done(lab, &NodeRequest::Reintegrate { device: agent.into() }).await {
        Err(Error::Failed(reason)) => pass(format!("reintegration refused before remediation: {reason}")),
        other => {
            return check(
                false,
                format!("reintegration must be refused without preconditions: {other:?}"),
            );
        }
    }
    let reconnect_at = Utc::now();
    pass(client::node_done(lab, &NodeRequest::Reconnect { device: agent.into() }).await?);
    wait_until("new mTLS+AHPQ session", Duration::from_secs(40), || async {
        let d = client::device(lab, agent).await?;
        Ok((d.connectivity == "online" && d.session_started_at.is_some_and(|t| t > reconnect_at)).then_some(()))
    })
    .await?;
    pass(format!("{agent} has a new mTLS+AHPQ session after the incident"));
    pass(client::node_done(lab, &NodeRequest::ResolveIncidents { device: agent.into() }).await?);
    pass(client::node_done(lab, &NodeRequest::Reintegrate { device: agent.into() }).await?);
    expect_access(lab, agent, 200).await
}

/// `demo integrity --agent a1`.
pub async fn integrity(lab: &Lab, agent: &str) -> Result<()> {
    starts_trusted(lab, agent).await?;
    tamper(lab, agent, false).await?;
    pass(client::node_done(lab, &NodeRequest::Restore { device: agent.into() }).await?);
    verify_restored(lab, agent).await?;
    reintegrate_after_incident(lab, agent).await
}

/// `demo restore-interrupted --agent a2 --phase crash|resume`.
///
/// `crash`: agentul ruleaza cu `AHPQ_FAULT_INJECT=restore-after-first-file`
/// si se opreste brusc dupa primul fisier restaurat. Dispozitivul trebuie sa
/// ramana blocat, fara restaurare verificata si fara reintegrare.
/// `resume`: dupa repornirea agentului (de catre script), restaurarea se reia
/// din jurnal la retransmiterea aceleiasi comenzi si se verifica integral.
pub async fn restore_interrupted(lab: &Lab, agent: &str, phase: &str) -> Result<()> {
    match phase {
        "crash" => {
            starts_trusted(lab, agent).await?;
            tamper(lab, agent, true).await?;
            pass(client::node_done(lab, &NodeRequest::Restore { device: agent.into() }).await?);
            let d = wait_until("agent crash during restore", Duration::from_secs(40), || async {
                let d = client::device(lab, agent).await?;
                Ok((d.connectivity == "offline").then_some(d))
            })
            .await?;
            pass(format!(
                "{agent} went offline in the middle of the restore (injected crash)"
            ));
            check(
                d.security_state == "recovering",
                format!("{agent} stays recovering ({})", d.security_state),
            )?;
            check(
                d.restore_verified_at.is_none(),
                "no verified restore recorded for the interrupted run",
            )?;
            check(
                Some(local_root(lab, agent).await?) != d.baseline_root,
                "demo directory is only partially restored (root differs from baseline)",
            )?;
            expect_access(lab, agent, 403).await?;
            match client::node_done(lab, &NodeRequest::Reintegrate { device: agent.into() }).await {
                Err(Error::Failed(reason)) => {
                    pass(format!("reintegration refused after the interrupted restore: {reason}"));
                    Ok(())
                }
                other => check(false, format!("reintegration must be refused: {other:?}")),
            }
        }
        "resume" => {
            verify_restored(lab, agent).await?;
            pass(format!("{agent} resumed the restore from its journal after restart"));
            reintegrate_after_incident(lab, agent).await
        }
        other => Err(Error::Usage(format!("--phase must be crash or resume, not '{other}'"))),
    }
}

async fn drained(lab: &Lab, agent: &str) -> Result<()> {
    wait_until(&format!("{agent} queue drained"), Duration::from_secs(30), || async {
        let d = client::device(lab, agent).await?;
        Ok((d.queue_depth == Some(0) && d.connectivity == "online").then_some(()))
    })
    .await
}

/// `demo rekey --agent a1`: trafic AHPQ inainte, Full Hybrid Rekey cerut de
/// Bob si initiat de Alice, trafic dupa.
pub async fn rekey(lab: &Lab, agent: &str) -> Result<()> {
    url_check(lab, agent, "https://example.com/before-rekey").await?;
    drained(lab, agent).await?;
    pass(format!("{agent}: traffic before rekey delivered and acknowledged"));
    let before = client::device(lab, agent).await?.ahpq_epoch.unwrap_or(0);
    pass(client::node_done(lab, &NodeRequest::Rekey { device: agent.into() }).await?);
    let after = wait_until("new AHPQ epoch", Duration::from_secs(40), || async {
        let e = client::device(lab, agent).await?.ahpq_epoch.unwrap_or(0);
        Ok((e > before).then_some(e))
    })
    .await?;
    pass(format!(
        "{agent}: AHPQ epoch {before} -> {after} (Full Hybrid Rekey initiated by Alice)"
    ));
    url_check(lab, agent, "https://example.com/after-rekey").await?;
    drained(lab, agent).await?;
    pass(format!("{agent}: traffic after rekey delivered and acknowledged"));
    Ok(())
}

/// `demo address-change --agent a3 --source-ip 127.0.0.2`: dupa repornirea
/// agentului cu alta adresa sursa (de catre script), aceeasi identitate.
pub async fn address_change(lab: &Lab, agent: &str, source_ip: std::net::IpAddr) -> Result<()> {
    let cfg = lab.agent(agent)?;
    let id_file = cfg.private_dir.join("device_id");
    let device_id = std::fs::read_to_string(&id_file)?.trim().to_string();
    let d = wait_until(
        &format!("{agent} online from {source_ip}"),
        Duration::from_secs(60),
        || async {
            let d = client::device(lab, agent).await?;
            let from_new = d
                .peer_addr
                .as_deref()
                .and_then(|a| a.parse::<std::net::SocketAddr>().ok())
                .is_some_and(|a| a.ip() == source_ip);
            Ok((d.connectivity == "online" && from_new).then_some(d))
        },
    )
    .await?;
    pass(format!(
        "{agent} connected from {}",
        d.peer_addr.as_deref().unwrap_or("-")
    ));
    check(
        d.device_id.to_string() == device_id,
        format!("{agent} keeps device_id {device_id} after the address change"),
    )?;
    check(
        d.enrollment == "active",
        format!("{agent} keeps its enrollment (no re-enrollment)"),
    )?;
    let (_, devices) = client::status(lab).await?;
    check(
        devices.iter().filter(|x| x.name == agent).count() == 1,
        format!("{agent} is still a single device in the registry"),
    )
}

/// `demo usb --agent a2 --fixture unknown`.
pub async fn usb(lab: &Lab, agent: &str, fixture: &str) -> Result<()> {
    match client::agent(
        lab,
        agent,
        &AgentRequest::UsbSimulate {
            fixture: fixture.into(),
        },
    )
    .await?
    {
        AgentResponse::Usb { verdict, event_id } => pass(format!(
            "{agent}: simulated USB '{fixture}' -> {verdict:?} (event {event_id})"
        )),
        other => return check(false, format!("unexpected agent response {other:?}")),
    }
    if fixture == "unknown" {
        let d = wait_state(lab, agent, "suspicious", Duration::from_secs(30)).await?;
        check(
            d.open_incidents > 0,
            format!("USB_UNKNOWN incident recorded on the node ({} open)", d.open_incidents),
        )?;
        expect_access(lab, agent, 403).await?;
    }
    Ok(())
}

/// `demo url-check --agent a3 --url URL`.
pub async fn url_check(lab: &Lab, agent: &str, url: &str) -> Result<()> {
    match client::agent(lab, agent, &AgentRequest::UrlCheck { url: url.into() }).await? {
        AgentResponse::Url {
            verdict,
            host,
            event_id,
        } => {
            pass(format!(
                "{agent}: verdict {verdict:?} for host '{host}' (event {event_id}; no DNS, no download)"
            ));
            if verdict == security_common::msg::UrlVerdict::Blocked {
                wait_state(lab, agent, "suspicious", Duration::from_secs(30)).await?;
            }
            Ok(())
        }
        other => check(false, format!("unexpected agent response {other:?}")),
    }
}

fn verified_pid(lab: &Lab, node: &str, config_path: &Path) -> Result<rustix::process::Pid> {
    let pid_file = lab.run_dir.join(format!("{node}.pid"));
    let raw: i32 = std::fs::read_to_string(&pid_file)
        .map_err(|e| Error::Failed(format!("{}: {e}", pid_file.display())))?
        .trim()
        .parse()
        .map_err(|_| Error::Failed("bad pid file".into()))?;
    let cmdline = std::fs::read(format!("/proc/{raw}/cmdline"))
        .map_err(|_| Error::Failed(format!("{node} (pid {raw}) is not running")))?;
    let cmdline = String::from_utf8_lossy(&cmdline).replace('\0', " ");
    // Numai procesul demo propriu: binarul nodului cu configuratia acestui nod.
    if !cmdline.contains("security-node") || !cmdline.contains(&*config_path.to_string_lossy()) {
        return Err(Error::Failed(format!("pid {raw} is not this lab's {node}")));
    }
    rustix::process::Pid::from_raw(raw).ok_or_else(|| Error::Failed("bad pid".into()))
}

/// Etapa individuala: opreste brusc (SIGKILL) numai nodul dat al acestui
/// laborator, dupa verificarea PID-ului si a liniei de comanda.
pub fn kill_node(lab: &Lab, node: &str) -> Result<()> {
    let (config_path, _) = lab.node(node)?;
    let pid = verified_pid(lab, node, config_path)?;
    rustix::process::kill_process(pid, rustix::process::Signal::KILL).map_err(|e| Error::Failed(format!("kill: {e}")))
}

/// `demo failover --stop-node node-a`: opreste brusc (SIGKILL) numai nodul dat.
pub async fn failover(lab: &Lab, stop: &str) -> Result<()> {
    lab.node(stop)?;
    let survivor = lab
        .nodes
        .iter()
        .map(|(_, n)| n.name.clone())
        .find(|n| n != stop)
        .ok_or_else(|| Error::Usage("need two nodes".into()))?;
    let (_, before) = client::status(lab).await?;
    print_status("before failover", &before);
    let snapshot: BTreeMap<String, DeviceStatus> = before.into_iter().map(|d| (d.name.clone(), d)).collect();
    kill_node(lab, stop)?;
    let start = Instant::now();
    pass(format!("{stop} stopped (SIGKILL, crash simulation)"));
    let mut slowest = Duration::ZERO;
    for a in &lab.agents {
        let d = wait_until(
            &format!("{} on {survivor}", a.name),
            Duration::from_secs(90),
            || async {
                let d = client::device(lab, &a.name).await?;
                Ok((d.owner_node.as_deref() == Some(survivor.as_str()) && d.connectivity == "online").then_some(d))
            },
        )
        .await?;
        let took = start.elapsed();
        slowest = slowest.max(took);
        let old = &snapshot[&a.name];
        pass(format!(
            "{} reconnected to {survivor} after {:.1}s, generation {:?} -> {:?}",
            a.name,
            took.as_secs_f64(),
            old.generation,
            d.generation
        ));
        check(
            d.device_id == old.device_id,
            format!("{} keeps device_id {}", a.name, d.device_id),
        )?;
        check(
            d.security_state == old.security_state,
            format!(
                "{} keeps security state {} (quarantine is not lost)",
                a.name, d.security_state
            ),
        )?;
        check(
            d.open_incidents == old.open_incidents,
            format!("{} has no duplicate incidents ({})", a.name, d.open_incidents),
        )?;
    }
    check(
        slowest <= Duration::from_secs(40),
        format!(
            "all agents failed over within 40 s (slowest {:.1}s)",
            slowest.as_secs_f64()
        ),
    )?;
    for a in &lab.agents {
        wait_until(
            &format!("{} queue drained", a.name),
            Duration::from_secs(30),
            || async { Ok((client::device(lab, &a.name).await?.queue_depth == Some(0)).then_some(())) },
        )
        .await?;
    }
    pass("local queues drained after failover");
    status(lab).await
}
