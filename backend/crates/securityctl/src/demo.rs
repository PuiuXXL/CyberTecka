//! Scenariile demo reproductibile (etapa 7). Fiecare pas afiseaza `PASS` sau
//! `FAIL`; orice esec intoarce exit code nenul.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::time::{Duration, Instant};

use chrono::Utc;
use security_common::admin::{AgentRequest, AgentResponse, DeviceStatus, NodeRequest, NodeResponse};
use security_common::fsafe::SafeDir;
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
pub async fn wait_ready(lab: &Lab, timeout: Duration) -> Result<()> {
    let names: Vec<String> = lab.agents.iter().map(|a| a.name.clone()).collect();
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

/// `demo integrity --agent a1`.
pub async fn integrity(lab: &Lab, agent: &str) -> Result<()> {
    let cfg = lab.agent(agent)?;
    let before = client::device(lab, agent).await?;
    check(
        before.security_state == "trusted",
        format!("{agent} starts trusted ({})", before.security_state),
    )?;
    expect_access(lab, agent, 200).await?;

    let target = cfg.monitored_dir.join(TAMPER_PATH);
    let mut content = std::fs::read(&target)?;
    content.extend_from_slice(b"\n# unauthorized change injected by the integrity demo\n");
    std::fs::write(&target, content)?;
    pass(format!("tampered {}", target.display()));
    let q = wait_state(lab, agent, "quarantined", Duration::from_secs(40)).await?;
    check(
        q.open_incidents > 0,
        format!("incident opened ({} open)", q.open_incidents),
    )?;
    expect_access(lab, agent, 403).await?;

    let restore_requested = Utc::now();
    pass(client::node_done(lab, &NodeRequest::Restore { device: agent.into() }).await?);
    let restored = wait_until("verified restore", Duration::from_secs(60), || async {
        let d = client::device(lab, agent).await?;
        Ok(d.restore_verified_at.filter(|t| *t > restore_requested).map(|_| d))
    })
    .await?;
    check(
        restored.security_state == "recovering",
        format!("{agent} stays blocked as recovering after restore"),
    )?;
    let monitored = cfg.monitored_dir.clone();
    let local = tokio::task::spawn_blocking(move || snapshot::manifest(&SafeDir::open(&monitored)?))
        .await
        .map_err(|e| Error::Failed(e.to_string()))??;
    check(
        Some(Hex32(local.root())) == restored.baseline_root,
        format!(
            "Merkle root of the restored directory equals approved baseline {}",
            short(&restored.baseline_root)
        ),
    )?;
    expect_access(lab, agent, 403).await?;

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

/// `demo failover --stop-node node-a`: opreste brusc (SIGKILL) numai nodul dat.
pub async fn failover(lab: &Lab, stop: &str) -> Result<()> {
    let (config_path, _) = lab.node(stop)?;
    let survivor = lab
        .nodes
        .iter()
        .map(|(_, n)| n.name.clone())
        .find(|n| n != stop)
        .ok_or_else(|| Error::Usage("need two nodes".into()))?;
    let pid = verified_pid(lab, stop, config_path)?;
    let (_, before) = client::status(lab).await?;
    print_status("before failover", &before);
    let snapshot: BTreeMap<String, DeviceStatus> = before.into_iter().map(|d| (d.name.clone(), d)).collect();
    rustix::process::kill_process(pid, rustix::process::Signal::KILL)
        .map_err(|e| Error::Failed(format!("kill: {e}")))?;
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
