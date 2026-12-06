//! EDR-lite, faza 2: legatura dintre senzorul de procese ([`crate::procmon`]),
//! reguli ([`crate::proc_rules`], [`crate::persistence`], regula de ransomware)
//! si agent (evenimente, urme, comenzi).
//!
//! Raspunsul local: la un verdict `malicious` agentul opreste imediat procesul
//! (SIGKILL) si descendentii lui marcati, ca eject-ul automat al unui stick, apoi
//! raporteaza oprirea in evenimentul `Behavior` (`response`) si in urma
//! consolei. Un verdict `suspicious` nu opreste nimic: procesul ramane
//! semnalat, iar nodul decide (`KillProcess`, `RemovePersistence`).
//!
//! Faza 3 (retea, [`crate::netmon`]): `c2_connection` si `beaconing`. Un verdict
//! `malicious` al unei reguli de retea opreste procesul si angajeaza izolarea de
//! retea simulata a gazdei (persistata, ridicata numai de nod, ca lockdown-ul
//! USB): cat dureaza, orice proces din perimetru care deschide o conexiune noua
//! catre altceva decat Security Nodes este oprit si raportat (`NetRefused`). Pe o
//! gazda reala ar fi reguli de firewall (nftables, WFP) care permit numai
//! nodurile; aici nimic din firewall-ul sistemului nu se atinge (fara root).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use chrono::{DateTime, TimeDelta, Utc};
use security_common::admin::{
    BeaconStats, BehaviorTrace, ExecTarget, FlagRole, NetActivity, NetIsolation, NetRefusedTrace, NetSensorInfo,
    ProcessActivity, ProcessInfo, ProcessTable, RuleCheck, ScanTrace, TraceCause,
};
use security_common::fsafe::SafeDir;
use security_common::limits::{MAX_BEHAVIOR_MITRE, MAX_FILE_SIZE, MAX_TEXT};
use security_common::merkle::{Manifest, file_hash};
use security_common::msg::{
    BehaviorDraft, BehaviorVerdict, CommandOutcome, EventKind, FileVerdict, Hex32, ProcessRef, clip, isolating_rule,
};
use uuid::Uuid;

use crate::netmon::{self, Finding};
use crate::persistence::{self, Artifact};
use crate::proc_rules::{self, ExecFacts, Location, TargetLoc};
use crate::procmon::{self, Key, Monitor, Tracked};
use crate::{Agent, fim};

/// Un fisier analizat recent de FIM (pentru `exec_from_writable`).
#[derive(Clone, Debug)]
pub struct RecentFile {
    /// Momentul analizei.
    pub at: DateTime<Utc>,
    /// Verdictul.
    pub verdict: FileVerdict,
    /// Verificarile esuate.
    pub failed: Vec<String>,
    /// `SHA256(continut)`.
    pub sha256: Hex32,
    /// Dimensiunea.
    pub size: u64,
    /// Mutat in seif.
    pub contained: bool,
}

/// Fisiere retinute cel mult.
pub const MAX_RECENT: usize = 256;

/// O detectie pe procese, inainte de raspuns.
struct Detection {
    rule_id: &'static str,
    title: String,
    mitre: Vec<String>,
    verdict: BehaviorVerdict,
    evidence: Vec<String>,
    paths: Vec<String>,
    actor: Option<Key>,
    kill_root: Option<Key>,
    roles: Vec<(Key, FlagRole)>,
    /// Pentru un verdict `malicious` fara oprire: de ce (atribuire nesigura).
    no_kill: Option<String>,
    activity: ProcessActivity,
    response: Vec<String>,
    artifacts: Vec<Artifact>,
    /// Faza 3: motivul izolarii de retea, pentru un verdict `malicious` al unei reguli de retea.
    isolate: Option<String>,
}

fn label(t: &Tracked) -> String {
    format!("{} (pid {})", t.info.name, t.info.pid)
}

fn chain(mon: &Monitor, keys: &[Key]) -> String {
    keys.iter()
        .filter_map(|k| mon.get(k))
        .map(label)
        .collect::<Vec<_>>()
        .join(" -> ")
}

/// Bucla senzorilor: home-ul de laborator, apoi o esantionare a retelei la fiecare
/// [`netmon::NET_POLL`] si una a proceselor la fiecare [`procmon::POLL`].
pub async fn run(agent: Arc<Agent>) {
    {
        let mon = agent.procmon.lock().await;
        if mon.error.is_none()
            && let Err(e) = mon.persistence.ensure_home()
        {
            tracing::warn!(error = %e, "lab home not created; persistence rule paused");
        }
    }
    let every = (procmon::POLL.as_millis() / netmon::NET_POLL.as_millis()).max(1) as u64;
    let mut tick = tokio::time::interval(netmon::NET_POLL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut n: u64 = 0;
    loop {
        tick.tick().await;
        if n.is_multiple_of(every) {
            poll(&agent).await;
        }
        let mut mon = agent.procmon.lock().await;
        net_poll(&agent, &mut mon).await;
        drop(mon);
        n = n.wrapping_add(1);
    }
}

/// Ce s-a citit si analizat, in afara lacatului, despre fisierul rulat de un proces nou.
#[derive(Default)]
struct Prescan {
    /// Analiza pe loc (aceeasi ca FIM), cand nu exista una recenta.
    report: Option<crate::scan::Report>,
    /// Hash-ul fisierului de pe stick.
    media_hash: Option<Hex32>,
    /// Dimensiunea fisierului citit.
    size: Option<u64>,
}

fn exec_target_of(mon: &Monitor, t: &Tracked) -> Option<TargetLoc> {
    proc_rules::exec_target(
        &t.args,
        t.info.exe.as_deref(),
        t.cwd.as_deref(),
        &mon.roots.monitored,
        mon.roots.media.as_deref(),
    )
}

/// Fisierele rulate de procesele noi: citite si analizate (YARA, hash) pe
/// `spawn_blocking`, fara lacatul senzorului. O analiza FIM recenta ajunge.
async fn prescan(agent: &Agent, fresh: &[Key]) -> HashMap<Key, Prescan> {
    let (targets, monitored, media) = {
        let mon = agent.procmon.lock().await;
        let targets: Vec<(Key, TargetLoc)> = fresh
            .iter()
            .filter_map(|k| Some((*k, exec_target_of(&mon, mon.get(k)?)?)))
            .collect();
        (targets, mon.roots.monitored.clone(), mon.roots.media.clone())
    };
    let work: Vec<(Key, Location, String)> = targets
        .into_iter()
        .filter(|(_, t)| t.location == Location::Media || agent.recent_file(&t.rel).is_none())
        .map(|(k, t)| (k, t.location, t.rel))
        .collect();
    if work.is_empty() {
        return HashMap::new();
    }
    let scanner = Arc::clone(&agent.scanner);
    let done = tokio::task::spawn_blocking(move || {
        work.into_iter()
            .map(|(k, location, rel)| {
                let mut p = Prescan::default();
                match location {
                    Location::Monitored => {
                        if let Ok(data) = SafeDir::open(&monitored).and_then(|d| d.read_file(&rel, MAX_FILE_SIZE)) {
                            p.report = Some(scanner.scan(&rel, &data));
                            p.size = Some(data.len() as u64);
                        }
                    }
                    Location::Media => {
                        if let Some(m) = &media
                            && let Ok(data) = SafeDir::open(m).and_then(|d| d.read_file(&rel, MAX_FILE_SIZE))
                        {
                            p.media_hash = Some(Hex32(file_hash(&data)));
                            p.size = Some(data.len() as u64);
                        }
                    }
                }
                (k, p)
            })
            .collect::<HashMap<_, _>>()
    })
    .await;
    done.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "analysis of executed files failed");
        HashMap::new()
    })
}

/// O esantionare si regulile ei, fara munca grea sub lacatul senzorului:
/// 1. `/proc` (rapid), sub lacat;
/// 2. hash-urile executabilelor noi, pe `spawn_blocking`, fara lacat;
/// 3. fisierele rulate din directorul monitorizat sau de pe stick, citite si
///    analizate (YARA) pe `spawn_blocking`, fara lacat;
/// 4. regulile pe procesele noi si pe locurile de persistenta si raspunsul, sub lacat.
pub async fn poll(agent: &Agent) {
    let (fresh, jobs) = {
        let mut mon = agent.procmon.lock().await;
        let fresh = mon.sample();
        (fresh, mon.take_hash_jobs())
    };
    if !jobs.is_empty() {
        match tokio::task::spawn_blocking(move || procmon::run_hash_jobs(jobs)).await {
            Ok(done) => agent.procmon.lock().await.apply_hashes(done),
            Err(e) => tracing::warn!(error = %e, "executable hashing failed"),
        }
    }
    let pre = if fresh.is_empty() {
        HashMap::new()
    } else {
        prescan(agent, &fresh).await
    };
    let mut mon = agent.procmon.lock().await;
    let mut found = Vec::new();
    for k in fresh {
        if let Some(d) = evaluate_process(agent, &mon, k, pre.get(&k)).await {
            // O regula, o detectie per proces: un `exec` nou reevalueaza procesul, nu il raporteaza de doua ori.
            let repeated = d
                .actor
                .and_then(|a| mon.get(&a))
                .is_some_and(|t| t.info.flags.iter().any(|f| f.rule_id == d.rule_id));
            if !repeated {
                found.push(d);
            }
        }
    }
    if let Some(batch) = mon.persistence.poll(Utc::now()) {
        found.push(persistence_detection(&mon, batch));
    }
    for d in found {
        if let Err(e) = respond(agent, &mut mon, d).await {
            tracing::warn!(error = %e, "behavior detection not reported");
        }
    }
    publish_counts(agent, &mon);
}

fn publish_counts(agent: &Agent, mon: &Monitor) {
    agent
        .flagged_running
        .store(mon.flagged_running().len() as u32, Ordering::Relaxed);
    agent
        .persistence_pending
        .store(mon.persistence.pending_count, Ordering::Relaxed);
}

/// Regulile la pornirea unui proces (sau la un `exec` nou): `shell_from_document`, apoi `exec_from_writable`.
async fn evaluate_process(agent: &Agent, mon: &Monitor, k: Key, pre: Option<&Prescan>) -> Option<Detection> {
    let t = mon.get(&k)?;
    let ancestors = mon.ancestors(&k);
    if let Some(pk) = mon.parent(&k)
        && let Some(p) = mon.get(&pk)
        && let Some(checks) = proc_rules::document_shell(
            &t.info.name,
            t.info.exe.as_deref(),
            &t.args,
            &p.info.name,
            p.info.exe.as_deref(),
            p.info.cmdline.as_deref(),
        )
    {
        let mut lineage = ancestors.clone();
        lineage.push(k);
        let mut roles = vec![(k, FlagRole::Actor)];
        roles.extend(ancestors.iter().map(|a| (*a, FlagRole::Parent)));
        return Some(Detection {
            rule_id: "shell_from_document",
            title: proc_rules::DOC_TITLE.into(),
            mitre: proc_rules::DOC_MITRE.iter().map(|m| (*m).to_string()).collect(),
            verdict: BehaviorVerdict::Malicious,
            evidence: vec![
                format!("{} started a command shell: {}", label(p), label(t)),
                format!("lineage: {}", chain(mon, &lineage)),
                format!(
                    "shell command line: {}",
                    t.info.cmdline.as_deref().unwrap_or("not readable")
                ),
                "a document viewer has no reason to start a shell (macro or exploit in an opened document)".into(),
            ],
            paths: Vec::new(),
            actor: Some(k),
            kill_root: Some(k),
            no_kill: None,
            roles,
            activity: ProcessActivity {
                checks,
                ..ProcessActivity::default()
            },
            response: vec![format!(
                "{} keeps running (it may hold other open documents): flagged as the parent; stopping it is the node's decision",
                label(p)
            )],
            artifacts: Vec::new(),
            isolate: None,
        });
    }
    let target = exec_target_of(mon, t)?;
    let (facts, exec) = exec_facts(agent, &target, pre).await;
    let (verdict, checks) = proc_rules::exec_verdict(&target, &facts);
    let (title, mitre) = proc_rules::exec_title(target.location);
    let mut lineage = ancestors.clone();
    lineage.push(k);
    let mut evidence = vec![format!(
        "{} runs {} from the {} folder ({}{})",
        label(t),
        target.rel,
        if target.location == Location::Monitored {
            "monitored"
        } else {
            "removable media"
        },
        target.via,
        target
            .interpreter
            .as_deref()
            .map(|i| format!(": {}", procmon::base_name(i)))
            .unwrap_or_default()
    )];
    evidence.extend(checks.iter().skip(1).map(|c| {
        format!(
            "{}: {}",
            c.title,
            if c.matched {
                c.detail.clone()
            } else {
                format!("no ({})", c.detail)
            }
        )
    }));
    evidence.push(format!("lineage: {}", chain(mon, &lineage)));
    let mut roles = vec![(k, FlagRole::Actor)];
    roles.extend(ancestors.iter().map(|a| (*a, FlagRole::Parent)));
    let mut response = Vec::new();
    if target.location == Location::Monitored {
        response.push(if exec.contained {
            "the file is already isolated in the agent's quarantine vault by the per-file analysis".to_string()
        } else {
            "the file stays under the per-file analysis: flagged files go to the agent's read-only quarantine vault"
                .to_string()
        });
    }
    Some(Detection {
        rule_id: "exec_from_writable",
        title: title.into(),
        mitre,
        verdict,
        evidence,
        paths: if target.location == Location::Monitored {
            vec![target.rel.clone()]
        } else {
            Vec::new()
        },
        actor: Some(k),
        kill_root: (verdict == BehaviorVerdict::Malicious).then_some(k),
        no_kill: None,
        roles,
        activity: ProcessActivity {
            target: Some(exec),
            checks,
            ..ProcessActivity::default()
        },
        response,
        artifacts: Vec::new(),
        isolate: None,
    })
}

/// Ce stie agentul despre fisierul rulat: analiza FIM recenta sau analiza facuta
/// in afara lacatului ([`prescan`], aceeasi ca FIM), varsta fisierului, stick-ul.
async fn exec_facts(agent: &Agent, t: &TargetLoc, pre: Option<&Prescan>) -> (ExecFacts, ExecTarget) {
    let now = Utc::now();
    let mut facts = ExecFacts::default();
    let mut exec = ExecTarget {
        path: t.abs.display().to_string(),
        location: t.location.as_str().into(),
        relative: Some(t.rel.clone()),
        via: t.via.into(),
        interpreter: t.interpreter.clone(),
        sha256: None,
        size: None,
        age_s: None,
        analysis: None,
        contained: false,
        stick: None,
        stick_verdict: None,
    };
    let changed = std::fs::symlink_metadata(&t.abs).ok().and_then(|m| {
        use std::os::unix::fs::MetadataExt;
        DateTime::from_timestamp(m.ctime(), u32::try_from(m.ctime_nsec()).unwrap_or(0))
    });
    match t.location {
        Location::Monitored => {
            let recent = agent.recent_file(&t.rel);
            if let Some(r) = &recent {
                facts.analysis = Some(r.verdict);
                facts.failed.clone_from(&r.failed);
                exec.sha256 = Some(r.sha256);
                exec.size = Some(r.size);
                exec.contained = r.contained;
            } else if let Some(report) = pre.and_then(|p| p.report.as_ref()) {
                facts.analysis = Some(report.verdict);
                facts.failed = report
                    .checks
                    .iter()
                    .filter(|c| !c.passed)
                    .map(|c| c.id.clone())
                    .collect();
                exec.sha256 = Some(report.sha256);
                exec.size = pre.and_then(|p| p.size);
            }
            let since = changed.or(recent.map(|r| r.at));
            facts.age_s = since.map(|c| ((now - c).num_milliseconds().max(0) as f64) / 1000.0);
        }
        Location::Media => {
            let stick = t.rel.split('/').next().unwrap_or_default().to_string();
            let inv = agent.hardware.lock().await;
            if let Some(a) = inv.get(&stick) {
                facts.stick_verdict = Some(a.device.verdict);
                facts.stick_known = a.device.known;
            }
            drop(inv);
            if let Some(p) = pre
                && let Some(h) = p.media_hash
            {
                exec.sha256 = Some(h);
                exec.size = p.size;
            }
            facts.age_s = changed.map(|c| ((now - c).num_milliseconds().max(0) as f64) / 1000.0);
            facts.stick = Some(stick);
        }
    }
    exec.analysis = facts.analysis;
    exec.age_s = facts.age_s.map(|a| (a * 10.0).round() / 10.0);
    exec.stick.clone_from(&facts.stick);
    exec.stick_verdict = facts.stick_verdict;
    (facts, exec)
}

/// Atribuirea dupa descriptorii deschisi intr-un director: sigura numai cand
/// exact un proces din perimetru il tine deschis. Mai multe procese = atribuire
/// ambigua (slaba): cel mai nou e numit, dar fara prag scazut si fara oprire.
fn holder_attribution(mut holders: Vec<(Key, String)>, what: &str) -> Option<Attribution> {
    holders.sort_by_key(|(k, _)| std::cmp::Reverse(k.1));
    let n = holders.len();
    let (k, how) = holders.into_iter().next()?;
    Some(if n == 1 {
        Attribution {
            actor: Some(k),
            how: Some(format!("{how} ({what})")),
            strong: true,
        }
    } else {
        Attribution {
            actor: Some(k),
            how: Some(format!(
                "ambiguous: the most recent of {n} lab processes holding {what} open ({how}); \
                 no lowered threshold and no kill on an ambiguous attribution"
            )),
            strong: false,
        }
    })
}

/// Atribuirea scrierilor de persistenta: un singur proces cu un descriptor deschis
/// in home (sigur), altfel procesul marcat activ cand s-au schimbat fisierele (dedus, slab).
fn writer_of(mon: &Monitor, home: Option<&Path>, first: DateTime<Utc>) -> Attribution {
    if let Some(a) = home.and_then(|h| holder_attribution(mon.holders(h), "the lab home")) {
        return a;
    }
    let mut candidates: Vec<Key> = mon
        .active_since(first - TimeDelta::seconds(2))
        .into_iter()
        .filter(|k| {
            mon.get(k)
                .and_then(|t| t.info.started_at)
                .is_none_or(|s| s <= first + TimeDelta::milliseconds(500))
        })
        .collect();
    candidates.sort_by_key(|k| k.1);
    let n = candidates.len();
    let k = candidates.pop();
    let how = k.map(|_| {
        if n == 1 {
            "inferred: the only lab process of this endpoint running when the files changed \
             (no file-level attribution without a kernel sensor)"
                .to_string()
        } else {
            format!(
                "inferred: the most recent of {n} lab processes running when the files changed \
                 (no file-level attribution without a kernel sensor)"
            )
        }
    });
    Attribution {
        actor: k,
        how,
        strong: false,
    }
}

fn persistence_detection(mon: &Monitor, batch: Vec<Artifact>) -> Detection {
    let first = batch.iter().map(|a| a.at).min().unwrap_or_else(Utc::now);
    // Gasite la inventar: scrise cat agentul nu urmarea home-ul; scriitorul nu se poate atribui.
    let preexisting = batch.iter().all(|a| a.preexisting);
    let writer = if preexisting {
        Attribution::default()
    } else {
        writer_of(mon, mon.persistence.home(), first)
    };
    let wt = writer.actor.and_then(|k| mon.get(&k));
    let writer_malicious = wt.is_some_and(|t| t.info.flags.iter().any(|f| f.verdict == BehaviorVerdict::Malicious));
    let mut staging = vec![mon.roots.monitored.display().to_string()];
    staging.extend(mon.roots.media.iter().map(|m| m.display().to_string()));
    staging.extend(["/tmp/", "/var/tmp/", "/dev/shm/"].map(String::from));
    let (verdict, checks) = persistence::verdict(&batch, &staging, wt.map(label).as_deref(), writer_malicious);
    let mut mitre: Vec<String> = batch.iter().map(|a| a.mitre.to_string()).collect();
    mitre.sort();
    mitre.dedup();
    let mut evidence: Vec<String> = batch
        .iter()
        .map(|a| {
            format!(
                "{} ({}): {}{}{}",
                a.mechanism,
                a.mitre,
                a.rel,
                if a.preexisting { " (found at startup)" } else { "" },
                a.excerpt().map(|e| format!(" · {e}")).unwrap_or_default()
            )
        })
        .collect();
    if preexisting {
        evidence.push(
            "found when the agent started watching the lab home: written while the agent was not watching it; \
             the writer and the time of writing are unknown"
                .into(),
        );
    } else if let (Some(t), Some(how)) = (wt, &writer.how) {
        evidence.push(format!("written by {}: {how}", label(t)));
    } else {
        evidence.push("writer: no lab process of this endpoint could be attributed".into());
    }
    let mut lineage = writer.actor.map(|k| mon.ancestors(&k)).unwrap_or_default();
    lineage.extend(writer.actor);
    if !lineage.is_empty() {
        evidence.push(format!("lineage: {}", chain(mon, &lineage)));
    }
    let malicious = verdict == BehaviorVerdict::Malicious;
    // Oprire numai cu atribuire sigura (ca la ransomware): un scriitor dedus din timp ramane semnalat.
    let no_kill = (malicious && !writer.strong).then(|| match (wt, &writer.how) {
        (Some(t), Some(how)) => format!(
            "no process killed: the writer {} is not certain ({how}); it stays flagged and the node decides",
            label(t)
        ),
        _ => "no process killed: no writer could be attributed; the node decides".to_string(),
    });
    Detection {
        rule_id: "persistence",
        title: "Persistence written to startup files".into(),
        mitre,
        verdict,
        evidence,
        paths: batch.iter().map(|a| a.rel.clone()).collect(),
        actor: writer.actor,
        kill_root: if malicious && writer.strong { writer.actor } else { None },
        no_kill,
        roles: writer.actor.map(|k| (k, FlagRole::Writer)).into_iter().collect(),
        activity: ProcessActivity {
            checks,
            attribution: writer.how,
            persistence: batch.iter().map(|a| a.item(None)).collect(),
            ..ProcessActivity::default()
        },
        response: vec![
            "the artifacts stay in place: moving them to the agent's quarantine vault is the node's decision (Repair)"
                .into(),
            "lab scope: only this endpoint's fake home (.demo/agents/<endpoint>/home) is watched; the real home, \
             crontab, systemd and autostart are never read or changed"
                .into(),
        ],
        artifacts: batch,
        isolate: None,
    }
}

/// Manifestele curente ale directorului monitorizat (urmele detectiilor pe procese).
async fn current_trace(agent: &Agent, behavior: BehaviorTrace) -> ScanTrace {
    ScanTrace {
        cause: TraceCause::Behavior,
        behavior: Some(behavior),
        ..base_trace(agent).await
    }
}

/// O urma fara schimbari in directorul monitorizat (manifestul curent de doua ori).
async fn base_trace(agent: &Agent) -> ScanTrace {
    let manifest: Manifest = agent
        .store
        .last_manifest()
        .await
        .ok()
        .flatten()
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default();
    ScanTrace {
        id: Uuid::new_v4(),
        at: Utc::now(),
        previous: Some(fim::view(&manifest)),
        observed: fim::view(&manifest),
        after_containment: None,
        changes: Vec::new(),
        analyses: Vec::new(),
        integrity_event: None,
        manifest_us: 0,
        cause: TraceCause::Change,
        media: None,
        behavior: None,
        refused: None,
    }
}

fn snapshot(mon: &Monitor, keys: &[Key]) -> Vec<ProcessInfo> {
    keys.iter().filter_map(|k| mon.get(k)).map(|t| t.info.clone()).collect()
}

/// Raspunsul local, evenimentul `Behavior`, semnalarea proceselor si urma.
async fn respond(agent: &Agent, mon: &mut Monitor, d: Detection) -> crate::Result<()> {
    let mut activity = d.activity;
    let mut response = Vec::new();
    // `event_id` ales dinainte: izolarea de retea se leaga de acest eveniment.
    let event_id = Uuid::new_v4();
    // Izolarea se decide acum si se aplica imediat ce detectia este in coada: heartbeat-ul
    // (care citeste izolarea inaintea cozii) nu raporteaza o izolare a carei detectie nu a
    // plecat inca. Intre timp nicio esantionare a retelei nu ruleaza (acelasi lacat), deci
    // orice conexiune noua de acum inainte este judecata in izolare (fail-closed).
    let isolation = match (&d.isolate, isolating_rule(d.rule_id, d.verdict)) {
        (Some(reason), true) => Some(plan_isolation(agent, event_id, d.rule_id, reason)),
        _ => None,
    };
    if d.verdict == BehaviorVerdict::Malicious
        && let Some(root) = d.kill_root
    {
        let why = format!("{} ({})", d.title, d.mitre.join(", "));
        let outcome = mon.kill_tree(&root, "agent", Some(d.rule_id), &why);
        let subtree = outcome.targets.len().saturating_sub(1);
        response.push(format!(
            "local prevention: {}{}",
            outcome.summary,
            if subtree > 0 {
                format!(
                    " (the process and {subtree} descendant{})",
                    if subtree == 1 { "" } else { "s" }
                )
            } else {
                String::new()
            }
        ));
        activity.kill = Some(outcome);
    } else if let Some(why) = d.no_kill {
        response.push(why);
    } else if let Some(t) = d.actor.and_then(|k| mon.get(&k)) {
        response.push(format!(
            "no process killed: the verdict is {}; {} stays flagged and the node decides",
            if d.verdict == BehaviorVerdict::Malicious {
                "malicious but no target was attributed"
            } else {
                "suspicious"
            },
            label(t)
        ));
    }
    if let Some((iso, fresh)) = &isolation {
        response.extend(isolation_response(iso, *fresh));
        if let Some(n) = activity.network.as_mut() {
            n.isolation = Some(iso.clone());
        }
    }
    response.extend(d.response);
    // Linia raportata (cei mai apropiati stramosi, ca in eveniment) este si cea semnalata:
    // nodul poate ordona oprirea oricarui proces din ea, iar agentul o executa numai pentru ei.
    let ancestors = d.actor.map(|k| mon.ancestors(&k)).unwrap_or_default();
    let mut roles = d.roles;
    for a in &ancestors {
        if !roles.iter().any(|(k, _)| k == a) {
            roles.push((*a, FlagRole::Parent));
        }
    }
    let process = d.actor.and_then(|k| mon.get(&k)).map(Tracked::proc_ref);
    let lineage: Vec<ProcessRef> = ancestors
        .iter()
        .filter_map(|k| mon.get(k))
        .map(Tracked::proc_ref)
        .collect();
    let built: crate::Result<EventKind> = BehaviorDraft {
        rule_id: d.rule_id.into(),
        title: d.title,
        mitre: d.mitre,
        verdict: d.verdict,
        evidence: d.evidence,
        paths: d.paths,
        process,
        lineage,
        response,
    }
    .into_event()
    .map_err(Into::into);
    let queued = match built {
        Ok(event) => agent.raise_with_id(event_id, event.clone()).await.map(|_| event),
        Err(e) => Err(e),
    };
    // Izolarea se aplica oricum (fail-closed). Daca detectia nu a ajuns in coada, nodul o
    // afla din heartbeat (evenimentul si momentul ei) si o adopta: numai el o ridica.
    if let Some((iso, true)) = &isolation {
        apply_isolation(agent, iso).await;
    }
    let event = queued?;
    let EventKind::Behavior {
        rule_id,
        title,
        mitre,
        verdict,
        evidence,
        response,
        process,
        ..
    } = event
    else {
        unreachable!("BehaviorDraft builds a Behavior event");
    };
    tracing::warn!(rule = %rule_id, ?verdict, pid = process.as_ref().map(|p| p.pid), "behavior detected");
    for (k, role) in roles {
        mon.flag(&k, Monitor::flag_for(&rule_id, verdict, &mitre, event_id, role));
    }
    if !d.artifacts.is_empty() {
        mon.persistence.record(&d.artifacts, event_id);
        for item in &mut activity.persistence {
            item.event_id = Some(event_id);
        }
    }
    let mut keys = ancestors;
    keys.extend(d.actor);
    activity.lineage = snapshot(mon, &keys);
    let trace = current_trace(
        agent,
        BehaviorTrace {
            event_id,
            rule_id,
            title,
            mitre,
            verdict,
            evidence,
            response,
            process: process.map(|p| *p),
            burst: None,
            activity: Some(activity),
        },
    )
    .await;
    if let Err(e) = agent.store.push_trace(&trace).await {
        tracing::warn!(error = %e, "behavior trace not stored");
    }
    publish_counts(agent, mon);
    Ok(())
}

/// Atribuirea unui val de schimbari din directorul monitorizat (ransomware).
#[derive(Clone, Debug, Default)]
pub struct Attribution {
    /// Procesul.
    pub actor: Option<Key>,
    /// Cum a fost atribuit.
    pub how: Option<String>,
    /// Atribuire sigura (descriptor deschis in director), nu dedusa din timp.
    pub strong: bool,
}

/// Esantioneaza si cauta procesul care tine deschis directorul monitorizat:
/// atribuire sigura numai cand exact un proces din perimetru il tine deschis
/// (atunci pragul scade si procesul se poate opri); altfel atribuire slaba.
pub async fn attribute_folder(agent: &Agent, since: DateTime<Utc>) -> Attribution {
    poll(agent).await;
    let mon = agent.procmon.lock().await;
    let monitored = mon.roots.monitored.clone();
    holder_attribution(mon.holders(&monitored), "the monitored folder").unwrap_or_else(|| writer_of(&mon, None, since))
}

/// Partea de proces a unei detectii de ransomware: procesul, linia lui, oprirea
/// (pentru `malicious` cu atribuire sigura) si textele raspunsului.
pub struct RansomProcess {
    /// Procesul atribuit.
    pub process: Option<ProcessRef>,
    /// Stramosii lui.
    pub lineage: Vec<ProcessRef>,
    /// Pentru urma.
    pub activity: Option<ProcessActivity>,
    /// Textele raspunsului local.
    pub response: Vec<String>,
    keys: Vec<Key>,
    actor: Option<Key>,
}

/// Raspunsul la o detectie de ransomware atribuita.
pub async fn ransomware_process(
    agent: &Agent,
    a: &Attribution,
    verdict: BehaviorVerdict,
    progress: &str,
) -> RansomProcess {
    let mut mon = agent.procmon.lock().await;
    let Some(k) = a.actor.filter(|k| mon.get(k).is_some()) else {
        return RansomProcess {
            process: None,
            lineage: Vec::new(),
            activity: None,
            response: vec![
                "process attribution: no lab process of this endpoint held the monitored folder open; the burst \
                 stays unattributed (a real deployment sees every write with a kernel sensor)"
                    .into(),
            ],
            keys: Vec::new(),
            actor: None,
        };
    };
    let ancestors = mon.ancestors(&k);
    let mut response = Vec::new();
    let mut activity = ProcessActivity {
        attribution: a.how.clone(),
        ..ProcessActivity::default()
    };
    let t = mon.get(&k).map(label).unwrap_or_default();
    response.push(format!(
        "process attribution: {t}, {}",
        a.how.as_deref().unwrap_or("attributed")
    ));
    if verdict == BehaviorVerdict::Malicious && a.strong {
        let outcome = mon.kill_tree(&k, "agent", Some("ransomware"), "Ransomware behavior (T1486)");
        response.push(format!("local prevention: {} {progress}", outcome.summary));
        activity.kill = Some(outcome);
    } else if verdict == BehaviorVerdict::Malicious {
        response.push(
            "no process killed: the attribution is not certain (inferred from timing or shared by several \
             processes); the process stays flagged and the node decides"
                .into(),
        );
    } else {
        response.push("no process killed: the verdict is suspicious; the node decides".into());
    }
    let mut keys = ancestors.clone();
    keys.push(k);
    activity.lineage = snapshot(&mon, &keys);
    publish_counts(agent, &mon);
    RansomProcess {
        process: mon.get(&k).map(Tracked::proc_ref),
        lineage: ancestors
            .iter()
            .filter_map(|x| mon.get(x))
            .map(Tracked::proc_ref)
            .collect(),
        activity: Some(activity),
        response,
        keys,
        actor: Some(k),
    }
}

impl RansomProcess {
    /// Semnaleaza procesul (si stramosii) dupa ce evenimentul are un `event_id`.
    pub async fn flag(&self, agent: &Agent, verdict: BehaviorVerdict, event_id: Uuid) {
        let mut mon = agent.procmon.lock().await;
        let mitre = vec!["T1486".to_string()];
        for k in &self.keys {
            let role = if Some(*k) == self.actor {
                FlagRole::Writer
            } else {
                FlagRole::Parent
            };
            mon.flag(k, Monitor::flag_for("ransomware", verdict, &mitre, event_id, role));
        }
        publish_counts(agent, &mon);
    }
}

/// Comanda nodului `KillProcess`: aceeasi reverificare ca prevenirea locala. In
/// plus (aparare in adancime, nodul verifica deja ca procesul a fost raportat),
/// agentul opreste numai un proces pe care l-a semnalat el pentru `event_id`.
pub async fn kill_ordered(agent: &Agent, pid: u32, start_time: u64, event_id: Uuid) -> (CommandOutcome, String) {
    poll(agent).await;
    let mut mon = agent.procmon.lock().await;
    let k = (pid, start_time);
    if !mon.flagged_for(&k, event_id) {
        return match mon.guard.verify(&procmon::LiveProc, pid, start_time) {
            Err(procmon::Refusal::Gone) => (
                CommandOutcome::Ok,
                format!("pid {pid} had already exited: nothing left to stop"),
            ),
            _ => (
                CommandOutcome::Rejected,
                format!(
                    "refused: pid {pid} (start time {start_time}) was not flagged by this agent for behavior event \\
                     {event_id}"
                ),
            ),
        };
    }
    let outcome = mon.kill_tree(
        &k,
        "node",
        None,
        &format!("stopped by the node's order (behavior event {event_id})"),
    );
    publish_counts(agent, &mon);
    let first = outcome.targets.first();
    match first.map(|t| t.outcome.as_str()) {
        Some("killed") => (CommandOutcome::Ok, outcome.summary),
        Some("gone") => (
            CommandOutcome::Ok,
            format!("pid {pid} had already exited: nothing left to stop"),
        ),
        _ => (
            CommandOutcome::Rejected,
            first.map_or_else(|| "no target".to_string(), |t| t.detail.clone()),
        ),
    }
}

/// Comanda nodului `RemovePersistence`.
pub async fn remove_persistence(agent: &Agent, event_id: Uuid, paths: &[String]) -> (CommandOutcome, String) {
    let mut mon = agent.procmon.lock().await;
    let vault = agent.state_path(fim::VAULT);
    let r = mon.persistence.remove(paths, &vault);
    publish_counts(agent, &mon);
    match r {
        Ok(lines) => {
            tracing::warn!(%event_id, artifacts = lines.len(), "persistence artifacts handled on the node's order");
            (CommandOutcome::Ok, lines.join("; "))
        }
        Err(e) => (CommandOutcome::Failed, e.to_string()),
    }
}

// --- Faza 3: reteaua ---

/// O esantionare a retelei: regulile `c2_connection` si `beaconing` si, in izolare,
/// oprirea proceselor care deschid alte conexiuni decat catre noduri.
async fn net_poll(agent: &Agent, mon: &mut Monitor) {
    let scope = mon.running_keys();
    let isolation = agent.isolation();
    let findings = mon.net.poll(&netmon::LiveNet, &scope, Utc::now(), isolation.is_some());
    let alive = mon.keys();
    mon.net.retain(&alive);
    for f in findings {
        let r = match f {
            Finding::C2 { key, inode } => match c2_detection(mon, key, inode) {
                Some(d) => respond(agent, mon, d).await,
                None => Ok(()),
            },
            Finding::Beacon { key, remote, stats } => match beacon_detection(mon, key, remote, &stats) {
                Some(d) => respond(agent, mon, d).await,
                None => Ok(()),
            },
            Finding::Violation { key, inode } => match agent.isolation() {
                Some(iso) => refuse(agent, mon, key, inode, iso).await,
                None => Ok(()),
            },
        };
        if let Err(e) = r {
            tracing::warn!(error = %e, "network detection not reported");
        }
    }
}

fn remote_of(c: &security_common::admin::NetConnection) -> Option<SocketAddr> {
    c.remote.parse().ok()
}

/// Verificarile comune ale regulilor de retea: conexiunea iesita si destinatia (nod sau nu).
fn outbound_checks(mon: &Monitor, t: &Tracked, c: &security_common::admin::NetConnection) -> Vec<RuleCheck> {
    let nodes: Vec<String> = mon.net.allowed.iter().map(ToString::to_string).collect();
    vec![
        RuleCheck {
            id: "net.outbound".into(),
            title: "Outbound connection by a lab process".into(),
            matched: true,
            detail: format!(
                "{}: {} {} -> {} ({}), first seen {}",
                label(t),
                c.proto,
                c.local,
                c.remote,
                c.state,
                c.first_seen.format("%H:%M:%S%.3f")
            ),
            mitre: Vec::new(),
        },
        RuleCheck {
            id: "net.node".into(),
            title: "Destination is not a Security Node".into(),
            matched: !c.node,
            detail: format!("Security Nodes: {}", nodes.join(", ")),
            mitre: Vec::new(),
        },
    ]
}

fn ioc_check(mon: &Monitor, remote: SocketAddr) -> RuleCheck {
    let intel = &mon.net.intel;
    match intel.lookup(remote) {
        Some(e) => RuleCheck {
            id: "net.ioc".into(),
            title: "Destination in the threat-intel list".into(),
            matched: true,
            detail: format!("{} = '{}' ({})", e.indicator, e.label, intel.describe()),
            mitre: e.mitre.clone(),
        },
        None => RuleCheck {
            id: "net.ioc".into(),
            title: "Destination in the threat-intel list".into(),
            matched: false,
            detail: format!("{remote} is not listed ({})", intel.describe()),
            mitre: Vec::new(),
        },
    }
}

fn port_check(remote: SocketAddr) -> RuleCheck {
    let nonstd = !netmon::standard_port(remote.port());
    RuleCheck {
        id: "net.port".into(),
        title: "Non-standard port".into(),
        matched: nonstd,
        detail: if nonstd {
            format!("{} is not a well-known service port", remote.port())
        } else {
            format!("{} is a well-known service port", remote.port())
        },
        mitre: if nonstd { vec!["T1571".into()] } else { Vec::new() },
    }
}

fn beacon_checks(st: &BeaconStats) -> Vec<RuleCheck> {
    let secs = |ms: u64| ms as f64 / 1000.0;
    vec![
        RuleCheck {
            id: "beacon.count".into(),
            title: "Repeated connections to the same destination".into(),
            matched: st.connections >= st.min_connections,
            detail: format!(
                "{} distinct connections in the last {:.0} s (at least {})",
                st.connections,
                secs(st.window_ms),
                st.min_connections
            ),
            mitre: Vec::new(),
        },
        RuleCheck {
            id: "beacon.interval".into(),
            title: "Interval in the beacon range".into(),
            matched: st.mean_ms >= st.min_interval_ms && st.mean_ms <= st.max_interval_ms,
            detail: format!(
                "mean {:.2} s (between {:.1} s and {:.0} s; measured to {} ms)",
                secs(st.mean_ms),
                secs(st.min_interval_ms),
                secs(st.max_interval_ms),
                st.resolution_ms
            ),
            mitre: Vec::new(),
        },
        RuleCheck {
            id: "beacon.jitter".into(),
            title: "Low jitter".into(),
            matched: st.jitter <= st.max_jitter,
            detail: format!(
                "stddev {:.2} s = {:.0}% of the mean (at most {:.0}%)",
                secs(st.stddev_ms),
                st.jitter * 100.0,
                st.max_jitter * 100.0
            ),
            mitre: vec!["T1071".into()],
        },
    ]
}

fn net_roles(mon: &Monitor, k: Key) -> (Vec<Key>, Vec<(Key, FlagRole)>) {
    let ancestors = mon.ancestors(&k);
    let mut roles = vec![(k, FlagRole::Actor)];
    roles.extend(ancestors.iter().map(|a| (*a, FlagRole::Parent)));
    let mut lineage = ancestors;
    lineage.push(k);
    (lineage, roles)
}

/// Tehnicile `c2_connection`: cele ale intrarii de threat intel, plus `T1571`
/// observat (port non-standard); `T1071` daca intrarea nu declara nimic. Intrarea
/// are cel mult [`netmon::MAX_INTEL_MITRE`] (verificat la incarcare), deci lista
/// incape mereu in eveniment; limita de aici e numai o a doua garda.
fn c2_mitre(entry: &[String], nonstandard_port: bool) -> Vec<String> {
    let mut mitre = entry.to_vec();
    if nonstandard_port && !mitre.iter().any(|m| m == "T1571") {
        mitre.push("T1571".into());
    }
    if mitre.is_empty() {
        mitre.push("T1071".into());
    }
    mitre.truncate(MAX_BEHAVIOR_MITRE);
    mitre
}

/// Tehnicile `beaconing`: `T1071`, plus cele ale intrarii daca destinatia e IOC.
fn beacon_mitre(entry: &[String]) -> Vec<String> {
    let mut mitre = vec!["T1071".to_string()];
    for m in entry {
        if !mitre.contains(m) {
            mitre.push(m.clone());
        }
    }
    mitre.truncate(MAX_BEHAVIOR_MITRE);
    mitre
}

/// `c2_connection`: conexiune iesita catre o destinatie din lista de threat intel.
fn c2_detection(mon: &Monitor, k: Key, inode: u64) -> Option<Detection> {
    let t = mon.get(&k)?;
    let conn = mon.net.connection(&k, inode)?;
    let remote = remote_of(&conn)?;
    let entry = mon.net.intel.lookup(remote)?.clone();
    let ioc = mon.net.intel.matched(&entry);
    let port = port_check(remote);
    let mitre = c2_mitre(&entry.mitre, port.matched);
    let (lineage, roles) = net_roles(mon, k);
    let mut checks = outbound_checks(mon, t, &conn);
    checks.push(ioc_check(mon, remote));
    checks.push(port);
    let mut evidence = vec![
        format!(
            "{} opened {} {} -> {} ({}), first seen {}",
            label(t),
            conn.proto,
            conn.local,
            conn.remote,
            conn.state,
            conn.first_seen.format("%H:%M:%S%.3f")
        ),
        format!(
            "threat intel: {} is '{}' ({}, entry {})",
            remote, entry.label, ioc.source, entry.indicator
        ),
    ];
    if let Some(note) = &entry.note {
        evidence.push(format!("intel note: {note}"));
    }
    evidence.push(format!(
        "techniques {}: from the threat-intel entry{}; the agent sees addresses and ports, not payloads",
        mitre.join(", "),
        if checks.last().is_some_and(|c| c.matched) {
            ", plus T1571 observed (non-standard port)"
        } else {
            ""
        }
    ));
    evidence.push(format!("lineage: {}", chain(mon, &lineage)));
    let now = Utc::now();
    Some(Detection {
        rule_id: "c2_connection",
        title: "Connection to a known C2 address".into(),
        mitre,
        verdict: BehaviorVerdict::Malicious,
        evidence,
        paths: Vec::new(),
        actor: Some(k),
        kill_root: Some(k),
        no_kill: None,
        roles,
        activity: ProcessActivity {
            checks,
            network: Some(NetActivity {
                destination: remote.to_string(),
                connections: mon.net.connections_to(&k, remote),
                ioc: Some(ioc),
                intel: mon.net.intel.describe(),
                beacon: mon.net.stats(&k, remote, now),
                isolation: None,
            }),
            ..ProcessActivity::default()
        },
        response: Vec::new(),
        artifacts: Vec::new(),
        isolate: Some(format!("{} connected to {} ({})", label(t), remote, entry.label)),
    })
}

/// `beaconing`: conexiuni repetate, la interval regulat, catre aceeasi destinatie.
fn beacon_detection(mon: &Monitor, k: Key, remote: SocketAddr, st: &BeaconStats) -> Option<Detection> {
    let t = mon.get(&k)?;
    let conns = mon.net.connections_to(&k, remote);
    let last = conns.last()?.clone();
    let entry = mon.net.intel.lookup(remote).cloned();
    let verdict = if entry.is_some() {
        BehaviorVerdict::Malicious
    } else {
        BehaviorVerdict::Suspicious
    };
    let mitre = beacon_mitre(entry.as_ref().map_or(&[][..], |e| &e.mitre));
    let (lineage, roles) = net_roles(mon, k);
    let mut checks = outbound_checks(mon, t, &last);
    checks.extend(beacon_checks(st));
    checks.push(ioc_check(mon, remote));
    let span = conns
        .first()
        .map(|f| (last.first_seen - f.first_seen).num_milliseconds() as f64 / 1000.0)
        .unwrap_or_default();
    let evidence = vec![
        format!(
            "{} connected {} times to {} in {:.1} s ({})",
            label(t),
            st.connections,
            remote,
            span,
            last.proto
        ),
        format!(
            "intervals {} ms: mean {:.2} s, stddev {:.2} s, jitter {:.0}% (at most {:.0}%)",
            st.intervals_ms
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
            st.mean_ms as f64 / 1000.0,
            st.stddev_ms as f64 / 1000.0,
            st.jitter * 100.0,
            st.max_jitter * 100.0
        ),
        match &entry {
            Some(e) => format!("threat intel: {remote} is '{}' ({})", e.label, mon.net.intel.describe()),
            None => format!(
                "threat intel: {remote} is not listed ({}): regular check-ins alone are suspicious, not proof",
                mon.net.intel.describe()
            ),
        },
        "T1071: periodic check-ins are typical of C2 over an application protocol (payloads are not inspected); \
         T1029 (Scheduled Transfer) is not claimed: no data volume is observed"
            .into(),
        format!("lineage: {}", chain(mon, &lineage)),
    ];
    let malicious = verdict == BehaviorVerdict::Malicious;
    Some(Detection {
        rule_id: "beaconing",
        title: "Beaconing: regular repeated connections".into(),
        mitre,
        verdict,
        evidence,
        paths: Vec::new(),
        actor: Some(k),
        kill_root: malicious.then_some(k),
        no_kill: None,
        roles,
        activity: ProcessActivity {
            checks,
            network: Some(NetActivity {
                destination: remote.to_string(),
                connections: conns,
                ioc: entry.as_ref().map(|e| mon.net.intel.matched(e)),
                intel: mon.net.intel.describe(),
                beacon: Some(st.clone()),
                isolation: None,
            }),
            ..ProcessActivity::default()
        },
        response: if malicious {
            Vec::new()
        } else {
            vec!["no network isolation: the destination is not a known C2 address; the node decides".into()]
        },
        artifacts: Vec::new(),
        isolate: entry.map(|e| format!("{} beaconing to {} ({})", label(t), remote, e.label)),
    })
}

/// Izolarea de angajat (sau cea deja in vigoare). `true` = noua, de aplicat cu
/// [`apply_isolation`] dupa ce detectia este in coada.
fn plan_isolation(agent: &Agent, event_id: Uuid, rule_id: &str, reason: &str) -> (NetIsolation, bool) {
    if let Some(current) = agent.isolation() {
        return (current, false);
    }
    let iso = NetIsolation {
        since: Utc::now(),
        event_id,
        rule_id: rule_id.to_string(),
        reason: clip(reason, MAX_TEXT),
        allowed: agent.cfg.nodes.iter().map(|n| n.addr.to_string()).collect(),
    };
    (iso, true)
}

/// Aplica (in memorie intai, fail-closed), apoi persista izolarea.
async fn apply_isolation(agent: &Agent, iso: &NetIsolation) {
    if let Err(e) = agent.set_isolation(Some(iso.clone())).await {
        tracing::warn!(error = %e, "network isolation applied but not persisted");
    }
    tracing::warn!(event_id = %iso.event_id, rule = %iso.rule_id, "host network isolation engaged (simulated): only the Security Nodes stay reachable");
}

fn isolation_response(iso: &NetIsolation, fresh: bool) -> Vec<String> {
    if !fresh {
        return vec![format!(
            "host network isolation already in force since {} ({})",
            iso.since.format("%H:%M:%S"),
            iso.rule_id
        )];
    }
    vec![
        format!(
            "host network isolation engaged (simulated): from now on a lab process of this endpoint that opens a \
             connection to anything but the Security Nodes ({}) is killed and reported; the agent's own channel to \
             the nodes keeps working; only the node lifts it",
            iso.allowed.join(", ")
        ),
        "on a real host this maps to firewall rules (nftables or WFP) that allow only the Security Nodes; no OS \
         firewall rule was changed here (no root)"
            .into(),
    ]
}

/// In izolare: o conexiune noua catre altceva decat nodurile. Nimic nu o
/// refuza (fara firewall, fara root): procesul a apucat sa se conecteze, apoi
/// este oprit (cu subarborele lui marcat) prin garda, iar incalcarea se
/// raporteaza (`NetRefused`, o data per proces si destinatie, vezi `netmon`).
async fn refuse(agent: &Agent, mon: &mut Monitor, k: Key, inode: u64, iso: NetIsolation) -> crate::Result<()> {
    let Some(conn) = mon.net.connection(&k, inode) else {
        return Ok(());
    };
    let Some(process) = mon.get(&k).map(Tracked::proc_ref) else {
        return Ok(());
    };
    let why = format!(
        "connected to {} while the host is isolated (since {}, {}; simulated, no firewall): killed after connecting",
        conn.remote,
        iso.since.format("%H:%M:%S"),
        iso.rule_id
    );
    let kill = mon.kill_tree(&k, "agent", Some("net_isolation"), &why);
    mon.net.mark_refused(&k, inode);
    let connection = mon.net.connection(&k, inode).unwrap_or(conn);
    let outcome = kill
        .targets
        .first()
        .map_or_else(|| "refused".to_string(), |t| t.outcome.clone());
    let bounded = ProcessRef {
        exe: process.exe.as_deref().map(|s| clip(s, MAX_TEXT)),
        cmdline: process.cmdline.as_deref().map(|s| clip(s, MAX_TEXT)),
        ..process
    };
    let event_id = agent
        .raise(EventKind::NetRefused {
            process: Box::new(bounded),
            proto: connection.proto.clone(),
            local: connection.local.clone(),
            remote: connection.remote.clone(),
            state: connection.state.clone(),
            isolation_since: iso.since,
            isolation_event: iso.event_id,
            outcome: outcome.clone(),
            detail: clip(&kill.summary, MAX_TEXT),
        })
        .await?;
    tracing::warn!(pid = k.0, remote = %connection.remote, %outcome, "lab process connected while the host is isolated (simulated): killed after connecting");
    let mut keys = mon.ancestors(&k);
    keys.push(k);
    let trace = ScanTrace {
        cause: TraceCause::NetRefused,
        refused: Some(NetRefusedTrace {
            event_id,
            connection,
            lineage: snapshot(mon, &keys),
            isolation: iso,
            kill,
        }),
        ..base_trace(agent).await
    };
    if let Err(e) = agent.store.push_trace(&trace).await {
        tracing::warn!(error = %e, "refused connection trace not stored");
    }
    publish_counts(agent, mon);
    Ok(())
}

/// Decizia pentru `NetRelease`: se ridica numai izolarea declansata de `event_id`.
fn release_decision(current: Option<&NetIsolation>, event_id: Uuid) -> (CommandOutcome, bool, String) {
    match current {
        None => (CommandOutcome::Ok, false, "no network isolation in force".into()),
        Some(i) if i.event_id == event_id => (
            CommandOutcome::Ok,
            true,
            format!(
                "network isolation lifted (engaged at {} by {})",
                i.since.format("%H:%M:%S"),
                i.rule_id
            ),
        ),
        Some(i) => (
            CommandOutcome::Rejected,
            false,
            format!("the isolation in force was engaged by another event ({})", i.event_id),
        ),
    }
}

/// Comanda nodului `NetRelease`. Socket-ul local nu are o operatie echivalenta:
/// numai nodul ridica izolarea (resetul de laborator e exceptia).
pub async fn release_ordered(agent: &Agent, event_id: Uuid) -> (CommandOutcome, String) {
    let (outcome, lift, detail) = release_decision(agent.isolation().as_ref(), event_id);
    if lift {
        if let Err(e) = agent.set_isolation(None).await {
            return (CommandOutcome::Failed, e.to_string());
        }
        tracing::warn!(%event_id, "network isolation lifted by the node");
    }
    (outcome, detail)
}

/// Decizia pentru `NetIsolate`: nodul este autoritatea. Fara izolare, agentul o
/// aplica; cu o izolare legata de alt eveniment (agentul a angajat-o pentru o
/// detectie pe care nodul nu a primit-o prima), ramane in vigoare, legata de
/// evenimentul nodului, ca ridicarea ceruta de nod sa se potriveasca.
fn isolate_decision(
    current: Option<&NetIsolation>,
    event_id: Uuid,
    since: DateTime<Utc>,
    rule_id: &str,
    allowed: Vec<String>,
) -> (Option<NetIsolation>, String) {
    match current {
        Some(i) if i.event_id == event_id => (None, "network isolation in force".into()),
        Some(i) => (
            Some(NetIsolation {
                since,
                event_id,
                rule_id: rule_id.to_string(),
                reason: clip(
                    &format!(
                        "{} (engaged locally for event {} at {}; bound to the node's record)",
                        i.reason,
                        i.event_id,
                        i.since.format("%H:%M:%S")
                    ),
                    MAX_TEXT,
                ),
                allowed: i.allowed.clone(),
            }),
            format!(
                "network isolation in force; now bound to the node's event {event_id} (was {})",
                i.event_id
            ),
        ),
        None => (
            Some(NetIsolation {
                since,
                event_id,
                rule_id: rule_id.to_string(),
                reason: "reimposed by the node".into(),
                allowed,
            }),
            "network isolation in force (reimposed by the node)".into(),
        ),
    }
}

/// Comanda nodului `NetIsolate`: nodul are izolarea inregistrata, agentul nu o
/// aplica sau o leaga de alt eveniment.
pub async fn isolate_ordered(
    agent: &Agent,
    event_id: Uuid,
    since: DateTime<Utc>,
    rule_id: &str,
) -> (CommandOutcome, String) {
    let allowed = agent.cfg.nodes.iter().map(|n| n.addr.to_string()).collect();
    let (next, detail) = isolate_decision(agent.isolation().as_ref(), event_id, since, rule_id, allowed);
    if let Some(iso) = next {
        if let Err(e) = agent.set_isolation(Some(iso)).await {
            return (CommandOutcome::Failed, e.to_string());
        }
        tracing::warn!(%event_id, "network isolation set by the node: {detail}");
    }
    (CommandOutcome::Ok, detail)
}

/// Tabela proceselor pentru consola, cu izolarea de retea si senzorul de retea.
pub async fn table(agent: &Agent) -> ProcessTable {
    let mon = agent.procmon.lock().await;
    let mut t = mon.view();
    t.isolation = agent.isolation();
    t.network = Some(NetSensorInfo {
        poll_ms: netmon::NET_POLL.as_millis() as u64,
        intel: mon.net.intel.describe(),
        entries: mon
            .net
            .intel
            .entries
            .iter()
            .take(16)
            .map(|e| format!("{} · {}", e.indicator, e.label))
            .collect(),
        scope: format!(
            "Network sensor: /proc/net/tcp, tcp6, udp and udp6 every {} ms, sockets attributed by inode through \
             /proc/<pid>/fd of this endpoint's lab processes only; other programs' connections are never read into \
             the table. A connection shorter than one interval can be missed; a real deployment hooks connect() \
             with eBPF or ETW and blocks before the handshake. Payloads are never inspected.",
            netmon::NET_POLL.as_millis()
        ),
    });
    t
}

/// Resetarea de laborator: procesele marcate oprite, tabela uitata, home-ul initial.
pub async fn lab_reset(agent: &Agent) -> String {
    let mut mon = agent.procmon.lock().await;
    let killed = mon.lab_reset();
    let restored = match mon.persistence.reset() {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(error = %e, "lab reset: lab home not restored");
            0
        }
    };
    publish_counts(agent, &mon);
    format!("{killed} lab process(es) stopped, {restored} lab home file(s) restored")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_matching_release_lifts_the_isolation() {
        let iso = NetIsolation {
            since: Utc::now(),
            event_id: Uuid::new_v4(),
            rule_id: "c2_connection".into(),
            reason: "test".into(),
            allowed: vec!["127.0.0.1:7401".into()],
        };
        let (o, lift, _) = release_decision(Some(&iso), iso.event_id);
        assert!(o == CommandOutcome::Ok && lift);
        let (o, lift, _) = release_decision(Some(&iso), Uuid::new_v4());
        assert!(o == CommandOutcome::Rejected && !lift);
        let (o, lift, _) = release_decision(None, iso.event_id);
        assert!(o == CommandOutcome::Ok && !lift);
        assert_eq!(isolation_response(&iso, true).len(), 2);
        assert!(isolation_response(&iso, false)[0].contains("already in force"));
    }

    fn iso(event_id: Uuid) -> NetIsolation {
        NetIsolation {
            since: Utc::now() - TimeDelta::seconds(30),
            event_id,
            rule_id: "c2_connection".into(),
            reason: "beacon connected to 127.0.0.66:47444".into(),
            allowed: vec!["127.0.0.1:7401".into()],
        }
    }

    #[test]
    fn the_node_order_binds_the_agent_isolation_to_the_node_event() {
        let node_event = Uuid::new_v4();
        let since = Utc::now() - TimeDelta::seconds(20);
        let allowed = vec!["127.0.0.1:7401".to_string()];
        // Fara izolare: aplicata.
        let (next, _) = isolate_decision(None, node_event, since, "c2_connection", allowed.clone());
        let next = next.expect("isolation applied");
        assert_eq!((next.event_id, next.since), (node_event, since));
        // Aceeasi: nimic de schimbat.
        let same = iso(node_event);
        assert!(
            isolate_decision(Some(&same), node_event, since, "c2_connection", allowed.clone())
                .0
                .is_none()
        );
        // Legata de alt eveniment (detectia locala nu a ajuns prima la nod): ramane in vigoare,
        // legata acum de evenimentul nodului, deci ridicarea ceruta de nod se potriveste.
        let local = iso(Uuid::new_v4());
        let (next, detail) = isolate_decision(Some(&local), node_event, since, "beaconing", allowed);
        let next = next.expect("rebound");
        assert_eq!((next.event_id, next.rule_id.as_str()), (node_event, "beaconing"));
        assert_eq!(next.allowed, local.allowed);
        assert!(next.reason.contains(&local.event_id.to_string()) && detail.contains("now bound"));
        let (o, lift, _) = release_decision(Some(&next), node_event);
        assert!(o == CommandOutcome::Ok && lift);
        let (o, lift, _) = release_decision(Some(&next), local.event_id);
        assert!(o == CommandOutcome::Rejected && !lift);
    }

    #[test]
    fn network_events_always_build_with_the_largest_intel_entry() {
        let entry: Vec<String> = (0..netmon::MAX_INTEL_MITRE)
            .map(|i| format!("T{:04}", 1100 + i))
            .collect();
        for mitre in [
            c2_mitre(&entry, true),
            c2_mitre(&[], false),
            beacon_mitre(&entry),
            beacon_mitre(&[]),
        ] {
            assert!(!mitre.is_empty() && mitre.len() <= MAX_BEHAVIOR_MITRE, "{mitre:?}");
            let ev = BehaviorDraft {
                rule_id: "c2_connection".into(),
                title: "t".into(),
                mitre,
                verdict: BehaviorVerdict::Malicious,
                evidence: vec!["e".into()],
                paths: Vec::new(),
                process: None,
                lineage: Vec::new(),
                response: Vec::new(),
            };
            assert!(ev.into_event().is_ok());
        }
        assert_eq!(c2_mitre(&["T1071.001".into()], true), ["T1071.001", "T1571"]);
        assert_eq!(c2_mitre(&["T1571".into()], true), ["T1571"]);
        assert_eq!(beacon_mitre(&["T1071".into(), "T1571".into()]), ["T1071", "T1571"]);
    }

    #[test]
    fn only_a_single_holder_is_a_strong_attribution() {
        assert!(holder_attribution(Vec::new(), "the monitored folder").is_none());
        let one = holder_attribution(
            vec![((20, 200), "holds an open descriptor on the folder itself".into())],
            "the monitored folder",
        )
        .unwrap();
        assert!(one.strong && one.actor == Some((20, 200)));
        assert!(one.how.unwrap().contains("descriptor"));
        let two = holder_attribution(
            vec![
                ((20, 200), "holds an open descriptor on the folder itself".into()),
                ((21, 300), "its current directory is inside the folder".into()),
            ],
            "the monitored folder",
        )
        .unwrap();
        assert!(!two.strong, "two holders: ambiguous, no lowered threshold, no kill");
        assert_eq!(two.actor, Some((21, 300)), "the most recent is named");
        assert!(two.how.unwrap().starts_with("ambiguous"));
    }

    fn persist_monitor() -> Monitor {
        let roots = procmon::Roots {
            monitored: "/lab/agents/a1/monitored".into(),
            media: None,
            lab_dir: Some("/lab/agents/a1".into()),
            home: Some("/lab/agents/a1/home".into()),
        };
        Monitor::new("a1", roots)
    }

    fn artifact(content: &str, preexisting: bool) -> Artifact {
        Artifact {
            rel: ".config/autostart/x.desktop".into(),
            mechanism: "XDG autostart entry",
            mitre: "T1547.013",
            change: security_common::merkle::ChangeKind::Added,
            sha256: Hex32(file_hash(content.as_bytes())),
            content: content.as_bytes().to_vec(),
            at: Utc::now(),
            preexisting,
        }
    }

    #[test]
    fn persistence_kills_only_a_writer_attributed_with_certainty() {
        // Scriitorul dedus din timp (singurul proces de laborator activ): malitios, dar fara oprire.
        let mut m = persist_monitor();
        m.insert_for_test(procmon::tracked_for_test(
            30,
            1,
            300,
            "cybertecka-updater",
            &["x"],
            "/lab/agents/a1",
        ));
        let d = persistence_detection(&m, vec![artifact("[Desktop Entry]\nExec=/tmp/.x\n", false)]);
        assert_eq!(d.verdict, BehaviorVerdict::Malicious);
        assert_eq!(d.actor, Some((30, 300)));
        assert!(d.kill_root.is_none(), "inferred writer: never killed");
        assert!(
            d.no_kill.as_deref().is_some_and(|w| w.contains("not certain")),
            "{:?}",
            d.no_kill
        );
        assert!(
            d.activity
                .attribution
                .as_deref()
                .is_some_and(|a| a.starts_with("inferred"))
        );
        // Singurul proces care tine home-ul deschis (aici: directorul curent): atribuire sigura, oprit.
        let mut m = persist_monitor();
        m.insert_for_test(procmon::tracked_for_test(
            31,
            1,
            310,
            "cybertecka-updater",
            &["x"],
            "/lab/agents/a1/home",
        ));
        let d = persistence_detection(&m, vec![artifact("[Desktop Entry]\nExec=/tmp/.x\n", false)]);
        assert_eq!((d.kill_root, d.no_kill.as_deref()), (Some((31, 310)), None));
        // Gasite la pornire: niciun scriitor, nicio oprire, spus ca atare.
        let d = persistence_detection(&m, vec![artifact("[Desktop Entry]\nExec=/bin/true\n", true)]);
        assert!(d.actor.is_none() && d.kill_root.is_none());
        assert_eq!(d.verdict, BehaviorVerdict::Suspicious);
        assert!(
            d.evidence.iter().any(|e| e.contains("found when the agent started")),
            "{:?}",
            d.evidence
        );
    }

    #[test]
    fn beacon_checks_explain_each_threshold() {
        let t0 = Utc::now();
        let seen: Vec<DateTime<Utc>> = (0..5).map(|i| t0 + chrono::TimeDelta::seconds(i)).collect();
        let st = netmon::beacon_stats(&seen, t0 + chrono::TimeDelta::seconds(5));
        let checks = beacon_checks(&st);
        assert!(checks.iter().all(|c| c.matched), "{checks:?}");
        assert_eq!(checks[2].mitre, ["T1071"]);
        assert!(port_check("127.0.0.66:47444".parse().unwrap()).matched);
        assert!(!port_check("127.0.0.66:443".parse().unwrap()).matched);
    }
}
