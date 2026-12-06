//! `lab repair`: tot raspunsul la incident, cerut cu o singura comanda. Fiecare
//! pas este aceeasi operatie administrativa ca in consola sau CLI (oprirea
//! proceselor semnalate si indepartarea persistentei la ordinul nodului,
//! restaurare, sesiune noua, remediere, ridicarea lockdown-ului USB si a
//! izolarii de retea, reintegrare), iar nodul o poate refuza; la primul refuz repararea se opreste
//! si spune unde. Nu ocoleste nicio preconditie a nodului: doar le parcurge in ordine.

use std::time::Duration;

use chrono::Utc;
use security_common::admin::{AgentRequest, AgentResponse, ArtifactState, NodeRequest, NodeResponse, ProcState};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::demo::{link, wait_until};
use crate::lab::Lab;
use crate::{Error, Result, client};

/// Pasii parcursi, pentru raspunsul JSON.
#[derive(Default)]
struct Steps(Vec<Value>);

impl Steps {
    fn push(&mut self, step: &str, detail: impl Into<String>) {
        let detail = detail.into();
        println!("[PASS] {step}: {detail}");
        self.0.push(json!({ "step": step, "detail": detail }));
    }
}

const BLOCKED: [&str; 3] = ["suspicious", "quarantined", "recovering"];

/// Lockdown-ul USB: inregistrat de nod sau aplicat inca de agent.
async fn usb_lockdown(lab: &Lab, agent: &str) -> Result<bool> {
    if client::detail(lab, agent).await?.usb_lockdown.is_some() {
        return Ok(true);
    }
    // Un agent care nu raspunde nu schimba decizia: autoritatea este nodul.
    Ok(crate::demo::agent_lockdown(lab, agent).await.ok().flatten().is_some())
}

/// Izolarea de retea: inregistrata de nod sau aplicata inca de agent.
async fn net_isolation(lab: &Lab, agent: &str) -> Result<bool> {
    if client::detail(lab, agent).await?.net_isolation.is_some() {
        return Ok(true);
    }
    Ok(crate::demo::agent_isolation(lab, agent).await.ok().flatten().is_some())
}

/// Repara un dispozitiv blocat (sau numai lockdown-ul USB ori izolarea de retea
/// ramase) si intoarce pasii parcursi.
pub async fn repair(lab: &Lab, agent: &str) -> Result<Value> {
    let mut steps = Steps::default();
    let d = client::device(lab, agent).await?;
    let blocked = BLOCKED.contains(&d.security_state.as_str());
    if !blocked && !usb_lockdown(lab, agent).await? && !net_isolation(lab, agent).await? {
        return Err(Error::Failed(format!(
            "{agent} is {}: nothing to repair",
            d.security_state
        )));
    }

    // Comenzile nodului (restaurare, sesiune noua, lockdown) circula numai prin canalul AHPQ.
    if d.connectivity != "online" {
        link(lab, agent, true).await?;
        wait_until(&format!("{agent} online"), Duration::from_secs(40), || async {
            Ok((client::device(lab, agent).await?.connectivity == "online").then_some(()))
        })
        .await?;
        steps.push("connect", "agent connected over mutual TLS + AHPQ");
    }

    if blocked {
        respond(lab, agent, &mut steps).await?;
    }

    // Comunicarea USB: numai nodul ridica lockdown-ul, si numai cu incidentul USB remediat.
    if usb_lockdown(lab, agent).await? {
        let message = crate::demo::usb_unlock(lab, agent).await?;
        steps.push("usb", format!("USB communication restored: {message}"));
    }

    // Reteaua: tot numai nodul ridica izolarea, dupa remedierea incidentului care a declansat-o.
    if net_isolation(lab, agent).await? {
        let message = release_network(lab, agent).await?;
        steps.push("isolation", format!("network isolation lifted: {message}"));
    }

    if blocked {
        // Unele preconditii (radacina observata, sesiunea) se confirma la urmatorul heartbeat.
        let mut last = String::new();
        let mut reintegrated = None;
        for _ in 0..15 {
            match client::node_done(lab, &NodeRequest::Reintegrate { device: agent.into() }).await {
                Ok(m) => {
                    reintegrated = Some(m);
                    break;
                }
                Err(Error::Failed(reason)) => last = reason,
                Err(e) => return Err(e),
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let Some(msg) = reintegrated else {
            return Err(Error::Failed(format!("reintegration refused: {last}")));
        };
        steps.push("reintegrate", msg);

        let (code, _) = client::access(lab, agent).await?;
        steps.push("access", format!("GET /protected: HTTP {code}"));
    }
    Ok(json!({ "agent": agent, "steps": steps.0 }))
}

/// Ridicarea izolarii de retea. Doua preconditii ale nodului se confirma la
/// urmatorul heartbeat (5 s): o izolare aplicata de agent si neinregistrata inca
/// pe nod (nodul o adopta) si procesele semnalate oprite chiar acum. Numai pentru
/// aceste doua motive cererea se reia, cel mult 20 s; orice alt refuz se spune.
async fn release_network(lab: &Lab, agent: &str) -> Result<String> {
    let mut last = String::new();
    for _ in 0..10 {
        match crate::demo::net_release(lab, agent).await {
            Ok(m) => return Ok(m),
            Err(Error::Failed(reason)) if reason.contains("not recorded yet") || reason.contains("flagged process") => {
                last = reason;
            }
            Err(e) => return Err(e),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Err(Error::Failed(last))
}

/// Procesul ruleaza inca, dupa tabela agentului (`None`: agentul nu raspunde).
async fn still_running(lab: &Lab, agent: &str, pid: u32, start_time: u64) -> Option<bool> {
    match client::agent(lab, agent, &AgentRequest::Processes).await {
        Ok(AgentResponse::Processes { table }) => Some(
            table
                .processes
                .iter()
                .any(|p| p.pid == pid && p.start_time == start_time && p.state == ProcState::Running),
        ),
        _ => None,
    }
}

/// Comanda creata de nod pentru o cerere (`Done` cu `command_id`).
async fn order(lab: &Lab, req: &NodeRequest) -> Result<(String, Uuid)> {
    match client::node(lab, req).await? {
        NodeResponse::Done {
            message,
            command_id: Some(cid),
        } => Ok((message, cid)),
        NodeResponse::Done { message, .. } | NodeResponse::Refused { message } => Err(Error::Failed(message)),
        other => Err(Error::Failed(format!("unexpected response {other:?}"))),
    }
}

/// Asteapta rezultatul agentului pentru o comanda (prin AHPQ): starea finala si detaliul.
async fn command_outcome(lab: &Lab, agent: &str, cid: Uuid) -> Result<(String, String)> {
    wait_until("agent answer", Duration::from_secs(40), || async {
        match client::node(lab, &NodeRequest::Commands { device: agent.into() }).await? {
            NodeResponse::Commands { commands } => Ok(commands
                .into_iter()
                .find(|c| c.command_id == cid && !matches!(c.status.as_str(), "pending" | "sent"))
                .map(|c| (c.status, c.detail.unwrap_or_default()))),
            NodeResponse::Refused { message } => Err(Error::Failed(message)),
            other => Err(Error::Failed(format!("unexpected response {other:?}"))),
        }
    })
    .await
}

/// `lab kill`: oprirea unui proces raportat, ordonata de nod; asteapta raspunsul agentului.
pub async fn kill_ordered(lab: &Lab, agent: &str, pid: u32, start_time: u64) -> Result<Value> {
    let (message, cid) = order(
        lab,
        &NodeRequest::KillProcess {
            device: agent.into(),
            pid,
            start_time,
        },
    )
    .await?;
    let (status, detail) = command_outcome(lab, agent, cid).await?;
    if status != "acked" {
        return Err(Error::Failed(format!("{agent}: stop of pid {pid} {status}: {detail}")));
    }
    Ok(
        json!({ "agent": agent, "pid": pid, "start_time": start_time, "command_id": cid,
               "message": message, "status": status, "detail": detail }),
    )
}

/// EDR-lite: procesele semnalate inca in viata se opresc la ordinul nodului, iar
/// artefactele de persistenta ajung in seiful agentului, tot la ordinul nodului.
async fn contain_processes(lab: &Lab, agent: &str, steps: &mut Steps) -> Result<()> {
    let Ok(AgentResponse::Processes { table }) = client::agent(lab, agent, &AgentRequest::Processes).await else {
        return Ok(());
    };
    let flagged: Vec<_> = table
        .processes
        .iter()
        .filter(|p| p.state == ProcState::Running && !p.flags.is_empty())
        .collect();
    if !flagged.is_empty() {
        let mut stopped = Vec::new();
        let mut exited = Vec::new();
        for p in flagged {
            let ordered = match order(
                lab,
                &NodeRequest::KillProcess {
                    device: agent.into(),
                    pid: p.pid,
                    start_time: p.start_time,
                },
            )
            .await
            {
                Ok((_, cid)) => command_outcome(lab, agent, cid).await.map(|(status, detail)| {
                    if status == "acked" {
                        Ok(())
                    } else {
                        Err(format!("{status}: {detail}"))
                    }
                }),
                Err(Error::Failed(reason)) => Ok(Err(format!("refused by the node: {reason}"))),
                Err(e) => Err(e),
            }?;
            match ordered {
                Ok(()) => stopped.push(format!("{} (pid {})", p.name, p.pid)),
                // Un refuz pentru un proces care a iesit intre timp (de exemplu un parinte de
                // proba iesit singur) nu opreste repararea: nu mai e nimic de oprit.
                Err(why) => {
                    if still_running(lab, agent, p.pid, p.start_time).await == Some(false) {
                        exited.push(format!("{} (pid {})", p.name, p.pid));
                    } else {
                        return Err(Error::Failed(format!("stop of {} (pid {}) {why}", p.name, p.pid)));
                    }
                }
            }
        }
        if !stopped.is_empty() {
            steps.push(
                "stop",
                format!(
                    "{} flagged process{} stopped by the node's order, re-checked by the agent: {}",
                    stopped.len(),
                    if stopped.len() == 1 { "" } else { "es" },
                    stopped.join(", ")
                ),
            );
        }
        if !exited.is_empty() {
            steps.push(
                "stop",
                format!("already exited, nothing left to stop: {}", exited.join(", ")),
            );
        }
    }
    let present = table
        .persistence
        .iter()
        .filter(|i| i.state == ArtifactState::Present)
        .count();
    let pending = client::device(lab, agent).await?.persistence_pending.unwrap_or(0);
    if present > 0 || pending > 0 {
        let (_, cid) = order(lab, &NodeRequest::RemovePersistence { device: agent.into() }).await?;
        let (status, detail) = command_outcome(lab, agent, cid).await?;
        if status != "acked" {
            return Err(Error::Failed(format!("persistence removal {status}: {detail}")));
        }
        steps.push(
            "persistence",
            format!("moved to the agent's quarantine vault: {detail}"),
        );
    }
    Ok(())
}

/// Eject, restaurare (sau verificare), sesiune noua, remediere.
async fn respond(lab: &Lab, agent: &str, steps: &mut Steps) -> Result<()> {
    // Intai procesele: nimic semnalat nu mai ruleaza cand se restaureaza.
    contain_processes(lab, agent, steps).await?;

    // Dispozitivele USB semnalate se scot inainte de orice verificare. Un stick
    // malitios a fost deja scos automat de agent: pasul nu mai are ce face.
    if let AgentResponse::Hardware { devices, .. } = client::agent(lab, agent, &AgentRequest::Hardware).await? {
        for dev in devices
            .iter()
            .filter(|x| x.verdict != security_common::msg::FileVerdict::Clean)
        {
            crate::demo::eject(lab, agent, &dev.id).await?;
            steps.push(
                "eject",
                format!("{} ({}) ejected; the agent no longer sees it", dev.label, dev.id),
            );
        }
    }

    // Restaurarea: carantina sau un fisier ramas in director. Un incident USB/URL
    // fara schimbari in director cere numai o scanare egala cu baseline-ul.
    let d = client::device(lab, agent).await?;
    // Radacina de acum, de la agent: cea din baza nodului vine cu urmatorul heartbeat (5 s).
    let observed = match client::agent(lab, agent, &AgentRequest::Status).await? {
        AgentResponse::Status { observed_root, .. } => observed_root,
        _ => d.observed_root,
    };
    let needs_restore = d.security_state != "suspicious" || observed != d.baseline_root;
    if needs_restore {
        let verified = d.security_state == "recovering" && d.restore_verified_at.is_some();
        if !verified {
            // O restaurare deja in curs (de exemplu reluata dupa repornirea agentului) se asteapta, nu se dubleaza.
            let in_progress = d.security_state == "recovering"
                && client::detail(lab, agent)
                    .await?
                    .restore
                    .is_some_and(|r| r.status == "pending" || r.status == "sent");
            if !in_progress {
                client::node_done(lab, &NodeRequest::Restore { device: agent.into() }).await?;
            }
            // Cererea de restaurare sterge `restore_verified_at`; o valoare noua inseamna aceasta restaurare.
            wait_until("verified restore", Duration::from_secs(90), || async {
                let d = client::device(lab, agent).await?;
                Ok(d.restore_verified_at.map(|_| ()))
            })
            .await?;
        }
        let d = client::device(lab, agent).await?;
        steps.push(
            "restore",
            format!(
                "baseline v{} restored; the root recomputed by the agent equals the approved root {}",
                d.baseline_version.unwrap_or_default(),
                d.baseline_root
                    .map(|r| r.to_hex()[..12].to_string())
                    .unwrap_or_default()
            ),
        );
    } else {
        steps.push("verify", "the monitored folder already equals the approved baseline");
    }

    // Sesiune noua, cu chei negociate dupa incident.
    let asked = Utc::now();
    client::node_done(lab, &NodeRequest::Reconnect { device: agent.into() }).await?;
    let lease = wait_until("new mTLS+AHPQ session", Duration::from_secs(40), || async {
        let d = client::device(lab, agent).await?;
        Ok((d.connectivity == "online" && d.session_started_at.is_some_and(|t| t > asked)).then_some(d.generation))
    })
    .await?;
    steps.push(
        "session",
        format!("new mutual TLS + AHPQ session, lease #{}", lease.unwrap_or_default()),
    );

    steps.push(
        "remediate",
        client::node_done(lab, &NodeRequest::ResolveIncidents { device: agent.into() }).await?,
    );
    Ok(())
}
