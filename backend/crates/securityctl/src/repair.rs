//! `lab repair`: tot raspunsul la incident, cerut cu o singura comanda. Fiecare
//! pas este aceeasi operatie administrativa ca in consola sau CLI (restaurare,
//! sesiune noua, remediere, ridicarea lockdown-ului USB, reintegrare), iar nodul
//! o poate refuza; la primul refuz repararea se opreste si spune unde. Nu
//! ocoleste nicio preconditie a nodului: doar le parcurge in ordine.

use std::time::Duration;

use chrono::Utc;
use security_common::admin::{AgentRequest, AgentResponse, NodeRequest};
use serde_json::{Value, json};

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

/// Repara un dispozitiv blocat (sau numai lockdown-ul USB ramas) si intoarce pasii parcursi.
pub async fn repair(lab: &Lab, agent: &str) -> Result<Value> {
    let mut steps = Steps::default();
    let d = client::device(lab, agent).await?;
    let blocked = BLOCKED.contains(&d.security_state.as_str());
    if !blocked && !usb_lockdown(lab, agent).await? {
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

/// Eject, restaurare (sau verificare), sesiune noua, remediere.
async fn respond(lab: &Lab, agent: &str, steps: &mut Steps) -> Result<()> {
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
