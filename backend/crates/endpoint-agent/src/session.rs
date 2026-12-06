//! Legatura agent (Alice) -> nod (Bob) prin `ahpq-transport` (etapele 1-3).
//!
//! - lista explicita de noduri, fiecare fixat prin pin (amprenta autorizata),
//!   nume TLS asteptat si lantul CA; fara TOFU sau "skip verify";
//! - fiecare (re)conectare creeaza mTLS si o sesiune AHPQ noi; secretele nu se
//!   persista si nu se muta intre noduri;
//! - toata telemetria, comenzile si datele de backup trec prin mesajele de
//!   aplicatie AHPQ; nu exista canal plaintext de rezerva;
//! - la caderea nodului curent se incearca celalalt nod, cu backoff si jitter
//!   intre 1 si 10 s; un nod care raspunde `Busy` (lease inca valid la alt
//!   nod) este reincercat dupa expirarea indicata;
//! - in modul `standby` agentul nu deschide nicio conexiune; o cerere
//!   `disconnect` inchide sesiunea curenta cu CLOSE AHPQ, iar `connect`
//!   porneste din nou de la primul nod din configuratie.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ahpq::protocol::SessionConfig;
use ahpq_transport::{AuthorizedPeer, NodeHandle, TlsSettings, connect_alice_from};
use chrono::Utc;
use security_common::admin::LinkMode;
use security_common::config::{self, NodeEndpoint, Pins};
use security_common::limits::{BACKOFF_MAX, HEARTBEAT_INTERVAL, NODE_SILENCE_LIMIT, REQUEST_TIMEOUT};
use security_common::link::{self, Incoming, Reassembler};
use security_common::msg::{
    Body, Command, CommandAction, CommandOutcome, CommandResult, Envelope, Heartbeat, Hello, IsolationRef, LeaseStatus,
};
use tokio::sync::watch;
use uuid::Uuid;

use crate::backoff::{Backoff, with_jitter};
use crate::error::{AgentError, Result};
use crate::{Agent, media, transfer};

const INFLIGHT_WINDOW: u32 = 32;

/// De ce s-a terminat o sesiune.
#[derive(Debug)]
enum End {
    /// Comanda `Reconnect`: sesiune noua imediat, la acelasi nod.
    Reconnect,
    /// Lease detinut de alt nod: reincercare dupa expirare.
    Busy(Duration),
    /// Sesiune pierduta sau nod tacut: failover.
    Lost(String),
    /// Operatorul a cerut `disconnect`: fara reconectare pana la `connect`.
    Standby,
}

/// Se termina cand operatorul cere `disconnect` (niciodata daca agentul dispare).
async fn standby_requested(mode: &mut watch::Receiver<LinkMode>) {
    if mode.wait_for(|m| *m == LinkMode::Standby).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Inchiderea ceruta: CLOSE AHPQ catre nod, cu termen, apoi `standby`.
async fn close_for_standby(node: NodeHandle) -> End {
    match tokio::time::timeout(Duration::from_secs(3), node.close()).await {
        Ok(reason) => tracing::info!(?reason, "session closed on request"),
        Err(_) => tracing::warn!("session close timed out; connection dropped"),
    }
    End::Standby
}

/// Bucla de conectare si failover (nu se termina).
pub async fn run(agent: Arc<Agent>) {
    let mut mode = agent.watch_link_mode();
    let mut index = 0usize;
    let mut backoff = Backoff::new();
    loop {
        // Neconectat: nicio incercare pana la `connect`, care porneste de la primul nod.
        if *mode.borrow_and_update() == LinkMode::Standby {
            tracing::info!("standby: no connection until a connect request");
            if mode.wait_for(|m| *m == LinkMode::Connect).await.is_err() {
                return;
            }
            tracing::info!("connect requested");
            index = 0;
            backoff.reset();
        }
        let endpoint = agent.cfg.nodes[index % agent.cfg.nodes.len()].clone();
        agent.update_link(|l| l.connecting_to = Some(endpoint.name.clone()));
        let end = match connect_and_serve(&agent, &endpoint, mode.clone()).await {
            Ok(end) => end,
            Err(e) => End::Lost(e.to_string()),
        };
        // O sesiune stabilita incheie seria de esecuri anterioare.
        if agent.link_status().node.is_some() {
            backoff.reset();
        }
        agent.update_link(|l| {
            l.node = None;
            l.generation = None;
            l.connecting_to = None;
            match &end {
                End::Lost(reason) => l.last_error = Some(format!("{}: {reason}", endpoint.name)),
                End::Busy(after) => {
                    l.last_error = Some(format!(
                        "{}: lease held by another node, retry in {}s",
                        endpoint.name,
                        after.as_secs()
                    ));
                }
                End::Reconnect | End::Standby => l.last_error = None,
            }
        });
        let wait = match end {
            End::Reconnect => {
                tracing::info!(node = %endpoint.name, "reconnecting for a new session");
                continue;
            }
            End::Standby => continue,
            End::Busy(after) => {
                tracing::info!(node = %endpoint.name, retry_in = ?after, "lease held elsewhere; waiting");
                with_jitter(after.min(BACKOFF_MAX - Duration::from_secs(1)))
            }
            End::Lost(reason) => {
                index += 1;
                tracing::warn!(node = %endpoint.name, reason, "session lost; failing over");
                backoff.next_delay()
            }
        };
        // Asteptarea dintre incercari se intrerupe la `disconnect`.
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = standby_requested(&mut mode) => {}
        }
    }
}

fn settings(agent: &Agent, endpoint: &NodeEndpoint) -> Result<TlsSettings> {
    let pins: Pins = config::load(&agent.cfg.pins_file)?;
    let pin = pins
        .nodes
        .get(&endpoint.name)
        .ok_or_else(|| AgentError::Protocol(format!("no authorized fingerprint for {}", endpoint.name)))?;
    Ok(TlsSettings {
        credentials: agent.identity.credentials.clone_credentials(),
        roots: ahpq_transport::pki::load_roots(&agent.cfg.ca)?,
        authorized_peer: AuthorizedPeer::Pinned(pin.0),
        peer_name: endpoint.tls_name.clone(),
    })
}

struct Session<'a> {
    agent: &'a Agent,
    node: NodeHandle,
    reasm: Reassembler,
    generation: i64,
    inflight: HashSet<Uuid>,
    /// Retrimiterea evenimentelor fara ACK: backoff cu jitter 1-10 s.
    retry: Backoff,
    next_retry: Option<Instant>,
    last_rx: Instant,
}

impl Session<'_> {
    async fn send(&self, body: Body) -> Result<()> {
        link::send(&self.node, &Envelope::new(self.agent.device_id(), body)).await?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<Envelope>> {
        loop {
            match link::recv(&mut self.node, &mut self.reasm).await? {
                Incoming::Message(env) => {
                    if env.body.sent_by_agent() || env.device_id != self.agent.device_id() {
                        return Err(AgentError::Protocol("unexpected message from node".into()));
                    }
                    self.last_rx = Instant::now();
                    return Ok(Some(*env));
                }
                Incoming::Epoch(epoch) => {
                    tracing::info!(epoch, "AHPQ epoch confirmed");
                    self.agent.update_link(|l| l.ahpq_epoch = epoch);
                }
                Incoming::Closed(_) => return Ok(None),
            }
        }
    }

    async fn heartbeat(&self) -> Result<()> {
        // Izolarea se citeste inaintea cozii: agentul pune detectia in coada inainte
        // sa aplice izolarea, deci o izolare raportata cu coada goala (`queue_depth = 0`)
        // este una a carei detectie nodul fie a primit-o, fie nu o va mai primi.
        let isolation = self.agent.isolation();
        let (queue_depth, dropped_events) = self.agent.store.depth().await?;
        self.send(Body::Heartbeat(Heartbeat {
            observed_root: self.agent.root(),
            queue_depth,
            dropped_events,
            ahpq_epoch: self.agent.link_status().ahpq_epoch,
            usb_lockdown: self.agent.lockdown().is_some(),
            flagged_processes: self.agent.flagged_running.load(std::sync::atomic::Ordering::Relaxed),
            persistence_pending: self
                .agent
                .persistence_pending
                .load(std::sync::atomic::Ordering::Relaxed),
            net_isolated: isolation.is_some(),
            net_isolation: isolation.map(|i| IsolationRef {
                event_id: i.event_id,
                since: i.since,
                rule_id: i.rule_id,
            }),
        }))
        .await
    }

    /// Trimite evenimentele neconfirmate (fereastra limitata); raman in coada
    /// pana la `EventAck`. Daca exista evenimente in zbor, programeaza
    /// retrimiterea cu backoff si jitter.
    async fn flush(&mut self) -> Result<()> {
        for q in self.agent.store.pending(INFLIGHT_WINDOW).await? {
            if self.inflight.len() as u32 >= INFLIGHT_WINDOW {
                break;
            }
            if self.inflight.insert(q.event.event_id) {
                let mut env = Envelope::new(self.agent.device_id(), Body::SecurityEvent(q.event));
                env.occurred_at = q.occurred_at;
                link::send(&self.node, &env).await?;
            }
        }
        if !self.inflight.is_empty() && self.next_retry.is_none() {
            self.next_retry = Some(Instant::now() + self.retry.next_delay());
        }
        Ok(())
    }

    /// At least once: ce nu a primit ACK pana la termen se retrimite, cu
    /// intervale crescatoare (1-10 s, cu jitter).
    async fn retry_unacked(&mut self) -> Result<()> {
        tracing::info!(unacked = self.inflight.len(), "retransmitting unacknowledged events");
        self.inflight.clear();
        self.next_retry = None;
        self.flush().await
    }

    async fn result(&self, command_id: Uuid, outcome: CommandOutcome, detail: String) -> Result<()> {
        self.send(Body::CommandResult(CommandResult {
            command_id,
            outcome,
            detail,
        }))
        .await
    }

    /// Executa o comanda, idempotent: rezultatul final se stocheaza si se
    /// retrimite la retransmitere; expirarea si generatia se verifica inainte.
    async fn command(&mut self, cmd: Command) -> Result<Option<End>> {
        if let Some((outcome, detail)) = self.agent.store.command_result(cmd.command_id).await? {
            tracing::info!(command = %cmd.command_id, "retransmitted command: resending stored result");
            return match cmd.action {
                CommandAction::Restore { .. } => transfer::resend_result(self.agent, &self.node, &detail)
                    .await
                    .map(|()| None),
                _ => self.result(cmd.command_id, outcome, detail).await.map(|()| None),
            };
        }
        if cmd.expires_at <= Utc::now() {
            self.result(cmd.command_id, CommandOutcome::Rejected, "expired".into())
                .await?;
            return Ok(None);
        }
        if cmd.generation != self.generation {
            self.result(cmd.command_id, CommandOutcome::Rejected, "generation mismatch".into())
                .await?;
            return Ok(None);
        }
        tracing::info!(command = %cmd.command_id, action = cmd.action.name(), "executing command");
        let (outcome, detail, end) = match cmd.action {
            // In timpul unui val de ransomware nu se propune niciun snapshot: nimic
            // scris acum nu trebuie sa poata deveni baseline (politica v3 a nodului).
            CommandAction::RequestSnapshot if self.agent.behavior().active(Utc::now()) => (
                CommandOutcome::Failed,
                "refused: ransomware behavior in progress on this endpoint; no snapshot until the burst is over".into(),
                None,
            ),
            CommandAction::RequestSnapshot => {
                match transfer::upload_snapshot(self.agent, &self.node, cmd.command_id).await {
                    Ok(d) => (CommandOutcome::Ok, d, None),
                    Err(e) => (CommandOutcome::Failed, e.to_string(), None),
                }
            }
            CommandAction::Restore {
                snapshot_id,
                version,
                root,
                file_count,
                total_size,
            } => {
                let spec = transfer::RestoreSpec {
                    snapshot_id,
                    version,
                    root,
                    file_count,
                    total_size,
                };
                transfer::begin_restore(self.agent, &self.node, cmd.command_id, spec).await?;
                return Ok(None);
            }
            CommandAction::Reconnect => (
                CommandOutcome::Ok,
                "closing session for a new mTLS+AHPQ session".into(),
                Some(End::Reconnect),
            ),
            CommandAction::Rekey => {
                // Bob cere; Alice apeleaza initiatorul AHPQ existent.
                self.node.request_rekey().await?;
                let from = self.agent.link_status().ahpq_epoch;
                (
                    CommandOutcome::Ok,
                    format!("Full Hybrid Rekey initiated from epoch {from}"),
                    None,
                )
            }
            CommandAction::Quarantine => (
                CommandOutcome::Ok,
                "quarantine acknowledged; access enforcement is external to the agent".into(),
                None,
            ),
            // Stocul de incredere si lockdown-ul USB: decizii ale nodului, aplicate local.
            CommandAction::UsbTrustList { devices } => match media::apply_trust_list(self.agent, &devices).await {
                Ok(d) => (CommandOutcome::Ok, d, None),
                Err(e) => (CommandOutcome::Failed, e.to_string(), None),
            },
            CommandAction::UsbUnlock { event_id } => match media::unlock(self.agent, event_id).await {
                Ok((outcome, d)) => (outcome, d, None),
                Err(e) => (CommandOutcome::Failed, e.to_string(), None),
            },
            CommandAction::UsbLock { event_id, since } => match media::lock(self.agent, event_id, since).await {
                Ok(d) => (CommandOutcome::Ok, d, None),
                Err(e) => (CommandOutcome::Failed, e.to_string(), None),
            },
            // EDR-lite (faza 2): ordinul nodului; agentul reverifica perimetrul si identitatea procesului.
            CommandAction::KillProcess {
                pid,
                start_time,
                event_id,
            } => {
                let (outcome, detail) = crate::edr::kill_ordered(self.agent, pid, start_time, event_id).await;
                (outcome, detail, None)
            }
            CommandAction::RemovePersistence { event_id, paths } => {
                let (outcome, detail) = crate::edr::remove_persistence(self.agent, event_id, &paths).await;
                (outcome, detail, None)
            }
            // EDR-lite (faza 3): izolarea de retea, decisa de nod (ca lockdown-ul USB).
            CommandAction::NetIsolate {
                event_id,
                since,
                rule_id,
            } => {
                let (outcome, detail) = crate::edr::isolate_ordered(self.agent, event_id, since, &rule_id).await;
                (outcome, detail, None)
            }
            CommandAction::NetRelease { event_id } => {
                let (outcome, detail) = crate::edr::release_ordered(self.agent, event_id).await;
                (outcome, detail, None)
            }
        };
        self.agent
            .store
            .save_command_result(cmd.command_id, outcome, &detail)
            .await?;
        self.result(cmd.command_id, outcome, detail).await?;
        Ok(end)
    }

    async fn handle(&mut self, env: Envelope) -> Result<Option<End>> {
        match env.body {
            Body::EventAck(ack) => {
                self.agent.store.ack(&ack.event_ids).await?;
                for id in &ack.event_ids {
                    self.inflight.remove(id);
                }
                if self.inflight.is_empty() {
                    self.next_retry = None;
                    self.retry.reset();
                }
                self.flush().await?;
                Ok(None)
            }
            Body::Command(cmd) => self.command(cmd).await,
            Body::RestoreChunk(rc) => {
                if let Err(e) = transfer::on_chunk(self.agent, &self.node, rc).await {
                    tracing::warn!(error = %e, "restore chunk rejected");
                }
                Ok(None)
            }
            Body::ProtectedStatus(st) => match st.lease {
                LeaseStatus::Granted if st.generation == self.generation => Ok(None),
                _ => Ok(Some(End::Lost("lease no longer granted".into()))),
            },
            _ => Err(AgentError::Protocol("unexpected message".into())),
        }
    }
}

async fn connect_and_serve(agent: &Agent, endpoint: &NodeEndpoint, mut mode: watch::Receiver<LinkMode>) -> Result<End> {
    let tls = settings(agent, endpoint)?;
    // mTLS 1.3 + contextul AHPQ; abandonat daca se cere `disconnect` intre timp.
    let node = tokio::select! {
        r = connect_alice_from(endpoint.addr, agent.cfg.source_ip, &tls, SessionConfig::default()) => r?,
        () = standby_requested(&mut mode) => return Ok(End::Standby),
    };
    let mut s = Session {
        agent,
        node,
        reasm: Reassembler::default(),
        generation: 0,
        inflight: HashSet::new(),
        retry: Backoff::new(),
        next_retry: None,
        last_rx: Instant::now(),
    };
    s.send(Body::Hello(Hello {
        agent_version: env!("CARGO_PKG_VERSION").into(),
        observed_root: agent.root(),
    }))
    .await?;
    let status = tokio::select! {
        r = tokio::time::timeout(REQUEST_TIMEOUT, s.recv()) => {
            r.map_err(|_| AgentError::Protocol("no ProtectedStatus before timeout".into()))??
        }
        () = standby_requested(&mut mode) => return Ok(close_for_standby(s.node).await),
    };
    match status.map(|e| e.body) {
        Some(Body::ProtectedStatus(st)) => match st.lease {
            LeaseStatus::Busy { retry_after_s } => {
                return Ok(End::Busy(Duration::from_secs(u64::from(retry_after_s) + 1)));
            }
            LeaseStatus::Granted => {
                s.generation = st.generation;
                tracing::info!(node = %endpoint.name, generation = st.generation, state = ?st.security_state, "session established");
            }
        },
        _ => return Err(AgentError::Protocol("expected ProtectedStatus".into())),
    }
    agent.update_link(|l| {
        l.node = Some(endpoint.name.clone());
        l.generation = Some(s.generation);
        l.connecting_to = None;
        l.last_error = None;
    });
    let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
    s.flush().await?;
    loop {
        enum Tick {
            // In `Box`: un `Envelope` (cu evenimentele USB) depaseste 200 de octeti.
            In(Box<Result<Option<Envelope>>>),
            Heartbeat,
            Flush,
            Retry,
            Standby,
        }
        let retry_at = s.next_retry.map(tokio::time::Instant::from_std);
        let tick = tokio::select! {
            r = s.recv() => Tick::In(Box::new(r)),
            _ = heartbeat.tick() => Tick::Heartbeat,
            () = agent.wake.notified() => Tick::Flush,
            () = async { tokio::time::sleep_until(retry_at.unwrap_or_else(tokio::time::Instant::now)).await },
                if retry_at.is_some() => Tick::Retry,
            () = standby_requested(&mut mode) => Tick::Standby,
        };
        let end = match tick {
            Tick::In(r) => match (*r)? {
                None => Some(End::Lost("session closed".into())),
                Some(env) => s.handle(env).await?,
            },
            Tick::Heartbeat => {
                if s.last_rx.elapsed() > NODE_SILENCE_LIMIT {
                    Some(End::Lost("node silent".into()))
                } else {
                    s.heartbeat().await?;
                    None
                }
            }
            Tick::Flush => {
                s.flush().await?;
                None
            }
            Tick::Retry => {
                s.retry_unacked().await?;
                None
            }
            Tick::Standby => return Ok(close_for_standby(s.node).await),
        };
        if let Some(end) = end {
            return Ok(end);
        }
    }
}
