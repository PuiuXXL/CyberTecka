//! O conexiune agent (Alice) -> nod (Bob): autorizare prin allowlist inainte
//! de AHPQ, `Hello`, lease, apoi heartbeat, evenimente, snapshot-uri,
//! comenzi si restaurare. Fiecare conexiune are propria sesiune AHPQ si
//! propriile cozi; nu exista stare criptografica partajata intre agenti.
//! Erorile unui agent inchid numai conexiunea lui.

use std::sync::Arc;
use std::time::{Duration, Instant};

use ahpq_transport::{NodeHandle, TransportError, WireEvent};
use chrono::{DateTime, Utc};
use rustls::pki_types::CertificateDer;
use security_common::identity::{self, CertRole};
use security_common::limits::{LEASE_RENEW, LEASE_TTL, MAX_CHUNK, OFFLINE_AFTER, REQUEST_TIMEOUT};
use security_common::link::{self, Incoming, Reassembler};
use security_common::msg::Envelope;
use security_common::msg::{
    Body, ChunkData, CommandAction, EventAck, FileChunk, Hex32, LeaseStatus, ProtectedStatus, RestoreChunk,
    SecurityState,
};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::NodeState;
use crate::error::{NodeError, Result};
use crate::policy::POLICY_VERSION;
use crate::store::{self, Acquired, Fence};

/// Identitatea autentificata si autorizata a unui agent.
#[derive(Clone, Debug)]
pub struct DeviceAuth {
    /// `device_id` din SAN.
    pub device_id: Uuid,
    /// Amprenta certificatului.
    pub fingerprint: Hex32,
    /// Handshake-ul mTLS 1.3 tocmai se incheiase (lantul CA verificat).
    pub tls_at: DateTime<Utc>,
    /// Allowlist-ul din baza de date a acceptat exact acest certificat.
    pub admitted_at: DateTime<Utc>,
}

/// Autorizarea dupa mTLS si inainte de AHPQ: rol `agent` si allowlist activ.
pub async fn authorize(db: PgPool, node: String, cert: CertificateDer<'static>) -> ahpq_transport::Result<DeviceAuth> {
    // Apelata imediat dupa handshake-ul TLS reusit, inainte de orice octet AHPQ.
    let tls_at = Utc::now();
    let fingerprint = identity::fingerprint(&cert);
    let reason = match identity::cert_role(&cert) {
        Ok(CertRole::Agent(device_id)) => match store::authorize_certificate(&db, device_id, &fingerprint).await {
            Ok(()) => {
                return Ok(DeviceAuth {
                    device_id,
                    fingerprint,
                    tls_at,
                    admitted_at: Utc::now(),
                });
            }
            Err(NodeError::Db(e)) => {
                tracing::warn!(error = %e, "database unavailable: refusing connection");
                return Err(TransportError::Unauthorized("database unavailable"));
            }
            Err(_) => "device not enrolled, revoked or certificate not authorized",
        },
        Ok(_) => "certificate role is not agent",
        Err(_) => "certificate without a valid AHPQ role",
    };
    tracing::warn!(%fingerprint, reason, "connection rejected");
    let _ = store::audit_now(
        &db,
        &node,
        None,
        "connection_rejected",
        json!({ "fingerprint": fingerprint, "reason": reason }),
    )
    .await;
    Err(TransportError::Unauthorized("peer not authorized"))
}

struct Conn {
    state: Arc<NodeState>,
    node: NodeHandle,
    reasm: Reassembler,
    device_id: Uuid,
}

impl Conn {
    async fn send(&self, body: Body) -> Result<()> {
        link::send(&self.node, &Envelope::new(self.device_id, body)).await?;
        Ok(())
    }

    async fn status(&self, lease: LeaseStatus, state: SecurityState, generation: i64) -> Result<()> {
        self.send(Body::ProtectedStatus(ProtectedStatus {
            lease,
            security_state: state,
            generation,
            policy_version: POLICY_VERSION,
        }))
        .await
    }

    async fn recv(&mut self) -> Result<Option<Envelope>> {
        loop {
            match link::recv(&mut self.node, &mut self.reasm).await? {
                Incoming::Message(env) => {
                    // Identitatea din payload trebuie sa fie cea autentificata.
                    if env.device_id != self.device_id || !env.body.sent_by_agent() {
                        return Err(NodeError::Refused("device_id or message direction mismatch".into()));
                    }
                    return Ok(Some(*env));
                }
                Incoming::Epoch(epoch) => tracing::info!(device = %self.device_id, epoch, "AHPQ epoch confirmed"),
                Incoming::Closed(_) => return Ok(None),
            }
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Numele exact al mesajului de control (README §8): pasul 1 este `INIT` la
/// initializare si `REKEY_INIT` la Full Hybrid Rekey.
#[must_use]
pub fn control_name(op: ahpq::Op, step: ahpq::Step) -> &'static str {
    use ahpq::{Op, Step};
    match (step, op) {
        (Step::Init, Op::Init) => "INIT",
        (Step::Init, Op::Rekey) => "REKEY_INIT",
        (Step::Response, _) => "RESPONSE",
        (Step::KeyConfirmA, _) => "KEY_CONFIRM_A",
        (Step::KeyConfirmB, _) => "KEY_CONFIRM_B",
        (Step::Commit, _) => "REKEY_COMMIT",
        (Step::CommitAck, _) => "COMMIT_ACK",
    }
}

/// Scrie in PostgreSQL ce a observat driverul AHPQ al acestui nod (Bob).
/// Asteapta intai rezultatul stabilirii sesiunii, ca observatiile handshake-ului
/// initial sa poata fi corelate cu conexiunea. Numai metadate publice.
async fn record_wire(
    state: Arc<NodeState>,
    device_id: Uuid,
    mut tap: tokio::sync::mpsc::Receiver<WireEvent>,
    established: tokio::sync::oneshot::Receiver<Uuid>,
) {
    let connection = established.await.ok();
    let db = &state.db;
    let mut session_known = false;
    while let Some(ev) = tap.recv().await {
        match ev {
            WireEvent::Control {
                at,
                sent,
                accepted,
                op,
                step,
                base_epoch,
                target_epoch,
                session_id,
                transaction_id,
                frame_len,
            } => {
                let session = hex(&session_id[..8]);
                if !session_known && let Some(c) = connection {
                    session_known = true;
                    let _ = sqlx::query("UPDATE connections SET ahpq_session = $2 WHERE connection_id = $1")
                        .bind(c)
                        .bind(&session)
                        .execute(db)
                        .await;
                }
                store::telemetry(
                    db,
                    Some(DateTime::<Utc>::from(at)),
                    &state.name,
                    Some(device_id),
                    connection,
                    "ahpq_control",
                    json!({
                        "op": if op == ahpq::Op::Init { "init" } else { "rekey" },
                        "step": step.byte(),
                        "name": control_name(op, step),
                        // Nodul este Bob: ce trimite el merge spre agent.
                        "direction": if sent { "node_to_agent" } else { "agent_to_node" },
                        "accepted": accepted,
                        "base_epoch": base_epoch,
                        "target_epoch": target_epoch,
                        "session": session,
                        "transaction": hex(&transaction_id),
                        "frame_len": frame_len,
                    }),
                )
                .await;
            }
            WireEvent::EpochActivated { at, epoch } => {
                if let Some(c) = connection {
                    // O epoca noua porneste cu generatia 0 in ambele directii.
                    let _ = sqlx::query(
                        "UPDATE connections SET gen_agent_to_node = 0, gen_node_to_agent = 0 WHERE connection_id = $1",
                    )
                    .bind(c)
                    .execute(db)
                    .await;
                }
                store::telemetry(
                    db,
                    Some(DateTime::<Utc>::from(at)),
                    &state.name,
                    Some(device_id),
                    connection,
                    "ahpq_epoch",
                    json!({ "epoch": epoch }),
                )
                .await;
            }
            WireEvent::TxGeneration { generation } => {
                if let Some(c) = connection {
                    let _ = sqlx::query("UPDATE connections SET gen_node_to_agent = $2 WHERE connection_id = $1")
                        .bind(c)
                        .bind(i64::from(generation))
                        .execute(db)
                        .await;
                }
            }
            WireEvent::RxGeneration { generation } => {
                if let Some(c) = connection {
                    let _ = sqlx::query("UPDATE connections SET gen_agent_to_node = $2 WHERE connection_id = $1")
                        .bind(c)
                        .bind(i64::from(generation))
                        .execute(db)
                        .await;
                }
            }
            WireEvent::RecordRejected { total } => {
                store::telemetry(
                    db,
                    None,
                    &state.name,
                    Some(device_id),
                    connection,
                    "ahpq_record_rejected",
                    json!({ "total": total }),
                )
                .await;
            }
        }
    }
}

/// Ruleaza o conexiune pana la inchidere.
pub async fn run(state: Arc<NodeState>, mut node: NodeHandle, auth: DeviceAuth) {
    let device_id = auth.device_id;
    let (established_tx, established_rx) = tokio::sync::oneshot::channel();
    if let Some(tap) = node.take_tap() {
        tokio::spawn(record_wire(Arc::clone(&state), device_id, tap, established_rx));
    }
    let tls = (
        node.tls_info().cipher_suite.clone(),
        node.tls_info().key_exchange_group.clone(),
    );
    // Telemetrie pentru consola: etapele dinaintea AHPQ (mTLS si allowlist), cu
    // momentele lor reale. Ca observatiile handshake-ului, se scrie dupa lease,
    // corelata cu conexiunea (fara conexiune daca lease-ul nu a fost acordat).
    let admission = json!({
        "tls_at": auth.tls_at,
        "tls_version": "TLS 1.3",
        "tls_suite": tls.0,
        "tls_group": tls.1,
        "peer_addr": node.tls_info().peer_addr.map(|a| a.to_string()),
        "identity": CertRole::Agent(device_id).uri(),
        "fingerprint": auth.fingerprint,
        "checks": ["ca_chain", "client_auth_eku", "role_agent", "allowlist_active"],
    });
    let record_admission = |connection: Option<Uuid>| {
        store::telemetry(
            &state.db,
            Some(auth.admitted_at),
            &state.name,
            Some(device_id),
            connection,
            "peer_admitted",
            admission.clone(),
        )
    };
    let mut conn = Conn {
        state: Arc::clone(&state),
        node,
        reasm: Reassembler::default(),
        device_id,
    };
    let fence = match establish(&mut conn, &auth).await {
        Ok(Some(f)) => f,
        Ok(None) => {
            record_admission(None).await;
            return;
        }
        Err(e) => {
            tracing::warn!(device = %device_id, error = %e, "session setup failed");
            record_admission(None).await;
            return;
        }
    };
    let _ = established_tx.send(fence.connection_id);
    record_admission(Some(fence.connection_id)).await;
    store::connection_meta(&state.db, fence.connection_id, &tls.0, &tls.1).await;
    store::prune_telemetry(&state.db).await;
    let kick = state.registry.register(device_id, fence.connection_id);
    tracing::info!(device = %device_id, generation = fence.generation, "session active");
    let reason = match serve(&mut conn, &fence, &kick).await {
        Ok(r) => r.to_string(),
        Err(e) => e.to_string(),
    };
    tracing::info!(device = %device_id, generation = fence.generation, reason, "session closed");
    state.registry.unregister(device_id, fence.connection_id);
    let _ = store::release_lease(&state.db, &fence, &reason).await;
    store::telemetry(
        &state.db,
        None,
        &state.name,
        Some(device_id),
        Some(fence.connection_id),
        "session_closed",
        json!({ "generation": fence.generation, "reason": reason }),
    )
    .await;
}

async fn establish(conn: &mut Conn, auth: &DeviceAuth) -> Result<Option<Fence>> {
    let hello = tokio::time::timeout(REQUEST_TIMEOUT, conn.recv())
        .await
        .map_err(|_| NodeError::Refused("no Hello before timeout".into()))??;
    let Some(Envelope {
        body: Body::Hello(_), ..
    }) = hello
    else {
        return Err(NodeError::Refused("first message must be Hello".into()));
    };
    let node_name = conn.state.name.clone();
    let peer = conn.node.tls_info().peer_addr.map(|a| a.to_string());
    match store::acquire_lease(
        &conn.state.db,
        auth.device_id,
        auth.fingerprint,
        &node_name,
        peer.as_deref(),
        LEASE_TTL,
    )
    .await?
    {
        Acquired::Busy { retry_after_s } => {
            tracing::info!(device = %auth.device_id, retry_after_s, "lease held by another node");
            conn.status(LeaseStatus::Busy { retry_after_s }, SecurityState::Pending, 0)
                .await?;
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(None)
        }
        Acquired::Granted { fence, state } => {
            if let Err(e) = conn.status(LeaseStatus::Granted, state, fence.generation).await {
                // Sesiunea nu a pornit: lease-ul acordat nu ramane activ inca 15 s
                // (dispozitivul ar parea online fara nicio sesiune).
                let _ = store::release_lease(&conn.state.db, &fence, "session setup failed").await;
                return Err(e);
            }
            Ok(Some(fence))
        }
    }
}

enum Tick {
    // In `Box`: un `Envelope` (cu evenimentele USB) depaseste 200 de octeti.
    In(Box<Result<Option<Envelope>>>),
    Renew,
    Dispatch,
    Kick,
}

async fn serve(conn: &mut Conn, fence: &Fence, kick: &tokio::sync::Notify) -> Result<&'static str> {
    let mut renew = tokio::time::interval(LEASE_RENEW);
    let mut dispatch = tokio::time::interval(Duration::from_secs(1));
    let mut last_heartbeat = Instant::now();
    loop {
        let tick = tokio::select! {
            r = conn.recv() => Tick::In(Box::new(r)),
            _ = renew.tick() => Tick::Renew,
            _ = dispatch.tick() => Tick::Dispatch,
            () = kick.notified() => Tick::Kick,
        };
        match tick {
            Tick::In(r) => match (*r)? {
                None => return Ok("agent closed the session"),
                Some(env) => {
                    if matches!(env.body, Body::Heartbeat(_)) {
                        last_heartbeat = Instant::now();
                    }
                    handle(conn, fence, env).await?;
                }
            },
            Tick::Renew => {
                if last_heartbeat.elapsed() > OFFLINE_AFTER {
                    return Ok("no heartbeat: device offline");
                }
                store::renew_lease(&conn.state.db, fence, LEASE_TTL).await?;
            }
            Tick::Dispatch => dispatch_commands(conn, fence).await?,
            Tick::Kick => return Ok("closed administratively or superseded"),
        }
    }
}

async fn handle(conn: &mut Conn, fence: &Fence, env: Envelope) -> Result<()> {
    let db = conn.state.db.clone();
    match env.body {
        Body::Heartbeat(hb) => {
            let state = store::record_heartbeat(&db, fence, &hb).await?;
            conn.status(LeaseStatus::Granted, state, fence.generation).await
        }
        Body::SecurityEvent(ev) => {
            // ACK numai dupa commit in PostgreSQL; duplicatele primesc tot ACK.
            store::record_event(&db, fence, env.occurred_at, &ev).await?;
            conn.send(Body::EventAck(EventAck {
                event_ids: vec![ev.event_id],
            }))
            .await
        }
        Body::CommandResult(r) => store::record_command_result(&db, fence, &r).await,
        Body::BaselineProposal(p) => store::snapshot_begin(&db, fence, &p).await,
        Body::SnapshotChunk(c) => store::snapshot_chunk(&db, fence, c.snapshot_id, &c.chunk).await,
        Body::SnapshotCommit(c) => match store::snapshot_commit(&db, fence, &c).await {
            Ok(root) => {
                tracing::info!(device = %fence.device_id, snapshot = %c.snapshot_id, %root, "snapshot verified");
                Ok(())
            }
            Err(NodeError::Refused(reason)) => {
                tracing::warn!(device = %fence.device_id, snapshot = %c.snapshot_id, reason, "snapshot rejected");
                Ok(())
            }
            Err(e) => Err(e),
        },
        Body::RestoreResult(r) => {
            let verified = store::record_restore_result(&db, fence, &r).await?;
            tracing::info!(device = %fence.device_id, verified, "restore result");
            Ok(())
        }
        Body::Hello(_) => Err(NodeError::Refused("duplicate Hello".into())),
        _ => Err(NodeError::Refused("unexpected message".into())),
    }
}

async fn dispatch_commands(conn: &mut Conn, fence: &Fence) -> Result<()> {
    for cmd in store::due_commands(&conn.state.db, fence).await? {
        tracing::info!(device = %fence.device_id, command = %cmd.command_id, action = cmd.action.name(), "dispatch");
        let restore = match &cmd.action {
            CommandAction::Restore { snapshot_id, .. } => Some(*snapshot_id),
            _ => None,
        };
        let command_id = cmd.command_id;
        conn.send(Body::Command(cmd)).await?;
        if let Some(snapshot_id) = restore {
            stream_restore(conn, command_id, snapshot_id).await?;
        }
    }
    Ok(())
}

async fn stream_restore(conn: &mut Conn, command_id: Uuid, snapshot_id: Uuid) -> Result<()> {
    let (mut files, mut total) = (0u32, 0u64);
    for entry in store::snapshot_entries(&conn.state.db, snapshot_id).await? {
        files += 1;
        total += entry.size;
        let content = store::blob(&conn.state.db, &entry.file_hash).await?;
        let mut offset = 0usize;
        loop {
            let end = (offset + MAX_CHUNK).min(content.len());
            let chunk = FileChunk {
                path: entry.path.clone(),
                size: entry.size,
                file_hash: entry.file_hash,
                offset: offset as u64,
                data: ChunkData(content[offset..end].to_vec()),
            };
            conn.send(Body::RestoreChunk(RestoreChunk { command_id, chunk }))
                .await?;
            offset = end;
            if offset >= content.len() {
                break;
            }
        }
    }
    store::telemetry(
        &conn.state.db,
        None,
        &conn.state.name,
        Some(conn.device_id),
        None,
        "restore_streamed",
        json!({ "command_id": command_id, "snapshot_id": snapshot_id, "files": files, "bytes": total }),
    )
    .await;
    Ok(())
}
