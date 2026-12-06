//! Operatiile administrative (socket Unix local 0600, acelasi utilizator OS).
//!
//! Toate cer PostgreSQL: fara baza de date, nodul refuza administrarea,
//! aprobarile, reintegrarea si dispatch-ul nou. Fiecare operatie blocheaza
//! randul dispozitivului si scrie audit in aceeasi tranzactie.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use security_common::admin::{
    AuditEntry, BaselineInfo, BaselineVersionInfo, CommandInfo, ConnectionInfo, DeviceDetail, DeviceStatus,
    FileScanInfo, IncidentInfo, MAX_FEED, NetIsolationInfo, NodeRequest, NodeResponse, RestoreInfo, TelemetryEntry,
    UsbLockdownInfo,
};
use security_common::limits::OFFLINE_AFTER;
use security_common::merkle::Manifest;
use security_common::msg::{CommandAction, EventKind, FileVerdict, Hex32, MAX_TRUSTED_USB, SecurityState};
use serde_json::json;
use sqlx::types::Json;
use uuid::Uuid;

use crate::NodeState;
use crate::error::{NodeError, Result};
use crate::policy;
use crate::store::{self, Tx};

#[derive(sqlx::FromRow)]
struct CommandRow {
    command_id: Uuid,
    action: Json<CommandAction>,
    status: String,
    generation: Option<i64>,
    detail: Option<String>,
    created_at: DateTime<Utc>,
}

fn actor(state: &NodeState) -> String {
    format!("admin(uid={})@{}", rustix::process::getuid().as_raw(), state.name)
}

/// Trateaza o cerere administrativa.
pub async fn handle(state: Arc<NodeState>, req: NodeRequest) -> NodeResponse {
    match dispatch(&state, req).await {
        Ok(r) => r,
        Err(e) => NodeResponse::Refused { message: e.to_string() },
    }
}

fn done(message: impl Into<String>, command_id: Option<Uuid>) -> NodeResponse {
    NodeResponse::Done {
        message: message.into(),
        command_id,
    }
}

async fn locked(state: &NodeState, device: &str) -> Result<(Tx, Uuid, String, SecurityState)> {
    let (id, name) = store::resolve_device(&state.db, device).await?;
    let mut tx = state.db.begin().await?;
    let (s,): (String,) = sqlx::query_as("SELECT security_state FROM devices WHERE device_id = $1 FOR UPDATE")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    Ok((tx, id, name, SecurityState::parse(&s)?))
}

async fn command(state: &NodeState, device: &str, action: CommandAction) -> Result<NodeResponse> {
    let (mut tx, id, name, _) = locked(state, device).await?;
    let cid = store::insert_command(&mut tx, &actor(state), id, &action).await?;
    tx.commit().await?;
    Ok(done(format!("{} queued for {name}", action.name()), Some(cid)))
}

async fn dispatch(state: &NodeState, req: NodeRequest) -> Result<NodeResponse> {
    match req {
        NodeRequest::Enroll {
            device_id,
            name,
            fingerprint,
            rotate,
        } => enroll(state, device_id, &name, fingerprint, rotate).await,
        NodeRequest::Status => status(state).await,
        NodeRequest::RequestSnapshot { device } => command(state, &device, CommandAction::RequestSnapshot).await,
        NodeRequest::Reconnect { device } => command(state, &device, CommandAction::Reconnect).await,
        NodeRequest::Rekey { device } => command(state, &device, CommandAction::Rekey).await,
        NodeRequest::LatestSnapshot { device } => latest_snapshot(state, &device).await,
        NodeRequest::ApproveBaseline {
            device,
            snapshot_id,
            expected_root,
        } => approve(state, &device, snapshot_id, expected_root).await,
        NodeRequest::Restore { device } => restore(state, &device).await,
        NodeRequest::ResolveIncidents { device } => {
            let (mut tx, id, name, _) = locked(state, &device).await?;
            let n = sqlx::query("UPDATE incidents SET resolved_at = now(), resolved_by = $2 WHERE device_id = $1 AND resolved_at IS NULL")
                .bind(id)
                .bind(actor(state))
                .execute(&mut *tx)
                .await?
                .rows_affected();
            store::audit(
                &mut tx,
                &actor(state),
                Some(id),
                "incidents_resolved",
                json!({ "count": n }),
            )
            .await?;
            tx.commit().await?;
            Ok(done(format!("{n} incident(s) of {name} marked remediated"), None))
        }
        NodeRequest::Reintegrate { device } => reintegrate(state, &device).await,
        NodeRequest::Revoke { device } => {
            let (mut tx, id, name, _) = locked(state, &device).await?;
            sqlx::query("UPDATE devices SET enrollment = 'revoked' WHERE device_id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "UPDATE device_certificates SET active = FALSE, revoked_at = now() WHERE device_id = $1 AND active",
            )
            .bind(id)
            .execute(&mut *tx)
            .await?;
            sqlx::query("UPDATE device_leases SET expires_at = now() WHERE device_id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            store::audit(&mut tx, &actor(state), Some(id), "revoked", json!({})).await?;
            tx.commit().await?;
            state.registry.kick(id);
            Ok(done(
                format!("{name} revoked; existing sessions are being closed"),
                None,
            ))
        }
        NodeRequest::Commands { device } => {
            let (id, _) = store::resolve_device(&state.db, &device).await?;
            let rows: Vec<CommandRow> = sqlx::query_as(
                "SELECT command_id, action, status, generation, detail, created_at FROM commands WHERE device_id = $1 ORDER BY created_at",
            )
            .bind(id)
            .fetch_all(&state.db)
            .await?;
            let commands = rows
                .into_iter()
                .map(|r| CommandInfo {
                    command_id: r.command_id,
                    action: r.action.0.name().to_string(),
                    status: r.status,
                    generation: r.generation,
                    detail: r.detail,
                    created_at: r.created_at,
                })
                .collect();
            Ok(NodeResponse::Commands { commands })
        }
        NodeRequest::Feed {
            after_audit,
            after_telemetry,
            limit,
        } => feed(state, after_audit, after_telemetry, limit).await,
        NodeRequest::Detail { device } => detail(state, &device).await,
        NodeRequest::LabReset { device } => lab_reset(state, &device).await,
        NodeRequest::TrustUsb { device, stick } => trust_usb(state, &device, &stick).await,
        NodeRequest::UsbUnlock { device } => usb_unlock(state, &device).await,
        NodeRequest::KillProcess {
            device,
            pid,
            start_time,
        } => kill_process(state, &device, pid, start_time).await,
        NodeRequest::RemovePersistence { device } => remove_persistence(state, &device).await,
        NodeRequest::NetRelease { device } => net_release(state, &device).await,
    }
}

/// Evenimentele `behavior` ale dispozitivului de la ultima resetare de laborator.
const BEHAVIOR_SINCE_RESET: &str = "SELECT event_id, payload FROM events \
     WHERE device_id = $1 AND kind = 'behavior' AND received_at > COALESCE( \
       (SELECT max(at) FROM audit_log WHERE device_id = $1 AND action = 'lab_reset'), '-infinity') \
     ORDER BY received_at DESC LIMIT 200";

/// EDR-lite (faza 2): ordinul de oprire a unui proces. Nodul nu accepta un PID
/// oarecare: procesul trebuie sa fi fost numit (`process` sau `lineage`, cu
/// acelasi `start_time`) de o detectie comportamentala a acestui dispozitiv.
/// Agentul reverifica oricum perimetrul, marcajul si identitatea procesului.
async fn kill_process(state: &NodeState, device: &str, pid: u32, start_time: u64) -> Result<NodeResponse> {
    let actor = actor(state);
    let (mut tx, id, name, _) = locked(state, device).await?;
    let events: Vec<(Uuid, Json<EventKind>)> = sqlx::query_as(BEHAVIOR_SINCE_RESET)
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
    let named = events.iter().find_map(|(event_id, ev)| match &ev.0 {
        EventKind::Behavior { process, lineage, .. } => process
            .as_deref()
            .into_iter()
            .chain(lineage)
            .any(|p| p.pid == pid && p.start_time == start_time)
            .then_some(*event_id),
        _ => None,
    });
    let Some(event_id) = named else {
        store::audit(
            &mut tx,
            &actor,
            Some(id),
            "process_kill_refused",
            json!({ "pid": pid, "start_time": start_time, "reason": "not named by a behavior detection of this device" }),
        )
        .await?;
        tx.commit().await?;
        return Err(NodeError::Refused(format!(
            "{name}: pid {pid} (start time {start_time}) was not reported by a behavior detection of this endpoint"
        )));
    };
    let pending: Option<Uuid> = sqlx::query_scalar(
        "SELECT command_id FROM commands WHERE device_id = $1 AND status IN ('pending', 'sent') \
         AND action->>'action' = 'kill_process' AND (action->>'pid')::bigint = $2 \
         AND (action->>'start_time')::numeric = $3::numeric LIMIT 1",
    )
    .bind(id)
    .bind(i64::from(pid))
    .bind(start_time.to_string())
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(cid) = pending {
        return Ok(done(format!("stop of pid {pid} on {name} already ordered"), Some(cid)));
    }
    let cid = store::insert_command(
        &mut tx,
        &actor,
        id,
        &CommandAction::KillProcess {
            pid,
            start_time,
            event_id,
        },
    )
    .await?;
    store::audit(
        &mut tx,
        &actor,
        Some(id),
        "process_kill_requested",
        json!({ "pid": pid, "start_time": start_time, "event_id": event_id, "command_id": cid }),
    )
    .await?;
    tx.commit().await?;
    Ok(done(
        format!("{name}: stop of pid {pid} ordered; the agent re-checks it and answers over AHPQ"),
        Some(cid),
    ))
}

/// EDR-lite (faza 2): ordinul de indepartare a persistentei. Caile vin din
/// detectiile `persistence` ale dispozitivului (de la ultima resetare), nu din cerere.
async fn remove_persistence(state: &NodeState, device: &str) -> Result<NodeResponse> {
    let actor = actor(state);
    let (mut tx, id, name, _) = locked(state, device).await?;
    let events: Vec<(Uuid, Json<EventKind>)> = sqlx::query_as(BEHAVIOR_SINCE_RESET)
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
    let mut paths: Vec<String> = Vec::new();
    let mut event = None;
    for (event_id, ev) in &events {
        if let EventKind::Behavior { rule_id, paths: p, .. } = &ev.0
            && rule_id == "persistence"
        {
            event.get_or_insert(*event_id);
            paths.extend(p.iter().cloned());
        }
    }
    paths.sort();
    paths.dedup();
    paths.truncate(security_common::limits::MAX_REPORTED_CHANGES);
    let Some(event_id) = event.filter(|_| !paths.is_empty()) else {
        return Err(NodeError::Refused(format!(
            "{name}: no persistence artifacts reported by this endpoint"
        )));
    };
    let pending: Option<Uuid> = sqlx::query_scalar(
        "SELECT command_id FROM commands WHERE device_id = $1 AND status IN ('pending', 'sent') \
         AND action->>'action' = 'remove_persistence' LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(cid) = pending {
        return Ok(done(
            format!("persistence removal on {name} already ordered"),
            Some(cid),
        ));
    }
    let cid = store::insert_command(
        &mut tx,
        &actor,
        id,
        &CommandAction::RemovePersistence {
            event_id,
            paths: paths.clone(),
        },
    )
    .await?;
    store::audit(
        &mut tx,
        &actor,
        Some(id),
        "persistence_removal_requested",
        json!({ "event_id": event_id, "paths": paths, "command_id": cid }),
    )
    .await?;
    tx.commit().await?;
    Ok(done(
        format!(
            "{name}: removal of {} persistence artifact(s) ordered; the agent moves them to its quarantine vault",
            paths.len()
        ),
        Some(cid),
    ))
}

/// Decizia administratorului: un stick analizat `clean` devine de incredere pe
/// endpoint. Identitatea si radacina continutului vin din ultimul eveniment
/// `UsbScan` de conectare al stick-ului (inregistrat de nod), nu din cerere.
async fn trust_usb(state: &NodeState, device: &str, stick: &str) -> Result<NodeResponse> {
    if stick.is_empty()
        || stick.len() > 32
        || !stick
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(NodeError::Refused("stick id must be 1..32 of [a-z0-9_]".into()));
    }
    let actor = actor(state);
    let (mut tx, id, name, _) = locked(state, device).await?;
    let lockdown: Option<Uuid> = sqlx::query_scalar("SELECT usb_lockdown_event FROM devices WHERE device_id = $1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if lockdown.is_some() {
        return Err(NodeError::Refused(format!(
            "{name} is in USB lockdown: no device can be trusted until the node lifts it"
        )));
    }
    let row: Option<(Uuid, Json<EventKind>)> = sqlx::query_as(
        "SELECT event_id, payload FROM events WHERE device_id = $1 AND kind = 'usb_scan' \
         AND payload->>'action' = 'attached' AND payload->'device'->>'devpath' = $2 \
         ORDER BY occurred_at DESC, received_at DESC LIMIT 1",
    )
    .bind(id)
    .bind(format!("media/{stick}"))
    .fetch_optional(&mut *tx)
    .await?;
    let Some((
        event_id,
        Json(EventKind::UsbScan {
            device: d,
            content_root: Some(root),
            verdict,
            label,
            ejected,
            ..
        }),
    )) = row
    else {
        return Err(NodeError::Refused(format!(
            "no analysis of {stick} recorded for {name}: connect it first"
        )));
    };
    if verdict != FileVerdict::Clean || ejected {
        return Err(NodeError::Refused(
            format!(
                "the last analysis of {stick} on {name} was {verdict:?}: only a device analysed clean can be trusted"
            )
            .to_lowercase(),
        ));
    }
    let Some(serial) = d.serial else {
        return Err(NodeError::Refused(
            "a device without a serial number cannot be trusted".into(),
        ));
    };
    let label = label.unwrap_or_else(|| stick.to_string());
    sqlx::query(
        "INSERT INTO usb_trusted (device_id, vendor_id, product_id, serial, stick, label, content_root, event_id, approved_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (device_id, vendor_id, product_id, serial) DO UPDATE SET stick = EXCLUDED.stick, label = EXCLUDED.label, \
             content_root = EXCLUDED.content_root, event_id = EXCLUDED.event_id, approved_by = EXCLUDED.approved_by, approved_at = now()",
    )
    .bind(id)
    .bind(d.vendor_id.to_ascii_lowercase())
    .bind(d.product_id.to_ascii_lowercase())
    .bind(&serial)
    .bind(stick)
    .bind(&label)
    .bind(root.0.to_vec())
    .bind(event_id)
    .bind(&actor)
    .execute(&mut *tx)
    .await
    .map_err(|e| NodeError::Refused(format!("device not trusted: {e}")))?;
    // Lista trimisa agentului este limitata (`MAX_TRUSTED_USB`); peste limita, tranzactia se anuleaza.
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM usb_trusted WHERE device_id = $1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if total > MAX_TRUSTED_USB as i64 {
        return Err(NodeError::Refused(format!(
            "{name} already has {MAX_TRUSTED_USB} trusted USB devices"
        )));
    }
    store::audit(
        &mut tx,
        &actor,
        Some(id),
        "usb_trusted",
        json!({
            "stick": stick,
            "label": label,
            "vendor_id": d.vendor_id,
            "product_id": d.product_id,
            "serial": serial,
            "content_root": root,
            "event_id": event_id,
        }),
    )
    .await?;
    // Agentul primeste lista completa (idempotent): o comanda persistata, livrata prin AHPQ.
    let devices = store::trusted_usb(&mut tx, id).await?;
    let cid = store::insert_command(&mut tx, &actor, id, &CommandAction::UsbTrustList { devices }).await?;
    tx.commit().await?;
    Ok(done(
        format!(
            "{label} ({}:{} {serial}) trusted on {name}; the agent receives the list over AHPQ",
            d.vendor_id, d.product_id
        ),
        Some(cid),
    ))
}

/// Ridicarea lockdown-ului USB: numai nodul o cere, si numai dupa ce incidentul
/// USB malitios a fost remediat. Agentul o aplica la primirea comenzii.
async fn usb_unlock(state: &NodeState, device: &str) -> Result<NodeResponse> {
    let actor = actor(state);
    let (mut tx, id, name, _) = locked(state, device).await?;
    let event: Option<Uuid> = sqlx::query_scalar("SELECT usb_lockdown_event FROM devices WHERE device_id = $1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    let open: Vec<String> =
        sqlx::query_scalar("SELECT kind FROM incidents WHERE device_id = $1 AND resolved_at IS NULL")
            .bind(id)
            .fetch_all(&mut *tx)
            .await?;
    if let Some(reason) = policy::usb_unlock_refusal(event.is_some(), &open) {
        if event.is_some() {
            store::audit(
                &mut tx,
                &actor,
                Some(id),
                "usb_unlock_refused",
                json!({ "reason": reason }),
            )
            .await?;
            tx.commit().await?;
        }
        return Err(NodeError::Refused(format!("{name}: {reason}")));
    }
    let Some(event_id) = event else {
        return Err(NodeError::Refused(format!("{name}: no USB lockdown in force")));
    };
    let pending: Option<Uuid> = sqlx::query_scalar(
        "SELECT command_id FROM commands WHERE device_id = $1 AND status IN ('pending', 'sent') \
         AND action->>'action' = 'usb_unlock' LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(cid) = pending {
        return Ok(done(format!("USB unlock of {name} already requested"), Some(cid)));
    }
    let cid = store::insert_command(&mut tx, &actor, id, &CommandAction::UsbUnlock { event_id }).await?;
    store::audit(
        &mut tx,
        &actor,
        Some(id),
        "usb_unlock_requested",
        json!({ "event_id": event_id, "command_id": cid }),
    )
    .await?;
    tx.commit().await?;
    Ok(done(
        format!("USB lockdown of {name}: lift requested; the agent applies it over AHPQ"),
        Some(cid),
    ))
}

/// EDR-lite (faza 3): ridicarea izolarii de retea. Numai nodul o cere, si numai
/// dupa ce incidentul care a declansat-o a fost remediat; agentul o aplica la
/// primirea comenzii (prin AHPQ), iar nodul sterge inregistrarea la confirmare.
async fn net_release(state: &NodeState, device: &str) -> Result<NodeResponse> {
    let actor = actor(state);
    let (mut tx, id, name, _) = locked(state, device).await?;
    let (event, flagged, reported): (Option<Uuid>, Option<i32>, Option<bool>) = sqlx::query_as(
        "SELECT net_isolation_event, edr_flagged_processes, net_isolation_reported FROM devices WHERE device_id = $1",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    let open: Vec<String> =
        sqlx::query_scalar("SELECT kind FROM incidents WHERE device_id = $1 AND resolved_at IS NULL")
            .bind(id)
            .fetch_all(&mut *tx)
            .await?;
    let related_open: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM incidents WHERE device_id = $1 AND event_id = $2 AND resolved_at IS NULL)",
    )
    .bind(id)
    .bind(event)
    .fetch_one(&mut *tx)
    .await?;
    if event.is_none() && reported == Some(true) {
        // Agentul o aplica, nodul nu o are (inca) inregistrata: o adopta la urmatorul heartbeat
        // cu coada agentului goala; apoi se ridica in aceleasi conditii.
        return Err(NodeError::Refused(format!(
            "{name}: the agent reports a network isolation the node has not recorded yet; it is adopted at the \
             next heartbeat once the agent's queue is empty, then it can be lifted"
        )));
    }
    if let Some(reason) = policy::net_release_refusal(event.is_some(), related_open, &open, flagged) {
        if event.is_some() {
            store::audit(
                &mut tx,
                &actor,
                Some(id),
                "net_release_refused",
                json!({ "reason": reason }),
            )
            .await?;
            tx.commit().await?;
        }
        return Err(NodeError::Refused(format!("{name}: {reason}")));
    }
    let Some(event_id) = event else {
        return Err(NodeError::Refused(format!("{name}: no network isolation in force")));
    };
    let pending: Option<Uuid> = sqlx::query_scalar(
        "SELECT command_id FROM commands WHERE device_id = $1 AND status IN ('pending', 'sent') \
         AND action->>'action' = 'net_release' LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(cid) = pending {
        return Ok(done(
            format!("network isolation of {name}: lift already requested"),
            Some(cid),
        ));
    }
    let cid = store::insert_command(&mut tx, &actor, id, &CommandAction::NetRelease { event_id }).await?;
    store::audit(
        &mut tx,
        &actor,
        Some(id),
        "net_release_requested",
        json!({ "event_id": event_id, "command_id": cid }),
    )
    .await?;
    tx.commit().await?;
    Ok(done(
        format!("network isolation of {name}: lift requested; the agent applies it over AHPQ"),
        Some(cid),
    ))
}

/// Resetarea de laborator a unui dispozitiv. Revocarea nu se anuleaza.
async fn lab_reset(state: &NodeState, device: &str) -> Result<NodeResponse> {
    let actor = actor(state);
    let (mut tx, id, name, current) = locked(state, device).await?;
    let incidents = sqlx::query(
        "UPDATE incidents SET resolved_at = now(), resolved_by = $2 WHERE device_id = $1 AND resolved_at IS NULL",
    )
    .bind(id)
    .bind(format!("{actor} (lab reset)"))
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let commands = sqlx::query(
        "UPDATE commands SET status = 'expired', completed_at = now(), detail = 'lab reset' \
         WHERE device_id = $1 AND status IN ('pending', 'sent')",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    // Fisierele revin la fixture-ul curat: versiunile aprobate automat de politica
    // (fisiere noi curate) nu mai descriu directorul. Cele aprobate de un administrator raman.
    let removed_versions: Vec<i32> = sqlx::query_scalar(
        "DELETE FROM baselines WHERE device_id = $1 AND approved_by LIKE 'policy%' RETURNING version",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    // Stocul de incredere USB si lockdown-ul revin la starea de dupa `demo-up`
    // (agentul le sterge pe ale lui in acelasi `lab reset`).
    let usb_trusted_removed = sqlx::query("DELETE FROM usb_trusted WHERE device_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    // Radacina observata se raporteaza din nou la urmatorul heartbeat.
    let (usb_lockdown_cleared, net_isolation_cleared): (bool, bool) = sqlx::query_as(
        "UPDATE devices d SET security_state = 'pending', observed_root = NULL, verified_root_at = NULL, \
         restore_verified_at = NULL, state_changed_at = CASE WHEN d.security_state = 'pending' THEN d.state_changed_at ELSE now() END, \
         usb_lockdown_at = NULL, usb_lockdown_event = NULL, usb_lockdown_reported = NULL, \
         edr_flagged_processes = NULL, edr_persistence_pending = NULL, \
         net_isolation_at = NULL, net_isolation_event = NULL, net_isolation_rule = NULL, net_isolation_reported = NULL \
         FROM devices old WHERE d.device_id = $1 AND old.device_id = d.device_id \
         RETURNING old.usb_lockdown_event IS NOT NULL, old.net_isolation_event IS NOT NULL",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    store::audit(
        &mut tx,
        &actor,
        Some(id),
        "lab_reset",
        json!({
            "from": current.as_str(),
            "incidents_resolved": incidents,
            "commands_expired": commands,
            "policy_baselines_removed": removed_versions,
            "usb_lockdown_cleared": usb_lockdown_cleared,
            "net_isolation_cleared": net_isolation_cleared,
            "usb_trusted_removed": usb_trusted_removed,
        }),
    )
    .await?;
    if current != SecurityState::Pending {
        store::audit(
            &mut tx,
            &actor,
            Some(id),
            "state_changed",
            json!({ "from": current.as_str(), "to": "pending", "reason": "lab reset" }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(done(
        format!(
            "{name}: lab reset ({incidents} incident(s) closed, {commands} command(s) expired); \
             pending until the node sees the approved baseline again"
        ),
        None,
    ))
}

type FeedAudit = (i64, DateTime<Utc>, String, Option<Uuid>, String, serde_json::Value);
type FeedTelemetry = (
    i64,
    DateTime<Utc>,
    String,
    Option<Uuid>,
    Option<Uuid>,
    String,
    serde_json::Value,
);

/// Fluxul numai-citire. Cu cursor: intrarile mai noi, crescator. Fara cursor:
/// cele mai recente `limit` intrari, tot crescator.
async fn feed(
    state: &NodeState,
    after_audit: Option<i64>,
    after_telemetry: Option<i64>,
    limit: Option<u32>,
) -> Result<NodeResponse> {
    let limit = i64::from(limit.unwrap_or(MAX_FEED).clamp(1, MAX_FEED));
    let audit: Vec<FeedAudit> = sqlx::query_as(
        "SELECT id, at, actor, device_id, action, detail FROM ( \
             SELECT * FROM audit_log WHERE $1::bigint IS NULL ORDER BY id DESC LIMIT $2 \
         ) recent \
         UNION ALL \
         SELECT id, at, actor, device_id, action, detail FROM ( \
             SELECT * FROM audit_log WHERE id > $1 ORDER BY id LIMIT $2 \
         ) newer \
         ORDER BY id",
    )
    .bind(after_audit)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    let telemetry: Vec<FeedTelemetry> = sqlx::query_as(
        "SELECT id, at, node, device_id, connection_id, kind, detail FROM ( \
             SELECT * FROM telemetry WHERE $1::bigint IS NULL ORDER BY id DESC LIMIT $2 \
         ) recent \
         UNION ALL \
         SELECT id, at, node, device_id, connection_id, kind, detail FROM ( \
             SELECT * FROM telemetry WHERE id > $1 ORDER BY id LIMIT $2 \
         ) newer \
         ORDER BY id",
    )
    .bind(after_telemetry)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    Ok(NodeResponse::Feed {
        node: state.name.clone(),
        audit: audit
            .into_iter()
            .map(|(id, at, actor, device_id, action, detail)| AuditEntry {
                id,
                at,
                actor,
                device_id,
                action,
                detail,
            })
            .collect(),
        telemetry: telemetry
            .into_iter()
            .map(
                |(id, at, node, device_id, connection_id, kind, detail)| TelemetryEntry {
                    id,
                    at,
                    node,
                    device_id,
                    connection_id,
                    kind,
                    detail,
                },
            )
            .collect(),
    })
}

#[derive(sqlx::FromRow)]
struct ConnectionRow {
    connection_id: Uuid,
    node: String,
    generation: i64,
    started_at: DateTime<Utc>,
    peer_addr: Option<String>,
    ahpq_epoch: i64,
    ahpq_session: Option<String>,
    tls_suite: Option<String>,
    tls_group: Option<String>,
    gen_agent_to_node: Option<i64>,
    gen_node_to_agent: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct IncidentRow {
    incident_id: Uuid,
    kind: String,
    created_at: DateTime<Utc>,
    resolved_at: Option<DateTime<Utc>>,
    resolved_by: Option<String>,
    event_id: Uuid,
    occurred_at: DateTime<Utc>,
    payload: serde_json::Value,
}

#[derive(sqlx::FromRow)]
struct RestoreRow {
    command_id: Uuid,
    action: Json<CommandAction>,
    status: String,
    detail: Option<String>,
    created_at: DateTime<Utc>,
    sent_at: Option<DateTime<Utc>>,
    completed_at: Option<DateTime<Utc>>,
}

/// Detaliile unui dispozitiv (numai citire; fara blocarea randului).
async fn detail(state: &NodeState, device: &str) -> Result<NodeResponse> {
    let (id, name) = store::resolve_device(&state.db, device).await?;
    let mut tx = state.db.begin().await?;
    let (security_state, state_changed_at): (String, DateTime<Utc>) =
        sqlx::query_as("SELECT security_state, state_changed_at FROM devices WHERE device_id = $1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    let current = SecurityState::parse(&security_state)?;
    let connection: Option<ConnectionRow> = sqlx::query_as(
        "SELECT c.connection_id, c.node, c.generation, c.started_at, c.peer_addr, c.ahpq_epoch, c.ahpq_session, \
                c.tls_suite, c.tls_group, c.gen_agent_to_node, c.gen_node_to_agent \
         FROM device_leases l JOIN connections c ON c.connection_id = l.connection_id \
         WHERE l.device_id = $1 AND l.expires_at > now()",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    type BaseRow = (i32, Uuid, Vec<u8>, DateTime<Utc>, String, i64);
    let base: Option<BaseRow> = sqlx::query_as(
        "SELECT b.version, b.snapshot_id, b.root, b.approved_at, b.approved_by, s.total_size \
         FROM baselines b JOIN snapshots s ON s.snapshot_id = b.snapshot_id \
         WHERE b.device_id = $1 ORDER BY b.version DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let baseline = match base {
        Some((version, snapshot_id, root, approved_at, approved_by, total_size)) => Some(BaselineInfo {
            version,
            snapshot_id,
            root: Hex32(<[u8; 32]>::try_from(root.as_slice()).map_err(|_| NodeError::Refused("stored root".into()))?),
            approved_at,
            approved_by,
            total_size,
            entries: store::snapshot_entries(&state.db, snapshot_id).await?,
        }),
        None => None,
    };
    let incidents: Vec<IncidentRow> = sqlx::query_as(
        "SELECT i.incident_id, i.kind, i.created_at, i.resolved_at, i.resolved_by, i.event_id, e.occurred_at, e.payload \
         FROM incidents i JOIN events e ON e.device_id = i.device_id AND e.event_id = i.event_id \
         WHERE i.device_id = $1 ORDER BY i.created_at DESC LIMIT 20",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let restore_row: Option<RestoreRow> = sqlx::query_as(
        "SELECT command_id, action, status, detail, created_at, sent_at, completed_at FROM commands \
         WHERE device_id = $1 AND action->>'action' = 'restore' ORDER BY created_at DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let restore = match restore_row {
        Some(r) => {
            let CommandAction::Restore {
                version,
                file_count,
                total_size,
                ..
            } = r.action.0
            else {
                return Err(NodeError::Refused("stored restore command".into()));
            };
            let removed: Vec<String> = sqlx::query_scalar(
                "SELECT detail->>'path' FROM audit_log \
                 WHERE device_id = $1 AND action = 'restore_removed_file' AND detail->>'command_id' = $2 ORDER BY id",
            )
            .bind(id)
            .bind(r.command_id.to_string())
            .fetch_all(&mut *tx)
            .await?;
            Some(RestoreInfo {
                command_id: r.command_id,
                status: r.status,
                detail: r.detail,
                version,
                file_count,
                total_size,
                created_at: r.created_at,
                sent_at: r.sent_at,
                completed_at: r.completed_at,
                removed,
            })
        }
        None => None,
    };
    type VersionRow = (i32, Vec<u8>, DateTime<Utc>, String, Uuid);
    let versions: Vec<VersionRow> = sqlx::query_as(
        "SELECT version, root, approved_at, approved_by, snapshot_id FROM baselines \
         WHERE device_id = $1 ORDER BY version DESC LIMIT 8",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let mut baseline_history = Vec::new();
    for (version, root, approved_at, approved_by, snapshot_id) in versions {
        let paths: Vec<String> =
            sqlx::query_scalar("SELECT path FROM snapshot_files WHERE snapshot_id = $1 ORDER BY path")
                .bind(snapshot_id)
                .fetch_all(&mut *tx)
                .await?;
        let Ok(root) = <[u8; 32]>::try_from(root.as_slice()) else {
            continue;
        };
        baseline_history.push(BaselineVersionInfo {
            version,
            root: Hex32(root),
            approved_at,
            approved_by,
            paths,
        });
    }
    let file_scans: Vec<(Uuid, DateTime<Utc>, DateTime<Utc>, serde_json::Value)> = sqlx::query_as(
        "SELECT event_id, occurred_at, received_at, payload FROM events \
         WHERE device_id = $1 AND kind = 'file_scan' AND received_at > COALESCE( \
           (SELECT max(at) FROM audit_log WHERE device_id = $1 AND action = 'lab_reset'), '-infinity') \
         ORDER BY received_at DESC LIMIT 8",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let behaviors: Vec<(Uuid, DateTime<Utc>, DateTime<Utc>, serde_json::Value)> = sqlx::query_as(
        "SELECT event_id, occurred_at, received_at, payload FROM events \
         WHERE device_id = $1 AND kind = 'behavior' AND received_at > COALESCE( \
           (SELECT max(at) FROM audit_log WHERE device_id = $1 AND action = 'lab_reset'), '-infinity') \
         ORDER BY received_at DESC LIMIT 8",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let net_refused: Vec<(Uuid, DateTime<Utc>, DateTime<Utc>, serde_json::Value)> = sqlx::query_as(
        "SELECT event_id, occurred_at, received_at, payload FROM events \
         WHERE device_id = $1 AND kind = 'net_refused' AND received_at > COALESCE( \
           (SELECT max(at) FROM audit_log WHERE device_id = $1 AND action = 'lab_reset'), '-infinity') \
         ORDER BY received_at DESC LIMIT 8",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    type IsolationRow = (Option<DateTime<Utc>>, Option<Uuid>, Option<String>, Option<bool>, bool);
    let (iso_at, iso_event, iso_rule, iso_reported, release_pending): IsolationRow = sqlx::query_as(
        "SELECT net_isolation_at, net_isolation_event, net_isolation_rule, net_isolation_reported, \
                EXISTS (SELECT 1 FROM commands WHERE device_id = $1 AND status IN ('pending', 'sent') \
                        AND action->>'action' = 'net_release') \
         FROM devices WHERE device_id = $1",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    let net_isolation = match (iso_at, iso_event) {
        (Some(since), Some(event_id)) => Some(NetIsolationInfo {
            since,
            event_id,
            rule_id: iso_rule,
            reported_by_agent: iso_reported,
            release_pending,
        }),
        _ => None,
    };
    let blocked = matches!(
        current,
        SecurityState::Suspicious | SecurityState::Quarantined | SecurityState::Recovering
    );
    let reintegration_blockers = if blocked {
        Some(blockers(&mut tx, id, current).await?)
    } else {
        None
    };
    let (lock_at, lock_event, lock_reported, unlock_pending): (
        Option<DateTime<Utc>>,
        Option<Uuid>,
        Option<bool>,
        bool,
    ) = sqlx::query_as(
        "SELECT usb_lockdown_at, usb_lockdown_event, usb_lockdown_reported, \
                    EXISTS (SELECT 1 FROM commands WHERE device_id = $1 AND status IN ('pending', 'sent') \
                            AND action->>'action' = 'usb_unlock') \
             FROM devices WHERE device_id = $1",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    let usb_lockdown = match (lock_at, lock_event) {
        (Some(since), Some(event_id)) => Some(UsbLockdownInfo {
            since,
            event_id,
            reported_by_agent: lock_reported,
            unlock_pending,
        }),
        _ => None,
    };
    let usb_trusted = store::trusted_usb(&mut tx, id).await?;
    tx.commit().await?;
    Ok(NodeResponse::Detail {
        detail: Box::new(DeviceDetail {
            device_id: id,
            name,
            security_state,
            state_changed_at,
            connection: connection.map(|c| ConnectionInfo {
                connection_id: c.connection_id,
                node: c.node,
                generation: c.generation,
                started_at: c.started_at,
                peer_addr: c.peer_addr,
                ahpq_epoch: c.ahpq_epoch,
                ahpq_session: c.ahpq_session,
                tls_suite: c.tls_suite,
                tls_group: c.tls_group,
                gen_agent_to_node: c.gen_agent_to_node,
                gen_node_to_agent: c.gen_node_to_agent,
            }),
            baseline,
            incidents: incidents
                .into_iter()
                .map(|i| IncidentInfo {
                    incident_id: i.incident_id,
                    kind: i.kind,
                    created_at: i.created_at,
                    resolved_at: i.resolved_at,
                    resolved_by: i.resolved_by,
                    event_id: i.event_id,
                    occurred_at: i.occurred_at,
                    event: i.payload,
                })
                .collect(),
            restore,
            reintegration_blockers,
            baseline_history,
            usb_lockdown,
            usb_trusted,
            file_scans: file_scans
                .into_iter()
                .map(|(event_id, occurred_at, received_at, event)| FileScanInfo {
                    event_id,
                    occurred_at,
                    received_at,
                    event,
                })
                .collect(),
            behaviors: behaviors
                .into_iter()
                .map(|(event_id, occurred_at, received_at, event)| FileScanInfo {
                    event_id,
                    occurred_at,
                    received_at,
                    event,
                })
                .collect(),
            net_isolation,
            net_refused: net_refused
                .into_iter()
                .map(|(event_id, occurred_at, received_at, event)| FileScanInfo {
                    event_id,
                    occurred_at,
                    received_at,
                    event,
                })
                .collect(),
        }),
    })
}

async fn enroll(state: &NodeState, device_id: Uuid, name: &str, fp: Hex32, rotate: bool) -> Result<NodeResponse> {
    let actor = actor(state);
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO devices (device_id, name) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(device_id)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    let (stored_name, enrollment): (String, String) =
        sqlx::query_as("SELECT name, enrollment FROM devices WHERE device_id = $1 FOR UPDATE")
            .bind(device_id)
            .fetch_one(&mut *tx)
            .await?;
    if stored_name != name {
        return Err(NodeError::Refused(format!(
            "device {device_id} is enrolled as {stored_name}"
        )));
    }
    if enrollment != "active" {
        return Err(NodeError::Refused(
            "device is revoked; a new identity requires a new enrollment".into(),
        ));
    }
    let active: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT fingerprint FROM device_certificates WHERE device_id = $1 AND active")
            .bind(device_id)
            .fetch_optional(&mut *tx)
            .await?;
    match active {
        Some(current) if current == fp.0 => {
            return Ok(done(format!("{name} already enrolled with this certificate"), None));
        }
        Some(_) if !rotate => {
            return Err(NodeError::Refused(format!(
                "{name} has another authorized certificate; use rotate"
            )));
        }
        Some(_) => {
            sqlx::query(
                "UPDATE device_certificates SET active = FALSE, revoked_at = now() WHERE device_id = $1 AND active",
            )
            .bind(device_id)
            .execute(&mut *tx)
            .await?;
        }
        None => {}
    }
    sqlx::query("INSERT INTO device_certificates (fingerprint, device_id) VALUES ($1, $2)")
        .bind(fp.0.to_vec())
        .bind(device_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| NodeError::Refused("certificate fingerprint already used".into()))?;
    store::audit(
        &mut tx,
        &actor,
        Some(device_id),
        if rotate { "certificate_rotated" } else { "enrolled" },
        json!({ "fingerprint": fp }),
    )
    .await?;
    tx.commit().await?;
    Ok(done(format!("{name} enrolled as {device_id}"), None))
}

#[derive(sqlx::FromRow)]
struct StatusRow {
    device_id: Uuid,
    name: String,
    enrollment: String,
    security_state: String,
    owner_node: Option<String>,
    generation: Option<i64>,
    session_started_at: Option<DateTime<Utc>>,
    peer_addr: Option<String>,
    last_heartbeat_at: Option<DateTime<Utc>>,
    observed_root: Option<Vec<u8>>,
    baseline_version: Option<i32>,
    baseline_root: Option<Vec<u8>>,
    open_incidents: i64,
    restore_verified_at: Option<DateTime<Utc>>,
    queue_depth: Option<i64>,
    ahpq_epoch: Option<i64>,
    state_changed_at: DateTime<Utc>,
    connection_id: Option<Uuid>,
    gen_agent_to_node: Option<i64>,
    gen_node_to_agent: Option<i64>,
    online: bool,
    edr_flagged_processes: Option<i32>,
    edr_persistence_pending: Option<i32>,
    net_isolation_at: Option<DateTime<Utc>>,
}

async fn status(state: &NodeState) -> Result<NodeResponse> {
    let rows: Vec<StatusRow> = sqlx::query_as(
        "SELECT d.device_id, d.name, d.enrollment, d.security_state, \
                CASE WHEN l.expires_at > now() THEN l.owner_node END AS owner_node, \
                CASE WHEN l.expires_at > now() THEN l.generation END AS generation, \
                CASE WHEN l.expires_at > now() THEN l.session_started_at END AS session_started_at, \
                CASE WHEN l.expires_at > now() THEN c.peer_addr END AS peer_addr, \
                d.last_heartbeat_at, d.observed_root, b.version AS baseline_version, b.root AS baseline_root, \
                (SELECT count(*) FROM incidents i WHERE i.device_id = d.device_id AND i.resolved_at IS NULL) AS open_incidents, \
                d.restore_verified_at, d.queue_depth, c.ahpq_epoch, d.state_changed_at, \
                CASE WHEN l.expires_at > now() THEN c.connection_id END AS connection_id, \
                CASE WHEN l.expires_at > now() THEN c.gen_agent_to_node END AS gen_agent_to_node, \
                CASE WHEN l.expires_at > now() THEN c.gen_node_to_agent END AS gen_node_to_agent, \
                (l.expires_at > now() AND d.last_heartbeat_at > now() - make_interval(secs => $1)) IS TRUE AS online, \
                d.edr_flagged_processes, d.edr_persistence_pending, d.net_isolation_at \
         FROM devices d \
         LEFT JOIN device_leases l ON l.device_id = d.device_id \
         LEFT JOIN connections c ON c.connection_id = l.connection_id \
         LEFT JOIN LATERAL (SELECT version, root FROM baselines WHERE device_id = d.device_id ORDER BY version DESC LIMIT 1) b ON TRUE \
         ORDER BY d.name",
    )
    .bind(OFFLINE_AFTER.as_secs_f64())
    .fetch_all(&state.db)
    .await?;
    let h = |v: Option<Vec<u8>>| v.and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok()).map(Hex32);
    let devices = rows
        .into_iter()
        .map(|r| DeviceStatus {
            device_id: r.device_id,
            name: r.name,
            enrollment: r.enrollment,
            security_state: r.security_state,
            connectivity: if r.online { "online" } else { "offline" }.to_string(),
            owner_node: r.owner_node,
            generation: r.generation,
            session_started_at: r.session_started_at,
            peer_addr: r.peer_addr,
            last_heartbeat_at: r.last_heartbeat_at,
            observed_root: h(r.observed_root),
            baseline_version: r.baseline_version,
            baseline_root: h(r.baseline_root),
            open_incidents: r.open_incidents,
            restore_verified_at: r.restore_verified_at,
            queue_depth: r.queue_depth,
            ahpq_epoch: r.ahpq_epoch,
            state_changed_at: r.state_changed_at,
            connection_id: r.connection_id,
            gen_agent_to_node: r.gen_agent_to_node,
            gen_node_to_agent: r.gen_node_to_agent,
            flagged_processes: r.edr_flagged_processes.map(i64::from),
            persistence_pending: r.edr_persistence_pending.map(i64::from),
            net_isolated_since: r.net_isolation_at,
        })
        .collect();
    Ok(NodeResponse::Status {
        node: state.name.clone(),
        devices,
    })
}

async fn latest_snapshot(state: &NodeState, device: &str) -> Result<NodeResponse> {
    let (id, name) = store::resolve_device(&state.db, device).await?;
    let row: Option<(Uuid, DateTime<Utc>)> = sqlx::query_as(
        "SELECT snapshot_id, completed_at FROM snapshots WHERE device_id = $1 AND status = 'complete' ORDER BY completed_at DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    let (snapshot_id, completed_at) =
        row.ok_or_else(|| NodeError::Refused(format!("no complete snapshot for {name}")))?;
    // Serverul recalculeaza radacina din manifestul stocat.
    let manifest = Manifest::new(store::snapshot_entries(&state.db, snapshot_id).await?)?;
    Ok(NodeResponse::Snapshot {
        snapshot_id,
        root: Hex32(manifest.root()),
        entries: manifest.entries().to_vec(),
        completed_at,
    })
}

async fn approve(state: &NodeState, device: &str, snapshot_id: Uuid, expected: Hex32) -> Result<NodeResponse> {
    let actor = actor(state);
    let entries = store::snapshot_entries(&state.db, snapshot_id).await?;
    let root = Hex32(Manifest::new(entries)?.root());
    let (mut tx, id, name, current) = locked(state, device).await?;
    let ok: Option<bool> = sqlx::query_scalar(
        "SELECT status = 'complete' AND root = $3 FROM snapshots WHERE snapshot_id = $1 AND device_id = $2",
    )
    .bind(snapshot_id)
    .bind(id)
    .bind(root.0.to_vec())
    .fetch_optional(&mut *tx)
    .await?;
    if ok != Some(true) || root != expected {
        return Err(NodeError::Refused(
            "snapshot is not complete, not this device's, or its root differs".into(),
        ));
    }
    let version: i32 = sqlx::query_scalar(
        "INSERT INTO baselines (device_id, version, snapshot_id, root, approved_by) \
         SELECT $1, COALESCE(MAX(version), 0) + 1, $2, $3, $4 FROM baselines WHERE device_id = $1 RETURNING version",
    )
    .bind(id)
    .bind(snapshot_id)
    .bind(root.0.to_vec())
    .bind(&actor)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| NodeError::Refused("snapshot already approved".into()))?;
    store::audit(
        &mut tx,
        &actor,
        Some(id),
        "baseline_approved",
        json!({ "version": version, "snapshot_id": snapshot_id, "root": root }),
    )
    .await?;
    let (observed, open, isolated): (Option<Vec<u8>>, i64, bool) = sqlx::query_as(
        "SELECT observed_root, (SELECT count(*) FROM incidents WHERE device_id = $1 AND resolved_at IS NULL), \
                net_isolation_event IS NOT NULL FROM devices WHERE device_id = $1",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    let observed = observed
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .map(Hex32);
    let trusted = policy::trusted_after_approval(current, observed, root, open, isolated);
    if trusted {
        sqlx::query(
            "UPDATE devices SET security_state = 'trusted', state_changed_at = now(), verified_root_at = now() WHERE device_id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        store::audit(
            &mut tx,
            &actor,
            Some(id),
            "state_changed",
            json!({ "from": current.as_str(), "to": "trusted", "reason": "baseline approved and validated" }),
        )
        .await?;
    }
    tx.commit().await?;
    let st = if trusted { "trusted" } else { current.as_str() };
    Ok(done(
        format!("baseline v{version} approved for {name} (root {root}); state {st}"),
        None,
    ))
}

async fn restore(state: &NodeState, device: &str) -> Result<NodeResponse> {
    let actor = actor(state);
    let (mut tx, id, name, current) = locked(state, device).await?;
    if !matches!(
        current,
        SecurityState::Quarantined | SecurityState::Suspicious | SecurityState::Recovering
    ) {
        return Err(NodeError::Refused(format!(
            "{name} is {}: restore applies to blocked devices",
            current.as_str()
        )));
    }
    let base: Option<(i32, Uuid, Vec<u8>)> = sqlx::query_as(
        "SELECT version, snapshot_id, root FROM baselines WHERE device_id = $1 ORDER BY version DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let (version, snapshot_id, root) =
        base.ok_or_else(|| NodeError::Refused(format!("{name} has no approved baseline")))?;
    let (file_count, total_size): (i32, i64) =
        sqlx::query_as("SELECT file_count, total_size FROM snapshots WHERE snapshot_id = $1")
            .bind(snapshot_id)
            .fetch_one(&mut *tx)
            .await?;
    let root = Hex32(<[u8; 32]>::try_from(root.as_slice()).map_err(|_| NodeError::Refused("stored root".into()))?);
    sqlx::query(
        "UPDATE devices SET security_state = 'recovering', state_changed_at = now(), restore_verified_at = NULL WHERE device_id = $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    store::audit(
        &mut tx,
        &actor,
        Some(id),
        "state_changed",
        json!({ "from": current.as_str(), "to": "recovering", "reason": "restore requested" }),
    )
    .await?;
    let action = CommandAction::Restore {
        snapshot_id,
        version,
        root,
        file_count: file_count as u32,
        total_size: total_size as u64,
    };
    let cid = store::insert_command(&mut tx, &actor, id, &action).await?;
    tx.commit().await?;
    Ok(done(
        format!("restore of baseline v{version} queued for {name}; access stays blocked"),
        Some(cid),
    ))
}

/// Preconditiile de reintegrare neindeplinite (aceeasi evaluare pentru
/// operatia `Reintegrate` si pentru afisarea numai-citire din `Detail`).
async fn blockers(tx: &mut Tx, id: Uuid, current: SecurityState) -> Result<Vec<String>> {
    type Pre = (
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        i64,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        bool,
        Option<i32>,
        Option<i32>,
        bool,
        Option<bool>,
    );
    let (
        baseline,
        observed,
        open,
        last_incident,
        restore_at,
        verified_at,
        session_at,
        online,
        flagged,
        persist,
        isolated,
        isolation_reported,
    ): Pre = sqlx::query_as(
        "SELECT (SELECT root FROM baselines WHERE device_id = d.device_id ORDER BY version DESC LIMIT 1), \
                d.observed_root, \
                (SELECT count(*) FROM incidents WHERE device_id = d.device_id AND resolved_at IS NULL), \
                (SELECT max(created_at) FROM incidents WHERE device_id = d.device_id), \
                d.restore_verified_at, d.verified_root_at, \
                CASE WHEN l.expires_at > now() THEN l.session_started_at END, \
                (l.expires_at > now() AND d.last_heartbeat_at > now() - make_interval(secs => $2)) IS TRUE, \
                d.edr_flagged_processes, d.edr_persistence_pending, \
                d.net_isolation_event IS NOT NULL, d.net_isolation_reported \
         FROM devices d LEFT JOIN device_leases l ON l.device_id = d.device_id WHERE d.device_id = $1",
    )
    .bind(id)
    .bind(OFFLINE_AFTER.as_secs_f64())
    .fetch_one(&mut **tx)
    .await?;
    let mut missing = Vec::new();
    if !matches!(
        current,
        SecurityState::Suspicious | SecurityState::Quarantined | SecurityState::Recovering
    ) {
        missing.push(format!(
            "state is {} (only blocked devices are reintegrated)",
            current.as_str()
        ));
    }
    if baseline.is_none() {
        missing.push("no approved baseline".to_string());
    } else if observed != baseline {
        missing.push("observed root differs from the approved baseline".to_string());
    }
    if open > 0 {
        missing.push(format!("{open} unresolved incident(s)"));
    }
    let after = |t: Option<DateTime<Utc>>| match (t, last_incident) {
        (Some(t), Some(i)) => t > i,
        (Some(_), None) => true,
        (None, _) => false,
    };
    let verification = if current == SecurityState::Suspicious {
        verified_at
    } else {
        restore_at
    };
    if !after(verification) {
        missing.push(if current == SecurityState::Suspicious {
            "no verification scan matching the baseline after the incident".to_string()
        } else {
            "no verified restore after the incident".to_string()
        });
    }
    if !online || !after(session_at) {
        missing.push("no online mTLS+AHPQ session started after the incident".to_string());
    }
    // EDR-lite (faza 2), din ultimul heartbeat: nimic semnalat nu mai ruleaza, nicio persistenta ramasa.
    if let Some(n) = flagged.filter(|n| *n > 0) {
        missing.push(format!("{n} flagged process(es) still running on the endpoint"));
    }
    if let Some(n) = persist.filter(|n| *n > 0) {
        missing.push(format!("{n} persistence artifact(s) not removed yet"));
    }
    // Faza 3: un dispozitiv izolat de retea nu se reintegreaza (inregistrat de nod sau raportat de agent).
    if isolated {
        missing.push("network isolation still applied (the node lifts it after remediation)".to_string());
    } else if isolation_reported == Some(true) {
        missing.push("the agent still reports network isolation".to_string());
    }
    Ok(missing)
}

async fn reintegrate(state: &NodeState, device: &str) -> Result<NodeResponse> {
    let actor = actor(state);
    let (mut tx, id, name, current) = locked(state, device).await?;
    let missing = blockers(&mut tx, id, current).await?;
    if !missing.is_empty() {
        store::audit(
            &mut tx,
            &actor,
            Some(id),
            "reintegration_refused",
            json!({ "reasons": missing }),
        )
        .await?;
        tx.commit().await?;
        return Err(NodeError::Refused(format!("{name}: {}", missing.join("; "))));
    }
    sqlx::query("UPDATE devices SET security_state = 'trusted', state_changed_at = now() WHERE device_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    store::audit(
        &mut tx,
        &actor,
        Some(id),
        "state_changed",
        json!({ "from": current.as_str(), "to": "trusted", "reason": "administrative reintegration" }),
    )
    .await?;
    tx.commit().await?;
    Ok(done(format!("{name} reintegrated: trusted"), None))
}
