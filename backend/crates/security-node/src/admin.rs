//! Operatiile administrative (socket Unix local 0600, acelasi utilizator OS).
//!
//! Toate cer PostgreSQL: fara baza de date, nodul refuza administrarea,
//! aprobarile, reintegrarea si dispatch-ul nou. Fiecare operatie blocheaza
//! randul dispozitivului si scrie audit in aceeasi tranzactie.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use security_common::admin::{CommandInfo, DeviceStatus, NodeRequest, NodeResponse};
use security_common::limits::OFFLINE_AFTER;
use security_common::merkle::Manifest;
use security_common::msg::{CommandAction, Hex32, SecurityState};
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
    }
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
    online: bool,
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
                d.restore_verified_at, d.queue_depth, c.ahpq_epoch, \
                (l.expires_at > now() AND d.last_heartbeat_at > now() - make_interval(secs => $1)) IS TRUE AS online \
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
    let (observed, open): (Option<Vec<u8>>, i64) = sqlx::query_as(
        "SELECT observed_root, (SELECT count(*) FROM incidents WHERE device_id = $1 AND resolved_at IS NULL) FROM devices WHERE device_id = $1",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    let observed = observed
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .map(Hex32);
    let trusted = policy::trusted_after_approval(current, observed, root, open);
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

async fn reintegrate(state: &NodeState, device: &str) -> Result<NodeResponse> {
    let actor = actor(state);
    let (mut tx, id, name, current) = locked(state, device).await?;
    type Pre = (
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        i64,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        bool,
    );
    let (baseline, observed, open, last_incident, restore_at, verified_at, session_at, online): Pre = sqlx::query_as(
        "SELECT (SELECT root FROM baselines WHERE device_id = d.device_id ORDER BY version DESC LIMIT 1), \
                d.observed_root, \
                (SELECT count(*) FROM incidents WHERE device_id = d.device_id AND resolved_at IS NULL), \
                (SELECT max(created_at) FROM incidents WHERE device_id = d.device_id), \
                d.restore_verified_at, d.verified_root_at, \
                CASE WHEN l.expires_at > now() THEN l.session_started_at END, \
                (l.expires_at > now() AND d.last_heartbeat_at > now() - make_interval(secs => $2)) IS TRUE \
         FROM devices d LEFT JOIN device_leases l ON l.device_id = d.device_id WHERE d.device_id = $1",
    )
    .bind(id)
    .bind(OFFLINE_AFTER.as_secs_f64())
    .fetch_one(&mut *tx)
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
