//! Acces la PostgreSQL: lease cu fencing, ingestia mesajelor, snapshot-uri,
//! comenzi si audit (etapele 3-5).
//!
//! Orice scriere legata de un dispozitiv trece prin [`fenced`]: tranzactia
//! blocheaza randul dispozitivului (serializare pe dispozitiv) si verifica, cu
//! timpul bazei de date, proprietarul, generatia si expirarea lease-ului,
//! precum si certificatul activ. O conexiune veche este astfel respinsa.

use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use security_common::limits::COMMAND_TTL;
use security_common::merkle::{Manifest, ManifestEntry, file_hash};
use security_common::msg::{
    BaselineProposal, BehaviorVerdict, Command, CommandAction, CommandOutcome, CommandResult, EventKind, FileChunk,
    FileVerdict, Heartbeat, Hex32, RestoreResult, SecurityEvent, SecurityState, SnapshotCommit, TrustedUsb,
    isolating_rule,
};
use serde_json::{Value, json};
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::error::{NodeError, Result};
use crate::policy::{self, Decision, DeviceView, POLICY_VERSION};

/// Tranzactie PostgreSQL.
pub type Tx = Transaction<'static, Postgres>;

/// Dreptul unei conexiuni de a scrie pentru un dispozitiv.
#[derive(Clone, Debug)]
pub struct Fence {
    /// Dispozitivul.
    pub device_id: Uuid,
    /// Nodul proprietar.
    pub node: String,
    /// Generatia monotona a lease-ului.
    pub generation: i64,
    /// Conexiunea.
    pub connection_id: Uuid,
    /// Certificatul autentificat.
    pub fingerprint: Hex32,
}

/// Rezultatul achizitiei lease-ului.
#[derive(Debug)]
pub enum Acquired {
    /// Acest nod este proprietarul activ.
    Granted {
        /// Dreptul de scriere.
        fence: Fence,
        /// Starea de securitate curenta.
        state: SecurityState,
    },
    /// Alt nod detine un lease valid.
    Busy {
        /// Secunde pana la expirare.
        retry_after_s: u32,
    },
}

fn bytes(h: &Hex32) -> Vec<u8> {
    h.0.to_vec()
}

fn hex(v: Option<Vec<u8>>) -> Option<Hex32> {
    v.and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok()).map(Hex32)
}

fn secs(d: Duration) -> f64 {
    d.as_secs_f64()
}

/// Observatie de telemetrie (numai metadate publice). Nu face parte din
/// deciziile de securitate: un esec aici nu trebuie sa opreasca nimic.
pub async fn telemetry(
    db: &PgPool,
    at: Option<DateTime<Utc>>,
    node: &str,
    device: Option<Uuid>,
    connection: Option<Uuid>,
    kind: &str,
    detail: Value,
) {
    let r = sqlx::query(
        "INSERT INTO telemetry (at, node, device_id, connection_id, kind, detail) \
         VALUES (COALESCE($1, now()), $2, $3, $4, $5, $6)",
    )
    .bind(at)
    .bind(node)
    .bind(device)
    .bind(connection)
    .bind(kind)
    .bind(detail)
    .execute(db)
    .await;
    if let Err(e) = r {
        tracing::debug!(error = %e, kind, "telemetry not recorded");
    }
}

/// Sterge telemetria veche (laborator: se pastreaza cateva ore).
pub async fn prune_telemetry(db: &PgPool) {
    let _ = sqlx::query("DELETE FROM telemetry WHERE at < now() - interval '6 hours'")
        .execute(db)
        .await;
}

/// Metadate publice ale conexiunii (suita TLS, grupul, sesiunea AHPQ).
pub async fn connection_meta(db: &PgPool, connection: Uuid, tls_suite: &str, tls_group: &str) {
    let _ = sqlx::query("UPDATE connections SET tls_suite = $2, tls_group = $3 WHERE connection_id = $1")
        .bind(connection)
        .bind(tls_suite)
        .bind(tls_group)
        .execute(db)
        .await;
}

/// Intrare in jurnalul de audit.
pub async fn audit(tx: &mut Tx, actor: &str, device: Option<Uuid>, action: &str, detail: Value) -> Result<()> {
    sqlx::query("INSERT INTO audit_log (actor, device_id, action, detail) VALUES ($1, $2, $3, $4)")
        .bind(actor)
        .bind(device)
        .bind(action)
        .bind(Json(detail))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Audit in afara unei tranzactii (best effort pentru refuzuri).
pub async fn audit_now(db: &PgPool, actor: &str, device: Option<Uuid>, action: &str, detail: Value) -> Result<()> {
    let mut tx = db.begin().await?;
    audit(&mut tx, actor, device, action, detail).await?;
    tx.commit().await?;
    Ok(())
}

/// Dispozitiv dupa eticheta sau UUID.
pub async fn resolve_device(db: &PgPool, key: &str) -> Result<(Uuid, String)> {
    let row: Option<(Uuid, String)> = match Uuid::parse_str(key) {
        Ok(id) => {
            sqlx::query_as("SELECT device_id, name FROM devices WHERE device_id = $1")
                .bind(id)
                .fetch_optional(db)
                .await?
        }
        Err(_) => {
            sqlx::query_as("SELECT device_id, name FROM devices WHERE name = $1")
                .bind(key)
                .fetch_optional(db)
                .await?
        }
    };
    row.ok_or_else(|| NodeError::Refused(format!("unknown device {key}")))
}

/// Allowlist-ul activ: dispozitiv inrolat si certificat autorizat.
pub async fn authorize_certificate(db: &PgPool, device_id: Uuid, fingerprint: &Hex32) -> Result<()> {
    let ok: Option<bool> = sqlx::query_scalar(
        "SELECT d.enrollment = 'active' AND c.active FROM devices d \
         JOIN device_certificates c ON c.device_id = d.device_id AND c.fingerprint = $2 \
         WHERE d.device_id = $1",
    )
    .bind(device_id)
    .bind(bytes(fingerprint))
    .fetch_optional(db)
    .await?;
    if ok == Some(true) {
        Ok(())
    } else {
        Err(NodeError::Revoked)
    }
}

async fn lock_device(tx: &mut Tx, device_id: Uuid, fingerprint: &Hex32) -> Result<SecurityState> {
    let row: Option<(String, String, bool)> = sqlx::query_as(
        "SELECT d.enrollment, d.security_state, \
                EXISTS (SELECT 1 FROM device_certificates c WHERE c.device_id = d.device_id AND c.fingerprint = $2 AND c.active) \
         FROM devices d WHERE d.device_id = $1 FOR UPDATE",
    )
    .bind(device_id)
    .bind(bytes(fingerprint))
    .fetch_optional(&mut **tx)
    .await?;
    match row {
        Some((enrollment, state, cert_ok)) if enrollment == "active" && cert_ok => Ok(SecurityState::parse(&state)?),
        _ => Err(NodeError::Revoked),
    }
}

/// Achizitia lease-ului (TTL in timpul bazei de date) si o generatie noua.
pub async fn acquire_lease(
    db: &PgPool,
    device_id: Uuid,
    fingerprint: Hex32,
    node: &str,
    peer_addr: Option<&str>,
    ttl: Duration,
) -> Result<Acquired> {
    let mut tx = db.begin().await?;
    let state = lock_device(&mut tx, device_id, &fingerprint).await?;
    let current: Option<(String, i64, bool, f64)> = sqlx::query_as(
        "SELECT owner_node, generation, expires_at > now(), \
                GREATEST(EXTRACT(EPOCH FROM expires_at - now()), 0)::float8 \
         FROM device_leases WHERE device_id = $1 FOR UPDATE",
    )
    .bind(device_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((owner, _, true, remaining)) = &current
        && owner != node
    {
        return Ok(Acquired::Busy {
            retry_after_s: remaining.ceil() as u32,
        });
    }
    let generation = current.map_or(1, |c| c.1 + 1);
    let connection_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO device_leases (device_id, owner_node, generation, connection_id, session_started_at, expires_at) \
         VALUES ($1, $2, $3, $4, now(), now() + make_interval(secs => $5)) \
         ON CONFLICT (device_id) DO UPDATE SET owner_node = EXCLUDED.owner_node, generation = EXCLUDED.generation, \
             connection_id = EXCLUDED.connection_id, session_started_at = now(), expires_at = EXCLUDED.expires_at",
    )
    .bind(device_id)
    .bind(node)
    .bind(generation)
    .bind(connection_id)
    .bind(secs(ttl))
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE connections SET ended_at = now(), end_reason = 'superseded' WHERE device_id = $1 AND ended_at IS NULL",
    )
    .bind(device_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO connections (connection_id, device_id, node, generation, peer_addr) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(connection_id)
    .bind(device_id)
    .bind(node)
    .bind(generation)
    .bind(peer_addr)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        node,
        Some(device_id),
        "session_started",
        json!({ "generation": generation, "connection_id": connection_id }),
    )
    .await?;
    tx.commit().await?;
    let fence = Fence {
        device_id,
        node: node.to_string(),
        generation,
        connection_id,
        fingerprint,
    };
    Ok(Acquired::Granted { fence, state })
}

/// Tranzactie cu fencing: dispozitiv blocat, lease si certificat verificate.
pub async fn fenced(db: &PgPool, f: &Fence) -> Result<(Tx, SecurityState)> {
    let mut tx = db.begin().await?;
    let state = lock_device(&mut tx, f.device_id, &f.fingerprint).await?;
    let held: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM device_leases WHERE device_id = $1 AND owner_node = $2 AND generation = $3 AND expires_at > now() FOR UPDATE",
    )
    .bind(f.device_id)
    .bind(&f.node)
    .bind(f.generation)
    .fetch_optional(&mut *tx)
    .await?;
    if held.is_none() {
        return Err(NodeError::LeaseLost);
    }
    Ok((tx, state))
}

/// Reinnoirea lease-ului (la 5 s); esueaza daca proprietatea nu mai poate fi validata.
pub async fn renew_lease(db: &PgPool, f: &Fence, ttl: Duration) -> Result<()> {
    let (mut tx, _) = fenced(db, f).await?;
    sqlx::query("UPDATE device_leases SET expires_at = now() + make_interval(secs => $2) WHERE device_id = $1")
        .bind(f.device_id)
        .bind(secs(ttl))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Inchiderea curata a sesiunii: lease eliberat daca inca este al nostru.
pub async fn release_lease(db: &PgPool, f: &Fence, reason: &str) -> Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query(
        "UPDATE device_leases SET expires_at = now() WHERE device_id = $1 AND owner_node = $2 AND generation = $3",
    )
    .bind(f.device_id)
    .bind(&f.node)
    .bind(f.generation)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE connections SET ended_at = now(), end_reason = $2 WHERE connection_id = $1 AND ended_at IS NULL",
    )
    .bind(f.connection_id)
    .bind(reason)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn baseline(tx: &mut Tx, device_id: Uuid) -> Result<Option<(i32, Uuid, Hex32)>> {
    let row: Option<(i32, Uuid, Vec<u8>)> = sqlx::query_as(
        "SELECT version, snapshot_id, root FROM baselines WHERE device_id = $1 ORDER BY version DESC LIMIT 1",
    )
    .bind(device_id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.and_then(|(v, s, r)| hex(Some(r)).map(|h| (v, s, h))))
}

async fn set_state(
    tx: &mut Tx,
    actor: &str,
    device_id: Uuid,
    from: SecurityState,
    to: SecurityState,
    why: &str,
) -> Result<()> {
    if from == to {
        return Ok(());
    }
    sqlx::query("UPDATE devices SET security_state = $2, state_changed_at = now() WHERE device_id = $1")
        .bind(device_id)
        .bind(to.as_str())
        .execute(&mut **tx)
        .await?;
    audit(
        tx,
        actor,
        Some(device_id),
        "state_changed",
        json!({ "from": from.as_str(), "to": to.as_str(), "reason": why }),
    )
    .await
}

/// Creeaza o comanda persistata (inainte de orice dispatch).
pub async fn insert_command(tx: &mut Tx, actor: &str, device_id: Uuid, action: &CommandAction) -> Result<Uuid> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO commands (command_id, device_id, action, policy_version, expires_at, created_by) \
         VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5), $6)",
    )
    .bind(id)
    .bind(device_id)
    .bind(Json(action))
    .bind(POLICY_VERSION)
    .bind(secs(COMMAND_TTL))
    .bind(actor)
    .execute(&mut **tx)
    .await?;
    audit(
        tx,
        actor,
        Some(device_id),
        "command_created",
        json!({ "command_id": id, "action": action.name() }),
    )
    .await?;
    Ok(id)
}

/// Stocul de incredere USB al unui endpoint (decizii ale administratorului).
pub async fn trusted_usb(tx: &mut Tx, device_id: Uuid) -> Result<Vec<TrustedUsb>> {
    type Row = (String, String, String, String, String, Vec<u8>, String, DateTime<Utc>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT stick, label, vendor_id, product_id, serial, content_root, approved_by, approved_at \
         FROM usb_trusted WHERE device_id = $1 ORDER BY approved_at",
    )
    .bind(device_id)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(stick, label, vendor_id, product_id, serial, root, approved_by, approved_at)| TrustedUsb {
                stick,
                label,
                vendor_id,
                product_id,
                serial,
                content_root: hex(Some(root)),
                approved_by,
                approved_at: Some(approved_at),
            },
        )
        .collect())
}

/// Heartbeat: timpul de receptie, radacina observata, coada si epoca AHPQ.
pub async fn record_heartbeat(db: &PgPool, f: &Fence, hb: &Heartbeat) -> Result<SecurityState> {
    let (mut tx, state) = fenced(db, f).await?;
    let base = baseline(&mut tx, f.device_id).await?;
    let matches = matches!((hb.observed_root, base), (Some(o), Some((_, _, b))) if o == b);
    type Recorded = (
        Option<Uuid>,
        Option<DateTime<Utc>>,
        Option<Uuid>,
        Option<DateTime<Utc>>,
        Option<String>,
    );
    let (lock_event, lock_since, iso_event, iso_since, iso_rule): Recorded = sqlx::query_as(
        "UPDATE devices SET last_heartbeat_at = now(), observed_root = $2, queue_depth = $3, dropped_events = $4, \
             verified_root_at = CASE WHEN $5 THEN now() ELSE verified_root_at END, usb_lockdown_reported = $6, \
             edr_flagged_processes = $7, edr_persistence_pending = $8, net_isolation_reported = $9 \
         WHERE device_id = $1 \
         RETURNING usb_lockdown_event, usb_lockdown_at, net_isolation_event, net_isolation_at, net_isolation_rule",
    )
    .bind(f.device_id)
    .bind(hb.observed_root.as_ref().map(bytes))
    .bind(hb.queue_depth as i64)
    .bind(hb.dropped_events as i64)
    .bind(matches)
    .bind(hb.usb_lockdown)
    .bind(i32::try_from(hb.flagged_processes).unwrap_or(i32::MAX))
    .bind(i32::try_from(hb.persistence_pending).unwrap_or(i32::MAX))
    .bind(hb.net_isolated)
    .fetch_one(&mut *tx)
    .await?;
    // Nodul este autoritatea lockdown-ului USB: daca il are inregistrat si agentul
    // spune ca nu il aplica (fara o ridicare ceruta), il reimpune.
    if let (Some(event_id), Some(since)) = (lock_event, lock_since) {
        let pending: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM commands WHERE device_id = $1 AND status IN ('pending', 'sent') \
             AND action->>'action' IN ('usb_lock', 'usb_unlock')",
        )
        .bind(f.device_id)
        .fetch_one(&mut *tx)
        .await?;
        if policy::reassert_usb_lockdown(true, hb.usb_lockdown, pending > 0) {
            insert_command(
                &mut tx,
                &f.node,
                f.device_id,
                &CommandAction::UsbLock { event_id, since },
            )
            .await?;
            audit(
                &mut tx,
                &f.node,
                Some(f.device_id),
                "usb_lockdown_reasserted",
                json!({ "event_id": event_id, "reason": "the agent reported no USB lockdown" }),
            )
            .await?;
        }
    }
    // Faza 3: la fel izolarea de retea (agentul o aplica, nodul o inregistreaza si o reimpune).
    // Revizie: heartbeat-ul spune si evenimentul izolarii agentului. Nodul ramane singura
    // autoritate: o reimpune daca agentul nu o aplica, o aliniaza la evenimentul lui daca
    // agentul o leaga de altul, si adopta (inregistreaza) o izolare pe care agentul o aplica
    // dar a carei detectie nu a ajuns la nod, ca sa o poata ridica in aceleasi conditii.
    let reported = hb.net_isolation.as_ref().filter(|_| hb.net_isolated);
    let pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM commands WHERE device_id = $1 AND status IN ('pending', 'sent') \
         AND action->>'action' IN ('net_isolate', 'net_release')",
    )
    .bind(f.device_id)
    .fetch_one(&mut *tx)
    .await?;
    let mut iso_event = iso_event;
    if let (Some(event_id), Some(since)) = (iso_event, iso_since) {
        if policy::reassert_net_isolation(
            Some(event_id),
            hb.net_isolated,
            reported.map(|r| r.event_id),
            pending > 0,
        ) {
            let rule_id = iso_rule.unwrap_or_else(|| "c2_connection".into());
            insert_command(
                &mut tx,
                &f.node,
                f.device_id,
                &CommandAction::NetIsolate {
                    event_id,
                    since,
                    rule_id,
                },
            )
            .await?;
            let reason = match reported {
                Some(r) => format!(
                    "the agent applies an isolation bound to another event ({}); bound to the node's record",
                    r.event_id
                ),
                None => "the agent reported no network isolation".to_string(),
            };
            audit(
                &mut tx,
                &f.node,
                Some(f.device_id),
                "net_isolation_reasserted",
                json!({ "event_id": event_id, "reason": reason }),
            )
            .await?;
        }
    } else if let Some(r) = reported {
        let lifted: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM commands WHERE device_id = $1 AND status = 'acked' \
             AND action->>'action' = 'net_release' AND action->>'event_id' = $2)",
        )
        .bind(f.device_id)
        .bind(r.event_id.to_string())
        .fetch_one(&mut *tx)
        .await?;
        if policy::adopt_net_isolation(false, Some(r.event_id), hb.queue_depth, lifted) && pending == 0 {
            let adopted = sqlx::query(
                "UPDATE devices SET net_isolation_at = $2, net_isolation_event = $3, net_isolation_rule = $4 \
                 WHERE device_id = $1 AND net_isolation_event IS NULL",
            )
            .bind(f.device_id)
            .bind(r.since)
            .bind(r.event_id)
            .bind(&r.rule_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if adopted == 1 {
                iso_event = Some(r.event_id);
                audit(
                    &mut tx,
                    &f.node,
                    Some(f.device_id),
                    "net_isolation_adopted",
                    json!({
                        "event_id": r.event_id,
                        "rule_id": r.rule_id,
                        "since": r.since,
                        "reason": "the agent applies a network isolation whose detection never reached the node; \
                                   recorded so that only the node lifts it, under the same conditions",
                    }),
                )
                .await?;
            }
        }
    }
    sqlx::query("UPDATE connections SET ahpq_epoch = $2 WHERE connection_id = $1")
        .bind(f.connection_id)
        .bind(hb.ahpq_epoch as i64)
        .execute(&mut *tx)
        .await?;
    // "Baseline aprobat si validat -> trusted": validarea poate sosi dupa aprobare.
    let mut state = state;
    if let Some((_, _, b)) = base {
        let open: i64 =
            sqlx::query_scalar("SELECT count(*) FROM incidents WHERE device_id = $1 AND resolved_at IS NULL")
                .bind(f.device_id)
                .fetch_one(&mut *tx)
                .await?;
        if policy::trusted_after_approval(state, hb.observed_root, b, open, iso_event.is_some()) {
            set_state(
                &mut tx,
                &f.node,
                f.device_id,
                state,
                SecurityState::Trusted,
                "baseline approved and validated",
            )
            .await?;
            state = SecurityState::Trusted;
        }
    }
    tx.commit().await?;
    Ok(state)
}

/// Eveniment: insert deduplicat; daca este nou, politica, incidentul,
/// schimbarea starii, comanda si auditul in aceeasi tranzactie.
/// Intoarce `true` pentru un eveniment nou.
pub async fn record_event(db: &PgPool, f: &Fence, occurred_at: DateTime<Utc>, ev: &SecurityEvent) -> Result<bool> {
    let (mut tx, state) = fenced(db, f).await?;
    let kind = match &ev.event {
        EventKind::FileIntegrity { .. } => "file_integrity",
        EventKind::ScanFailed { .. } => "scan_failed",
        EventKind::Usb { .. } => "usb",
        EventKind::Url { .. } => "url",
        EventKind::FileScan { .. } => "file_scan",
        EventKind::UsbScan { .. } => "usb_scan",
        EventKind::UsbRefused { .. } => "usb_refused",
        EventKind::QueueOverflow { .. } => "queue_overflow",
        EventKind::Behavior { .. } => "behavior",
        EventKind::NetRefused { .. } => "net_refused",
    };
    let inserted = sqlx::query(
        "INSERT INTO events (device_id, event_id, kind, payload, occurred_at, node, generation) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (device_id, event_id) DO NOTHING",
    )
    .bind(f.device_id)
    .bind(ev.event_id)
    .bind(kind)
    .bind(Json(&ev.event))
    .bind(occurred_at)
    .bind(&f.node)
    .bind(f.generation)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    if inserted {
        let open: Vec<String> =
            sqlx::query_scalar("SELECT kind FROM incidents WHERE device_id = $1 AND resolved_at IS NULL")
                .bind(f.device_id)
                .fetch_all(&mut *tx)
                .await?;
        let base = baseline(&mut tx, f.device_id).await?;
        let baseline_paths = match &base {
            Some((_, snapshot_id, _)) => sqlx::query_scalar("SELECT path FROM snapshot_files WHERE snapshot_id = $1")
                .bind(snapshot_id)
                .fetch_all(&mut *tx)
                .await?
                .into_iter()
                .collect(),
            None => Default::default(),
        };
        // Fisierele numite de incidentele comportamentale malitioase inca deschise (corelare).
        let behavior_paths = if open.iter().any(|k| k.starts_with("behavior_")) {
            sqlx::query_scalar(
                "SELECT p FROM incidents i JOIN events e ON e.device_id = i.device_id AND e.event_id = i.event_id, \
                 jsonb_array_elements_text(COALESCE(e.payload->'paths', '[]'::jsonb)) AS p \
                 WHERE i.device_id = $1 AND i.resolved_at IS NULL AND starts_with(i.kind, 'behavior_') \
                 AND e.payload->>'verdict' = 'malicious'",
            )
            .bind(f.device_id)
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .collect()
        } else {
            Default::default()
        };
        let view = DeviceView {
            state,
            baseline_root: base.map(|b| b.2),
            baseline_paths,
            open_incident_kinds: open,
            behavior_paths,
        };
        if let Decision::Incident { kind, new_state } = policy::decide(&view, &ev.event) {
            sqlx::query("INSERT INTO incidents (incident_id, device_id, event_id, kind) VALUES ($1, $2, $3, $4)")
                .bind(Uuid::new_v4())
                .bind(f.device_id)
                .bind(ev.event_id)
                .bind(&kind)
                .execute(&mut *tx)
                .await?;
            audit(
                &mut tx,
                &f.node,
                Some(f.device_id),
                "incident_opened",
                json!({ "kind": kind, "event_id": ev.event_id }),
            )
            .await?;
            set_state(&mut tx, &f.node, f.device_id, state, new_state, &kind).await?;
            if new_state == SecurityState::Quarantined && state != SecurityState::Quarantined {
                insert_command(&mut tx, &f.node, f.device_id, &CommandAction::Quarantine).await?;
            }
        }
        // Faza 2: un val vazut in mai multe scanari (de exemplu un proces lent, oprit la
        // jumatate) poate deschide incidente de fisier inaintea detectiei. Cele recente ale
        // caror fisiere sunt toate numite de o detectie malitioasa se inchid ca parte a ei:
        // un atac, un incident. Starea nu scade (escaladarea ramane).
        if let EventKind::Behavior {
            rule_id,
            verdict: BehaviorVerdict::Malicious,
            paths,
            ..
        } = &ev.event
            && !paths.is_empty()
        {
            let folded: Vec<(Uuid, String)> = sqlx::query_as(
                "UPDATE incidents i SET resolved_at = now(), resolved_by = $3 FROM events e \
                 WHERE i.device_id = $1 AND i.resolved_at IS NULL AND e.device_id = i.device_id \
                   AND e.event_id = i.event_id \
                   AND i.kind IN ('suspicious_file', 'malware_detected', 'unapproved_change') \
                   AND i.created_at > now() - make_interval(secs => $4) \
                   AND ((e.kind = 'file_scan' AND e.payload->>'path' = ANY($2)) \
                     OR (e.kind = 'file_integrity' AND NOT COALESCE((e.payload->>'truncated')::boolean, FALSE) \
                         AND jsonb_array_length(e.payload->'changes') > 0 \
                         AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(e.payload->'changes') c \
                                         WHERE NOT (c->>'path' = ANY($2))))) \
                 RETURNING i.incident_id, i.kind",
            )
            .bind(f.device_id)
            .bind(paths)
            .bind(format!(
                "policy v5: folded into the behavior_{rule_id} incident (same files, same attack)"
            ))
            .bind(policy::FOLD_WINDOW.as_secs_f64())
            .fetch_all(&mut *tx)
            .await?;
            if !folded.is_empty() {
                audit(
                    &mut tx,
                    &f.node,
                    Some(f.device_id),
                    "incidents_folded",
                    json!({
                        "event_id": ev.event_id,
                        "rule_id": rule_id,
                        "incidents": folded.iter().map(|(id, kind)| json!({ "incident_id": id, "kind": kind })).collect::<Vec<_>>(),
                    }),
                )
                .await?;
            }
        }
        // Lockdown-ul USB declansat de agent (stick malitios scos automat): nodul il
        // inregistreaza; de acum numai nodul il poate ridica.
        match &ev.event {
            EventKind::UsbScan { lockdown: true, .. } => {
                let engaged = sqlx::query(
                    "UPDATE devices SET usb_lockdown_at = $2, usb_lockdown_event = $3 \
                     WHERE device_id = $1 AND usb_lockdown_event IS NULL",
                )
                .bind(f.device_id)
                .bind(occurred_at)
                .bind(ev.event_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if engaged == 1 {
                    audit(
                        &mut tx,
                        &f.node,
                        Some(f.device_id),
                        "usb_lockdown_engaged",
                        json!({ "event_id": ev.event_id, "since": occurred_at }),
                    )
                    .await?;
                }
            }
            // Faza 3: o detectie de retea malitioasa izoleaza gazda; agentul a aplicat-o deja,
            // nodul o inregistreaza (prima ramane) si de acum numai el o poate ridica.
            EventKind::Behavior { rule_id, verdict, .. } if isolating_rule(rule_id, *verdict) => {
                let engaged = sqlx::query(
                    "UPDATE devices SET net_isolation_at = $2, net_isolation_event = $3, net_isolation_rule = $4 \
                     WHERE device_id = $1 AND net_isolation_event IS NULL",
                )
                .bind(f.device_id)
                .bind(occurred_at)
                .bind(ev.event_id)
                .bind(rule_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if engaged == 1 {
                    audit(
                        &mut tx,
                        &f.node,
                        Some(f.device_id),
                        "net_isolation_engaged",
                        json!({ "event_id": ev.event_id, "rule_id": rule_id, "since": occurred_at }),
                    )
                    .await?;
                }
            }
            EventKind::NetRefused {
                process,
                remote,
                outcome,
                isolation_event,
                ..
            } => {
                audit(
                    &mut tx,
                    &f.node,
                    Some(f.device_id),
                    "net_connection_refused",
                    json!({
                        "event_id": ev.event_id,
                        "pid": process.pid,
                        "start_time": process.start_time,
                        "cmdline": process.cmdline,
                        "remote": remote,
                        "outcome": outcome,
                        "isolation_event": isolation_event,
                    }),
                )
                .await?;
            }
            EventKind::UsbRefused {
                device,
                label,
                lockdown_event,
                ..
            } => {
                audit(
                    &mut tx,
                    &f.node,
                    Some(f.device_id),
                    "usb_attach_refused",
                    json!({
                        "event_id": ev.event_id,
                        "label": label,
                        "vendor_id": device.vendor_id,
                        "product_id": device.product_id,
                        "serial": device.serial,
                        "lockdown_event": lockdown_event,
                    }),
                )
                .await?;
            }
            _ => {}
        }
        // v3: un fisier nou curat pe un dispozitiv trusted -> snapshot cerut; nodul il
        // aproba automat numai daca trece verificarea din `auto_approve`.
        if let EventKind::FileScan {
            verdict: FileVerdict::Clean,
            path,
            ..
        } = &ev.event
            && state == SecurityState::Trusted
            && view.baseline_root.is_some()
            && !view.baseline_paths.contains(path)
        {
            let open: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM commands WHERE device_id = $1 AND status IN ('pending', 'sent') \
                 AND action->>'action' = 'request_snapshot'",
            )
            .bind(f.device_id)
            .fetch_one(&mut *tx)
            .await?;
            if open == 0 {
                insert_command(&mut tx, &f.node, f.device_id, &CommandAction::RequestSnapshot).await?;
            }
        }
    }
    tx.commit().await?;
    telemetry(
        db,
        None,
        &f.node,
        Some(f.device_id),
        Some(f.connection_id),
        "security_event",
        json!({ "event_id": ev.event_id, "occurred_at": occurred_at, "duplicate": !inserted, "event": &ev.event }),
    )
    .await;
    Ok(inserted)
}

/// Rezultatul unei comenzi.
pub async fn record_command_result(db: &PgPool, f: &Fence, r: &CommandResult) -> Result<()> {
    let (mut tx, _) = fenced(db, f).await?;
    let status = if r.outcome == CommandOutcome::Ok {
        "acked"
    } else {
        "failed"
    };
    let updated: Option<Json<CommandAction>> = sqlx::query_scalar(
        "UPDATE commands SET status = $3, completed_at = now(), detail = $4 \
         WHERE command_id = $1 AND device_id = $2 AND status IN ('pending', 'sent') RETURNING action",
    )
    .bind(r.command_id)
    .bind(f.device_id)
    .bind(status)
    .bind(&r.detail)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(Json(action)) = updated {
        audit(
            &mut tx,
            &f.node,
            Some(f.device_id),
            "command_result",
            json!({ "command_id": r.command_id, "status": status }),
        )
        .await?;
        // EDR-lite (faza 2): rezultatul unui ordin de oprire sau de indepartare a persistentei.
        match &action {
            CommandAction::KillProcess {
                pid,
                start_time,
                event_id,
            } => {
                audit(
                    &mut tx,
                    &f.node,
                    Some(f.device_id),
                    if r.outcome == CommandOutcome::Ok {
                        "process_killed"
                    } else {
                        "process_kill_refused"
                    },
                    json!({ "command_id": r.command_id, "pid": pid, "start_time": start_time, "event_id": event_id,
                            "outcome": status, "detail": r.detail }),
                )
                .await?;
            }
            CommandAction::RemovePersistence { event_id, paths } => {
                audit(
                    &mut tx,
                    &f.node,
                    Some(f.device_id),
                    "persistence_removed",
                    json!({ "command_id": r.command_id, "event_id": event_id, "paths": paths,
                            "outcome": status, "detail": r.detail }),
                )
                .await?;
            }
            _ => {}
        }
        // Faza 3: agentul a ridicat izolarea de retea ceruta de nod.
        if let (CommandAction::NetRelease { event_id }, CommandOutcome::Ok) = (&action, r.outcome) {
            let lifted = sqlx::query(
                "UPDATE devices SET net_isolation_at = NULL, net_isolation_event = NULL, net_isolation_rule = NULL \
                 WHERE device_id = $1 AND net_isolation_event = $2",
            )
            .bind(f.device_id)
            .bind(event_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if lifted == 1 {
                audit(
                    &mut tx,
                    &f.node,
                    Some(f.device_id),
                    "net_isolation_lifted",
                    json!({ "event_id": event_id, "command_id": r.command_id, "detail": r.detail }),
                )
                .await?;
            }
        }
        // Agentul a ridicat lockdown-ul cerut de nod: comunicarea USB este din nou permisa.
        if let (CommandAction::UsbUnlock { event_id }, CommandOutcome::Ok) = (action, r.outcome) {
            let lifted = sqlx::query(
                "UPDATE devices SET usb_lockdown_at = NULL, usb_lockdown_event = NULL \
                 WHERE device_id = $1 AND usb_lockdown_event = $2",
            )
            .bind(f.device_id)
            .bind(event_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if lifted == 1 {
                audit(
                    &mut tx,
                    &f.node,
                    Some(f.device_id),
                    "usb_lockdown_lifted",
                    json!({ "event_id": event_id, "command_id": r.command_id, "detail": r.detail }),
                )
                .await?;
            }
        }
    }
    tx.commit().await?;
    Ok(())
}

/// Comenzile scadente pentru generatia curenta: expirate marcate, restul
/// marcate `sent` cu generatia curenta inainte de dispatch (acelasi ID la retransmitere).
pub async fn due_commands(db: &PgPool, f: &Fence) -> Result<Vec<Command>> {
    let (mut tx, _) = fenced(db, f).await?;
    sqlx::query(
        "UPDATE commands SET status = 'expired', completed_at = now() \
         WHERE device_id = $1 AND status IN ('pending', 'sent') AND expires_at <= now()",
    )
    .bind(f.device_id)
    .execute(&mut *tx)
    .await?;
    let rows: Vec<(Uuid, Json<CommandAction>, DateTime<Utc>, i32)> = sqlx::query_as(
        "UPDATE commands SET status = 'sent', generation = $2, sent_at = now() \
         WHERE command_id IN (SELECT command_id FROM commands WHERE device_id = $1 AND status IN ('pending', 'sent') \
                              AND (generation IS NULL OR generation <> $2) ORDER BY created_at LIMIT 16) \
         RETURNING command_id, action, expires_at, policy_version",
    )
    .bind(f.device_id)
    .bind(f.generation)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut out: Vec<Command> = rows
        .into_iter()
        .map(|(command_id, action, expires_at, policy_version)| Command {
            command_id,
            expires_at,
            policy_version,
            generation: f.generation,
            action: action.0,
        })
        .collect();
    out.sort_by_key(|c| c.expires_at);
    Ok(out)
}

/// Fisierele unui snapshot complet, pentru restaurare (manifest + blob).
pub async fn snapshot_entries(db: &PgPool, snapshot_id: Uuid) -> Result<Vec<ManifestEntry>> {
    let rows: Vec<(String, i64, Vec<u8>)> =
        sqlx::query_as("SELECT path, size, file_hash FROM snapshot_files WHERE snapshot_id = $1")
            .bind(snapshot_id)
            .fetch_all(db)
            .await?;
    let entries = rows
        .into_iter()
        .map(|(path, size, h)| ManifestEntry {
            path,
            size: size as u64,
            file_hash: hex(Some(h)).unwrap_or(Hex32([0; 32])),
        })
        .collect();
    Ok(Manifest::new(entries)?.entries().to_vec())
}

/// Continutul unui blob, verificat inainte de trimitere.
pub async fn blob(db: &PgPool, h: &Hex32) -> Result<Vec<u8>> {
    let content: Vec<u8> = sqlx::query_scalar("SELECT content FROM blobs WHERE file_hash = $1")
        .bind(bytes(h))
        .fetch_one(db)
        .await?;
    if file_hash(&content) != h.0 {
        return Err(NodeError::Refused("stored blob does not match its hash".into()));
    }
    Ok(content)
}

/// Inceputul unui snapshot propus.
pub async fn snapshot_begin(db: &PgPool, f: &Fence, p: &BaselineProposal) -> Result<()> {
    let (mut tx, _) = fenced(db, f).await?;
    sqlx::query(
        "INSERT INTO snapshots (snapshot_id, device_id, command_id, status, root, file_count, total_size) \
         SELECT $1, $2, c.command_id, 'uploading', $4, $5, $6 FROM (SELECT $3::uuid AS id) x \
         LEFT JOIN commands c ON c.command_id = x.id AND c.device_id = $2 \
         ON CONFLICT (snapshot_id) DO NOTHING",
    )
    .bind(p.snapshot_id)
    .bind(f.device_id)
    .bind(p.command_id)
    .bind(bytes(&p.root))
    .bind(p.file_count as i32)
    .bind(p.total_size as i64)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// O bucata de snapshot in staging (idempotent la retransmitere).
pub async fn snapshot_chunk(db: &PgPool, f: &Fence, snapshot_id: Uuid, c: &FileChunk) -> Result<()> {
    let (mut tx, _) = fenced(db, f).await?;
    let snap: Option<(bool, i64, i32)> = sqlx::query_as(
        "SELECT status = 'uploading', total_size, file_count FROM snapshots WHERE snapshot_id = $1 AND device_id = $2 FOR UPDATE",
    )
    .bind(snapshot_id)
    .bind(f.device_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((true, total_size, file_count)) = snap else {
        return Err(NodeError::Refused("chunk for unknown or closed snapshot".into()));
    };
    // Staging bounded de propunere: octeti si fisiere declarate.
    let (staged, paths, known): (i64, i64, bool) = sqlx::query_as(
        "SELECT COALESCE(SUM(length(data)), 0)::int8, COUNT(DISTINCT path), BOOL_OR(path = $2) IS TRUE \
         FROM upload_chunks WHERE snapshot_id = $1",
    )
    .bind(snapshot_id)
    .bind(&c.path)
    .fetch_one(&mut *tx)
    .await?;
    if staged + c.data.0.len() as i64 > total_size || (!known && paths + 1 > i64::from(file_count)) {
        return Err(NodeError::Refused("snapshot upload exceeds its proposal".into()));
    }
    sqlx::query(
        "INSERT INTO upload_chunks (snapshot_id, path, file_size, file_hash, chunk_offset, data) \
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
    )
    .bind(snapshot_id)
    .bind(&c.path)
    .bind(c.size as i64)
    .bind(bytes(&c.file_hash))
    .bind(c.offset as i64)
    .bind(&c.data.0)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Verifica toate bucatile si hash-urile, recalculeaza radacina si publica
/// snapshot-ul atomic. Orice nepotrivire il marcheaza `failed` (nerestaurabil).
/// Politica v3: aproba automat un snapshot care difera de baseline-ul aprobat
/// numai prin fisiere noi analizate `clean` de agent (aceeasi cale si acelasi
/// SHA-256). Un fisier aprobat modificat sau sters nu se aproba niciodata
/// automat; dispozitivul trebuie sa fie `trusted`. v5: nici un fisier numit de o
/// detectie comportamentala de dupa aprobarea baseline-ului. Intoarce versiunea
/// noua si fisierele adaugate.
async fn auto_approve(
    tx: &mut Tx,
    node: &str,
    device_id: Uuid,
    state: SecurityState,
    snapshot_id: Uuid,
    manifest: &Manifest,
) -> Result<Option<(i32, Vec<String>)>> {
    if state != SecurityState::Trusted {
        return Ok(None);
    }
    let Some((_, base_snapshot, _)) = baseline(tx, device_id).await? else {
        return Ok(None);
    };
    let approved: Vec<(String, i64, Vec<u8>)> =
        sqlx::query_as("SELECT path, size, file_hash FROM snapshot_files WHERE snapshot_id = $1")
            .bind(base_snapshot)
            .fetch_all(&mut **tx)
            .await?;
    let now: std::collections::HashMap<&str, &ManifestEntry> =
        manifest.entries().iter().map(|e| (e.path.as_str(), e)).collect();
    let unchanged = approved.iter().all(|(p, size, h)| {
        now.get(p.as_str())
            .is_some_and(|e| e.size as i64 == *size && e.file_hash.0.as_slice() == h.as_slice())
    });
    let known: std::collections::HashSet<&str> = approved.iter().map(|(p, _, _)| p.as_str()).collect();
    let added: Vec<&ManifestEntry> = manifest
        .entries()
        .iter()
        .filter(|e| !known.contains(e.path.as_str()))
        .collect();
    if !unchanged || added.is_empty() {
        return Ok(None);
    }
    // v5: un fisier numit de o detectie comportamentala (scris in timpul unui val de
    // ransomware, de exemplu) nu intra niciodata automat in baseline.
    for e in &added {
        let named: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM events WHERE device_id = $1 AND kind = 'behavior' \
             AND jsonb_exists(COALESCE(payload->'paths', '[]'::jsonb), $2) \
             AND received_at > COALESCE((SELECT max(at) FROM audit_log WHERE device_id = $1 AND action = 'lab_reset'), '-infinity') \
             AND received_at >= (SELECT approved_at FROM baselines WHERE device_id = $1 ORDER BY version DESC LIMIT 1))",
        )
        .bind(device_id)
        .bind(&e.path)
        .fetch_one(&mut **tx)
        .await?;
        if named {
            audit(
                tx,
                node,
                Some(device_id),
                "baseline_auto_approval_refused",
                json!({ "snapshot_id": snapshot_id, "path": e.path, "reason": "named by a behavior detection" }),
            )
            .await?;
            return Ok(None);
        }
    }
    for e in &added {
        let clean: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM events WHERE device_id = $1 AND kind = 'file_scan' \
             AND payload->>'path' = $2 AND payload->>'sha256' = $3 AND payload->>'verdict' = 'clean')",
        )
        .bind(device_id)
        .bind(&e.path)
        .bind(e.file_hash.to_hex())
        .fetch_one(&mut **tx)
        .await?;
        if !clean {
            return Ok(None);
        }
    }
    let root = Hex32(manifest.root());
    let version: i32 = sqlx::query_scalar(
        "INSERT INTO baselines (device_id, version, snapshot_id, root, approved_by) \
         SELECT $1, COALESCE(MAX(version), 0) + 1, $2, $3, $4 FROM baselines WHERE device_id = $1 RETURNING version",
    )
    .bind(device_id)
    .bind(snapshot_id)
    .bind(bytes(&root))
    .bind(format!("policy v{POLICY_VERSION} (clean new files) on {node}"))
    .fetch_one(&mut **tx)
    .await?;
    let paths: Vec<String> = added.iter().map(|e| e.path.clone()).collect();
    audit(
        tx,
        node,
        Some(device_id),
        "baseline_approved",
        json!({ "version": version, "snapshot_id": snapshot_id, "root": root, "by_policy": true, "added": paths }),
    )
    .await?;
    Ok(Some((version, paths)))
}

pub async fn snapshot_commit(db: &PgPool, f: &Fence, c: &SnapshotCommit) -> Result<Hex32> {
    let (mut tx, state) = fenced(db, f).await?;
    let verdict = verify_upload(&mut tx, f.device_id, c).await;
    match verdict {
        Ok((manifest, contents)) => {
            for (e, data) in manifest.entries().iter().zip(contents) {
                sqlx::query("INSERT INTO blobs (file_hash, size, content) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
                    .bind(bytes(&e.file_hash))
                    .bind(e.size as i64)
                    .bind(data)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query("INSERT INTO snapshot_files (snapshot_id, path, size, file_hash) VALUES ($1, $2, $3, $4)")
                    .bind(c.snapshot_id)
                    .bind(&e.path)
                    .bind(e.size as i64)
                    .bind(bytes(&e.file_hash))
                    .execute(&mut *tx)
                    .await?;
            }
            sqlx::query("UPDATE snapshots SET status = 'complete', completed_at = now() WHERE snapshot_id = $1")
                .bind(c.snapshot_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM upload_chunks WHERE snapshot_id = $1")
                .bind(c.snapshot_id)
                .execute(&mut *tx)
                .await?;
            let root = Hex32(manifest.root());
            audit(
                &mut tx,
                &f.node,
                Some(f.device_id),
                "snapshot_complete",
                json!({ "snapshot_id": c.snapshot_id, "root": root }),
            )
            .await?;
            if let Some((version, added)) =
                auto_approve(&mut tx, &f.node, f.device_id, state, c.snapshot_id, &manifest).await?
            {
                tracing::info!(device = %f.device_id, version, ?added, "baseline approved by policy");
            }
            tx.commit().await?;
            Ok(root)
        }
        Err(reason) => {
            drop(tx);
            let (mut tx, _) = fenced(db, f).await?;
            sqlx::query(
                "UPDATE snapshots SET status = 'failed', failure = $2 WHERE snapshot_id = $1 AND device_id = $3",
            )
            .bind(c.snapshot_id)
            .bind(&reason)
            .bind(f.device_id)
            .execute(&mut *tx)
            .await?;
            sqlx::query("DELETE FROM upload_chunks WHERE snapshot_id = $1")
                .bind(c.snapshot_id)
                .execute(&mut *tx)
                .await?;
            audit(
                &mut tx,
                &f.node,
                Some(f.device_id),
                "snapshot_failed",
                json!({ "snapshot_id": c.snapshot_id, "reason": reason }),
            )
            .await?;
            tx.commit().await?;
            Err(NodeError::Refused(reason))
        }
    }
}

#[derive(sqlx::FromRow)]
struct ChunkRow {
    path: String,
    file_size: i64,
    file_hash: Vec<u8>,
    chunk_offset: i64,
    data: Vec<u8>,
}

async fn verify_upload(
    tx: &mut Tx,
    device_id: Uuid,
    c: &SnapshotCommit,
) -> std::result::Result<(Manifest, Vec<Vec<u8>>), String> {
    let snap: Option<(String, Vec<u8>, i32)> =
        sqlx::query_as("SELECT status, root, file_count FROM snapshots WHERE snapshot_id = $1 AND device_id = $2")
            .bind(c.snapshot_id)
            .bind(device_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| e.to_string())?;
    let Some((status, root, count)) = snap else {
        return Err("unknown snapshot".into());
    };
    if status != "uploading" || hex(Some(root)) != Some(c.root) || count as u32 != c.file_count {
        return Err("commit does not match the proposal".into());
    }
    let rows: Vec<ChunkRow> = sqlx::query_as(
        "SELECT path, file_size, file_hash, chunk_offset, data FROM upload_chunks WHERE snapshot_id = $1 ORDER BY path, chunk_offset",
    )
    .bind(c.snapshot_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| e.to_string())?;
    let mut files: BTreeMap<String, (u64, Hex32, Vec<u8>)> = BTreeMap::new();
    for r in rows {
        let h = hex(Some(r.file_hash)).ok_or("bad hash")?;
        let size = r.file_size as u64;
        let entry = files.entry(r.path.clone()).or_insert_with(|| (size, h, Vec::new()));
        if entry.0 != size || entry.1 != h || r.chunk_offset as usize != entry.2.len() {
            return Err(format!("{}: inconsistent or non-contiguous chunks", r.path));
        }
        entry.2.extend_from_slice(&r.data);
    }
    let mut entries = Vec::with_capacity(files.len());
    let mut contents = Vec::with_capacity(files.len());
    for (path, (size, h, data)) in files {
        if data.len() as u64 != size || file_hash(&data) != h.0 {
            return Err(format!("{path}: content does not match size/hash"));
        }
        entries.push(ManifestEntry {
            path,
            size,
            file_hash: h,
        });
        contents.push(data);
    }
    let manifest = Manifest::new(entries).map_err(|e| e.to_string())?;
    if manifest.len() as u32 != c.file_count || manifest.root() != c.root.0 {
        return Err("recomputed Merkle root does not match".into());
    }
    // Ordinea `entries()` (dupa octeti) coincide cu ordinea BTreeMap (dupa octeti UTF-8).
    Ok((manifest, contents))
}

/// Rezultatul restaurarii: verificat numai daca radacina recalculata de agent
/// este exact radacina aprobata a comenzii. Starea ramane `recovering`.
pub async fn record_restore_result(db: &PgPool, f: &Fence, r: &RestoreResult) -> Result<bool> {
    let (mut tx, _) = fenced(db, f).await?;
    let cmd: Option<(Json<CommandAction>, String)> =
        sqlx::query_as("SELECT action, status FROM commands WHERE command_id = $1 AND device_id = $2 FOR UPDATE")
            .bind(r.command_id)
            .bind(f.device_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((Json(CommandAction::Restore { root, .. }), status)) = cmd else {
        return Err(NodeError::Refused("restore result for unknown command".into()));
    };
    let verified = r.verified && r.root == root && status == "sent";
    sqlx::query("UPDATE commands SET status = $2, completed_at = now(), detail = $3 WHERE command_id = $1")
        .bind(r.command_id)
        .bind(if verified { "acked" } else { "failed" })
        .bind(&r.detail)
        .execute(&mut *tx)
        .await?;
    if verified {
        sqlx::query(
            "UPDATE devices SET restore_verified_at = now(), verified_root_at = now(), observed_root = $2 WHERE device_id = $1",
        )
        .bind(f.device_id)
        .bind(bytes(&r.root))
        .execute(&mut *tx)
        .await?;
    }
    for path in &r.removed {
        audit(
            &mut tx,
            &f.node,
            Some(f.device_id),
            "restore_removed_file",
            json!({ "command_id": r.command_id, "path": path }),
        )
        .await?;
    }
    audit(
        &mut tx,
        &f.node,
        Some(f.device_id),
        if verified { "restore_verified" } else { "restore_failed" },
        json!({
            "command_id": r.command_id,
            "root": r.root,
            "removed_total": r.removed_total,
            "removed_reported": r.removed.len(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(verified)
}
