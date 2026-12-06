//! Snapshot propus si restaurare verificata (etapa 4).
//!
//! Snapshot: fisierele se copiaza in starea agentului, iar manifestul se
//! construieste din aceiasi octeti; apoi se trimit propunerea, bucatile de
//! cel mult 32 KiB si commit-ul. Serverul verifica totul si publica atomic.
//!
//! Restaurare: numai dintr-o versiune aprobata si numai in directorul demo.
//! Bucatile se scriu in staging, fiecare fisier se verifica dupa hash, apoi:
//! copie de incident a starii curente, scriere atomica per fisier (temporar,
//! `fsync`, `rename`), stergerea fisierelor suplimentare (raportata), si
//! recalcularea manifestului intregului director. Restaurarea nu este atomica
//! la nivel de director: jurnalul SQLite permite reluarea dupa restart, iar
//! dispozitivul ramane blocat pana la reintegrarea administrativa.

use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;

use ahpq_transport::NodeHandle;
use security_common::admin::{ScanTrace, TraceCause};
use security_common::fsafe::SafeDir;
use security_common::limits::{MAX_CHUNK, MAX_FILE_SIZE, MAX_REPORTED_CHANGES};
use security_common::link;
use security_common::merkle::{Manifest, ManifestEntry, file_hash};
use security_common::msg::{
    BaselineProposal, Body, ChunkData, CommandOutcome, Envelope, FileChunk, Hex32, RestoreChunk, RestoreResult,
    SnapshotChunk, SnapshotCommit,
};
use security_common::snapshot;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::Agent;
use crate::error::{AgentError, Result};

async fn send(agent: &Agent, node: &NodeHandle, body: Body) -> Result<()> {
    link::send(node, &Envelope::new(agent.device_id(), body)).await?;
    Ok(())
}

fn blocking_err(e: tokio::task::JoinError) -> AgentError {
    AgentError::Protocol(format!("blocking task: {e}"))
}

/// Trimite un fisier in bucati (un fisier gol are o singura bucata goala).
fn chunks(entry: &ManifestEntry, data: &[u8]) -> Vec<FileChunk> {
    let mut out = Vec::new();
    let mut offset = 0;
    loop {
        let end = (offset + MAX_CHUNK).min(data.len());
        out.push(FileChunk {
            path: entry.path.clone(),
            size: entry.size,
            file_hash: entry.file_hash,
            offset: offset as u64,
            data: ChunkData(data[offset..end].to_vec()),
        });
        offset = end;
        if offset >= data.len() {
            return out;
        }
    }
}

/// Executa `RequestSnapshot`.
pub async fn upload_snapshot(agent: &Agent, node: &NodeHandle, command_id: Uuid) -> Result<String> {
    let snapshot_id = Uuid::new_v4();
    let staging = agent.state_path("snapshots").join(snapshot_id.to_string());
    let manifest = {
        let _guard = agent.dir_lock.lock().await;
        let (dir, st) = (agent.cfg.monitored_dir.clone(), staging.clone());
        tokio::task::spawn_blocking(move || -> security_common::Result<Manifest> {
            std::fs::create_dir_all(&st)?;
            snapshot::scan(&SafeDir::open(&dir)?, |e, data| {
                std::fs::write(st.join(e.file_hash.to_hex()), data)?;
                Ok(())
            })
        })
        .await
        .map_err(blocking_err)??
    };
    let root = Hex32(manifest.root());
    let result = async {
        send(
            agent,
            node,
            Body::BaselineProposal(BaselineProposal {
                snapshot_id,
                command_id,
                root,
                file_count: manifest.len() as u32,
                total_size: manifest.total_size(),
            }),
        )
        .await?;
        for e in manifest.entries() {
            let data = std::fs::read(staging.join(e.file_hash.to_hex()))?;
            if file_hash(&data) != e.file_hash.0 {
                return Err(AgentError::Protocol(format!("{}: staged copy changed", e.path)));
            }
            for chunk in chunks(e, &data) {
                send(agent, node, Body::SnapshotChunk(SnapshotChunk { snapshot_id, chunk })).await?;
            }
        }
        send(
            agent,
            node,
            Body::SnapshotCommit(SnapshotCommit {
                snapshot_id,
                root,
                file_count: manifest.len() as u32,
            }),
        )
        .await
    }
    .await;
    let _ = std::fs::remove_dir_all(&staging);
    result?;
    Ok(format!(
        "snapshot {snapshot_id} proposed: {} files, root {root}",
        manifest.len()
    ))
}

/// Specificatia unei restaurari (din comanda).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RestoreSpec {
    /// Snapshot-ul aprobat.
    pub snapshot_id: Uuid,
    /// Versiunea baseline.
    pub version: i32,
    /// Radacina asteptata.
    pub root: Hex32,
    /// Fisiere.
    pub file_count: u32,
    /// Octeti.
    pub total_size: u64,
}

pub(crate) fn staging_dir(agent: &Agent, command_id: Uuid) -> PathBuf {
    agent.state_path("restore").join(command_id.to_string())
}

/// Incepe (sau reia) o restaurare. Daca toate fisierele au fost deja primite
/// (restart in timpul aplicarii), aplica imediat.
pub async fn begin_restore(agent: &Agent, node: &NodeHandle, command_id: Uuid, spec: RestoreSpec) -> Result<()> {
    if agent.store.restore_job(command_id).await?.is_none() {
        agent
            .store
            .set_restore_job(command_id, &serde_json::to_string(&spec)?, "receiving")
            .await?;
        tracing::info!(command = %command_id, version = spec.version, "restore started");
    }
    maybe_apply(agent, node, command_id).await
}

/// O bucata de restaurare (idempotenta la retransmitere).
pub async fn on_chunk(agent: &Agent, node: &NodeHandle, rc: RestoreChunk) -> Result<()> {
    let Some((_, phase)) = agent.store.restore_job(rc.command_id).await? else {
        return Err(AgentError::Protocol("restore chunk without a restore command".into()));
    };
    if phase != "receiving" {
        return Ok(());
    }
    let c = rc.chunk;
    let hash_hex = c.file_hash.to_hex();
    let received = agent
        .store
        .restore_progress(rc.command_id, &c.path, c.size, &hash_hex)
        .await?;
    if c.size > 0 && received < c.size {
        if c.offset < received {
            return Ok(());
        }
        if c.offset != received {
            return Err(AgentError::Protocol(format!("{}: gap in restore stream", c.path)));
        }
        let dir = staging_dir(agent, rc.command_id);
        std::fs::create_dir_all(&dir)?;
        let part = dir.join(format!("{hash_hex}.part"));
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&part)?;
        f.seek(SeekFrom::Start(c.offset))?;
        f.write_all(&c.data.0)?;
        f.sync_all()?;
        let now = received + c.data.0.len() as u64;
        if now == c.size {
            let data = std::fs::read(&part)?;
            if data.len() as u64 != c.size || file_hash(&data) != c.file_hash.0 {
                let _ = std::fs::remove_file(&part);
                agent.store.set_restore_received(rc.command_id, &c.path, 0).await?;
                return Err(AgentError::Protocol(format!(
                    "{}: restored blob does not match its hash",
                    c.path
                )));
            }
            std::fs::rename(&part, dir.join(&hash_hex))?;
        }
        agent.store.set_restore_received(rc.command_id, &c.path, now).await?;
    }
    maybe_apply(agent, node, rc.command_id).await
}

async fn maybe_apply(agent: &Agent, node: &NodeHandle, command_id: Uuid) -> Result<()> {
    let Some((spec_json, phase)) = agent.store.restore_job(command_id).await? else {
        return Ok(());
    };
    if phase == "done" {
        return Ok(());
    }
    let spec: RestoreSpec = serde_json::from_str(&spec_json)?;
    let files = agent.store.restore_files(command_id).await?;
    let complete = files.len() == spec.file_count as usize
        && files.iter().all(|(_, size, _, got)| got >= size)
        && files.iter().map(|f| f.1).sum::<u64>() == spec.total_size;
    if !complete {
        return Ok(());
    }
    agent.store.set_restore_job(command_id, &spec_json, "applying").await?;
    let entries = files
        .into_iter()
        .map(|(path, size, h, _)| {
            Ok(ManifestEntry {
                path,
                size,
                file_hash: Hex32::from_hex(&h)?,
            })
        })
        .collect::<security_common::Result<Vec<_>>>()?;
    let applied = {
        let _guard = agent.dir_lock.lock().await;
        let (monitored, staging, incidents) = (
            agent.cfg.monitored_dir.clone(),
            staging_dir(agent, command_id),
            agent.state_path("incidents").join(command_id.to_string()),
        );
        let expected = spec.root;
        let applied = tokio::task::spawn_blocking(move || apply(&monitored, &staging, &incidents, entries, expected))
            .await
            .map_err(blocking_err)?;
        // Continutul restaurat este cel aprobat, verificat dupa hash: devine ultimul
        // manifest observat (fara o noua analiza) si lasa o urma pentru consola.
        if let Ok((root, _, after)) = &applied
            && *root == spec.root
        {
            record_restore(agent, after).await?;
        }
        applied
    };
    let result = match applied {
        Ok((root, removed, _)) => {
            for path in &removed {
                tracing::info!(command = %command_id, path, "extra file removed from the demo directory");
            }
            let detail = format!(
                "restored baseline v{} ({} files, {} extra removed); incident copy kept in state/incidents/{command_id}",
                spec.version,
                spec.file_count,
                removed.len()
            );
            RestoreResult {
                command_id,
                root,
                verified: root == spec.root,
                removed_total: removed.len() as u32,
                removed: removed.into_iter().take(MAX_REPORTED_CHANGES).collect(),
                detail,
            }
        }
        Err(e) => {
            tracing::warn!(command = %command_id, error = %e, "restore failed");
            RestoreResult {
                command_id,
                root: Hex32([0; 32]),
                verified: false,
                removed: Vec::new(),
                removed_total: 0,
                detail: e.to_string().chars().take(500).collect(),
            }
        }
    };
    tracing::info!(command = %command_id, verified = result.verified, root = %result.root, "restore finished");
    agent.store.set_restore_job(command_id, &spec_json, "done").await?;
    let outcome = if result.verified {
        CommandOutcome::Ok
    } else {
        CommandOutcome::Failed
    };
    agent
        .store
        .save_command_result(command_id, outcome, &serde_json::to_string(&result)?)
        .await?;
    let _ = std::fs::remove_dir_all(staging_dir(agent, command_id));
    agent.rescan.notify_one();
    send(agent, node, Body::RestoreResult(result)).await
}

/// Dupa o restaurare verificata: ultimul manifest observat si urma `Restore`.
async fn record_restore(agent: &Agent, after: &Manifest) -> Result<()> {
    let previous: Option<Manifest> = agent
        .store
        .last_manifest()
        .await?
        .and_then(|j| serde_json::from_str(&j).ok());
    agent.store.set_last_manifest(&serde_json::to_string(after)?).await?;
    agent.set_root(Some(Hex32(after.root())));
    let mut changes = after.diff(previous.as_ref().unwrap_or(&Manifest::default()));
    changes.truncate(MAX_REPORTED_CHANGES);
    let trace = ScanTrace {
        id: Uuid::new_v4(),
        at: chrono::Utc::now(),
        previous: previous.as_ref().map(crate::fim::view),
        observed: crate::fim::view(after),
        after_containment: None,
        changes,
        analyses: Vec::new(),
        integrity_event: None,
        manifest_us: 0,
        cause: TraceCause::Restore,
        media: None,
        behavior: None,
        refused: None,
    };
    if let Err(e) = agent.store.push_trace(&trace).await {
        tracing::warn!(error = %e, "restore trace not stored");
    }
    Ok(())
}

/// Aplicarea efectiva (blocanta). Intoarce radacina recalculata a intregului
/// director, fisierele suplimentare sterse si manifestul rezultat.
fn apply(
    monitored: &std::path::Path,
    staging: &std::path::Path,
    incidents: &std::path::Path,
    entries: Vec<ManifestEntry>,
    expected: Hex32,
) -> security_common::Result<(Hex32, Vec<String>, Manifest)> {
    let manifest = Manifest::new(entries)?;
    if manifest.root() != expected.0 {
        return Err(security_common::Error::Invalid(
            "received manifest does not match the approved root".into(),
        ));
    }
    let dir = SafeDir::open(monitored)?;
    let current = dir.list_files()?;
    // Copie de incident a starii curente, in zona privata a agentului.
    for path in &current {
        let data = dir.read_file(path, MAX_FILE_SIZE)?;
        let target = incidents.join(path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(target, data)?;
    }
    for (i, e) in manifest.entries().iter().enumerate() {
        let data = if e.size == 0 {
            Vec::new()
        } else {
            std::fs::read(staging.join(e.file_hash.to_hex()))?
        };
        // Hash-ul blobului se verifica inainte de scriere.
        if data.len() as u64 != e.size || file_hash(&data) != e.file_hash.0 {
            return Err(security_common::Error::Invalid(format!(
                "{}: staged blob corrupt",
                e.path
            )));
        }
        dir.write_file_atomic(&e.path, &data)?;
        if i == 0 {
            crate::fault::crash_point(crate::fault::RESTORE_AFTER_FIRST_FILE);
        }
    }
    let wanted: std::collections::BTreeSet<&str> = manifest.entries().iter().map(|e| e.path.as_str()).collect();
    let mut removed = Vec::new();
    for path in current.iter().filter(|p| !wanted.contains(p.as_str())) {
        dir.remove_file(path)?;
        removed.push(path.clone());
    }
    let after = snapshot::manifest(&dir)?;
    Ok((Hex32(after.root()), removed, after))
}

/// Retrimite rezultatul stocat al unei restaurari (retransmitere a comenzii).
pub async fn resend_result(agent: &Agent, node: &NodeHandle, detail: &str) -> Result<()> {
    let result: RestoreResult = serde_json::from_str(detail)?;
    send(agent, node, Body::RestoreResult(result)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dirs() -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!("restore-{}", Uuid::new_v4().simple()));
        let (m, s, i) = (base.join("monitored"), base.join("staging"), base.join("incidents"));
        std::fs::create_dir_all(&m).unwrap();
        std::fs::create_dir_all(&s).unwrap();
        (base, m, s, i)
    }

    fn stage(staging: &std::path::Path, path: &str, data: &[u8]) -> ManifestEntry {
        let h = Hex32(file_hash(data));
        std::fs::write(staging.join(h.to_hex()), data).unwrap();
        ManifestEntry {
            path: path.into(),
            size: data.len() as u64,
            file_hash: h,
        }
    }

    #[test]
    fn restore_reproduces_the_approved_manifest() {
        let (base, m, s, i) = dirs();
        std::fs::create_dir_all(m.join("config")).unwrap();
        std::fs::write(m.join("config/app.conf"), b"tampered").unwrap();
        std::fs::write(m.join("dropper.sh"), b"evil").unwrap();
        let entries = vec![stage(&s, "config/app.conf", b"clean"), stage(&s, "data/empty", b"")];
        let expected = Hex32(Manifest::new(entries.clone()).unwrap().root());
        let (root, removed, _) = apply(&m, &s, &i, entries, expected).unwrap();
        assert_eq!(root, expected);
        assert_eq!(removed, vec!["dropper.sh".to_string()]);
        assert_eq!(std::fs::read(m.join("config/app.conf")).unwrap(), b"clean");
        assert_eq!(std::fs::read(i.join("dropper.sh")).unwrap(), b"evil");
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(m.join("config/app.conf")).unwrap().permissions(),
        );
        assert_eq!(mode & 0o7111, 0, "restored files are neither executable nor setuid");
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn corrupt_blob_wrong_root_and_symlink_fail() {
        let (base, m, s, i) = dirs();
        let good = stage(&s, "a.txt", b"good");
        let root = Hex32(Manifest::new(vec![good.clone()]).unwrap().root());
        // Root diferit de cel aprobat.
        assert!(apply(&m, &s, &i, vec![good.clone()], Hex32([0; 32])).is_err());
        // Blob corupt in staging: hash verificat inainte de scriere.
        std::fs::write(s.join(good.file_hash.to_hex()), b"evil").unwrap();
        assert!(apply(&m, &s, &i, vec![good.clone()], root).is_err());
        assert!(!m.join("a.txt").exists());
        // Symlink in directorul monitorizat: restaurarea refuza.
        let good = stage(&s, "a.txt", b"good");
        std::os::unix::fs::symlink("/etc/passwd", m.join("link")).unwrap();
        assert!(matches!(
            apply(&m, &s, &i, vec![good], root),
            Err(security_common::Error::Unsafe(_))
        ));
        let _ = std::fs::remove_dir_all(base);
    }
}
