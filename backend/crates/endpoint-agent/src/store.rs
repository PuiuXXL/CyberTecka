//! Starea locala persistenta a agentului (SQLite, jurnal WAL, `synchronous=FULL`).
//!
//! - coada de evenimente: maximum 10.000 de evenimente / 50 MiB; un eveniment
//!   se sterge numai dupa `EventAck` (primit dupa commit in PostgreSQL); la
//!   umplere pierderea se contorizeaza si se raporteaza explicit;
//! - rezultatele comenzilor, pentru idempotenta la retransmitere;
//! - jurnalul restaurarii, pentru reluare dupa restart;
//! - valori simple (ultimul manifest observat, contoare).

use std::path::Path;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use security_common::admin::{NetIsolation, ScanTrace, UsbLockdown};
use security_common::limits::{QUEUE_MAX_BYTES, QUEUE_MAX_EVENTS};
use security_common::msg::{CommandOutcome, EventKind, Hex32, SecurityEvent, TrustedUsb};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::error::Result;

/// Rezultatul punerii in coada.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enqueued {
    /// Stocat local, in asteptarea ACK.
    Stored,
    /// Coada plina: evenimentul a fost pierdut si contorizat.
    Dropped,
}

/// Un eveniment din coada.
#[derive(Clone, Debug)]
pub struct Queued {
    /// Evenimentul (cu `event_id` stabil).
    pub event: SecurityEvent,
    /// Momentul producerii.
    pub occurred_at: DateTime<Utc>,
}

/// Urmele de scanare pastrate pentru consola.
pub const MAX_TRACES: i64 = 10;

/// Starea locala.
#[derive(Clone, Debug)]
pub struct Store {
    db: SqlitePool,
    max_events: u64,
    max_bytes: u64,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    body TEXT NOT NULL,
    size INTEGER NOT NULL,
    occurred_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS command_results (
    command_id TEXT PRIMARY KEY,
    outcome TEXT NOT NULL,
    detail TEXT NOT NULL,
    done_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS restore_jobs (
    command_id TEXT PRIMARY KEY,
    spec TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('receiving', 'applying', 'done')),
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_traces (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS restore_files (
    command_id TEXT NOT NULL,
    path TEXT NOT NULL,
    size INTEGER NOT NULL,
    file_hash TEXT NOT NULL,
    received INTEGER NOT NULL,
    PRIMARY KEY (command_id, path)
);
";

impl Store {
    /// Deschide (si creeaza) baza locala, cu limitele MVP.
    pub async fn open(path: &Path) -> Result<Self> {
        Self::open_with_limits(path, QUEUE_MAX_EVENTS, QUEUE_MAX_BYTES).await
    }

    /// Ca [`Store::open`], cu limite explicite (teste).
    pub async fn open_with_limits(path: &Path, max_events: u64, max_bytes: u64) -> Result<Self> {
        let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", path.display()))?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full);
        let db = SqlitePoolOptions::new().max_connections(1).connect_with(opts).await?;
        sqlx::raw_sql(SCHEMA).execute(&db).await?;
        Ok(Self {
            db,
            max_events,
            max_bytes,
        })
    }

    async fn kv_get(&self, key: &str) -> Result<Option<String>> {
        Ok(sqlx::query_scalar("SELECT value FROM kv WHERE key = ?")
            .bind(key)
            .fetch_optional(&self.db)
            .await?)
    }

    async fn kv_set(&self, key: &str, value: &str) -> Result<()> {
        sqlx::query("INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value")
            .bind(key)
            .bind(value)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    async fn counter(&self, key: &str) -> Result<u64> {
        Ok(self.kv_get(key).await?.and_then(|v| v.parse().ok()).unwrap_or(0))
    }

    /// Pune un eveniment in coada, cu limitele aplicate tranzactional.
    pub async fn enqueue(&self, event: &SecurityEvent, occurred_at: DateTime<Utc>) -> Result<Enqueued> {
        let body = serde_json::to_string(event)?;
        let mut tx = self.db.begin().await?;
        let row = sqlx::query("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM events")
            .fetch_one(&mut *tx)
            .await?;
        let (count, bytes): (i64, i64) = (row.get(0), row.get(1));
        if count as u64 >= self.max_events || bytes as u64 + body.len() as u64 > self.max_bytes {
            for key in ["dropped_total", "dropped_unreported"] {
                sqlx::query(
                    "INSERT INTO kv (key, value) VALUES (?, '1') \
                     ON CONFLICT (key) DO UPDATE SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT)",
                )
                .bind(key)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
            tracing::warn!(count, bytes, "local queue full: event dropped and counted");
            return Ok(Enqueued::Dropped);
        }
        sqlx::query("INSERT OR IGNORE INTO events (event_id, body, size, occurred_at) VALUES (?, ?, ?, ?)")
            .bind(event.event_id.to_string())
            .bind(&body)
            .bind(body.len() as i64)
            .bind(occurred_at.to_rfc3339())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Enqueued::Stored)
    }

    /// Raporteaza pierderile nereportate ca eveniment, cand exista loc.
    pub async fn report_drops(&self) -> Result<()> {
        let dropped = self.counter("dropped_unreported").await?;
        if dropped == 0 {
            return Ok(());
        }
        let ev = SecurityEvent {
            event_id: Uuid::new_v4(),
            event: EventKind::QueueOverflow { dropped },
        };
        if self.enqueue(&ev, Utc::now()).await? == Enqueued::Stored {
            self.kv_set("dropped_unreported", "0").await?;
        }
        Ok(())
    }

    /// Cele mai vechi evenimente neconfirmate.
    pub async fn pending(&self, limit: u32) -> Result<Vec<Queued>> {
        let rows: Vec<(String, String)> = sqlx::query_as("SELECT body, occurred_at FROM events ORDER BY seq LIMIT ?")
            .bind(limit)
            .fetch_all(&self.db)
            .await?;
        rows.into_iter()
            .map(|(body, at)| {
                Ok(Queued {
                    event: serde_json::from_str(&body)?,
                    occurred_at: DateTime::parse_from_rfc3339(&at)
                        .map(|d| d.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now()),
                })
            })
            .collect()
    }

    /// Sterge evenimentele confirmate.
    pub async fn ack(&self, ids: &[Uuid]) -> Result<()> {
        for id in ids {
            sqlx::query("DELETE FROM events WHERE event_id = ?")
                .bind(id.to_string())
                .execute(&self.db)
                .await?;
        }
        Ok(())
    }

    /// Pastreaza urma unei scanari (cel mult [`MAX_TRACES`], cele vechi se sterg).
    pub async fn push_trace(&self, trace: &ScanTrace) -> Result<()> {
        let mut tx = self.db.begin().await?;
        sqlx::query("INSERT INTO scan_traces (body) VALUES (?)")
            .bind(serde_json::to_string(trace)?)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM scan_traces WHERE seq <= (SELECT MAX(seq) FROM scan_traces) - ?")
            .bind(MAX_TRACES)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Ultima data cand un dispozitiv USB (cheia: vid, pid, serie) a fost vazut si radacina continutului.
    pub async fn media_seen(&self, key: &str) -> Result<Option<(DateTime<Utc>, Hex32)>> {
        Ok(self
            .kv_get(&format!("media:{key}"))
            .await?
            .and_then(|v| serde_json::from_str(&v).ok()))
    }

    /// Retine continutul vazut acum pe un dispozitiv USB.
    pub async fn set_media_seen(&self, key: &str, at: DateTime<Utc>, root: Hex32) -> Result<()> {
        self.kv_set(&format!("media:{key}"), &serde_json::to_string(&(at, root))?)
            .await
    }

    /// Ultima radacina a continutului analizata `clean` pentru un dispozitiv USB.
    pub async fn media_verified(&self, key: &str) -> Result<Option<(DateTime<Utc>, Hex32)>> {
        Ok(self
            .kv_get(&format!("usbverified:{key}"))
            .await?
            .and_then(|v| serde_json::from_str(&v).ok()))
    }

    /// Retine radacina continutului analizata `clean`.
    pub async fn set_media_verified(&self, key: &str, at: DateTime<Utc>, root: Hex32) -> Result<()> {
        self.kv_set(&format!("usbverified:{key}"), &serde_json::to_string(&(at, root))?)
            .await
    }

    /// Lockdown-ul USB persistat (supravietuieste repornirii agentului).
    pub async fn usb_lockdown(&self) -> Result<Option<UsbLockdown>> {
        Ok(self
            .kv_get("usblockdown")
            .await?
            .and_then(|v| serde_json::from_str(&v).ok()))
    }

    /// Persista (sau sterge, cu `None`) lockdown-ul USB.
    pub async fn set_usb_lockdown(&self, lockdown: Option<&UsbLockdown>) -> Result<()> {
        match lockdown {
            Some(l) => self.kv_set("usblockdown", &serde_json::to_string(l)?).await,
            None => {
                sqlx::query("DELETE FROM kv WHERE key = 'usblockdown'")
                    .execute(&self.db)
                    .await?;
                Ok(())
            }
        }
    }

    /// Izolarea de retea persistata (supravietuieste repornirii agentului).
    pub async fn net_isolation(&self) -> Result<Option<NetIsolation>> {
        Ok(self
            .kv_get("netisolation")
            .await?
            .and_then(|v| serde_json::from_str(&v).ok()))
    }

    /// Persista (sau sterge, cu `None`) izolarea de retea.
    pub async fn set_net_isolation(&self, isolation: Option<&NetIsolation>) -> Result<()> {
        match isolation {
            Some(i) => self.kv_set("netisolation", &serde_json::to_string(i)?).await,
            None => {
                sqlx::query("DELETE FROM kv WHERE key = 'netisolation'")
                    .execute(&self.db)
                    .await?;
                Ok(())
            }
        }
    }

    /// Copia locala a stocului de incredere USB primit de la nod.
    pub async fn usb_trusted(&self) -> Result<Vec<TrustedUsb>> {
        Ok(self
            .kv_get("usbtrusted")
            .await?
            .and_then(|v| serde_json::from_str(&v).ok())
            .unwrap_or_default())
    }

    /// Inlocuieste copia locala a stocului de incredere USB.
    pub async fn set_usb_trusted(&self, devices: &[TrustedUsb]) -> Result<()> {
        self.kv_set("usbtrusted", &serde_json::to_string(devices)?).await
    }

    /// Urmele pastrate, cele mai recente intai.
    pub async fn traces(&self) -> Result<Vec<ScanTrace>> {
        let rows: Vec<String> = sqlx::query_scalar("SELECT body FROM scan_traces ORDER BY seq DESC")
            .fetch_all(&self.db)
            .await?;
        Ok(rows.iter().filter_map(|b| serde_json::from_str(b).ok()).collect())
    }

    /// Resetarea de laborator: arunca evenimentele neconfirmate, restaurarile
    /// neterminate (comenzile lor expira pe nod) si pierderile nereportate.
    /// Intoarce numarul evenimentelor aruncate si comenzile restaurarilor sterse.
    pub async fn discard_for_lab_reset(&self) -> Result<(u64, Vec<Uuid>)> {
        let mut tx = self.db.begin().await?;
        let discarded = sqlx::query("DELETE FROM events")
            .execute(&mut *tx)
            .await?
            .rows_affected();
        let jobs: Vec<String> = sqlx::query_scalar("SELECT command_id FROM restore_jobs WHERE phase <> 'done'")
            .fetch_all(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM restore_files WHERE command_id IN (SELECT command_id FROM restore_jobs WHERE phase <> 'done')",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM restore_jobs WHERE phase <> 'done'")
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM scan_traces").execute(&mut *tx).await?;
        // Memoria dispozitivelor USB, lockdown-ul, stocul de incredere primit de la nod si
        // izolarea de retea (resetul de laborator; nodul le sterge pe ale lui in aceeasi
        // operatie `lab reset`).
        sqlx::query("DELETE FROM kv WHERE key LIKE 'media:%' OR key LIKE 'usb%' OR key = 'netisolation'")
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO kv (key, value) VALUES ('dropped_unreported', '0') ON CONFLICT (key) DO UPDATE SET value = '0'")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok((discarded, jobs.iter().filter_map(|j| Uuid::parse_str(j).ok()).collect()))
    }

    /// `(evenimente in coada, pierdute in total)`.
    pub async fn depth(&self) -> Result<(u64, u64)> {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events")
            .fetch_one(&self.db)
            .await?;
        Ok((n as u64, self.counter("dropped_total").await?))
    }

    /// Ultimul manifest observat (JSON).
    pub async fn last_manifest(&self) -> Result<Option<String>> {
        self.kv_get("last_manifest").await
    }

    /// Salveaza ultimul manifest observat.
    pub async fn set_last_manifest(&self, json: &str) -> Result<()> {
        self.kv_set("last_manifest", json).await
    }

    /// Rezultatul stocat al unei comenzi (idempotenta).
    pub async fn command_result(&self, id: Uuid) -> Result<Option<(CommandOutcome, String)>> {
        let row: Option<(String, String)> =
            sqlx::query_as("SELECT outcome, detail FROM command_results WHERE command_id = ?")
                .bind(id.to_string())
                .fetch_optional(&self.db)
                .await?;
        Ok(row.map(|(o, d)| (serde_json::from_str(&o).unwrap_or(CommandOutcome::Failed), d)))
    }

    /// Stocheaza rezultatul final al unei comenzi executate.
    pub async fn save_command_result(&self, id: Uuid, outcome: CommandOutcome, detail: &str) -> Result<()> {
        sqlx::query(
            "INSERT OR REPLACE INTO command_results (command_id, outcome, detail, done_at) VALUES (?, ?, ?, ?)",
        )
        .bind(id.to_string())
        .bind(serde_json::to_string(&outcome)?)
        .bind(detail)
        .bind(Utc::now().to_rfc3339())
        .execute(&self.db)
        .await?;
        Ok(())
    }

    /// Jurnalul unei restaurari: `(spec JSON, faza)`.
    pub async fn restore_job(&self, id: Uuid) -> Result<Option<(String, String)>> {
        Ok(
            sqlx::query_as("SELECT spec, phase FROM restore_jobs WHERE command_id = ?")
                .bind(id.to_string())
                .fetch_optional(&self.db)
                .await?,
        )
    }

    /// Creeaza sau actualizeaza faza unei restaurari.
    pub async fn set_restore_job(&self, id: Uuid, spec: &str, phase: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO restore_jobs (command_id, spec, phase, updated_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT (command_id) DO UPDATE SET phase = excluded.phase, updated_at = excluded.updated_at",
        )
        .bind(id.to_string())
        .bind(spec)
        .bind(phase)
        .bind(Utc::now().to_rfc3339())
        .execute(&self.db)
        .await?;
        Ok(())
    }

    /// Progresul unui fisier: octeti primiti (0 daca este nou).
    pub async fn restore_progress(&self, id: Uuid, path: &str, size: u64, hash_hex: &str) -> Result<u64> {
        sqlx::query(
            "INSERT OR IGNORE INTO restore_files (command_id, path, size, file_hash, received) VALUES (?, ?, ?, ?, 0)",
        )
        .bind(id.to_string())
        .bind(path)
        .bind(size as i64)
        .bind(hash_hex)
        .execute(&self.db)
        .await?;
        let row: (i64, String, i64) =
            sqlx::query_as("SELECT size, file_hash, received FROM restore_files WHERE command_id = ? AND path = ?")
                .bind(id.to_string())
                .bind(path)
                .fetch_one(&self.db)
                .await?;
        if row.0 as u64 != size || row.1 != hash_hex {
            return Err(crate::error::AgentError::Protocol(format!(
                "{path}: restore metadata changed mid-transfer"
            )));
        }
        Ok(row.2 as u64)
    }

    /// Avanseaza progresul unui fisier.
    pub async fn set_restore_received(&self, id: Uuid, path: &str, received: u64) -> Result<()> {
        sqlx::query("UPDATE restore_files SET received = ? WHERE command_id = ? AND path = ?")
            .bind(received as i64)
            .bind(id.to_string())
            .bind(path)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    /// Fisierele unei restaurari: `(cale, dimensiune, hash hex, primiti)`.
    pub async fn restore_files(&self, id: Uuid) -> Result<Vec<(String, u64, String, u64)>> {
        let rows: Vec<(String, i64, String, i64)> = sqlx::query_as(
            "SELECT path, size, file_hash, received FROM restore_files WHERE command_id = ? ORDER BY path",
        )
        .bind(id.to_string())
        .fetch_all(&self.db)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(p, s, h, r)| (p, s as u64, h, r as u64))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usb_event() -> SecurityEvent {
        SecurityEvent {
            event_id: Uuid::new_v4(),
            event: EventKind::QueueOverflow { dropped: 0 },
        }
    }

    #[tokio::test]
    async fn traces_keep_the_latest_and_reset_clears_them() {
        use security_common::admin::ManifestView;
        use security_common::msg::Hex32;
        let dir = std::env::temp_dir().join(format!("agent-traces-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir.join("q.db")).await.unwrap();
        let trace = |n: u8| ScanTrace {
            id: Uuid::new_v4(),
            at: Utc::now(),
            previous: None,
            observed: ManifestView {
                root: Hex32([n; 32]),
                entries: vec![],
            },
            after_containment: None,
            changes: vec![],
            analyses: vec![],
            integrity_event: None,
            manifest_us: 1,
            cause: Default::default(),
            media: None,
            behavior: None,
            refused: None,
        };
        for n in 0..15u8 {
            store.push_trace(&trace(n)).await.unwrap();
        }
        let kept = store.traces().await.unwrap();
        assert_eq!(kept.len(), MAX_TRACES as usize);
        // Cele mai recente intai.
        assert_eq!(kept[0].observed.root, Hex32([14; 32]));
        assert_eq!(kept.last().unwrap().observed.root, Hex32([5; 32]));
        store.discard_for_lab_reset().await.unwrap();
        assert!(store.traces().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn usb_lockdown_and_trust_survive_a_restart_and_reset_clears_them() {
        let dir = std::env::temp_dir().join(format!("agent-usb-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("q.db");
        let store = Store::open(&path).await.unwrap();
        let lock = UsbLockdown {
            since: Utc::now(),
            event_id: Uuid::new_v4(),
            device: "Infected stick".into(),
            reason: "usb.content".into(),
        };
        store.set_usb_lockdown(Some(&lock)).await.unwrap();
        let trusted = TrustedUsb {
            stick: "unknown_stick".into(),
            label: "Unknown stick".into(),
            vendor_id: "1209".into(),
            product_id: "0002".into(),
            serial: "FD-1".into(),
            content_root: Some(Hex32([4; 32])),
            approved_by: "admin".into(),
            approved_at: Some(Utc::now()),
        };
        store.set_usb_trusted(std::slice::from_ref(&trusted)).await.unwrap();
        store
            .set_media_verified("1209:0002:FD-1", Utc::now(), Hex32([4; 32]))
            .await
            .unwrap();
        // Repornirea agentului: aceeasi baza, aceeasi stare.
        drop(store);
        let store = Store::open(&path).await.unwrap();
        assert_eq!(store.usb_lockdown().await.unwrap(), Some(lock));
        assert_eq!(store.usb_trusted().await.unwrap(), vec![trusted]);
        assert!(store.media_verified("1209:0002:FD-1").await.unwrap().is_some());
        store.set_usb_lockdown(None).await.unwrap();
        assert_eq!(store.usb_lockdown().await.unwrap(), None);
        store
            .set_usb_lockdown(Some(&UsbLockdown {
                since: Utc::now(),
                event_id: Uuid::new_v4(),
                device: "x".into(),
                reason: "y".into(),
            }))
            .await
            .unwrap();
        store.discard_for_lab_reset().await.unwrap();
        assert_eq!(store.usb_lockdown().await.unwrap(), None);
        assert!(store.usb_trusted().await.unwrap().is_empty());
        assert!(store.media_verified("1209:0002:FD-1").await.unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn network_isolation_survives_a_restart_and_only_reset_or_release_clears_it() {
        let dir = std::env::temp_dir().join(format!("agent-net-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("q.db");
        let store = Store::open(&path).await.unwrap();
        assert_eq!(store.net_isolation().await.unwrap(), None);
        let iso = NetIsolation {
            since: Utc::now(),
            event_id: Uuid::new_v4(),
            rule_id: "c2_connection".into(),
            reason: "127.0.0.66:47444 (lab C2)".into(),
            allowed: vec!["127.0.0.1:7401".into(), "127.0.0.1:7402".into()],
        };
        store.set_net_isolation(Some(&iso)).await.unwrap();
        // Repornirea agentului: aceeasi baza, aceeasi izolare.
        drop(store);
        let store = Store::open(&path).await.unwrap();
        assert_eq!(store.net_isolation().await.unwrap(), Some(iso.clone()));
        // Ridicarea (comanda nodului) o sterge.
        store.set_net_isolation(None).await.unwrap();
        assert_eq!(store.net_isolation().await.unwrap(), None);
        // Resetul de laborator o sterge si el; alte chei raman.
        store.set_net_isolation(Some(&iso)).await.unwrap();
        store.set_last_manifest("{}").await.unwrap();
        store.discard_for_lab_reset().await.unwrap();
        assert_eq!(store.net_isolation().await.unwrap(), None);
        assert_eq!(store.last_manifest().await.unwrap().as_deref(), Some("{}"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn queue_is_bounded_persistent_and_acked_only_explicitly() {
        let dir = std::env::temp_dir().join(format!("agent-store-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("q.db");
        let store = Store::open_with_limits(&path, 3, 1 << 20).await.unwrap();
        let events: Vec<_> = (0..5).map(|_| usb_event()).collect();
        let mut stored = 0;
        for e in &events {
            if store.enqueue(e, Utc::now()).await.unwrap() == Enqueued::Stored {
                stored += 1;
            }
        }
        assert_eq!(stored, 3);
        assert_eq!(store.depth().await.unwrap(), (3, 2));
        // Re-enqueue al aceluiasi event_id nu dubleaza.
        store.ack(&[events[0].event_id]).await.unwrap();
        store.enqueue(&events[1], Utc::now()).await.unwrap();
        assert_eq!(store.depth().await.unwrap().0, 2);
        // Persistenta dupa redeschidere (restart agent); ordinea este pastrata.
        drop(store);
        let store = Store::open_with_limits(&path, 3, 1 << 20).await.unwrap();
        let pending = store.pending(10).await.unwrap();
        assert_eq!(
            pending.iter().map(|q| q.event.event_id).collect::<Vec<_>>(),
            vec![events[1].event_id, events[2].event_id]
        );
        // Pierderea se raporteaza explicit cand exista loc.
        store.report_drops().await.unwrap();
        let last = store.pending(10).await.unwrap().pop().unwrap();
        assert!(matches!(last.event.event, EventKind::QueueOverflow { dropped: 2 }));
        // Rezultatele comenzilor raman pentru idempotenta.
        let cid = Uuid::new_v4();
        store
            .save_command_result(cid, CommandOutcome::Ok, "done")
            .await
            .unwrap();
        assert_eq!(
            store.command_result(cid).await.unwrap(),
            Some((CommandOutcome::Ok, "done".into()))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
