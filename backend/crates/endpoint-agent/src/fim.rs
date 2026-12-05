//! Monitorizarea directorului demo configurat (etapa 4).
//!
//! Watcher cu debounce plus scanare periodica de reconciliere la 10 s:
//! recuperarea evenimentelor pierdute nu depinde numai de watcher. Fiecare
//! scanare recalculeaza manifestul si radacina Merkle; o radacina noua produce
//! un eveniment `FileIntegrity` cu lista modificarilor (adaugare, modificare,
//! stergere; redenumirea apare ca stergere + adaugare). Prima scanare nu
//! dovedeste ca endpoint-ul este curat.

use std::sync::Arc;

use notify::{RecursiveMode, Watcher};
use security_common::fsafe::SafeDir;
use security_common::limits::{MAX_REPORTED_CHANGES, RECONCILE_INTERVAL, WATCH_DEBOUNCE};
use security_common::merkle::Manifest;
use security_common::msg::{EventKind, Hex32};
use security_common::{Error, snapshot};

use crate::Agent;
use crate::error::Result;

/// O scanare: actualizeaza radacina observata si raporteaza schimbarile.
pub async fn scan_once(agent: &Agent) -> Result<Option<Hex32>> {
    let _guard = agent.dir_lock.lock().await;
    let dir = agent.cfg.monitored_dir.clone();
    let result = tokio::task::spawn_blocking(move || snapshot::manifest(&SafeDir::open(&dir)?))
        .await
        .map_err(|e| crate::AgentError::Protocol(format!("scan task: {e}")))?;
    let manifest = match result {
        Ok(m) => m,
        Err(e) => {
            let violation = matches!(e, Error::Unsafe(_) | Error::Limit(_));
            tracing::warn!(error = %e, violation, "scan failed");
            agent.set_root(None);
            let reason = e.to_string();
            let previous = agent.store.last_manifest().await?;
            if previous.as_deref() != Some(&format!("failed:{reason}")) {
                agent.store.set_last_manifest(&format!("failed:{reason}")).await?;
                agent.raise(EventKind::ScanFailed { reason, violation }).await?;
            }
            return Ok(None);
        }
    };
    let root = Hex32(manifest.root());
    agent.set_root(Some(root));
    let previous: Option<Manifest> = agent
        .store
        .last_manifest()
        .await?
        .and_then(|j| serde_json::from_str(&j).ok());
    if previous.as_ref().map(Manifest::root) != Some(root.0) {
        let mut changes = manifest.diff(previous.as_ref().unwrap_or(&Manifest::default()));
        let truncated = changes.len() > MAX_REPORTED_CHANGES;
        changes.truncate(MAX_REPORTED_CHANGES);
        tracing::info!(%root, changes = changes.len(), truncated, "monitored directory changed");
        agent
            .store
            .set_last_manifest(&serde_json::to_string(&manifest)?)
            .await?;
        agent
            .raise(EventKind::FileIntegrity {
                root,
                changes,
                truncated,
            })
            .await?;
    }
    Ok(Some(root))
}

/// Bucla FIM: watcher (debounce) + reconciliere periodica + scanari cerute.
pub async fn run(agent: Arc<Agent>) {
    let notify_agent = Arc::clone(&agent);
    let watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        if res.is_ok() {
            notify_agent.rescan.notify_one();
        }
    })
    .and_then(|mut w| {
        w.watch(&agent.cfg.monitored_dir, RecursiveMode::Recursive)?;
        Ok(w)
    });
    let _watcher = match watcher {
        Ok(w) => Some(w),
        Err(e) => {
            tracing::warn!(error = %e, "watcher unavailable; relying on periodic reconciliation");
            None
        }
    };
    let mut reconcile = tokio::time::interval(RECONCILE_INTERVAL);
    loop {
        tokio::select! {
            _ = reconcile.tick() => {}
            () = agent.rescan.notified() => tokio::time::sleep(WATCH_DEBOUNCE).await,
        }
        if let Err(e) = scan_once(&agent).await {
            tracing::warn!(error = %e, "integrity scan error");
        }
    }
}
