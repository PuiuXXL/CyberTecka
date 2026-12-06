//! Valori demo si limite ale MVP-ului (docs/MVP-BACKEND.md, etapele 2-4).
//!
//! Sunt alegeri de laborator, nu limite demonstrate. Dimensiunile se
//! verifica inainte de orice alocare dictata de date primite.

use std::time::Duration;

/// Versiunea schemei mesajelor de aplicatie.
pub const SCHEMA_VERSION: u16 = 1;

/// Interval de heartbeat agent -> nod.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
/// Dispozitiv offline dupa aceasta perioada fara heartbeat.
pub const OFFLINE_AFTER: Duration = Duration::from_secs(20);
/// Agentul considera nodul mort daca nu primeste nimic in acest interval.
pub const NODE_SILENCE_LIMIT: Duration = Duration::from_secs(15);
/// Termenul pentru Hello/raspuns si pentru cererile administrative.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// TTL-ul lease-ului de proprietate pe dispozitiv (timpul DB).
pub const LEASE_TTL: Duration = Duration::from_secs(15);
/// Reinnoirea lease-ului.
pub const LEASE_RENEW: Duration = Duration::from_secs(5);

/// Dimensiunea maxima a unui mesaj de aplicatie serializat.
pub const MAX_MESSAGE: usize = 64 * 1024;
/// Dimensiunea maxima a datelor dintr-un chunk de transfer.
pub const MAX_CHUNK: usize = 32 * 1024;
/// Evenimente confirmate intr-un singur `EventAck`.
pub const MAX_ACKS: usize = 128;
/// Modificari de fisiere raportate intr-un eveniment (restul este marcat trunchiat).
pub const MAX_REPORTED_CHANGES: usize = 64;
/// Lungimea maxima a textelor libere (detalii, motive).
pub const MAX_TEXT: usize = 512;
/// Verificarile raportate pentru un fisier analizat.
pub const MAX_SCAN_CHECKS: usize = 32;
/// Detectie comportamentala (EDR-lite): dovezi raportate intr-un eveniment.
pub const MAX_BEHAVIOR_EVIDENCE: usize = 16;
/// Detectie comportamentala: actiunile locale ale agentului raportate.
pub const MAX_BEHAVIOR_RESPONSE: usize = 8;
/// Detectie comportamentala: tehnici MITRE ATT&CK.
pub const MAX_BEHAVIOR_MITRE: usize = 8;
/// Detectie comportamentala: stramosii procesului atribuit (faza 2).
pub const MAX_BEHAVIOR_LINEAGE: usize = 4;
/// Detectie comportamentala: dimensiunea maxima a evenimentului serializat,
/// impusa la creare (sub [`MAX_MESSAGE`], cu loc pentru envelope).
pub const MAX_BEHAVIOR_EVENT: usize = 32 * 1024;

/// Snapshot: fisiere regulate maxime.
pub const MAX_FILES: usize = 1000;
/// Snapshot: dimensiunea maxima a unui fisier.
pub const MAX_FILE_SIZE: u64 = 10 * 1024 * 1024;
/// Snapshot: dimensiunea totala maxima.
pub const MAX_SNAPSHOT_SIZE: u64 = 100 * 1024 * 1024;
/// Lungimea maxima a unei cai relative.
pub const MAX_PATH_LEN: usize = 1024;

/// Coada locala a agentului: evenimente maxime.
pub const QUEUE_MAX_EVENTS: u64 = 10_000;
/// Coada locala a agentului: octeti maximi.
pub const QUEUE_MAX_BYTES: u64 = 50 * 1024 * 1024;
/// Retry cu backoff: limita inferioara (cu jitter).
pub const BACKOFF_MIN: Duration = Duration::from_secs(1);
/// Retry cu backoff: limita superioara (cu jitter).
pub const BACKOFF_MAX: Duration = Duration::from_secs(10);

/// Scanare periodica de reconciliere a directorului monitorizat.
pub const RECONCILE_INTERVAL: Duration = Duration::from_secs(10);
/// Debounce pentru evenimentele watcher-ului.
pub const WATCH_DEBOUNCE: Duration = Duration::from_millis(500);
/// Valabilitatea implicita a unei comenzi.
pub const COMMAND_TTL: Duration = Duration::from_secs(600);
