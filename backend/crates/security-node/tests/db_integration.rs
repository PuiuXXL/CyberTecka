//! Teste de integrare cu PostgreSQL real (marcate `#[ignore]`).
//!
//! `cargo test` fara baza de date le raporteaza `ignored`, nu trecute. Le
//! ruleaza `scripts/test-mvp.sh` cu o baza izolata:
//! `AHPQ_TEST_DATABASE_URL=... cargo test -p security-node --test db_integration -- --ignored`.

use std::sync::Arc;
use std::time::Duration;

use ahpq::protocol::SessionConfig;
use ahpq_transport::pki::{Credentials, LabCa, LeafSpec, LeafUsage, PemPair, Validity};
use ahpq_transport::{AuthorizedPeer, NodeHandle, TlsSettings};
use security_common::admin::{NodeRequest, NodeResponse};
use security_common::config::{NodeConfig, TlsFiles};
use security_common::identity::{self, CertRole};
use security_common::limits::LEASE_TTL;
use security_common::link::{self, Incoming, Reassembler};
use security_common::merkle::{Manifest, ManifestEntry, file_hash};
use security_common::msg::{
    BaselineProposal, Body, ChunkData, CommandAction, CommandOutcome, CommandResult, Envelope, EventKind, FileChunk,
    FileVerdict, Heartbeat, Hello, Hex32, LeaseStatus, RestoreResult, SecurityEvent, SecurityState, SnapshotCommit,
    UrlVerdict, UsbAction, UsbDevice, UsbVerdict,
};
use security_node::store::{self, Acquired, Fence};
use security_node::{NodeError, NodeState, admin};
use sqlx::PgPool;
use uuid::Uuid;

const NEEDS_DB: &str = "needs PostgreSQL; run scripts/test-mvp.sh";

async fn db() -> PgPool {
    let url =
        std::env::var("AHPQ_TEST_DATABASE_URL").expect("AHPQ_TEST_DATABASE_URL must be set (scripts/test-mvp.sh)");
    security_node::connect_db(&url).await.expect("database")
}

fn state(db: &PgPool, name: &str) -> Arc<NodeState> {
    Arc::new(NodeState {
        name: name.into(),
        db: db.clone(),
        registry: Default::default(),
    })
}

fn agent_cert(ca: &LabCa, id: Uuid, validity: Option<Validity>) -> (Credentials, PemPair) {
    let uri = CertRole::Agent(id).uri();
    let cn = id.to_string();
    ca.issue_leaf(&LeafSpec {
        common_name: &cn,
        dns_names: &[],
        uris: &[&uri],
        usage: LeafUsage::Client,
        validity,
    })
    .unwrap()
}

async fn admin_ok(st: &Arc<NodeState>, req: NodeRequest) -> String {
    match admin::handle(Arc::clone(st), req).await {
        NodeResponse::Done { message, .. } => message,
        other => panic!("admin refused: {other:?}"),
    }
}

async fn enroll(st: &Arc<NodeState>, ca: &LabCa) -> (Uuid, String, Credentials) {
    let id = Uuid::new_v4();
    let name = format!("t{}", &id.simple().to_string()[..10]);
    let (creds, _) = agent_cert(ca, id, None);
    let fingerprint = identity::fingerprint(creds.leaf().unwrap());
    admin_ok(
        st,
        NodeRequest::Enroll {
            device_id: id,
            name: name.clone(),
            fingerprint,
            rotate: false,
        },
    )
    .await;
    (id, name, creds)
}

async fn lease(db: &PgPool, id: Uuid, creds: &Credentials, node: &str) -> Fence {
    match store::acquire_lease(
        db,
        id,
        identity::fingerprint(creds.leaf().unwrap()),
        node,
        None,
        LEASE_TTL,
    )
    .await
    .unwrap()
    {
        Acquired::Granted { fence, .. } => fence,
        Acquired::Busy { .. } => panic!("lease busy"),
    }
}

async fn expire_lease(db: &PgPool, id: Uuid) {
    sqlx::query("UPDATE device_leases SET expires_at = now() - interval '1 second' WHERE device_id = $1")
        .bind(id)
        .execute(db)
        .await
        .unwrap();
}

fn usb_unknown() -> SecurityEvent {
    SecurityEvent {
        event_id: Uuid::new_v4(),
        event: EventKind::Usb {
            action: UsbAction::Attached,
            device: UsbDevice {
                vendor_id: "dead".into(),
                product_id: "beef".into(),
                device_type: "0/0/0".into(),
                serial: None,
                devpath: "/devices/test".into(),
            },
            verdict: UsbVerdict::Unknown,
            simulated: true,
        },
    }
}

async fn state_of(db: &PgPool, id: Uuid) -> String {
    sqlx::query_scalar("SELECT security_state FROM devices WHERE device_id = $1")
        .bind(id)
        .fetch_one(db)
        .await
        .unwrap()
}

async fn count(db: &PgPool, sql: &'static str, id: Uuid) -> i64 {
    sqlx::query_scalar(sql).bind(id).fetch_one(db).await.unwrap()
}

/// Incarca un snapshot prin functiile reale de ingestie si il intoarce.
async fn upload(db: &PgPool, f: &Fence, files: &[(&str, &[u8])]) -> (Uuid, Hex32) {
    let entries: Vec<_> = files
        .iter()
        .map(|(p, d)| ManifestEntry {
            path: (*p).into(),
            size: d.len() as u64,
            file_hash: Hex32(file_hash(d)),
        })
        .collect();
    let manifest = Manifest::new(entries).unwrap();
    let snapshot_id = Uuid::new_v4();
    let root = Hex32(manifest.root());
    let proposal = BaselineProposal {
        snapshot_id,
        command_id: Uuid::new_v4(),
        root,
        file_count: manifest.len() as u32,
        total_size: manifest.total_size(),
    };
    store::snapshot_begin(db, f, &proposal).await.unwrap();
    for (p, d) in files {
        let c = FileChunk {
            path: (*p).into(),
            size: d.len() as u64,
            file_hash: Hex32(file_hash(d)),
            offset: 0,
            data: ChunkData(d.to_vec()),
        };
        store::snapshot_chunk(db, f, snapshot_id, &c).await.unwrap();
    }
    store::snapshot_commit(
        db,
        f,
        &SnapshotCommit {
            snapshot_id,
            root,
            file_count: manifest.len() as u32,
        },
    )
    .await
    .unwrap();
    (snapshot_id, root)
}

fn heartbeat(root: Option<Hex32>) -> Heartbeat {
    Heartbeat {
        observed_root: root,
        queue_depth: 0,
        dropped_events: 0,
        ahpq_epoch: 0,
        usb_lockdown: false,
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL; run scripts/test-mvp.sh"]
async fn lease_fencing_rejects_old_owner_and_generation_is_monotonic() {
    let _ = NEEDS_DB;
    let db = db().await;
    let st = state(&db, "node-a");
    let ca = LabCa::new("t").unwrap();
    let (id, _, creds) = enroll(&st, &ca).await;
    let a = lease(&db, id, &creds, "node-a").await;
    // Alt nod nu poate prelua un lease valid.
    let busy = store::acquire_lease(
        &db,
        id,
        identity::fingerprint(creds.leaf().unwrap()),
        "node-b",
        None,
        LEASE_TTL,
    )
    .await
    .unwrap();
    assert!(matches!(busy, Acquired::Busy { retry_after_s } if retry_after_s <= 15));
    // Proprietarul A "cade": lease-ul expira (timpul DB), B preia cu generatie noua.
    expire_lease(&db, id).await;
    let b = lease(&db, id, &creds, "node-b").await;
    assert!(b.generation > a.generation);
    // Proprietarul vechi revine: orice scriere/reinnoire este respinsa.
    assert!(matches!(
        store::renew_lease(&db, &a, LEASE_TTL).await,
        Err(NodeError::LeaseLost)
    ));
    assert!(matches!(
        store::record_heartbeat(&db, &a, &heartbeat(None)).await,
        Err(NodeError::LeaseLost)
    ));
    assert!(matches!(
        store::record_event(&db, &a, chrono::Utc::now(), &usb_unknown()).await,
        Err(NodeError::LeaseLost)
    ));
    store::renew_lease(&db, &b, LEASE_TTL).await.unwrap();
    store::record_heartbeat(&db, &b, &heartbeat(None)).await.unwrap();
    // Reconectare pe acelasi nod: generatie noua, conexiunea veche respinsa.
    let b2 = lease(&db, id, &creds, "node-b").await;
    assert!(b2.generation > b.generation);
    assert!(matches!(
        store::renew_lease(&db, &b, LEASE_TTL).await,
        Err(NodeError::LeaseLost)
    ));
}

#[tokio::test]
#[ignore = "needs PostgreSQL; run scripts/test-mvp.sh"]
async fn duplicate_event_after_lost_ack_and_failover_creates_one_incident() {
    let db = db().await;
    let st = state(&db, "node-a");
    let ca = LabCa::new("t").unwrap();
    let (id, _, creds) = enroll(&st, &ca).await;
    let a = lease(&db, id, &creds, "node-a").await;
    let ev = usb_unknown();
    assert!(store::record_event(&db, &a, chrono::Utc::now(), &ev).await.unwrap());
    // ACK pierdut: agentul retrimite acelasi event_id; apoi failover si retrimitere la B.
    assert!(!store::record_event(&db, &a, chrono::Utc::now(), &ev).await.unwrap());
    expire_lease(&db, id).await;
    let b = lease(&db, id, &creds, "node-b").await;
    assert!(!store::record_event(&db, &b, chrono::Utc::now(), &ev).await.unwrap());
    assert_eq!(
        count(&db, "SELECT count(*) FROM events WHERE device_id = $1", id).await,
        1
    );
    assert_eq!(
        count(&db, "SELECT count(*) FROM incidents WHERE device_id = $1", id).await,
        1
    );
    // pending -> suspicious (escaladare); un URL permis nu reduce starea.
    assert_eq!(state_of(&db, id).await, "suspicious");
    let info = SecurityEvent {
        event_id: Uuid::new_v4(),
        event: EventKind::Url {
            host: "example.com".into(),
            sanitized_url: "https://example.com/".into(),
            verdict: UrlVerdict::Allowed,
            list_version: 1,
        },
    };
    store::record_event(&db, &b, chrono::Utc::now(), &info).await.unwrap();
    assert_eq!(state_of(&db, id).await, "suspicious");
}

#[tokio::test]
#[ignore = "needs PostgreSQL; run scripts/test-mvp.sh"]
async fn commands_are_persisted_and_retransmitted_with_same_id_and_current_generation() {
    let db = db().await;
    let st = state(&db, "node-a");
    let ca = LabCa::new("t").unwrap();
    let (id, name, creds) = enroll(&st, &ca).await;
    admin_ok(&st, NodeRequest::Reconnect { device: name.clone() }).await;
    let a = lease(&db, id, &creds, "node-a").await;
    let first = store::due_commands(&db, &a).await.unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].generation, a.generation);
    assert!(
        store::due_commands(&db, &a).await.unwrap().is_empty(),
        "no duplicate dispatch on the same generation"
    );
    expire_lease(&db, id).await;
    let b = lease(&db, id, &creds, "node-b").await;
    let again = store::due_commands(&db, &b).await.unwrap();
    assert_eq!(again.len(), 1);
    assert_eq!(
        again[0].command_id, first[0].command_id,
        "same command_id on retransmission"
    );
    assert_eq!(
        again[0].generation, b.generation,
        "retransmission carries the current generation"
    );
    let result = security_common::msg::CommandResult {
        command_id: first[0].command_id,
        outcome: security_common::msg::CommandOutcome::Ok,
        detail: "ok".into(),
    };
    store::record_command_result(&db, &b, &result).await.unwrap();
    store::record_command_result(&db, &b, &result).await.unwrap();
    expire_lease(&db, id).await;
    let c = lease(&db, id, &creds, "node-a").await;
    assert!(store::due_commands(&db, &c).await.unwrap().is_empty());
    let status: String = sqlx::query_scalar("SELECT status FROM commands WHERE command_id = $1")
        .bind(first[0].command_id)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(status, "acked");
    // Comenzile expirate nu se mai trimit.
    admin_ok(&st, NodeRequest::Rekey { device: name }).await;
    sqlx::query(
        "UPDATE commands SET expires_at = now() - interval '1 second' WHERE device_id = $1 AND status = 'pending'",
    )
    .bind(id)
    .execute(&db)
    .await
    .unwrap();
    assert!(store::due_commands(&db, &c).await.unwrap().is_empty());
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM commands WHERE device_id = $1 AND status = 'expired'",
            id
        )
        .await,
        1
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL; run scripts/test-mvp.sh"]
async fn snapshots_are_published_only_after_full_verification() {
    let db = db().await;
    let st = state(&db, "node-a");
    let ca = LabCa::new("t").unwrap();
    let (id, name, creds) = enroll(&st, &ca).await;
    let f = lease(&db, id, &creds, "node-a").await;
    let (_, root) = upload(&db, &f, &[("a.txt", b"alpha"), ("b/c.txt", b"")]).await;
    match admin::handle(Arc::clone(&st), NodeRequest::LatestSnapshot { device: name.clone() }).await {
        NodeResponse::Snapshot { root: r, entries, .. } => {
            assert_eq!(r, root);
            assert_eq!(entries.len(), 2);
        }
        other => panic!("{other:?}"),
    }
    // Bucata corupta (hash diferit) si fisier lipsa: snapshot `failed`, nerestaurabil.
    for corrupt in [true, false] {
        let data: &[u8] = b"payload";
        let h = Hex32(file_hash(data));
        let entries = vec![
            ManifestEntry {
                path: "x".into(),
                size: 7,
                file_hash: h,
            },
            ManifestEntry {
                path: "y".into(),
                size: 7,
                file_hash: h,
            },
        ];
        let root = Hex32(Manifest::new(entries).unwrap().root());
        let sid = Uuid::new_v4();
        let p = BaselineProposal {
            snapshot_id: sid,
            command_id: Uuid::new_v4(),
            root,
            file_count: 2,
            total_size: 14,
        };
        store::snapshot_begin(&db, &f, &p).await.unwrap();
        let chunk = |path: &str, d: &[u8]| FileChunk {
            path: path.into(),
            size: 7,
            file_hash: h,
            offset: 0,
            data: ChunkData(d.to_vec()),
        };
        store::snapshot_chunk(&db, &f, sid, &chunk("x", data)).await.unwrap();
        if corrupt {
            store::snapshot_chunk(&db, &f, sid, &chunk("y", b"PAYLOAD"))
                .await
                .unwrap();
        }
        let res = store::snapshot_commit(
            &db,
            &f,
            &SnapshotCommit {
                snapshot_id: sid,
                root,
                file_count: 2,
            },
        )
        .await;
        assert!(matches!(res, Err(NodeError::Refused(_))), "corrupt={corrupt}: {res:?}");
        let status: String = sqlx::query_scalar("SELECT status FROM snapshots WHERE snapshot_id = $1")
            .bind(sid)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(status, "failed");
        let approve = admin::handle(
            Arc::clone(&st),
            NodeRequest::ApproveBaseline {
                device: name.clone(),
                snapshot_id: sid,
                expected_root: root,
            },
        )
        .await;
        assert!(matches!(approve, NodeResponse::Refused { .. }));
    }
    // Upload care depaseste propunerea: refuzat in staging.
    let sid = Uuid::new_v4();
    let p = BaselineProposal {
        snapshot_id: sid,
        command_id: Uuid::new_v4(),
        root: Hex32([0; 32]),
        file_count: 1,
        total_size: 4,
    };
    store::snapshot_begin(&db, &f, &p).await.unwrap();
    let big = FileChunk {
        path: "z".into(),
        size: 5,
        file_hash: Hex32([1; 32]),
        offset: 0,
        data: ChunkData(vec![0; 5]),
    };
    assert!(matches!(
        store::snapshot_chunk(&db, &f, sid, &big).await,
        Err(NodeError::Refused(_))
    ));
}

#[tokio::test]
#[ignore = "needs PostgreSQL; run scripts/test-mvp.sh"]
async fn quarantine_restore_and_reintegration_preconditions() {
    let db = db().await;
    let st = state(&db, "node-a");
    let ca = LabCa::new("t").unwrap();
    let (id, name, creds) = enroll(&st, &ca).await;
    let f = lease(&db, id, &creds, "node-a").await;
    let (sid, root) = upload(&db, &f, &[("app.conf", b"clean")]).await;
    // Aprobarea cu alta radacina asteptata este refuzata.
    let wrong = admin::handle(
        Arc::clone(&st),
        NodeRequest::ApproveBaseline {
            device: name.clone(),
            snapshot_id: sid,
            expected_root: Hex32([7; 32]),
        },
    )
    .await;
    assert!(matches!(wrong, NodeResponse::Refused { .. }));
    admin_ok(
        &st,
        NodeRequest::ApproveBaseline {
            device: name.clone(),
            snapshot_id: sid,
            expected_root: root,
        },
    )
    .await;
    assert_eq!(
        state_of(&db, id).await,
        "pending",
        "first scan does not prove the endpoint is clean"
    );
    store::record_heartbeat(&db, &f, &heartbeat(Some(root))).await.unwrap();
    assert_eq!(state_of(&db, id).await, "trusted");

    // Modificare neaprobata -> incident + carantina + comanda Quarantine, in aceeasi tranzactie.
    let tamper = SecurityEvent {
        event_id: Uuid::new_v4(),
        event: EventKind::FileIntegrity {
            root: Hex32([9; 32]),
            changes: vec![],
            truncated: false,
        },
    };
    store::record_event(&db, &f, chrono::Utc::now(), &tamper).await.unwrap();
    assert_eq!(state_of(&db, id).await, "quarantined");
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM commands WHERE device_id = $1 AND action->>'action' = 'quarantine'",
            id
        )
        .await,
        1
    );
    // Un eveniment informativ (radacina inapoi la baseline) nu reduce starea.
    let back = SecurityEvent {
        event_id: Uuid::new_v4(),
        event: EventKind::FileIntegrity {
            root,
            changes: vec![],
            truncated: false,
        },
    };
    store::record_event(&db, &f, chrono::Utc::now(), &back).await.unwrap();
    store::record_heartbeat(&db, &f, &heartbeat(Some(root))).await.unwrap();
    assert_eq!(state_of(&db, id).await, "quarantined");

    let refused = |r: NodeResponse| matches!(r, NodeResponse::Refused { .. });
    assert!(refused(
        admin::handle(Arc::clone(&st), NodeRequest::Reintegrate { device: name.clone() }).await
    ));
    admin_ok(&st, NodeRequest::Restore { device: name.clone() }).await;
    assert_eq!(state_of(&db, id).await, "recovering");
    let cmds = store::due_commands(&db, &f).await.unwrap();
    let restore = cmds
        .iter()
        .find(|c| matches!(c.action, CommandAction::Restore { .. }))
        .expect("restore command");
    // Rezultat cu radacina gresita: ramane blocat.
    let bad = RestoreResult {
        command_id: restore.command_id,
        root: Hex32([9; 32]),
        verified: true,
        removed: vec![],
        removed_total: 0,
        detail: "x".into(),
    };
    assert!(!store::record_restore_result(&db, &f, &bad).await.unwrap());
    admin_ok(&st, NodeRequest::ResolveIncidents { device: name.clone() }).await;
    assert!(
        refused(admin::handle(Arc::clone(&st), NodeRequest::Reintegrate { device: name.clone() }).await),
        "no verified restore"
    );

    admin_ok(&st, NodeRequest::Restore { device: name.clone() }).await;
    let cmds = store::due_commands(&db, &f).await.unwrap();
    let restore = cmds
        .iter()
        .find(|c| matches!(c.action, CommandAction::Restore { .. }))
        .unwrap();
    let ok = RestoreResult {
        command_id: restore.command_id,
        root,
        verified: true,
        removed: vec!["dropper.sh".into(), "tmp/payload.bin".into()],
        removed_total: 2,
        detail: "ok".into(),
    };
    assert!(store::record_restore_result(&db, &f, &ok).await.unwrap());
    // Fiecare fisier suplimentar sters are propria intrare de audit.
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM audit_log WHERE device_id = $1 AND action = 'restore_removed_file'",
            id
        )
        .await,
        2
    );
    assert_eq!(
        state_of(&db, id).await,
        "recovering",
        "verified restore stays blocked until reintegration"
    );
    // Sesiunea curenta a inceput inainte de incident: reintegrarea cere una noua.
    let r = admin::handle(Arc::clone(&st), NodeRequest::Reintegrate { device: name.clone() }).await;
    assert!(
        matches!(&r, NodeResponse::Refused { message } if message.contains("session")),
        "{r:?}"
    );
    let g = lease(&db, id, &creds, "node-a").await;
    store::record_heartbeat(&db, &g, &heartbeat(Some(root))).await.unwrap();
    admin_ok(&st, NodeRequest::Reintegrate { device: name.clone() }).await;
    assert_eq!(state_of(&db, id).await, "trusted");
    let audit: i64 = count(
        &db,
        "SELECT count(*) FROM audit_log WHERE device_id = $1 AND action = 'reintegration_refused'",
        id,
    )
    .await;
    assert!(audit >= 3);
}

// --- Identitate si transport real (mTLS + AHPQ) ------------------------------

struct TestNode {
    addr: std::net::SocketAddr,
    pin: [u8; 32],
    ca: LabCa,
    st: Arc<NodeState>,
}

async fn start_node(db: &PgPool) -> TestNode {
    let dir = std::env::temp_dir().join(format!("node-it-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca = LabCa::new("node test CA").unwrap();
    let name = format!("node-{}", &Uuid::new_v4().simple().to_string()[..6]);
    let uri = CertRole::Node(name.clone()).uri();
    let dns = format!("{name}.ahpq.lab");
    let (creds, pem) = ca
        .issue_leaf(&LeafSpec {
            common_name: &name,
            dns_names: &[&dns],
            uris: &[&uri],
            usage: LeafUsage::Server,
            validity: None,
        })
        .unwrap();
    std::fs::write(dir.join("node.pem"), pem.cert_pem).unwrap();
    std::fs::write(dir.join("node.key"), pem.key_pem).unwrap();
    std::fs::write(dir.join("ca.pem"), ca.cert_pem()).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let cfg = NodeConfig {
        name: name.clone(),
        listen: addr,
        admin_socket: dir.join("admin.sock"),
        tls: TlsFiles {
            cert: dir.join("node.pem"),
            key: dir.join("node.key"),
            ca: dir.join("ca.pem"),
        },
        database_url_env: "AHPQ_TEST_DATABASE_URL".into(),
        max_connections: 16,
        accept_min_interval_ms: 0,
    };
    tokio::spawn(security_node::run(cfg, db.clone()));
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    TestNode {
        addr,
        pin: identity::fingerprint(creds.leaf().unwrap()).0,
        ca,
        st: state(db, &name),
    }
}

#[derive(Debug, PartialEq)]
enum Outcome {
    TlsFailed,
    Closed,
    Granted,
}

async fn attempt(
    node: &TestNode,
    creds: Credentials,
    pin: [u8; 32],
    envelope_device: Uuid,
) -> (Outcome, Option<NodeHandle>) {
    let roots = vec![node.ca.cert_der()];
    let peer_name = format!("{}.ahpq.lab", node.st.name);
    let settings = TlsSettings {
        credentials: creds,
        roots,
        authorized_peer: AuthorizedPeer::Pinned(pin),
        peer_name,
    };
    let Ok(mut h) = ahpq_transport::connect_alice(node.addr, &settings, SessionConfig::default()).await else {
        return (Outcome::TlsFailed, None);
    };
    let hello = Envelope::new(
        envelope_device,
        Body::Hello(Hello {
            agent_version: "test".into(),
            observed_root: None,
        }),
    );
    if link::send(&h, &hello).await.is_err() {
        return (Outcome::Closed, None);
    }
    let mut reasm = Reassembler::default();
    loop {
        match tokio::time::timeout(Duration::from_secs(10), link::recv(&mut h, &mut reasm)).await {
            Ok(Ok(Incoming::Message(env))) => {
                if let Body::ProtectedStatus(s) = env.body
                    && s.lease == LeaseStatus::Granted
                {
                    return (Outcome::Granted, Some(h));
                }
                return (Outcome::Closed, None);
            }
            Ok(Ok(Incoming::Epoch(_))) => continue,
            _ => return (Outcome::Closed, None),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs PostgreSQL; run scripts/test-mvp.sh"]
async fn identity_negatives_over_real_mtls_and_ahpq() {
    let db = db().await;
    let node = start_node(&db).await;
    let (id, name, creds) = enroll(&node.st, &node.ca).await;

    let (ok, h) = attempt(&node, creds.clone_credentials(), node.pin, id).await;
    assert_eq!(ok, Outcome::Granted, "enrolled agent");
    drop(h);

    // UUID fals in payload: identitatea din payload difera de cea autentificata.
    expire_lease(&db, id).await;
    assert_ne!(
        attempt(&node, creds.clone_credentials(), node.pin, Uuid::new_v4())
            .await
            .0,
        Outcome::Granted,
        "fake UUID"
    );

    // Certificat valid emis de CA, dar neinrolat.
    let (unenrolled, _) = agent_cert(&node.ca, Uuid::new_v4(), None);
    assert_ne!(
        attempt(&node, unenrolled, node.pin, id).await.0,
        Outcome::Granted,
        "valid CA certificate is not enrollment"
    );

    // Certificat de la un CA necunoscut (acelasi UUID).
    let rogue = LabCa::new("rogue").unwrap();
    let (unknown, _) = agent_cert(&rogue, id, None);
    assert_ne!(
        attempt(&node, unknown, node.pin, id).await.0,
        Outcome::Granted,
        "unknown CA"
    );

    // Certificat expirat, cu amprenta inrolata prin rotatie administrativa.
    let (expired, _) = agent_cert(
        &node.ca,
        id,
        Some(Validity {
            not_before: (2020, 1, 1),
            not_after: (2021, 1, 1),
        }),
    );
    let fp = identity::fingerprint(expired.leaf().unwrap());
    admin_ok(
        &node.st,
        NodeRequest::Enroll {
            device_id: id,
            name: name.clone(),
            fingerprint: fp,
            rotate: true,
        },
    )
    .await;
    assert_ne!(
        attempt(&node, expired, node.pin, id).await.0,
        Outcome::Granted,
        "expired certificate"
    );
    let (fresh, _) = agent_cert(&node.ca, id, None);
    let fp = identity::fingerprint(fresh.leaf().unwrap());
    admin_ok(
        &node.st,
        NodeRequest::Enroll {
            device_id: id,
            name: name.clone(),
            fingerprint: fp,
            rotate: true,
        },
    )
    .await;
    // Certificatul vechi (dinainte de rotatie) nu mai este autorizat.
    assert_ne!(
        attempt(&node, creds.clone_credentials(), node.pin, id).await.0,
        Outcome::Granted,
        "rotated-out certificate"
    );
    let (granted, h) = attempt(&node, fresh.clone_credentials(), node.pin, id).await;
    assert_eq!(granted, Outcome::Granted, "rotated certificate keeps the identity");
    drop(h);

    // Rol gresit: un certificat de nod (numai serverAuth) folosit ca client.
    let node_uri = CertRole::Node("intruder".into()).uri();
    let (wrong_role, _) = node
        .ca
        .issue_leaf(&LeafSpec {
            common_name: "x",
            dns_names: &["x.ahpq.lab"],
            uris: &[&node_uri],
            usage: LeafUsage::Server,
            validity: None,
        })
        .unwrap();
    assert_ne!(
        attempt(&node, wrong_role, node.pin, id).await.0,
        Outcome::Granted,
        "node certificate used as agent"
    );

    // Nod neautorizat: agentul are pin pe alta identitate de nod.
    assert_eq!(
        attempt(&node, fresh.clone_credentials(), [0xab; 32], id).await.0,
        Outcome::TlsFailed,
        "unauthorized node"
    );

    // Revocarea blocheaza conexiunile noi si sesiunile existente.
    expire_lease(&db, id).await;
    let (live, h) = attempt(&node, fresh.clone_credentials(), node.pin, id).await;
    assert_eq!(live, Outcome::Granted);
    let mut h = h.unwrap();
    admin_ok(&node.st, NodeRequest::Revoke { device: name.clone() }).await;
    let mut reasm = Reassembler::default();
    let closed = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match link::recv(&mut h, &mut reasm).await {
                Ok(Incoming::Closed(_)) | Err(_) => return true,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert_eq!(closed, Ok(true), "existing session closed after revocation");
    assert_ne!(
        attempt(&node, fresh, node.pin, id).await.0,
        Outcome::Granted,
        "revoked device"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs PostgreSQL; run scripts/test-mvp.sh"]
async fn oversized_message_closes_only_that_session() {
    let db = db().await;
    let node = start_node(&db).await;
    let (id1, _, c1) = enroll(&node.st, &node.ca).await;
    let (id2, _, c2) = enroll(&node.st, &node.ca).await;
    let (o1, h1) = attempt(&node, c1, node.pin, id1).await;
    let (o2, h2) = attempt(&node, c2, node.pin, id2).await;
    assert_eq!((o1, o2), (Outcome::Granted, Outcome::Granted));
    let (mut h1, mut h2) = (h1.unwrap(), h2.unwrap());
    // Fragmente "more" de 16 KiB pana peste limita de 64 KiB.
    for _ in 0..5 {
        let mut f = vec![1u8];
        f.extend(std::iter::repeat_n(b' ', ahpq::params::MAX_APP_PAYLOAD - 1));
        if h1.send(f).await.is_err() {
            break;
        }
    }
    let mut r1 = Reassembler::default();
    let closed = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match link::recv(&mut h1, &mut r1).await {
                Ok(Incoming::Closed(_)) | Err(_) => return true,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert_eq!(closed, Ok(true), "oversized message closes the offending session");
    // Sesiunea celuilalt agent continua.
    let hb = Envelope::new(id2, Body::Heartbeat(heartbeat(None)));
    link::send(&h2, &hb).await.unwrap();
    let mut r2 = Reassembler::default();
    let reply = tokio::time::timeout(Duration::from_secs(10), link::recv(&mut h2, &mut r2))
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(reply, Incoming::Message(env) if matches!(env.body, Body::ProtectedStatus(ref s) if s.security_state == SecurityState::Pending))
    );
}

// --- Telemetrie si flux numai-citire pentru consola --------------------------

async fn feed(
    st: &Arc<NodeState>,
    after_audit: Option<i64>,
    after_telemetry: Option<i64>,
    limit: Option<u32>,
) -> NodeResponse {
    admin::handle(
        Arc::clone(st),
        NodeRequest::Feed {
            after_audit,
            after_telemetry,
            limit,
        },
    )
    .await
}

#[tokio::test]
#[ignore = "needs PostgreSQL; run scripts/test-mvp.sh"]
async fn feed_and_detail_expose_structured_read_only_data_with_cursors() {
    let db = db().await;
    let st = state(&db, "node-a");
    let ca = LabCa::new("t").unwrap();
    let (id, name, creds) = enroll(&st, &ca).await;
    let f = lease(&db, id, &creds, "node-a").await;

    // Punctul de plecare: cursoarele dupa ultimele intrari existente.
    let NodeResponse::Feed { audit, telemetry, .. } = feed(&st, None, None, Some(1)).await else {
        panic!("feed");
    };
    let (a0, t0) = (audit.last().map(|a| a.id), telemetry.last().map_or(0, |t| t.id));
    assert!(a0.is_some(), "the lease itself is audited");

    let ev = usb_unknown();
    assert!(store::record_event(&db, &f, chrono::Utc::now(), &ev).await.unwrap());
    assert!(!store::record_event(&db, &f, chrono::Utc::now(), &ev).await.unwrap());

    let NodeResponse::Feed { node, audit, telemetry } = feed(&st, a0, Some(t0), None).await else {
        panic!("feed");
    };
    assert_eq!(node, "node-a");
    let mine: Vec<_> = audit.iter().filter(|a| a.device_id == Some(id)).collect();
    let actions: Vec<&str> = mine.iter().map(|a| a.action.as_str()).collect();
    assert_eq!(actions, ["incident_opened", "state_changed"], "audit in recorded order");
    assert!(audit.windows(2).all(|w| w[0].id < w[1].id));
    assert_eq!(mine[1].detail["to"], "suspicious");
    let events: Vec<_> = telemetry
        .iter()
        .filter(|t| t.device_id == Some(id) && t.kind == "security_event")
        .collect();
    assert_eq!(events.len(), 2, "both deliveries are observed");
    assert_eq!(events[0].detail["duplicate"], false);
    assert_eq!(
        events[1].detail["duplicate"], true,
        "the retransmission is marked, not hidden"
    );
    assert_eq!(events[0].detail["event"]["kind"], "usb");
    assert_eq!(
        events[0].connection_id,
        Some(f.connection_id),
        "correlated with the session"
    );

    // Cursoarele avanseaza: nimic nou dupa ultimele id-uri.
    let last_t = telemetry.last().unwrap().id;
    let NodeResponse::Feed { audit, telemetry, .. } = feed(&st, audit.last().map(|a| a.id), Some(last_t), None).await
    else {
        panic!("feed");
    };
    assert!(audit.iter().all(|a| a.device_id != Some(id)));
    assert!(telemetry.iter().all(|t| t.device_id != Some(id)));
    // Limita este respectata si plafonata.
    let NodeResponse::Feed { audit, .. } = feed(&st, Some(0), Some(0), Some(2)).await else {
        panic!("feed");
    };
    assert_eq!(audit.len(), 2);

    // Detalii: incidentul cu evenimentul sursa, conexiunea si preconditiile reale.
    let NodeResponse::Detail { detail } =
        admin::handle(Arc::clone(&st), NodeRequest::Detail { device: name.clone() }).await
    else {
        panic!("detail");
    };
    assert_eq!(detail.device_id, id);
    assert_eq!(detail.security_state, "suspicious");
    assert_eq!(detail.incidents.len(), 1);
    assert_eq!(detail.incidents[0].kind, "usb_unknown");
    assert_eq!(detail.incidents[0].event["device"]["vendor_id"], "dead");
    assert!(detail.incidents[0].resolved_at.is_none());
    let conn = detail.connection.expect("active lease");
    assert_eq!(conn.connection_id, f.connection_id);
    assert_eq!(conn.generation, f.generation);
    assert!(conn.gen_agent_to_node.is_none(), "unknown stays unknown, not zero");
    assert!(detail.baseline.is_none());
    assert!(detail.restore.is_none());
    let blockers = detail.reintegration_blockers.expect("blocked device");
    assert!(blockers.iter().any(|b| b.contains("unresolved incident")));
    assert!(blockers.iter().any(|b| b.contains("no approved baseline")));
    // `Detail` este numai-citire: nu a scris un refuz in audit.
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM audit_log WHERE device_id = $1 AND action = 'reintegration_refused'",
            id
        )
        .await,
        0
    );
    // Aceeasi evaluare ca operatia reala.
    match admin::handle(Arc::clone(&st), NodeRequest::Reintegrate { device: name }).await {
        NodeResponse::Refused { message } => {
            for b in &blockers {
                assert!(message.contains(b.as_str()), "{message} lacks {b}");
            }
        }
        other => panic!("expected refusal, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs PostgreSQL; run scripts/test-mvp.sh"]
async fn real_session_records_six_control_messages_and_public_metadata_only() {
    let db = db().await;
    let node = start_node(&db).await;
    let (id, name, creds) = enroll(&node.st, &node.ca).await;
    let (ok, h) = attempt(&node, creds.clone_credentials(), node.pin, id).await;
    assert_eq!(ok, Outcome::Granted);
    let h = h.unwrap();
    // Full Hybrid Rekey initiat de Alice pe aceeasi conexiune.
    h.request_rekey().await.unwrap();

    type Row = (String, serde_json::Value, Option<Uuid>);
    let mut rows: Vec<Row> = Vec::new();
    for _ in 0..100 {
        rows = sqlx::query_as("SELECT kind, detail, connection_id FROM telemetry WHERE device_id = $1 ORDER BY id")
            .bind(id)
            .fetch_all(&db)
            .await
            .unwrap();
        if rows.iter().filter(|r| r.0 == "ahpq_epoch").count() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let control: Vec<&Row> = rows.iter().filter(|r| r.0 == "ahpq_control").collect();
    let names: Vec<&str> = control.iter().map(|r| r.1["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        [
            "INIT",
            "RESPONSE",
            "KEY_CONFIRM_A",
            "KEY_CONFIRM_B",
            "REKEY_COMMIT",
            "COMMIT_ACK",
            "REKEY_INIT",
            "RESPONSE",
            "KEY_CONFIRM_A",
            "KEY_CONFIRM_B",
            "REKEY_COMMIT",
            "COMMIT_ACK",
        ]
    );
    for (i, r) in control.iter().enumerate() {
        let d = &r.1;
        let step = (i % 6) as u64 + 1;
        assert_eq!(d["step"], step);
        assert_eq!(d["op"], if i < 6 { "init" } else { "rekey" });
        // Nodul este Bob: pasii impari vin de la agent.
        assert_eq!(
            d["direction"],
            if step % 2 == 1 {
                "agent_to_node"
            } else {
                "node_to_agent"
            }
        );
        assert_eq!(d["accepted"], true);
        assert_eq!(
            (d["base_epoch"].as_u64(), d["target_epoch"].as_u64()),
            if i < 6 { (Some(0), Some(0)) } else { (Some(0), Some(1)) }
        );
        // Numai campurile publice ale antetului: nici corp, nici MAC, nici chei.
        let mut keys: Vec<&str> = d.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "accepted",
                "base_epoch",
                "direction",
                "frame_len",
                "name",
                "op",
                "session",
                "step",
                "target_epoch",
                "transaction"
            ]
        );
        assert_eq!(d["session"].as_str().unwrap().len(), 16);
        assert_eq!(d["transaction"].as_str().unwrap().len(), 32);
    }
    assert_eq!(control[0].1["transaction"], control[5].1["transaction"]);
    assert_ne!(control[0].1["transaction"], control[6].1["transaction"]);
    // Toate observatiile, inclusiv handshake-ul dinaintea lease-ului, sunt corelate cu conexiunea.
    let conn = control[0].2.expect("correlated with the connection");
    assert!(rows.iter().all(|r| r.2 == Some(conn)));

    let NodeResponse::Detail { detail } =
        admin::handle(Arc::clone(&node.st), NodeRequest::Detail { device: name }).await
    else {
        panic!("detail");
    };
    let c = detail.connection.expect("active lease");
    assert_eq!(c.connection_id, conn);
    assert!(c.tls_suite.as_deref().is_some_and(|s| s.contains("TLS13")));
    assert!(c.tls_group.is_some());
    assert_eq!(c.ahpq_session.as_deref(), control[0].1["session"].as_str());
    // Dupa activarea epocii 1 generatiile ratchet-ului pornesc de la 0, separat pe directii.
    assert_eq!((c.gen_agent_to_node, c.gen_node_to_agent), (Some(0), Some(0)));
    drop(h);
}

fn usb_scan(stick: &str, serial: &str, verdict: FileVerdict, root: u8) -> SecurityEvent {
    let malicious = verdict == FileVerdict::Malicious;
    SecurityEvent {
        event_id: Uuid::new_v4(),
        event: EventKind::UsbScan {
            action: UsbAction::Attached,
            device: Box::new(UsbDevice {
                vendor_id: "1209".into(),
                product_id: "0002".into(),
                device_type: "08/06/50".into(),
                serial: Some(serial.into()),
                devpath: format!("media/{stick}"),
            }),
            interfaces: vec!["08/06/50".into()],
            content_root: Some(Hex32([root; 32])),
            files: 1,
            verdict,
            checks: vec![],
            inventory_root: Hex32([0; 32]),
            simulated: true,
            label: Some("Test stick".into()),
            known: false,
            fast_path: false,
            ejected: malicious,
            lockdown: malicious,
        },
    }
}

async fn pending_usb_command(db: &PgPool, id: Uuid, action: &str) -> Option<(Uuid, CommandAction)> {
    let row: Option<(Uuid, sqlx::types::Json<CommandAction>)> = sqlx::query_as(
        "SELECT command_id, action FROM commands WHERE device_id = $1 AND status IN ('pending', 'sent') \
         AND action->>'action' = $2 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(id)
    .bind(action)
    .fetch_optional(db)
    .await
    .unwrap();
    row.map(|(c, a)| (c, a.0))
}

#[tokio::test]
#[ignore = "needs PostgreSQL; run scripts/test-mvp.sh"]
async fn usb_trust_and_lockdown_are_decided_by_the_node() {
    let _ = NEEDS_DB;
    let db = db().await;
    let st = state(&db, "node-a");
    let ca = LabCa::new("t").unwrap();
    let (id, name, creds) = enroll(&st, &ca).await;
    let f = lease(&db, id, &creds, "node-a").await;
    let refused = |r: NodeResponse| match r {
        NodeResponse::Refused { message } => message,
        other => panic!("expected a refusal, got {other:?}"),
    };

    // Un stick nou, curat: numai inregistrat; administratorul il poate adauga.
    let clean = usb_scan("unknown_stick", "FD-1", FileVerdict::Clean, 7);
    store::record_event(&db, &f, chrono::Utc::now(), &clean).await.unwrap();
    assert_eq!(
        count(&db, "SELECT count(*) FROM incidents WHERE device_id = $1", id).await,
        0
    );
    let msg = refused(
        admin::handle(
            Arc::clone(&st),
            NodeRequest::TrustUsb {
                device: name.clone(),
                stick: "never_seen".into(),
            },
        )
        .await,
    );
    assert!(msg.contains("connect it first"), "{msg}");
    admin_ok(
        &st,
        NodeRequest::TrustUsb {
            device: name.clone(),
            stick: "unknown_stick".into(),
        },
    )
    .await;
    let (_, list) = pending_usb_command(&db, id, "usb_trust_list")
        .await
        .expect("trust list pushed");
    let CommandAction::UsbTrustList { devices } = list else {
        panic!("trust list");
    };
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].serial, "FD-1");
    assert_eq!(
        devices[0].content_root,
        Some(Hex32([7; 32])),
        "root taken from the recorded scan"
    );
    assert!(devices[0].approved_by.starts_with("admin("));
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM audit_log WHERE device_id = $1 AND action = 'usb_trusted'",
            id
        )
        .await,
        1
    );

    // Un stick malitios: incident, carantina, lockdown inregistrat de nod.
    let bad = usb_scan("infected_stick", "Z9", FileVerdict::Malicious, 9);
    store::record_event(&db, &f, chrono::Utc::now(), &bad).await.unwrap();
    assert_eq!(state_of(&db, id).await, "quarantined");
    let lock: Option<Uuid> = sqlx::query_scalar("SELECT usb_lockdown_event FROM devices WHERE device_id = $1")
        .bind(id)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(lock, Some(bad.event_id));
    // Un stick malitios nu poate fi adaugat; in lockdown nici unul curat.
    let msg = refused(
        admin::handle(
            Arc::clone(&st),
            NodeRequest::TrustUsb {
                device: name.clone(),
                stick: "infected_stick".into(),
            },
        )
        .await,
    );
    assert!(msg.contains("lockdown"), "{msg}");

    // Agentul spune ca nu aplica lockdown-ul: nodul il reimpune.
    store::record_heartbeat(&db, &f, &heartbeat(None)).await.unwrap();
    let (lock_cmd, action) = pending_usb_command(&db, id, "usb_lock")
        .await
        .expect("lockdown reasserted");
    assert!(matches!(action, CommandAction::UsbLock { event_id, .. } if event_id == bad.event_id));
    store::record_command_result(
        &db,
        &f,
        &CommandResult {
            command_id: lock_cmd,
            outcome: CommandOutcome::Ok,
            detail: "USB lockdown in force".into(),
        },
    )
    .await
    .unwrap();
    let mut hb = heartbeat(None);
    hb.usb_lockdown = true;
    store::record_heartbeat(&db, &f, &hb).await.unwrap();
    assert!(
        pending_usb_command(&db, id, "usb_lock").await.is_none(),
        "no reassertion while applied"
    );

    // Numai nodul ridica lockdown-ul, si numai dupa remedierea incidentului USB.
    let msg = refused(admin::handle(Arc::clone(&st), NodeRequest::UsbUnlock { device: name.clone() }).await);
    assert!(msg.contains("still open"), "{msg}");
    assert!(pending_usb_command(&db, id, "usb_unlock").await.is_none());
    admin_ok(&st, NodeRequest::ResolveIncidents { device: name.clone() }).await;
    admin_ok(&st, NodeRequest::UsbUnlock { device: name.clone() }).await;
    let (unlock_cmd, action) = pending_usb_command(&db, id, "usb_unlock").await.expect("unlock queued");
    assert!(matches!(action, CommandAction::UsbUnlock { event_id } if event_id == bad.event_id));
    // Cat timp ridicarea asteapta agentul, nodul nu reimpune lockdown-ul.
    store::record_heartbeat(&db, &f, &heartbeat(None)).await.unwrap();
    assert!(pending_usb_command(&db, id, "usb_lock").await.is_none());
    let NodeResponse::Detail { detail } =
        admin::handle(Arc::clone(&st), NodeRequest::Detail { device: name.clone() }).await
    else {
        panic!("detail");
    };
    let info = detail.usb_lockdown.expect("still recorded until the agent applies it");
    assert!(info.unlock_pending);
    assert_eq!(detail.usb_trusted.len(), 1);
    store::record_command_result(
        &db,
        &f,
        &CommandResult {
            command_id: unlock_cmd,
            outcome: CommandOutcome::Ok,
            detail: "USB lockdown lifted".into(),
        },
    )
    .await
    .unwrap();
    let lock: Option<Uuid> = sqlx::query_scalar("SELECT usb_lockdown_event FROM devices WHERE device_id = $1")
        .bind(id)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(lock, None);
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM audit_log WHERE device_id = $1 AND action = 'usb_lockdown_lifted'",
            id
        )
        .await,
        1
    );

    // Resetul de laborator sterge stocul de incredere si orice lockdown.
    let again = usb_scan("badusb", "KB", FileVerdict::Malicious, 3);
    store::record_event(&db, &f, chrono::Utc::now(), &again).await.unwrap();
    admin_ok(&st, NodeRequest::LabReset { device: name.clone() }).await;
    assert_eq!(
        count(&db, "SELECT count(*) FROM usb_trusted WHERE device_id = $1", id).await,
        0
    );
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM devices WHERE device_id = $1 AND usb_lockdown_event IS NOT NULL",
            id
        )
        .await,
        0
    );
}
