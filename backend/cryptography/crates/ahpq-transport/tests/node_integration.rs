//! README §8.1, §16.4: doua noduri separate peste mTLS real (fiecare cu
//! propriile secrete): mTLS -> sase mesaje -> trafic -> ratchet -> full rekey
//! -> trafic nou; framing cu termene si coada bounded; demo-ul in doua procese.

use std::time::Duration;

use ahpq::Padding;
use ahpq::frame::{Frame, FrameClass};
use ahpq::protocol::{CloseReason, SessionConfig, SessionEvent};
use ahpq_transport::framing::{WriteQueue, read_frame};
use ahpq_transport::pki::{ALICE_NAME, BOB_NAME, Credentials, LabCa};
use ahpq_transport::{AuthorizedPeer, NodeHandle, TlsSettings, TransportError};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

fn settings(own: &Credentials, ca: &LabCa, peer: &Credentials, peer_name: &str) -> TlsSettings {
    TlsSettings {
        credentials: own.clone_credentials(),
        roots: vec![ca.cert_der()],
        authorized_peer: AuthorizedPeer::Pinned(peer.identity().unwrap()),
        peer_name: peer_name.into(),
    }
}

async fn pair(cfg: SessionConfig) -> (NodeHandle, NodeHandle) {
    let ca = LabCa::new("node test CA").unwrap();
    let (alice, _) = ca.issue(ALICE_NAME).unwrap();
    let (bob, _) = ca.issue(BOB_NAME).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bob_settings = settings(&bob, &ca, &alice, ALICE_NAME);
    let server = tokio::spawn(async move { ahpq_transport::accept_bob(&listener, &bob_settings, cfg).await });
    let a = ahpq_transport::connect_alice(addr, &settings(&alice, &ca, &bob, BOB_NAME), cfg)
        .await
        .unwrap();
    let b = server.await.unwrap().unwrap();
    (a, b)
}

async fn wait_for(node: &mut NodeHandle, mut pred: impl FnMut(&SessionEvent) -> bool) -> Vec<SessionEvent> {
    let mut seen = Vec::new();
    let r = tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(ev) = node.next_event().await {
            let done = pred(&ev);
            seen.push(ev);
            if done {
                return;
            }
        }
    })
    .await;
    assert!(r.is_ok(), "timed out; events so far: {seen:?}");
    seen
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_nodes_traffic_ratchet_rekey_traffic_close() {
    let cfg = SessionConfig {
        ratchet_interval: Duration::from_millis(300),
        rekey_interval: Duration::from_secs(3600),
        ..SessionConfig::default()
    };
    let (mut alice, mut bob) = pair(cfg).await;
    assert!(alice.tls_info().cipher_suite.contains("TLS13"));
    wait_for(&mut alice, |e| matches!(e, SessionEvent::EpochActivated { epoch: 0 })).await;
    wait_for(&mut bob, |e| matches!(e, SessionEvent::EpochActivated { epoch: 0 })).await;

    alice.send(b"hello from Alice, epoch 0".to_vec()).await.unwrap();
    wait_for(&mut bob, |e| {
        e == &SessionEvent::Application(b"hello from Alice, epoch 0".to_vec())
    })
    .await;
    bob.send(b"hello from Bob, epoch 0".to_vec()).await.unwrap();
    wait_for(&mut alice, |e| {
        e == &SessionEvent::Application(b"hello from Bob, epoch 0".to_vec())
    })
    .await;

    // Ratchet periodic in ambele directii.
    wait_for(&mut alice, |e| {
        matches!(e, SessionEvent::RxGenerationAdvanced { generation: 1 })
    })
    .await;
    wait_for(&mut bob, |e| {
        matches!(e, SessionEvent::RxGenerationAdvanced { generation: 1 })
    })
    .await;

    // Full Hybrid Rekey cerut de aplicatie; mesajele trimise in timpul lui asteapta in coada.
    alice.request_rekey().await.unwrap();
    for i in 0..5u8 {
        alice.send(vec![i; 100]).await.unwrap();
    }
    wait_for(&mut alice, |e| matches!(e, SessionEvent::EpochActivated { epoch: 1 })).await;
    let evs = wait_for(&mut bob, |e| e == &SessionEvent::Application(vec![4; 100])).await;
    let got: Vec<_> = evs
        .iter()
        .filter_map(|e| {
            if let SessionEvent::Application(d) = e {
                Some(d[0])
            } else {
                None
            }
        })
        .collect();
    assert_eq!(
        got,
        vec![0, 1, 2, 3, 4],
        "every message delivered exactly once, in order"
    );

    bob.send(b"epoch 1 traffic".to_vec()).await.unwrap();
    wait_for(&mut alice, |e| {
        e == &SessionEvent::Application(b"epoch 1 traffic".to_vec())
    })
    .await;

    assert_eq!(alice.close().await, CloseReason::Local);
    assert_eq!(bob.wait().await, CloseReason::Peer);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn padded_session_over_mtls() {
    let cfg = SessionConfig {
        padding: Padding::Block512,
        ..SessionConfig::default()
    };
    let (alice, mut bob) = pair(cfg).await;
    let big = vec![0xab; ahpq::params::MAX_APP_PAYLOAD];
    alice.send(big.clone()).await.unwrap();
    wait_for(&mut bob, |e| e == &SessionEvent::Application(big.clone())).await;
    assert!(matches!(
        alice.send(vec![0; ahpq::params::MAX_APP_PAYLOAD + 1]).await,
        Err(TransportError::Protocol(ahpq::Error::PayloadTooLarge))
    ));
    drop(bob);
    alice.close().await;
}

// --- Framing -----------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn partial_frame_times_out_without_extension() {
    let (mut client, mut server) = tokio::io::duplex(1024);
    let reader = tokio::spawn(async move { read_frame(&mut server).await });
    client.write_all(&[0, 0, 0]).await.unwrap();
    tokio::time::sleep(Duration::from_secs(6)).await;
    // Fragmente suplimentare nu repornesc termenul de 10 s.
    client.write_all(&[9, 0]).await.unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    match reader.await.unwrap() {
        Err(TransportError::Timeout("partial frame")) => {}
        other => panic!("expected partial frame timeout, got {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn idle_connection_has_no_frame_timeout() {
    let (mut client, mut server) = tokio::io::duplex(1024);
    let reader = tokio::spawn(async move { read_frame(&mut server).await });
    tokio::time::sleep(Duration::from_secs(120)).await;
    client
        .write_all(&Frame::new(FrameClass::Control, vec![1, 2]).unwrap().encode())
        .await
        .unwrap();
    let f = reader.await.unwrap().unwrap().unwrap();
    assert_eq!(f.payload(), &[1, 2]);
}

#[tokio::test]
async fn eof_and_bounds() {
    // EOF curat intre frame-uri.
    let (client, mut server) = tokio::io::duplex(64);
    drop(client);
    assert!(read_frame(&mut server).await.unwrap().is_none());
    // EOF in mijlocul unui frame.
    let (mut client, mut server) = tokio::io::duplex(64);
    client.write_all(&[0, 0, 0, 9, 0, 1]).await.unwrap();
    drop(client);
    assert!(matches!(read_frame(&mut server).await, Err(TransportError::Io(_))));
    // Lungime peste 65536: respinsa inainte de alocare.
    let (mut client, mut server) = tokio::io::duplex(64);
    client.write_all(&[0, 1, 0, 1]).await.unwrap();
    assert!(matches!(
        read_frame(&mut server).await,
        Err(TransportError::Protocol(ahpq::Error::Parse(_)))
    ));
}

#[tokio::test]
async fn write_queue_is_bounded_to_one_mebibyte() {
    // Writer blocat: peer-ul nu citeste.
    let (client, _server) = tokio::io::duplex(16);
    let (errors, _rx) = mpsc::channel(1);
    let (q, _task) = WriteQueue::spawn(client, errors);
    let frame = vec![0u8; 60_000];
    let mut accepted = 0usize;
    while q.try_push(frame.clone()).is_ok() {
        accepted += frame.len();
        assert!(accepted <= ahpq::params::WRITE_QUEUE_LIMIT);
    }
    assert!(accepted > ahpq::params::WRITE_QUEUE_LIMIT - frame.len());
}

// --- Demo reproductibil ------------------------------------------------------

#[test]
fn demo_runs_as_two_local_processes() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ahpq-demo"))
        .arg("local")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "demo failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for needle in [
        "epoch 0 confirmed",
        "epoch 1 confirmed",
        "TX ratchet",
        "RX ratchet",
        "demo finished successfully",
    ] {
        assert!(stdout.contains(needle), "missing '{needle}' in demo output:\n{stdout}");
    }
}

// --- Limitarea conexiunilor --------------------------------------------------

#[tokio::test(start_paused = true)]
async fn accept_limiter_bounds_concurrency_and_rate() {
    use ahpq_transport::AcceptLimiter;
    let limiter = std::sync::Arc::new(AcceptLimiter::new(1, Duration::from_millis(500)));
    let first = limiter.admit().await;
    // Al doilea slot nu exista cat timp prima conexiune este activa.
    let l2 = std::sync::Arc::clone(&limiter);
    let second = tokio::spawn(async move { l2.admit().await });
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!second.is_finished());
    let t0 = tokio::time::Instant::now();
    drop(first);
    let _p = second.await.unwrap();
    // Intervalul minim fata de admiterea anterioara este deja depasit.
    assert!(tokio::time::Instant::now() - t0 < Duration::from_millis(1));
    // A treia admitere imediata asteapta intervalul minim.
    let unlimited = AcceptLimiter::new(8, Duration::from_millis(500));
    let _a = unlimited.admit().await;
    let t1 = tokio::time::Instant::now();
    let _b = unlimited.admit().await;
    assert!(tokio::time::Instant::now() - t1 >= Duration::from_millis(500));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serve_bob_rejects_unauthorized_and_serves_authorized() {
    use ahpq_transport::{AcceptLimiter, serve_bob};
    let ca = LabCa::new("serve CA").unwrap();
    let (alice, _) = ca.issue(ALICE_NAME).unwrap();
    let (mallory, _) = ca.issue(ALICE_NAME).unwrap();
    let (bob, _) = ca.issue(BOB_NAME).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(4);
    let bob_settings = std::sync::Arc::new(settings(&bob, &ca, &alice, ALICE_NAME));
    let limiter = std::sync::Arc::new(AcceptLimiter::new(4, Duration::from_millis(10)));
    tokio::spawn(serve_bob(
        listener,
        bob_settings,
        SessionConfig::default(),
        limiter,
        move |mut node: NodeHandle| {
            let tx = tx.clone();
            async move {
                while let Some(ev) = node.next_event().await {
                    if let SessionEvent::Application(d) = ev {
                        let _ = tx.send(d).await;
                    }
                }
            }
        },
    ));
    // Mallory: certificat valid al aceluiasi CA, dar neautorizat -> AHPQ nu porneste.
    let bad =
        ahpq_transport::connect_alice(addr, &settings(&mallory, &ca, &bob, BOB_NAME), SessionConfig::default()).await;
    if let Ok(node) = bad {
        assert!(!matches!(node.wait().await, CloseReason::Local | CloseReason::Peer));
    }
    let good = ahpq_transport::connect_alice(addr, &settings(&alice, &ca, &bob, BOB_NAME), SessionConfig::default())
        .await
        .unwrap();
    good.send(b"served".to_vec()).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(20), rx.recv()).await.unwrap(),
        Some(b"served".to_vec())
    );
    good.close().await;
}

/// Telemetria numai-citire: fiecare capat vede cele sase mesaje de control
/// ale initializarii si ale unui Full Hybrid Rekey, cu directia, pasul si
/// epocile din antetul public; nimic din corp.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wire_tap_reports_the_six_control_messages_without_blocking() {
    use ahpq::{Op, Step};
    use ahpq_transport::WireEvent;

    let cfg = SessionConfig {
        ratchet_interval: Duration::from_secs(3600),
        rekey_interval: Duration::from_secs(3600),
        ..SessionConfig::default()
    };
    let (mut alice, mut bob) = pair(cfg).await;
    let mut tap_a = alice.take_tap().expect("tap available once");
    let mut tap_b = bob.take_tap().expect("tap available once");
    assert!(alice.take_tap().is_none());
    wait_for(&mut alice, |e| matches!(e, SessionEvent::EpochActivated { epoch: 0 })).await;
    wait_for(&mut bob, |e| matches!(e, SessionEvent::EpochActivated { epoch: 0 })).await;
    alice.request_rekey().await.unwrap();
    wait_for(&mut alice, |e| matches!(e, SessionEvent::EpochActivated { epoch: 1 })).await;
    wait_for(&mut bob, |e| matches!(e, SessionEvent::EpochActivated { epoch: 1 })).await;

    async fn controls(tap: &mut mpsc::Receiver<WireEvent>) -> Vec<(Op, Step, bool, u64, u64, [u8; 16], [u8; 32])> {
        let mut out = Vec::new();
        let mut epochs = 0;
        while epochs < 2 {
            match tokio::time::timeout(Duration::from_secs(10), tap.recv())
                .await
                .expect("tap event before timeout")
                .expect("tap open")
            {
                WireEvent::Control {
                    sent,
                    accepted,
                    op,
                    step,
                    base_epoch,
                    target_epoch,
                    session_id,
                    transaction_id,
                    frame_len,
                    ..
                } => {
                    assert!(accepted);
                    assert!(frame_len > 0);
                    out.push((op, step, sent, base_epoch, target_epoch, transaction_id, session_id));
                }
                WireEvent::EpochActivated { .. } => epochs += 1,
                _ => {}
            }
        }
        out
    }
    let a = controls(&mut tap_a).await;
    let b = controls(&mut tap_b).await;
    let steps = [
        Step::Init,
        Step::Response,
        Step::KeyConfirmA,
        Step::KeyConfirmB,
        Step::Commit,
        Step::CommitAck,
    ];
    for (side, seen, alice_side) in [("alice", &a, true), ("bob", &b, false)] {
        assert_eq!(seen.len(), 12, "{side}: six init + six rekey messages");
        for (i, (op, step, sent, base, target, ..)) in seen.iter().enumerate() {
            let rekey = i >= 6;
            assert_eq!(*op, if rekey { Op::Rekey } else { Op::Init }, "{side} #{i}");
            assert_eq!(*step, steps[i % 6], "{side} #{i}");
            assert_eq!(*sent, (step.sender() == ahpq::Role::Alice) == alice_side, "{side} #{i}");
            assert_eq!((*base, *target), if rekey { (0, 1) } else { (0, 0) }, "{side} #{i}");
        }
        // O tranzactie are un singur identificator; rekey-ul are altul.
        assert!(seen[..6].iter().all(|m| m.5 == seen[0].5));
        assert!(seen[6..].iter().all(|m| m.5 == seen[6].5));
        assert_ne!(seen[0].5, seen[6].5);
    }
    // Ambele capete vad aceeasi sesiune si aceleasi tranzactii.
    assert_eq!(a[0].6, b[0].6);
    assert_eq!(a[0].5, b[0].5);
    assert_eq!(a[6].5, b[6].5);

    assert_eq!(alice.close().await, CloseReason::Local);
    assert_eq!(bob.wait().await, CloseReason::Peer);
}
