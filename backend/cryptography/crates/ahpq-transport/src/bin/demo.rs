//! Demo reproductibil: doua procese locale, mTLS, mesaje, ratchet si rekey.
//!
//! ```text
//! ahpq-demo local                                   # tot fluxul, doua procese copil
//! ahpq-demo gen-certs <dir>                         # CA + alice + bob (PEM)
//! ahpq-demo bob   --listen 127.0.0.1:4433 --certs <dir>
//! ahpq-demo alice --connect 127.0.0.1:4433 --certs <dir> [--messages 20] [--padding 512]
//! ```
//!
//! Logurile contin numai valori publice (epoci, generatii, identitati, suita
//! TLS), niciodata secrete.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

use ahpq::Padding;
use ahpq::protocol::{CloseReason, SessionConfig, SessionEvent};
use ahpq_transport::pki::{self, ALICE_NAME, BOB_NAME, Credentials};
use ahpq_transport::{AuthorizedPeer, NodeHandle, TlsSettings, TransportError};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  ahpq-demo local\n  ahpq-demo gen-certs <dir>\n  ahpq-demo bob --listen <addr> --certs <dir>\n  \
         ahpq-demo alice --connect <addr> --certs <dir> [--messages N] [--padding 0|512]"
    );
    ExitCode::from(2)
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// Valori de demo: rotatii vizibile in cateva secunde (nu limite demonstrate).
fn demo_config(padding: Padding) -> SessionConfig {
    SessionConfig {
        padding,
        ratchet_interval: Duration::from_millis(1500),
        rekey_interval: Duration::from_secs(4),
        ..SessionConfig::default()
    }
}

fn settings(certs: &Path, me: &str, peer: &str, peer_name: &str) -> Result<TlsSettings, TransportError> {
    let credentials = Credentials::from_pem_files(&certs.join(format!("{me}.pem")), &certs.join(format!("{me}.key")))?;
    let peer_creds = pki::load_roots(&certs.join(format!("{peer}.pem")))?;
    let peer_leaf = peer_creds
        .first()
        .ok_or_else(|| TransportError::Config("missing peer certificate".into()))?;
    Ok(TlsSettings {
        credentials,
        roots: pki::load_roots(&certs.join("ca.pem"))?,
        // Autorizare explicita: pin pe certificatul leaf al peer-ului.
        authorized_peer: AuthorizedPeer::Pinned(ahpq::handshake::auth::identity_from_cert_der(peer_leaf)),
        peer_name: peer_name.to_string(),
    })
}

fn log(role: &str, msg: impl std::fmt::Display) {
    println!("[{role:5}] {msg}");
}

fn print_tls(role: &str, node: &NodeHandle) {
    let t = node.tls_info();
    log(
        role,
        format!(
            "mTLS ok: TLS 1.3 {}, key exchange {}",
            t.cipher_suite, t.key_exchange_group
        ),
    );
    log(role, format!("id_A = {}", hex(&t.id_a)));
    log(role, format!("id_B = {}", hex(&t.id_b)));
}

fn describe(role: &str, ev: &SessionEvent) {
    match ev {
        SessionEvent::Application(d) => log(role, format!("recv: {}", String::from_utf8_lossy(d))),
        SessionEvent::EpochActivated { epoch: 0 } => log(role, "epoch 0 confirmed (six-message initialisation)"),
        SessionEvent::EpochActivated { epoch } => {
            log(
                role,
                format!("epoch {epoch} confirmed; epoch {} retired (Matrix Ruin v2)", epoch - 1),
            );
        }
        SessionEvent::TxGenerationAdvanced { generation } => {
            log(role, format!("TX ratchet -> generation {generation}"))
        }
        SessionEvent::RxGenerationAdvanced { generation } => {
            log(role, format!("RX ratchet -> generation {generation}"))
        }
        SessionEvent::RecordRejected { total } => log(role, format!("record rejected (total {total})")),
        SessionEvent::Closed(r) => log(role, format!("closed: {r:?}")),
    }
}

async fn run_bob(listen: SocketAddr, certs: PathBuf) -> Result<(), TransportError> {
    let s = settings(&certs, "bob", "alice", ALICE_NAME)?;
    let listener = tokio::net::TcpListener::bind(listen).await?;
    log("bob", format!("listening on {}", listener.local_addr()?));
    let mut node = ahpq_transport::accept_bob(&listener, &s, demo_config(Padding::None)).await?;
    print_tls("bob", &node);
    while let Some(ev) = node.next_event().await {
        describe("bob", &ev);
        if let SessionEvent::Application(d) = ev {
            let reply = format!("echo: {}", String::from_utf8_lossy(&d));
            if node.send(reply.into_bytes()).await.is_err() {
                break;
            }
        }
    }
    let reason = node.wait().await;
    log("bob", format!("stopped: {reason:?}"));
    Ok(())
}

async fn run_alice(
    connect: SocketAddr,
    certs: PathBuf,
    messages: usize,
    padding: Padding,
) -> Result<(), TransportError> {
    let s = settings(&certs, "alice", "bob", BOB_NAME)?;
    let mut node = ahpq_transport::connect_alice(connect, &s, demo_config(padding)).await?;
    print_tls("alice", &node);
    let mut sent = 0usize;
    let mut echoes = 0usize;
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    while echoes < messages {
        tokio::select! {
            _ = tick.tick(), if sent < messages => {
                let msg = format!("message #{sent} from Alice");
                node.send(msg.into_bytes()).await?;
                sent += 1;
            }
            ev = node.next_event() => match ev {
                Some(ev) => {
                    describe("alice", &ev);
                    match ev {
                        SessionEvent::Application(_) => echoes += 1,
                        SessionEvent::Closed(_) => break,
                        _ => {}
                    }
                }
                None => break,
            }
        }
    }
    let reason = node.close().await;
    log("alice", format!("stopped: {reason:?}"));
    if echoes == messages && matches!(reason, CloseReason::Local) {
        Ok(())
    } else {
        Err(TransportError::Config(format!(
            "demo incomplete: {echoes}/{messages} echoes, {reason:?}"
        )))
    }
}

fn run_local() -> ExitCode {
    let dir = std::env::temp_dir().join(format!("ahpq-demo-{}", std::process::id()));
    if let Err(e) = pki::write_lab_pki(&dir) {
        eprintln!("certificate generation failed: {e}");
        return ExitCode::FAILURE;
    }
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(4433);
    let addr = format!("127.0.0.1:{port}");
    println!(
        "== AHPQ2-LAB-2 demo: two local processes, certificates in {}",
        dir.display()
    );
    let mut bob = match Command::new(&exe)
        .args(["bob", "--listen", &addr, "--certs"])
        .arg(&dir)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cannot start bob: {e}");
            return ExitCode::FAILURE;
        }
    };
    std::thread::sleep(Duration::from_millis(400));
    let alice = Command::new(&exe)
        .args(["alice", "--connect", &addr, "--messages", "16", "--certs"])
        .arg(&dir)
        .status();
    let bob_status = bob.wait();
    let _ = std::fs::remove_dir_all(&dir);
    match (alice, bob_status) {
        (Ok(a), Ok(b)) if a.success() && b.success() => {
            println!("== demo finished successfully");
            ExitCode::SUCCESS
        }
        (a, b) => {
            eprintln!("== demo failed: alice {a:?}, bob {b:?}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        return run_local();
    };
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let result = match cmd {
        "local" => return run_local(),
        "gen-certs" => match args.get(1) {
            Some(dir) => pki::write_lab_pki(Path::new(dir)),
            None => return usage(),
        },
        "bob" => match (
            arg(&args, "--listen").and_then(|a| a.parse().ok()),
            arg(&args, "--certs"),
        ) {
            (Some(listen), Some(certs)) => rt.block_on(run_bob(listen, certs.into())),
            _ => return usage(),
        },
        "alice" => {
            let padding = match arg(&args, "--padding").as_deref() {
                None | Some("0") => Padding::None,
                Some("512") => Padding::Block512,
                Some(_) => return usage(),
            };
            let messages = arg(&args, "--messages").and_then(|m| m.parse().ok()).unwrap_or(10);
            match (
                arg(&args, "--connect").and_then(|a| a.parse().ok()),
                arg(&args, "--certs"),
            ) {
                (Some(addr), Some(certs)) => rt.block_on(run_alice(addr, certs.into(), messages, padding)),
                _ => return usage(),
            }
        }
        _ => return usage(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
