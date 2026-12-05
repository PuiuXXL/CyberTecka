//! README §2, §8.2, §16.4: autentificare mutuala, autorizare explicita prin
//! pin, absenta resumption, exporteri dedicati si legarea controlului de TLS.

use std::cell::RefCell;
use std::net::SocketAddr;

use ahpq::Role;
use ahpq::handshake::auth::{exporter_context, identity_from_cert_der};
use ahpq::handshake::{ConnectionContext, KeyingMaterialExporter};
use ahpq::params::{EXPORTER_BINDING_LABEL, EXPORTER_CONTROL_LABEL};
use ahpq_transport::TransportError;
use ahpq_transport::pki::{ALICE_NAME, BOB_NAME, Credentials, LabCa, Validity};
use ahpq_transport::tls::{self, AuthorizedPeer, RustlsExporter, TlsSettings};
use rustls::HandshakeKind;
use tokio::net::TcpListener;

struct Lab {
    ca: LabCa,
    alice: Credentials,
    bob: Credentials,
}

fn lab() -> Lab {
    let ca = LabCa::new("test CA").unwrap();
    let (alice, _) = ca.issue(ALICE_NAME).unwrap();
    let (bob, _) = ca.issue(BOB_NAME).unwrap();
    Lab { ca, alice, bob }
}

fn settings(own: &Credentials, roots: &LabCa, peer: &Credentials, peer_name: &str) -> TlsSettings {
    TlsSettings {
        credentials: own.clone_credentials(),
        roots: vec![roots.cert_der()],
        authorized_peer: AuthorizedPeer::Pinned(peer.identity().unwrap()),
        peer_name: peer_name.into(),
    }
}

/// Handshake real pe localhost; intoarce rezultatele ambelor parti.
async fn handshake(
    alice: TlsSettings,
    bob: TlsSettings,
) -> (
    Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, TransportError>,
    Result<tokio_rustls::server::TlsStream<tokio::net::TcpStream>, TransportError>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        tls::accept(tcp, &bob).await
    });
    let client = tls::connect(addr, &alice).await;
    (client, server.await.unwrap())
}

#[tokio::test]
async fn mutual_tls_succeeds_with_pinned_identities_and_full_handshake() {
    let l = lab();
    for _ in 0..2 {
        let (c, s) = handshake(
            settings(&l.alice, &l.ca, &l.bob, BOB_NAME),
            settings(&l.bob, &l.ca, &l.alice, ALICE_NAME),
        )
        .await;
        let (c, s) = (c.unwrap(), s.unwrap());
        let cc = c.get_ref().1;
        let sc = s.get_ref().1;
        // Fiecare conexiune este un handshake nou complet: fara resumption.
        assert_eq!(cc.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(sc.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(cc.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        let (_, info_a) = tls::session_context(
            &**cc,
            Role::Alice,
            l.alice.leaf().unwrap(),
            &AuthorizedPeer::Pinned(l.bob.identity().unwrap()),
        )
        .unwrap();
        let (_, info_b) = tls::session_context(
            &**sc,
            Role::Bob,
            l.bob.leaf().unwrap(),
            &AuthorizedPeer::Pinned(l.alice.identity().unwrap()),
        )
        .unwrap();
        assert_eq!(info_a.id_a, info_b.id_a);
        assert_eq!(info_a.id_b, info_b.id_b);
        assert_eq!(info_a.id_a, identity_from_cert_der(l.alice.leaf().unwrap()));
    }
}

#[tokio::test]
async fn unknown_ca_is_rejected() {
    let l = lab();
    let other = LabCa::new("rogue CA").unwrap();
    let (rogue_alice, _) = other.issue(ALICE_NAME).unwrap();
    // Bob are pin pe certificatul rogue, dar lantul nu duce la CA-ul de incredere.
    let (c, s) = handshake(
        settings(&rogue_alice, &l.ca, &l.bob, BOB_NAME),
        settings(&l.bob, &l.ca, &rogue_alice, ALICE_NAME),
    )
    .await;
    assert!(s.is_err(), "server must reject a client from an unknown CA");
    let _ = c;
}

#[tokio::test]
async fn expired_certificate_is_rejected() {
    let l = lab();
    let validity = Validity {
        not_before: (2020, 1, 1),
        not_after: (2021, 1, 1),
    };
    let (old_bob, _) = l.ca.issue_with(BOB_NAME, Some(validity)).unwrap();
    let (c, _s) = handshake(
        settings(&l.alice, &l.ca, &old_bob, BOB_NAME),
        settings(&old_bob, &l.ca, &l.alice, ALICE_NAME),
    )
    .await;
    assert!(c.is_err(), "client must reject an expired server certificate");
}

#[tokio::test]
async fn valid_certificate_for_another_node_is_not_enough() {
    let l = lab();
    let (mallory, _) = l.ca.issue(ALICE_NAME).unwrap(); // acelasi CA, acelasi nume, alta identitate
    // Bob are pin pe Alice; Mallory prezinta un certificat valid, dar neautorizat.
    let (_c, s) = handshake(
        settings(&mallory, &l.ca, &l.bob, BOB_NAME),
        settings(&l.bob, &l.ca, &l.alice, ALICE_NAME),
    )
    .await;
    assert!(s.is_err());
    // Simetric: Alice are pin pe Bob; un server valid dar neautorizat este refuzat.
    let (mallory_bob, _) = l.ca.issue(BOB_NAME).unwrap();
    let (c, _s) = handshake(
        settings(&l.alice, &l.ca, &l.bob, BOB_NAME),
        settings(&mallory_bob, &l.ca, &l.alice, ALICE_NAME),
    )
    .await;
    assert!(c.is_err());
}

#[tokio::test]
async fn client_without_certificate_is_rejected() {
    let l = lab();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bob = settings(&l.bob, &l.ca, &l.alice, ALICE_NAME);
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        tls::accept(tcp, &bob).await.map(|_| ())
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(l.ca.cert_der()).unwrap();
    let cfg =
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from(BOB_NAME).unwrap();
    let client = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg))
        .connect(name, tcp)
        .await;
    // In TLS 1.3 clientul poate termina handshake-ul inaintea refuzului serverului.
    if let Ok(mut stream) = client {
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 1];
        assert!(stream.read(&mut buf).await.is_err() || buf == [0]);
    }
    assert!(
        server.await.unwrap().is_err(),
        "server must require a client certificate"
    );
}

/// Exporter care inregistreaza etichetele folosite.
struct Recording<'a, E> {
    inner: &'a E,
    labels: RefCell<Vec<Vec<u8>>>,
}

impl<E: KeyingMaterialExporter> KeyingMaterialExporter for Recording<'_, E> {
    fn export_keying_material(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> ahpq::Result<()> {
        self.labels.borrow_mut().push(label.to_vec());
        self.inner.export_keying_material(label, context, out)
    }
}

#[tokio::test]
async fn dedicated_exporters_agree_and_are_separated() {
    let l = lab();
    let (c, s) = handshake(
        settings(&l.alice, &l.ca, &l.bob, BOB_NAME),
        settings(&l.bob, &l.ca, &l.alice, ALICE_NAME),
    )
    .await;
    let (c, s) = (c.unwrap(), s.unwrap());
    let ea = RustlsExporter(&**c.get_ref().1);
    let eb = RustlsExporter(&**s.get_ref().1);
    let ctx = exporter_context(&l.alice.identity().unwrap(), &l.bob.identity().unwrap());
    let export = |e: &dyn KeyingMaterialExporter, label: &[u8], context: &[u8], n: usize| {
        let mut out = vec![0u8; n];
        e.export_keying_material(label, context, &mut out).unwrap();
        out
    };
    // Ambele noduri obtin acelasi B_conn si acelasi E_control.
    let b_conn = export(&ea, EXPORTER_BINDING_LABEL, &ctx, 32);
    let e_control = export(&ea, EXPORTER_CONTROL_LABEL, &ctx, 48);
    assert_eq!(b_conn, export(&eb, EXPORTER_BINDING_LABEL, &ctx, 32));
    assert_eq!(e_control, export(&eb, EXPORTER_CONTROL_LABEL, &ctx, 48));
    // B_conn public nu ofera E_control: iesiri independente.
    assert_ne!(&e_control[..32], b_conn.as_slice());
    // Schimbarea etichetei sau a contextului schimba rezultatul.
    let mut ctx2 = ctx;
    ctx2[0] = 0xff;
    assert_ne!(b_conn, export(&ea, EXPORTER_BINDING_LABEL, &ctx2, 32));
    assert_ne!(b_conn, export(&ea, b"EXPORTER-AHPQ2-LAB-2-bindinG", &ctx, 32));
    // Eticheta rezervata RFC 9266 este refuzata.
    let mut out = [0u8; 32];
    assert!(
        ea.export_keying_material(b"EXPORTER-Channel-Binding", &[], &mut out)
            .is_err()
    );

    // Derivarea contextului foloseste exact cele doua etichete dedicate.
    let rec = Recording {
        inner: &ea,
        labels: RefCell::new(Vec::new()),
    };
    let ctx_a = ConnectionContext::from_exporter(l.alice.identity().unwrap(), l.bob.identity().unwrap(), &rec).unwrap();
    assert_eq!(
        *rec.labels.borrow(),
        vec![EXPORTER_BINDING_LABEL.to_vec(), EXPORTER_CONTROL_LABEL.to_vec()]
    );
    let ctx_b = ConnectionContext::from_exporter(l.alice.identity().unwrap(), l.bob.identity().unwrap(), &eb).unwrap();
    assert!(
        ctx_a
            .control_key(Role::Alice)
            .ct_eq(ctx_b.control_key(Role::Alice).expose())
    );
    assert_eq!(ctx_a.binding_hash(), ctx_b.binding_hash());

    // Alta conexiune TLS (alt exporter) produce alte chei de control.
    let (c2, _s2) = handshake(
        settings(&l.alice, &l.ca, &l.bob, BOB_NAME),
        settings(&l.bob, &l.ca, &l.alice, ALICE_NAME),
    )
    .await;
    let c2 = c2.unwrap();
    let ctx_other = ConnectionContext::from_exporter(
        l.alice.identity().unwrap(),
        l.bob.identity().unwrap(),
        &RustlsExporter(&**c2.get_ref().1),
    )
    .unwrap();
    assert!(
        !ctx_a
            .control_key(Role::Alice)
            .ct_eq(ctx_other.control_key(Role::Alice).expose())
    );
}
