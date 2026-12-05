//! Adaptorul mTLS 1.3 (README §2, §4, §8.2).
//!
//! - numai TLS 1.3, handshake nou cu autentificare mutuala pe fiecare
//!   conexiune: fara resumption, fara tichete, fara early data/0-RTT;
//! - fiecare nod verifica lantul pana la CA *si* autorizeaza explicit
//!   identitatea pereche prin pin (SHA-256 al certificatului leaf DER); un
//!   certificat valid pentru alt nod nu este suficient;
//! - dupa handshake se folosesc doi exporteri dedicati (niciodata early
//!   exporter-ul si niciodata eticheta rezervata `EXPORTER-Channel-Binding`).
//!
//! Grupul de schimb TLS negociat (de exemplu X25519MLKEM768) se raporteaza in
//! [`TlsInfo`]; nu presupunem ca orice TLS 1.3 este post-cuantic si nu
//! inlocuim componenta LWE proprie cu el.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use ahpq::Role;
use ahpq::handshake::auth::identity_from_cert_der;
use ahpq::handshake::{ConnectionContext, Identity, KeyingMaterialExporter};
use ahpq::params::MTLS_TIMEOUT;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::{
    CertificateError, ClientConfig, ConnectionCommon, DigitallySignedStruct, DistinguishedName, ProtocolVersion,
    RootCertStore, ServerConfig, SignatureScheme,
};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::error::{Result, TransportError};
use crate::pki::Credentials;

/// Eticheta rezervata RFC 9266; interzisa pentru derivarea cheilor.
const RESERVED_CHANNEL_BINDING_LABEL: &[u8] = b"EXPORTER-Channel-Binding";

/// Cum este autorizata explicit identitatea pereche.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizedPeer {
    /// Exact aceasta identitate (SHA-256 al leaf DER), verificata in handshake.
    Pinned(Identity),
    /// Orice certificat care se inlantuie la CA, are utilizarea corecta si este
    /// valabil; aplicatia **trebuie** sa il autorizeze (allowlist) inainte de
    /// pornirea AHPQ. Acceptat numai de [`crate::node::accept_bob_authorized`] si
    /// de serviciile mTLS care fac propria autorizare.
    Allowlist,
}

/// Configuratia TLS a unui nod.
pub struct TlsSettings {
    /// Certificatul si cheia proprii.
    pub credentials: Credentials,
    /// Ancorele de incredere (CA-ul de laborator).
    pub roots: Vec<CertificateDer<'static>>,
    /// Autorizarea explicita a peer-ului.
    pub authorized_peer: AuthorizedPeer,
    /// Alice: numele DNS al lui Bob (SNI si verificare). Ignorat la Bob.
    pub peer_name: String,
}

/// Informatii publice despre conexiunea TLS negociata.
#[derive(Clone, Debug)]
pub struct TlsInfo {
    /// Suita TLS.
    pub cipher_suite: String,
    /// Grupul de schimb de chei TLS.
    pub key_exchange_group: String,
    /// `id_A`.
    pub id_a: Identity,
    /// `id_B`.
    pub id_b: Identity,
    /// Adresa TCP a peer-ului (cand este cunoscuta).
    pub peer_addr: Option<SocketAddr>,
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn root_store(roots: &[CertificateDer<'static>]) -> Result<Arc<RootCertStore>> {
    let mut store = RootCertStore::empty();
    for r in roots {
        store.add(r.clone())?;
    }
    if store.is_empty() {
        return Err(TransportError::Config("no trust anchors configured".into()));
    }
    Ok(Arc::new(store))
}

fn pin_check(end_entity: &CertificateDer<'_>, pin: &Identity) -> std::result::Result<(), rustls::Error> {
    if &identity_from_cert_der(end_entity) == pin {
        Ok(())
    } else {
        Err(rustls::Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }
}

/// Verificator server: lantul WebPKI, apoi pin-ul identitatii lui Bob.
#[derive(Debug)]
struct PinnedServerVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pin: Identity,
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let verified = self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        pin_check(end_entity, &self.pin)?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Verificator client: certificat obligatoriu, lantul WebPKI, apoi pin-ul lui Alice.
#[derive(Debug)]
struct PinnedClientVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    pin: Identity,
}

impl ClientCertVerifier for PinnedClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        let verified = self.inner.verify_client_cert(end_entity, intermediates, now)?;
        pin_check(end_entity, &self.pin)?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Configuratia client (Alice). Clientul fixeaza intotdeauna serverul prin pin.
pub fn client_config(s: &TlsSettings) -> Result<Arc<ClientConfig>> {
    let AuthorizedPeer::Pinned(pin) = s.authorized_peer else {
        return Err(TransportError::Config(
            "a TLS client must pin the server identity".into(),
        ));
    };
    let inner = WebPkiServerVerifier::builder_with_provider(root_store(&s.roots)?, provider())
        .build()
        .map_err(|e| TransportError::Config(format!("server verifier: {e}")))?;
    let mut cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServerVerifier { inner, pin }))
        .with_client_auth_cert(s.credentials.chain.clone(), s.credentials.key.clone_key())?;
    cfg.resumption = Resumption::disabled();
    cfg.enable_early_data = false;
    Ok(Arc::new(cfg))
}

/// Configuratia server (Bob): certificat client obligatoriu, lant WebPKI si,
/// pentru `Pinned`, pin-ul identitatii in handshake.
pub fn server_config(s: &TlsSettings) -> Result<Arc<ServerConfig>> {
    let inner = WebPkiClientVerifier::builder_with_provider(root_store(&s.roots)?, provider())
        .build()
        .map_err(|e| TransportError::Config(format!("client verifier: {e}")))?;
    let verifier: Arc<dyn ClientCertVerifier> = match s.authorized_peer {
        AuthorizedPeer::Pinned(pin) => Arc::new(PinnedClientVerifier { inner, pin }),
        AuthorizedPeer::Allowlist => inner,
    };
    let mut cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(s.credentials.chain.clone(), s.credentials.key.clone_key())?;
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

/// Alice: TCP + handshake mTLS, cu termen de 10 s.
pub async fn connect(addr: SocketAddr, s: &TlsSettings) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    connect_from(addr, None, s).await
}

/// Ca [`connect`], cu adresa sursa locala aleasa explicit (de exemplu pe o
/// gazda cu mai multe adrese); `None` lasa alegerea sistemului.
pub async fn connect_from(
    addr: SocketAddr,
    source: Option<IpAddr>,
    s: &TlsSettings,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let connector = TlsConnector::from(client_config(s)?);
    let name =
        ServerName::try_from(s.peer_name.clone()).map_err(|e| TransportError::Config(format!("peer name: {e}")))?;
    tokio::time::timeout(MTLS_TIMEOUT, async {
        let tcp = match source {
            None => TcpStream::connect(addr).await?,
            Some(ip) => {
                let socket = if ip.is_ipv4() {
                    TcpSocket::new_v4()?
                } else {
                    TcpSocket::new_v6()?
                };
                socket.bind(SocketAddr::new(ip, 0))?;
                socket.connect(addr).await?
            }
        };
        tcp.set_nodelay(true)?;
        Ok::<_, TransportError>(connector.connect(name, tcp).await?)
    })
    .await
    .map_err(|_| TransportError::Timeout("mTLS handshake"))?
}

/// Bob: handshake mTLS pe o conexiune TCP acceptata, cu termen de 10 s.
pub async fn accept(tcp: TcpStream, s: &TlsSettings) -> Result<tokio_rustls::server::TlsStream<TcpStream>> {
    tcp.set_nodelay(true)?;
    let acceptor = TlsAcceptor::from(server_config(s)?);
    tokio::time::timeout(MTLS_TIMEOUT, acceptor.accept(tcp))
        .await
        .map_err(|_| TransportError::Timeout("mTLS handshake"))?
        .map_err(TransportError::from)
}

/// `TLS-Exporter(label, context, L)` peste o conexiune rustls (RFC 9846 §7.5).
pub struct RustlsExporter<'a, D>(pub &'a ConnectionCommon<D>);

impl<D> KeyingMaterialExporter for RustlsExporter<'_, D> {
    fn export_keying_material(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> ahpq::Result<()> {
        if label == RESERVED_CHANNEL_BINDING_LABEL {
            return Err(ahpq::Error::Config(
                "reserved channel binding label must not derive keys",
            ));
        }
        if self.0.is_handshaking() {
            return Err(ahpq::Error::Transport(
                "exporter called before handshake completion".into(),
            ));
        }
        self.0
            .export_keying_material(out, label, Some(context))
            .map(|_| ())
            .map_err(|e| ahpq::Error::Transport(format!("TLS exporter: {e}")))
    }
}

/// Certificatul leaf al peer-ului, dupa handshake.
pub fn peer_leaf<D>(conn: &ConnectionCommon<D>) -> Result<CertificateDer<'static>> {
    conn.peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.clone().into_owned())
        .ok_or(TransportError::Unauthorized("peer presented no certificate"))
}

/// Dupa mTLS: verifica TLS 1.3 si identitatea pereche (pin; pentru `Allowlist`
/// autorizarea a facut-o deja apelantul), apoi deriva contextul AHPQ din
/// exporteri (o singura data pe conexiune).
pub fn session_context<D>(
    conn: &ConnectionCommon<D>,
    role: Role,
    own_leaf: &CertificateDer<'_>,
    authorized_peer: &AuthorizedPeer,
) -> Result<(ConnectionContext, TlsInfo)> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(TransportError::Unauthorized("TLS 1.3 is required"));
    }
    let peer_id = identity_from_cert_der(&peer_leaf(conn)?);
    if let AuthorizedPeer::Pinned(pin) = authorized_peer
        && &peer_id != pin
    {
        return Err(TransportError::Unauthorized("peer identity is not the authorized one"));
    }
    let own_id = identity_from_cert_der(own_leaf);
    let (id_a, id_b) = match role {
        Role::Alice => (own_id, peer_id),
        Role::Bob => (peer_id, own_id),
    };
    let ctx = ConnectionContext::from_exporter(id_a, id_b, &RustlsExporter(conn))?;
    let info = TlsInfo {
        cipher_suite: conn
            .negotiated_cipher_suite()
            .map_or_else(|| "unknown".to_string(), |c| format!("{:?}", c.suite())),
        key_exchange_group: conn
            .negotiated_key_exchange_group()
            .map_or_else(|| "unknown".to_string(), |g| format!("{:?}", g.name())),
        id_a,
        id_b,
        peer_addr: None,
    };
    Ok((ctx, info))
}
