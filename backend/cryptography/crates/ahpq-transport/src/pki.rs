//! PKI de laborator: o autoritate locala offline si certificate leaf separate pe roluri.
//!
//! Numai pentru demo si teste. Nu exista TOFU, certificat acceptat automat sau
//! "skip verify": fiecare nod verifica lantul pana la CA si, separat, pin-ul
//! identitatii pereche (SHA-256 al certificatului leaf DER).

use std::path::Path;

use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    SanType,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::error::{Result, TransportError};

/// Numele DNS al lui Alice in PKI-ul de laborator.
pub const ALICE_NAME: &str = "alice.ahpq.lab";
/// Numele DNS al lui Bob in PKI-ul de laborator.
pub const BOB_NAME: &str = "bob.ahpq.lab";

fn rc(e: rcgen::Error) -> TransportError {
    TransportError::Config(format!("certificate generation: {e}"))
}

/// Certificatul si cheia privata ale unui nod.
pub struct Credentials {
    /// Lantul, incepand cu certificatul leaf.
    pub chain: Vec<CertificateDer<'static>>,
    /// Cheia privata (PKCS#8).
    pub key: PrivateKeyDer<'static>,
}

impl Credentials {
    /// Certificatul leaf DER.
    pub fn leaf(&self) -> Result<&CertificateDer<'static>> {
        self.chain
            .first()
            .ok_or_else(|| TransportError::Config("empty certificate chain".into()))
    }

    /// `id = SHA-256(leaf DER)`.
    pub fn identity(&self) -> Result<ahpq::handshake::Identity> {
        Ok(ahpq::handshake::auth::identity_from_cert_der(self.leaf()?))
    }

    /// Incarca din fisiere PEM.
    pub fn from_pem_files(cert: &Path, key: &Path) -> Result<Self> {
        let chain = CertificateDer::pem_file_iter(cert)
            .map_err(|e| TransportError::Config(format!("{}: {e}", cert.display())))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| TransportError::Config(format!("{}: {e}", cert.display())))?;
        let key =
            PrivateKeyDer::from_pem_file(key).map_err(|e| TransportError::Config(format!("{}: {e}", key.display())))?;
        Ok(Self { chain, key })
    }

    /// Copie (cheia privata este copiata explicit).
    #[must_use]
    pub fn clone_credentials(&self) -> Self {
        Self {
            chain: self.chain.clone(),
            key: self.key.clone_key(),
        }
    }
}

/// Certificat si cheie in PEM, pentru scriere pe disc.
pub struct PemPair {
    /// Certificatul.
    pub cert_pem: String,
    /// Cheia privata.
    pub key_pem: String,
}

/// Perioada de valabilitate a unui certificat: `(an, luna, zi)`.
#[derive(Clone, Copy, Debug)]
pub struct Validity {
    /// Inceputul valabilitatii.
    pub not_before: (i32, u8, u8),
    /// Sfarsitul valabilitatii.
    pub not_after: (i32, u8, u8),
}

/// Utilizarea extinsa (EKU) a unui certificat leaf; separa rolurile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafUsage {
    /// Numai `id-kp-clientAuth` (de exemplu agent): nu poate juca rolul de server.
    Client,
    /// Numai `id-kp-serverAuth` (de exemplu nod, resursa): nu poate fi client mTLS.
    Server,
    /// Ambele (demo-ul criptografic Alice/Bob).
    ClientAndServer,
}

/// Descrierea unui certificat leaf.
#[derive(Clone, Debug)]
pub struct LeafSpec<'a> {
    /// `CN`.
    pub common_name: &'a str,
    /// SAN DNS (numele TLS asteptate).
    pub dns_names: &'a [&'a str],
    /// SAN URI (identitatea stabila si rolul, de exemplu `urn:ahpq:agent:<uuid>`).
    pub uris: &'a [&'a str],
    /// EKU.
    pub usage: LeafUsage,
    /// Valabilitate explicita (implicit: cea a lui rcgen).
    pub validity: Option<Validity>,
}

/// Autoritate de certificare locala, offline.
pub struct LabCa {
    issuer: Issuer<'static, KeyPair>,
    cert_der: CertificateDer<'static>,
    cert_pem: String,
}

impl LabCa {
    /// Genereaza o autoritate noua (ECDSA P-256).
    pub fn new(common_name: &str) -> Result<Self> {
        let mut params = CertificateParams::new(Vec::<String>::new()).map_err(rc)?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, common_name);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let key = KeyPair::generate().map_err(rc)?;
        let cert = params.self_signed(&key).map_err(rc)?;
        Ok(Self {
            cert_der: cert.der().clone(),
            cert_pem: cert.pem(),
            issuer: Issuer::new(params, key),
        })
    }

    /// Reincarca o autoritate persistata (certificat si cheie PEM).
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self> {
        let key = KeyPair::from_pem(key_pem).map_err(rc)?;
        let issuer = Issuer::from_ca_cert_pem(cert_pem, key).map_err(rc)?;
        let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .map_err(|e| TransportError::Config(format!("CA certificate: {e}")))?;
        Ok(Self {
            issuer,
            cert_der,
            cert_pem: cert_pem.to_string(),
        })
    }

    /// Certificatul CA (ancora de incredere).
    #[must_use]
    pub fn cert_der(&self) -> CertificateDer<'static> {
        self.cert_der.clone()
    }

    /// Certificatul CA in PEM.
    #[must_use]
    pub fn cert_pem(&self) -> String {
        self.cert_pem.clone()
    }

    /// Cheia privata a CA-ului in PEM, pentru persistenta offline (fisier 0600).
    #[must_use]
    pub fn key_pem(&self) -> String {
        self.issuer.key().serialize_pem()
    }

    /// Emite un certificat leaf pentru `name` (client + server auth).
    pub fn issue(&self, name: &str) -> Result<(Credentials, PemPair)> {
        self.issue_with(name, None)
    }

    /// Emite un certificat leaf cu perioada de valabilitate data (pentru teste).
    pub fn issue_with(&self, name: &str, validity: Option<Validity>) -> Result<(Credentials, PemPair)> {
        self.issue_leaf(&LeafSpec {
            common_name: name,
            dns_names: &[name],
            uris: &[],
            usage: LeafUsage::ClientAndServer,
            validity,
        })
    }

    /// Emite un certificat leaf dupa `spec`, cu o cheie noua.
    pub fn issue_leaf(&self, spec: &LeafSpec<'_>) -> Result<(Credentials, PemPair)> {
        let mut params =
            CertificateParams::new(spec.dns_names.iter().map(|s| (*s).to_string()).collect::<Vec<_>>()).map_err(rc)?;
        for uri in spec.uris {
            let ia5 = Ia5String::try_from((*uri).to_string()).map_err(rc)?;
            params.subject_alt_names.push(SanType::URI(ia5));
        }
        params.distinguished_name.push(DnType::CommonName, spec.common_name);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = match spec.usage {
            LeafUsage::Client => vec![ExtendedKeyUsagePurpose::ClientAuth],
            LeafUsage::Server => vec![ExtendedKeyUsagePurpose::ServerAuth],
            LeafUsage::ClientAndServer => {
                vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth]
            }
        };
        if let Some(v) = spec.validity {
            params.not_before = rcgen::date_time_ymd(v.not_before.0, v.not_before.1, v.not_before.2);
            params.not_after = rcgen::date_time_ymd(v.not_after.0, v.not_after.1, v.not_after.2);
        }
        let key = KeyPair::generate().map_err(rc)?;
        let cert = params.signed_by(&key, &self.issuer).map_err(rc)?;
        let creds = Credentials {
            chain: vec![cert.der().clone()],
            key: PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        };
        Ok((
            creds,
            PemPair {
                cert_pem: cert.pem(),
                key_pem: key.serialize_pem(),
            },
        ))
    }
}

/// Genereaza CA + Alice + Bob si scrie fisierele PEM in `dir`.
///
/// Fisiere: `ca.pem`, `alice.pem`, `alice.key`, `bob.pem`, `bob.key`.
pub fn write_lab_pki(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let ca = LabCa::new("AHPQ2-LAB-2 local CA")?;
    std::fs::write(dir.join("ca.pem"), ca.cert_pem())?;
    for (name, file) in [(ALICE_NAME, "alice"), (BOB_NAME, "bob")] {
        let (_, pem) = ca.issue(name)?;
        std::fs::write(dir.join(format!("{file}.pem")), pem.cert_pem)?;
        write_private(&dir.join(format!("{file}.key")), pem.key_pem.as_bytes())?;
    }
    Ok(())
}

#[cfg(unix)]
/// Scrie un fisier privat (mod 0600 pe Unix), de exemplu o cheie.
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    Ok(())
}

#[cfg(not(unix))]
/// Scrie un fisier privat (mod 0600 pe Unix), de exemplu o cheie.
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    std::fs::write(path, data)?;
    Ok(())
}

/// Incarca ancora de incredere dintr-un fisier PEM.
pub fn load_roots(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_file_iter(path)
        .map_err(|e| TransportError::Config(format!("{}: {e}", path.display())))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| TransportError::Config(format!("{}: {e}", path.display())))
}
