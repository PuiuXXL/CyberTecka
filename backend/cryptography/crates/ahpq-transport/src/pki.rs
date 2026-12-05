//! PKI de laborator: o autoritate locala si certificate leaf pentru Alice si Bob.
//!
//! Numai pentru demo si teste. Nu exista TOFU, certificat acceptat automat sau
//! "skip verify": fiecare nod verifica lantul pana la CA si, separat, pin-ul
//! identitatii pereche (SHA-256 al certificatului leaf DER).

use std::path::Path;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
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

/// Autoritate de certificare locala.
pub struct LabCa {
    issuer: CertifiedIssuer<'static, KeyPair>,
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
        Ok(Self {
            issuer: CertifiedIssuer::self_signed(params, key).map_err(rc)?,
        })
    }

    /// Certificatul CA (ancora de incredere).
    #[must_use]
    pub fn cert_der(&self) -> CertificateDer<'static> {
        self.issuer.der().clone()
    }

    /// Certificatul CA in PEM.
    #[must_use]
    pub fn cert_pem(&self) -> String {
        self.issuer.pem()
    }

    /// Emite un certificat leaf pentru `name` (client + server auth).
    pub fn issue(&self, name: &str) -> Result<(Credentials, PemPair)> {
        self.issue_with(name, None)
    }

    /// Emite un certificat leaf cu perioada de valabilitate data (pentru teste).
    pub fn issue_with(&self, name: &str, validity: Option<Validity>) -> Result<(Credentials, PemPair)> {
        let mut params = CertificateParams::new(vec![name.to_string()]).map_err(rc)?;
        params.distinguished_name.push(DnType::CommonName, name);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
        if let Some(v) = validity {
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
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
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
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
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
