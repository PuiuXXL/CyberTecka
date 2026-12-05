//! Identitati si roluri in certificate (etapa 2).
//!
//! Identitatea stabila si rolul se afla intr-un singur SAN URI:
//! `urn:ahpq:agent:<uuid>`, `urn:ahpq:node:<nume>`, `urn:ahpq:resource:<nume>`.
//! Rolurile sunt separate si prin EKU (agent: numai clientAuth; nod si
//! resursa: numai serverAuth). Un certificat valid emis de CA nu inseamna
//! enrollment: nodul cere in plus allowlist-ul din baza de date.

use uuid::Uuid;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use crate::error::{Error, Result};
use crate::msg::Hex32;

const AGENT: &str = "urn:ahpq:agent:";
const NODE: &str = "urn:ahpq:node:";
const RESOURCE: &str = "urn:ahpq:resource:";

/// Rolul certificat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertRole {
    /// Agent de endpoint, cu `device_id`.
    Agent(Uuid),
    /// Security Node.
    Node(String),
    /// Resursa protejata.
    Resource(String),
}

impl CertRole {
    /// SAN URI-ul rolului.
    #[must_use]
    pub fn uri(&self) -> String {
        match self {
            CertRole::Agent(id) => format!("{AGENT}{id}"),
            CertRole::Node(n) => format!("{NODE}{n}"),
            CertRole::Resource(n) => format!("{RESOURCE}{n}"),
        }
    }
}

fn parse_uri(uri: &str) -> Result<Option<CertRole>> {
    let name_ok = |s: &str| !s.is_empty() && s.len() <= 64 && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-');
    if let Some(id) = uri.strip_prefix(AGENT) {
        let id = Uuid::parse_str(id).map_err(|_| Error::Invalid("agent URI without UUID".into()))?;
        return Ok(Some(CertRole::Agent(id)));
    }
    for (prefix, make) in [
        (NODE, CertRole::Node as fn(String) -> CertRole),
        (RESOURCE, CertRole::Resource),
    ] {
        if let Some(n) = uri.strip_prefix(prefix) {
            if !name_ok(n) {
                return Err(Error::Invalid("role URI name".into()));
            }
            return Ok(Some(make(n.to_string())));
        }
    }
    Ok(None)
}

/// Rolul unic din SAN-ul unui certificat DER.
pub fn cert_role(der: &[u8]) -> Result<CertRole> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|_| Error::Invalid("certificate DER".into()))?;
    let san = cert
        .subject_alternative_name()
        .map_err(|_| Error::Invalid("certificate SAN".into()))?
        .ok_or_else(|| Error::Invalid("certificate without SAN".into()))?;
    let mut found = None;
    for name in &san.value.general_names {
        if let GeneralName::URI(uri) = name
            && let Some(role) = parse_uri(uri)?
        {
            if found.is_some() {
                return Err(Error::Invalid("certificate with several AHPQ roles".into()));
            }
            found = Some(role);
        }
    }
    found.ok_or_else(|| Error::Invalid("certificate without an AHPQ role".into()))
}

/// Amprenta autorizata: SHA-256 al certificatului leaf DER (aceeasi ca `id_A`/`id_B` in AHPQ).
#[must_use]
pub fn fingerprint(der: &[u8]) -> Hex32 {
    Hex32(ahpq::handshake::auth::identity_from_cert_der(der))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ahpq_transport::pki::{LabCa, LeafSpec, LeafUsage};

    #[test]
    fn roles_are_parsed_from_san_uri() {
        let ca = LabCa::new("t").unwrap();
        let id = Uuid::new_v4();
        let agent = CertRole::Agent(id).uri();
        let (c, _) = ca
            .issue_leaf(&LeafSpec {
                common_name: "a",
                dns_names: &[],
                uris: &[&agent],
                usage: LeafUsage::Client,
                validity: None,
            })
            .unwrap();
        assert_eq!(cert_role(c.leaf().unwrap()).unwrap(), CertRole::Agent(id));
        let node = CertRole::Node("node-a".into()).uri();
        let (n, _) = ca
            .issue_leaf(&LeafSpec {
                common_name: "n",
                dns_names: &["node-a.ahpq.lab"],
                uris: &[&node],
                usage: LeafUsage::Server,
                validity: None,
            })
            .unwrap();
        assert_eq!(cert_role(n.leaf().unwrap()).unwrap(), CertRole::Node("node-a".into()));
        let (plain, _) = ca.issue("plain.ahpq.lab").unwrap();
        assert!(cert_role(plain.leaf().unwrap()).is_err());
        let (two, _) = ca
            .issue_leaf(&LeafSpec {
                common_name: "x",
                dns_names: &[],
                uris: &[&agent, &node],
                usage: LeafUsage::Client,
                validity: None,
            })
            .unwrap();
        assert!(cert_role(two.leaf().unwrap()).is_err());
        assert!(parse_uri("urn:ahpq:agent:not-a-uuid").is_err());
        assert!(parse_uri("urn:ahpq:node:../x").is_err());
    }
}
