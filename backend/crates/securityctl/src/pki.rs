//! CA demo offline si enrollment administrat (etapa 2).
//!
//! Nu exista serviciu CA online: `securityctl` creeaza CA-ul local, emite
//! certificatele serviciilor si inscrie dispozitivele prin operatie
//! administrativa explicita. Nodurile nu primesc cheia CA (este in `ca_dir`,
//! separat de `pki_dir`). Operatiile sunt idempotente: a doua rulare pastreaza
//! identitatile.
//!
//! In laborator, cheia dispozitivului se genereaza local de `securityctl`. In
//! afara laboratorului cheia se genereaza pe endpoint si se transmite numai
//! un CSR; aceasta varianta nu este implementata in MVP.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use ahpq_transport::pki::{self, LabCa, LeafSpec, LeafUsage};
use security_common::config::Pins;
use security_common::identity::{self, CertRole};
use security_common::msg::Hex32;
use uuid::Uuid;

use crate::lab::Lab;
use crate::{Error, Result};

fn private_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Incarca CA-ul offline sau il creeaza la prima rulare.
pub fn load_or_create_ca(lab: &Lab) -> Result<LabCa> {
    private_dir(&lab.ca_dir)?;
    let (cert, key) = (lab.ca_dir.join("ca.pem"), lab.ca_dir.join("ca.key"));
    if cert.exists() && key.exists() {
        return Ok(LabCa::from_pem(
            &std::fs::read_to_string(&cert)?,
            &std::fs::read_to_string(&key)?,
        )?);
    }
    let ca = LabCa::new("AHPQ2-LAB-2 offline demo CA")?;
    std::fs::write(&cert, ca.cert_pem())?;
    pki::write_private(&key, ca.key_pem().as_bytes())?;
    println!("created offline CA in {}", lab.ca_dir.display());
    Ok(ca)
}

fn issue_service(ca: &LabCa, dir: &Path, file: &str, role: &CertRole, dns: &str) -> Result<Hex32> {
    let (cert, key) = (dir.join(format!("{file}.pem")), dir.join(format!("{file}.key")));
    if !(cert.exists() && key.exists()) {
        let uri = role.uri();
        let (_, pem) = ca.issue_leaf(&LeafSpec {
            common_name: file,
            dns_names: &[dns],
            uris: &[&uri],
            usage: LeafUsage::Server,
            validity: None,
        })?;
        std::fs::write(&cert, pem.cert_pem)?;
        pki::write_private(&key, pem.key_pem.as_bytes())?;
        println!("issued {file} certificate ({dns})");
    }
    let leaf = pki::load_roots(&cert)?;
    Ok(identity::fingerprint(
        leaf.first()
            .ok_or_else(|| Error::Usage(format!("{} is empty", cert.display())))?,
    ))
}

/// CA + certificatele nodurilor si ale resursei + pin-urile.
pub fn init(lab: &Lab) -> Result<()> {
    let ca = load_or_create_ca(lab)?;
    private_dir(&lab.pki_dir)?;
    std::fs::write(lab.pki_dir.join("ca.pem"), ca.cert_pem())?;
    let mut pins = Pins::default();
    for (_, node) in &lab.nodes {
        let fp = issue_service(
            &ca,
            &lab.pki_dir,
            &node.name,
            &CertRole::Node(node.name.clone()),
            &lab.tls_name(&node.name),
        )?;
        pins.nodes.insert(node.name.clone(), fp);
    }
    let r = &lab.resource.name;
    pins.resource = Some(issue_service(
        &ca,
        &lab.pki_dir,
        r,
        &CertRole::Resource(r.clone()),
        &lab.tls_name(r),
    )?);
    std::fs::write(lab.pins_path(), serde_json::to_string_pretty(&pins)?)?;
    println!("pins written to {}", lab.pins_path().display());
    Ok(())
}

/// Identitatea unui agent: creata o singura data (UUID aleator), certificat
/// cu SAN `urn:ahpq:agent:<uuid>` si numai clientAuth. Cu `rotate`, aceeasi
/// identitate primeste un certificat nou.
pub fn agent_identity(lab: &Lab, name: &str, rotate: bool) -> Result<(Uuid, Hex32)> {
    let agent = lab.agent(name)?;
    private_dir(&agent.private_dir)?;
    let id_file = agent.private_dir.join("device_id");
    let device_id = match std::fs::read_to_string(&id_file) {
        Ok(s) => Uuid::parse_str(s.trim()).map_err(|_| Error::Usage(format!("{} is not a UUID", id_file.display())))?,
        Err(_) => {
            let id = Uuid::new_v4();
            std::fs::write(&id_file, id.to_string())?;
            println!("{name}: new device_id {id}");
            id
        }
    };
    let (cert, key) = (
        agent.private_dir.join("device.pem"),
        agent.private_dir.join("device.key"),
    );
    if rotate || !(cert.exists() && key.exists()) {
        let ca = load_or_create_ca(lab)?;
        let uri = CertRole::Agent(device_id).uri();
        let cn = device_id.to_string();
        let (_, pem) = ca.issue_leaf(&LeafSpec {
            common_name: &cn,
            dns_names: &[],
            uris: &[&uri],
            usage: LeafUsage::Client,
            validity: None,
        })?;
        std::fs::write(&cert, pem.cert_pem)?;
        pki::write_private(&key, pem.key_pem.as_bytes())?;
        println!("{name}: issued device certificate");
    }
    let leaf = pki::load_roots(&cert)?;
    let leaf = leaf
        .first()
        .ok_or_else(|| Error::Usage("empty device certificate".into()))?;
    match identity::cert_role(leaf)? {
        CertRole::Agent(id) if id == device_id => Ok((device_id, identity::fingerprint(leaf))),
        _ => Err(Error::Usage(format!("{name}: certificate does not match device_id"))),
    }
}
