//! Clienti: administrarea nodului (socket Unix), socket-ul local al
//! agentului si resursa protejata (HTTPS cu mTLS, certificatul dispozitivului).

use std::time::Duration;

use ahpq_transport::pki::Credentials;
use ahpq_transport::{AuthorizedPeer, TlsSettings, tls};
use security_common::admin::{self, AgentRequest, AgentResponse, DeviceStatus, NodeRequest, NodeResponse};
use security_common::http;

use crate::lab::Lab;
use crate::{Error, Result};

const ADMIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Trimite o cerere primului nod care raspunde (ordinea din laborator).
pub async fn node(lab: &Lab, req: &NodeRequest) -> Result<NodeResponse> {
    let mut last = None;
    for (_, n) in &lab.nodes {
        match admin::call(&n.admin_socket, req, ADMIN_TIMEOUT).await {
            Ok(r) => return Ok(r),
            Err(e) => last = Some(format!("{}: {e}", n.name)),
        }
    }
    Err(Error::Failed(format!(
        "no Security Node answered ({})",
        last.unwrap_or_default()
    )))
}

/// Cere si cere succes (`Done`).
pub async fn node_done(lab: &Lab, req: &NodeRequest) -> Result<String> {
    match node(lab, req).await? {
        NodeResponse::Done { message, .. } => Ok(message),
        NodeResponse::Refused { message } => Err(Error::Failed(message)),
        other => Err(Error::Failed(format!("unexpected response {other:?}"))),
    }
}

/// Starea dispozitivelor.
pub async fn status(lab: &Lab) -> Result<(String, Vec<DeviceStatus>)> {
    match node(lab, &NodeRequest::Status).await? {
        NodeResponse::Status { node, devices } => Ok((node, devices)),
        NodeResponse::Refused { message } => Err(Error::Failed(message)),
        other => Err(Error::Failed(format!("unexpected response {other:?}"))),
    }
}

/// Starea unui dispozitiv.
pub async fn device(lab: &Lab, name: &str) -> Result<DeviceStatus> {
    status(lab)
        .await?
        .1
        .into_iter()
        .find(|d| d.name == name)
        .ok_or_else(|| Error::Failed(format!("{name} is not enrolled")))
}

/// Detaliile unui dispozitiv (incidente, restaurare, lockdown USB).
pub async fn detail(lab: &Lab, name: &str) -> Result<admin::DeviceDetail> {
    match node(lab, &NodeRequest::Detail { device: name.into() }).await? {
        NodeResponse::Detail { detail } => Ok(*detail),
        NodeResponse::Refused { message } => Err(Error::Failed(message)),
        other => Err(Error::Failed(format!("unexpected response {other:?}"))),
    }
}

/// Cerere catre socket-ul local al unui agent.
pub async fn agent(lab: &Lab, name: &str, req: &AgentRequest) -> Result<AgentResponse> {
    let cfg = lab.agent(name)?;
    Ok(admin::call(&cfg.local_socket(), req, ADMIN_TIMEOUT).await?)
}

/// `GET /protected` cu certificatul dispozitivului, resursa fixata prin pin.
pub async fn access(lab: &Lab, agent_name: &str) -> Result<(u16, String)> {
    let agent = lab.agent(agent_name)?;
    let pin = lab
        .pins()?
        .resource
        .ok_or_else(|| Error::Failed("resource pin missing; run pki init".into()))?;
    let name = lab.tls_name(&lab.resource.name);
    let settings = TlsSettings {
        credentials: Credentials::from_pem_files(
            &agent.private_dir.join("device.pem"),
            &agent.private_dir.join("device.key"),
        )?,
        roots: ahpq_transport::pki::load_roots(&agent.ca)?,
        authorized_peer: AuthorizedPeer::Pinned(pin.0),
        peer_name: name.clone(),
    };
    let mut stream = tls::connect(lab.resource.listen, &settings).await?;
    Ok(
        tokio::time::timeout(Duration::from_secs(10), http::get(&mut stream, &name, "/protected"))
            .await
            .map_err(|_| Error::Failed("resource timeout".into()))??,
    )
}
