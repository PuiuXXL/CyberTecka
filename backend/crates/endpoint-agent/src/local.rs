//! Socket-ul local privat al agentului (0600, acelasi utilizator OS):
//! conectare / deconectare, verificare URL, eveniment USB simulat si stare.

use std::sync::Arc;

use security_common::admin::{self, AgentRequest, AgentResponse, LinkMode};
use security_common::msg::EventKind;
use tokio::net::UnixListener;

use crate::{Agent, usb};

async fn handle(agent: Arc<Agent>, req: AgentRequest) -> AgentResponse {
    let result: crate::Result<AgentResponse> = async {
        match req {
            AgentRequest::Connect | AgentRequest::Disconnect => {
                let mode = if matches!(req, AgentRequest::Connect) {
                    LinkMode::Connect
                } else {
                    LinkMode::Standby
                };
                agent.set_link_mode(mode)?;
                Ok(AgentResponse::Link {
                    mode,
                    node: agent.link_status().node,
                })
            }
            AgentRequest::UrlCheck { url } => {
                let c = agent.blocklist.check(&url);
                // Se logheaza numai URL-ul curatat (fara userinfo/query/fragment).
                tracing::info!(host = %c.host, url = %c.sanitized, verdict = ?c.verdict, "URL checked");
                let event_id = agent
                    .raise(EventKind::Url {
                        host: c.host.clone(),
                        sanitized_url: c.sanitized,
                        verdict: c.verdict,
                        list_version: agent.blocklist.version,
                    })
                    .await?;
                Ok(AgentResponse::Url {
                    verdict: c.verdict,
                    host: c.host,
                    event_id,
                })
            }
            AgentRequest::UsbSimulate { fixture } => {
                let (raw, serial) = usb::fixture(&fixture)
                    .ok_or_else(|| crate::AgentError::Protocol(format!("unknown USB fixture {fixture}")))?;
                let ev = usb::parse_uevent(&raw).ok_or_else(|| crate::AgentError::Protocol("fixture parse".into()))?;
                let (event, verdict) =
                    usb::event_for(&ev, &agent.cfg.usb_allowlist, true, |_| serial.map(String::from))
                        .ok_or_else(|| crate::AgentError::Protocol("fixture is not a USB device".into()))?;
                let event_id = agent.raise(event).await?;
                Ok(AgentResponse::Usb { verdict, event_id })
            }
            AgentRequest::Manifest => {
                let entries = agent
                    .store
                    .last_manifest()
                    .await?
                    .and_then(|j| serde_json::from_str::<security_common::merkle::Manifest>(&j).ok())
                    .map(|m| m.entries().to_vec())
                    .unwrap_or_default();
                Ok(AgentResponse::Manifest {
                    root: agent.root(),
                    entries,
                })
            }
            AgentRequest::Status => {
                let (queue_depth, dropped_events) = agent.store.depth().await?;
                let link = agent.link_status();
                Ok(AgentResponse::Status {
                    device_id: agent.device_id(),
                    node: link.node,
                    generation: link.generation,
                    observed_root: agent.root(),
                    queue_depth,
                    dropped_events,
                    ahpq_epoch: link.ahpq_epoch,
                    link_mode: agent.link_mode(),
                    connecting_to: link.connecting_to,
                    last_error: link.last_error,
                })
            }
        }
    }
    .await;
    result.unwrap_or_else(|e| AgentResponse::Error { message: e.to_string() })
}

/// Serveste socket-ul local.
pub async fn serve(agent: Arc<Agent>, listener: UnixListener) {
    let handler = move |req| handle(Arc::clone(&agent), req);
    if let Err(e) = admin::serve(listener, handler).await {
        tracing::error!(error = %e, "local socket stopped");
    }
}
