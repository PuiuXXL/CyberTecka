//! Socket-ul local privat al agentului (0600, acelasi utilizator OS):
//! conectare / deconectare, verificare URL, eveniment USB simulat, stare,
//! tabela proceselor (numai citire) si resetarea de laborator. Nu exista o
//! operatie locala de oprire a unui proces: oprirea o decide regula agentului
//! sau nodul (`KillProcess`). Nici o operatie locala de ridicare a izolarii de
//! retea: numai nodul o ridica (`NetRelease`), cu exceptia resetului de laborator.

use std::sync::Arc;

use security_common::admin::{self, AgentRequest, AgentResponse, LinkMode, UsbOutcome};
use security_common::msg::EventKind;
use tokio::net::UnixListener;

use crate::{Agent, fim, media, transfer, usb};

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
            AgentRequest::LabReset => {
                agent.set_link_mode(LinkMode::Standby)?;
                // Procesele de laborator ale endpoint-ului se opresc intai (nu mai scriu nimic),
                // apoi home-ul de laborator revine la fisierele initiale.
                let edr = crate::edr::lab_reset(&agent).await;
                tracing::warn!(%edr, "lab reset: lab processes and lab home");
                agent
                    .recent_files
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear();
                // Rescanarea fixeaza manifestul curent ca ultim observat; un
                // eveniment produs acum (sau o stare intermediara) se arunca odata cu coada.
                fim::scan_once(&agent).await?;
                // Stick-urile simulate se scot (fara evenimente: coada se goleste oricum).
                agent.hardware.lock().await.clear();
                // Operatie numai de laborator, urmata in `securityctl lab reset` de resetul
                // nodului (incidente inchise, lockdown si stoc de incredere sterse acolo).
                // In afara ei, lockdown-ul USB se ridica numai prin comanda `UsbUnlock` a nodului.
                agent.set_lockdown(None).await?;
                // La fel izolarea de retea: in afara resetului, numai comanda `NetRelease` a nodului.
                agent.set_isolation(None).await?;
                // Regula comportamentala: valul de dinainte de reset nu mai exista.
                agent.behavior().reset();
                let (discarded_events, jobs) = agent.store.discard_for_lab_reset().await?;
                let staged = jobs.into_iter().map(|j| transfer::staging_dir(&agent, j));
                // Seiful de carantina se goleste: probele izolate nu fac parte din starea initiala.
                for staging in staged.chain(std::iter::once(agent.state_path(fim::VAULT))) {
                    if let Err(e) = std::fs::remove_dir_all(&staging)
                        && e.kind() != std::io::ErrorKind::NotFound
                    {
                        tracing::warn!(error = %e, path = %staging.display(), "lab reset: directory not removed");
                    }
                }
                tracing::warn!(discarded_events, "lab reset: local queue discarded; agent in standby");
                Ok(AgentResponse::LabReset {
                    discarded_events,
                    observed_root: agent.root(),
                })
            }
            AgentRequest::UsbAttach { stick } => {
                let r = media::attach(&agent, &stick).await?;
                Ok(AgentResponse::UsbScan {
                    verdict: r.verdict,
                    event_id: r.event_id,
                    outcome: r.outcome,
                    known: r.known,
                    fast_path: r.fast_path,
                })
            }
            AgentRequest::UsbDetach { stick } => {
                let (verdict, event_id) = media::detach(&agent, &stick).await?;
                Ok(AgentResponse::UsbScan {
                    verdict,
                    event_id,
                    outcome: UsbOutcome::Detached,
                    known: false,
                    fast_path: false,
                })
            }
            AgentRequest::Hardware => {
                let known = media::known_devices(&agent).await?;
                let inv = agent.hardware.lock().await;
                let m = media::manifest(&inv)?;
                Ok(AgentResponse::Hardware {
                    root: security_common::msg::Hex32(m.root()),
                    entries: m.entries().to_vec(),
                    devices: inv.values().map(|a| a.device.clone()).collect(),
                    lockdown: agent.lockdown(),
                    known,
                })
            }
            AgentRequest::Processes => Ok(AgentResponse::Processes {
                table: Box::new(crate::edr::table(&agent).await),
            }),
            AgentRequest::ScanTraces => Ok(AgentResponse::ScanTraces {
                traces: agent.store.traces().await?,
            }),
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
