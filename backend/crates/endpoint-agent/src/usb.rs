//! Adaptor USB Linux (etapa 6).
//!
//! Sursa reala este fluxul de evenimente uevent al kernelului (socket
//! `NETLINK_KOBJECT_UEVENT`, grupul kernel), acelasi pe care il consuma udev;
//! seria/atributele se citesc din sysfs. Fixture-ul demo produce octetii unui
//! uevent si trece prin exact aceeasi parsare, normalizare si politica.
//! Identificatorii USB sunt indicii, nu identitati imposibil de falsificat.
//! Nu montam, nu executam si nu blocam hardware; nu exista protectie BadUSB.

use std::collections::HashMap;
use std::sync::Arc;

use security_common::config::UsbId;
use security_common::msg::{EventKind, UsbAction, UsbDevice, UsbVerdict};

use crate::Agent;

/// Un uevent parsat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UEvent {
    /// `add`, `remove`, ...
    pub action: String,
    /// Proprietatile `KEY=VALUE`.
    pub props: HashMap<String, String>,
}

/// Parseaza un mesaj uevent de kernel: `ACTION@DEVPATH\0KEY=VALUE\0...`.
#[must_use]
pub fn parse_uevent(buf: &[u8]) -> Option<UEvent> {
    let mut parts = buf.split(|&b| b == 0).filter(|p| !p.is_empty());
    let header = std::str::from_utf8(parts.next()?).ok()?;
    let (action, _) = header.split_once('@')?;
    let mut props = HashMap::new();
    for p in parts {
        let s = std::str::from_utf8(p).ok()?;
        if let Some((k, v)) = s.split_once('=') {
            props.insert(k.to_string(), v.to_string());
        }
    }
    Some(UEvent {
        action: action.to_string(),
        props,
    })
}

fn hex4(s: &str) -> Option<String> {
    let v = u16::from_str_radix(s, 16).ok()?;
    Some(format!("{v:04x}"))
}

/// Normalizeaza un uevent `usb/usb_device`; `serial_of` citeste seria (sysfs
/// pentru sursa reala, tabel pentru fixture).
pub fn normalize(ev: &UEvent, serial_of: impl Fn(&str) -> Option<String>) -> Option<(UsbAction, UsbDevice)> {
    if ev.props.get("SUBSYSTEM").map(String::as_str) != Some("usb")
        || ev.props.get("DEVTYPE").map(String::as_str) != Some("usb_device")
    {
        return None;
    }
    let action = match ev.action.as_str() {
        "add" | "bind" => UsbAction::Attached,
        "remove" | "unbind" => UsbAction::Detached,
        _ => return None,
    };
    let mut product = ev.props.get("PRODUCT")?.split('/');
    let vendor_id = hex4(product.next()?)?;
    let product_id = hex4(product.next()?)?;
    let devpath = ev.props.get("DEVPATH")?.clone();
    if devpath.contains("..") || devpath.len() > 256 {
        return None;
    }
    let serial = if action == UsbAction::Attached {
        serial_of(&devpath)
    } else {
        None
    };
    let serial = serial.map(|s| s.chars().filter(|c| !c.is_control()).take(128).collect());
    let device_type = ev.props.get("TYPE").cloned().unwrap_or_else(|| "usb_device".into());
    Some((
        action,
        UsbDevice {
            vendor_id,
            product_id,
            device_type,
            serial,
            devpath,
        },
    ))
}

/// Verdictul allowlist-ului local.
#[must_use]
pub fn verdict(device: &UsbDevice, allow: &[UsbId]) -> UsbVerdict {
    let allowed = allow.iter().any(|a| {
        a.vendor_id.eq_ignore_ascii_case(&device.vendor_id) && a.product_id.eq_ignore_ascii_case(&device.product_id)
    });
    if allowed {
        UsbVerdict::Allowed
    } else {
        UsbVerdict::Unknown
    }
}

/// Evenimentul de securitate pentru un uevent, daca este un dispozitiv USB.
pub fn event_for(
    ev: &UEvent,
    allow: &[UsbId],
    simulated: bool,
    serial_of: impl Fn(&str) -> Option<String>,
) -> Option<(EventKind, UsbVerdict)> {
    let (action, device) = normalize(ev, serial_of)?;
    let v = verdict(&device, allow);
    Some((
        EventKind::Usb {
            action,
            device,
            verdict: v,
            simulated,
        },
        v,
    ))
}

/// Octetii uevent ai fixture-urilor demo (`unknown`, `allowed`).
#[must_use]
pub fn fixture(name: &str) -> Option<(Vec<u8>, Option<&'static str>)> {
    let (product, serial) = match name {
        "unknown" => ("dead/beef/100", Some("DEMO-UNKNOWN-0001")),
        "allowed" => ("46d/c52b/1211", Some("DEMO-ALLOWED-0001")),
        _ => return None,
    };
    let devpath = "/devices/pci0000:00/0000:00:14.0/usb1/1-9";
    let msg = format!(
        "add@{devpath}\0ACTION=add\0DEVPATH={devpath}\0SUBSYSTEM=usb\0DEVTYPE=usb_device\0PRODUCT={product}\0TYPE=0/0/0\0SEQNUM=1\0"
    );
    Some((msg.into_bytes(), serial))
}

fn sysfs_serial(devpath: &str) -> Option<String> {
    let s = std::fs::read_to_string(format!("/sys{devpath}/serial")).ok()?;
    Some(s.trim().to_string())
}

/// Ascultatorul real (fir dedicat). Daca socket-ul netlink nu poate fi
/// deschis, adaptorul raporteaza motivul in log si nu ruleaza.
pub fn spawn_monitor(agent: Arc<Agent>) {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, netlink};
    let socket = match rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        Some(netlink::KOBJECT_UEVENT),
    )
    .and_then(|fd| {
        rustix::net::bind(&fd, &netlink::SocketAddrNetlink::new(0, 1))?;
        Ok(fd)
    }) {
        Ok(fd) => fd,
        Err(e) => {
            tracing::warn!(error = %e, "USB uevent monitor NOT RUN: netlink socket unavailable");
            return;
        }
    };
    tracing::info!("USB uevent monitor listening (kernel uevent group)");
    let handle = tokio::runtime::Handle::current();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 8192];
        loop {
            let n = match rustix::net::recv(&socket, &mut buf[..], rustix::net::RecvFlags::empty()) {
                Ok((n, _)) => n,
                Err(e) => {
                    tracing::warn!(error = %e, "USB uevent monitor stopped");
                    return;
                }
            };
            let Some(ev) = parse_uevent(&buf[..n]) else { continue };
            if let Some((event, v)) = event_for(&ev, &agent.cfg.usb_allowlist, false, sysfs_serial) {
                tracing::info!(verdict = ?v, "USB event");
                let agent = Arc::clone(&agent);
                handle.spawn(async move {
                    if let Err(e) = agent.raise(event).await {
                        tracing::warn!(error = %e, "USB event not queued");
                    }
                });
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow() -> Vec<UsbId> {
        vec![UsbId {
            vendor_id: "046d".into(),
            product_id: "c52b".into(),
        }]
    }

    #[test]
    fn fixtures_go_through_the_real_normalization() {
        let (raw, serial) = fixture("unknown").unwrap();
        let ev = parse_uevent(&raw).unwrap();
        let (kind, v) = event_for(&ev, &allow(), true, |_| serial.map(String::from)).unwrap();
        assert_eq!(v, UsbVerdict::Unknown);
        let EventKind::Usb {
            device,
            action,
            simulated,
            ..
        } = kind
        else {
            panic!()
        };
        assert_eq!(
            (device.vendor_id.as_str(), device.product_id.as_str()),
            ("dead", "beef")
        );
        assert_eq!(device.serial.as_deref(), Some("DEMO-UNKNOWN-0001"));
        assert_eq!(action, UsbAction::Attached);
        assert!(simulated);
        let (raw, serial) = fixture("allowed").unwrap();
        let (_, v) = event_for(&parse_uevent(&raw).unwrap(), &allow(), true, |_| {
            serial.map(String::from)
        })
        .unwrap();
        assert_eq!(v, UsbVerdict::Allowed);
        assert!(fixture("other").is_none());
    }

    #[test]
    fn non_usb_and_interfaces_are_ignored() {
        let iface = b"add@/devices/x/1-9:1.0\0ACTION=add\0DEVPATH=/devices/x/1-9:1.0\0SUBSYSTEM=usb\0DEVTYPE=usb_interface\0PRODUCT=dead/beef/1\0";
        assert!(event_for(&parse_uevent(iface).unwrap(), &allow(), false, |_| None).is_none());
        let block = b"add@/devices/x/sda\0ACTION=add\0SUBSYSTEM=block\0";
        assert!(event_for(&parse_uevent(block).unwrap(), &allow(), false, |_| None).is_none());
        let removed = b"remove@/devices/x/1-9\0ACTION=remove\0DEVPATH=/devices/x/1-9\0SUBSYSTEM=usb\0DEVTYPE=usb_device\0PRODUCT=dead/beef/1\0";
        let (kind, _) = event_for(&parse_uevent(removed).unwrap(), &allow(), false, |_| Some("x".into())).unwrap();
        assert!(matches!(
            kind,
            EventKind::Usb {
                action: UsbAction::Detached,
                device: UsbDevice { serial: None, .. },
                ..
            }
        ));
        assert!(parse_uevent(b"garbage").is_none());
    }
}
