//! Politica MVP v3: reguli deterministe, fara scoring (etapa 5).
//!
//! | Eveniment/conditie                                  | Decizie                                  |
//! |-----------------------------------------------------|------------------------------------------|
//! | Baseline aprobat si validat                         | `trusted`, daca nu exista incident deschis|
//! | Fisier din baseline modificat sau sters             | incident + `quarantined`                 |
//! | Fisier nou (in afara baseline-ului)                 | numai inregistrare: decide analiza lui   |
//! | Analiza fisierului: `suspicious`                    | incident `suspicious_file` + `suspicious`|
//! | Analiza fisierului: `malicious`                     | incident `malware_detected` + `quarantined`|
//! | USB necunoscut sau URL din blocklist                | incident + `suspicious`                  |
//! | Stick analizat: `suspicious` / `malicious`          | `usb_suspicious` / `usb_malicious` (carantina)|
//! | Restore verificat                                   | ramane blocat pana la reintegrare        |
//!
//! v1 trata orice radacina diferita de baseline ca modificare neaprobata. v2
//! separa integritatea fisierelor aprobate de fisierele noi, analizate de agent
//! (OWASP, reputatia hash-ului, YARA). O lista de modificari trunchiata nu poate
//! fi verificata si ramane modificare neaprobata, la fel o radacina schimbata
//! fara nicio modificare listata.
//!
//! v3: un fisier nou analizat `clean` pe un dispozitiv `trusted` intra automat
//! in baseline (versiune noua, aprobata de politica), dupa ce nodul primeste
//! snapshot-ul si verifica diferenta (`store::auto_approve`).
//!
//! Evenimentele informative nu pot reduce starea. Escaladarea nu coboara
//! niciodata severitatea; `recovering` ramane `recovering` pana la reintegrare.

use std::collections::BTreeSet;

use security_common::msg::{EventKind, FileVerdict, Hex32, SecurityState, UrlVerdict, UsbAction, UsbVerdict};

/// Versiunea politicii aplicate.
pub const POLICY_VERSION: i32 = 3;

/// Ce stie politica despre dispozitiv.
#[derive(Clone, Debug)]
pub struct DeviceView {
    /// Starea curenta.
    pub state: SecurityState,
    /// Radacina ultimului baseline aprobat.
    pub baseline_root: Option<Hex32>,
    /// Caile fisierelor din baseline-ul aprobat.
    pub baseline_paths: BTreeSet<String>,
    /// Tipurile incidentelor deschise.
    pub open_incident_kinds: Vec<String>,
}

/// Decizia pentru un eveniment nou (deja deduplicat).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Numai inregistrare.
    Record,
    /// Incident nou si escaladare.
    Incident {
        /// Tipul incidentului.
        kind: &'static str,
        /// Starea noua (dupa escaladare).
        new_state: SecurityState,
    },
}

fn rank(s: SecurityState) -> u8 {
    match s {
        SecurityState::Trusted => 0,
        SecurityState::Pending => 1,
        SecurityState::Suspicious => 2,
        SecurityState::Quarantined | SecurityState::Recovering => 3,
    }
}

/// Escaladare: numai catre o severitate mai mare.
#[must_use]
pub fn escalate(current: SecurityState, target: SecurityState) -> SecurityState {
    if rank(target) > rank(current) { target } else { current }
}

/// Decizia pentru un eveniment.
#[must_use]
pub fn decide(view: &DeviceView, event: &EventKind) -> Decision {
    let (kind, target) = match event {
        EventKind::FileIntegrity {
            root,
            changes,
            truncated,
        } => match view.baseline_root {
            Some(b) if *root != b && view.state != SecurityState::Recovering => {
                // Numai fisiere din afara baseline-ului: le judeca analiza lor (`FileScan`).
                // O radacina schimbata fara modificari listate nu poate fi atribuita.
                if !truncated && !changes.is_empty() && changes.iter().all(|c| !view.baseline_paths.contains(&c.path)) {
                    return Decision::Record;
                }
                ("unapproved_change", SecurityState::Quarantined)
            }
            _ => return Decision::Record,
        },
        EventKind::UsbScan {
            action: UsbAction::Attached,
            verdict,
            ..
        } => match verdict {
            FileVerdict::Malicious => ("usb_malicious", SecurityState::Quarantined),
            FileVerdict::Suspicious => ("usb_suspicious", SecurityState::Suspicious),
            FileVerdict::Clean => return Decision::Record,
        },
        EventKind::FileScan { verdict, .. } => match verdict {
            FileVerdict::Malicious => ("malware_detected", SecurityState::Quarantined),
            FileVerdict::Suspicious => ("suspicious_file", SecurityState::Suspicious),
            FileVerdict::Clean => return Decision::Record,
        },
        EventKind::ScanFailed { violation: true, .. } => match view.baseline_root {
            Some(_) if view.state != SecurityState::Recovering => ("unsafe_entry", SecurityState::Quarantined),
            _ => return Decision::Record,
        },
        EventKind::Usb {
            action: UsbAction::Attached,
            verdict: UsbVerdict::Unknown,
            ..
        } => ("usb_unknown", SecurityState::Suspicious),
        EventKind::Url {
            verdict: UrlVerdict::Blocked,
            ..
        } => ("url_blocked", SecurityState::Suspicious),
        _ => return Decision::Record,
    };
    let new_state = escalate(view.state, target);
    // Fara incidente duplicate: acelasi tip deschis si starea deja la nivel.
    if view.open_incident_kinds.iter().any(|k| k == kind) && new_state == view.state {
        return Decision::Record;
    }
    Decision::Incident { kind, new_state }
}

/// `pending -> trusted` dupa aprobare: radacina observata egala cu baseline-ul
/// aprobat si niciun incident deschis.
#[must_use]
pub fn trusted_after_approval(
    state: SecurityState,
    observed: Option<Hex32>,
    baseline: Hex32,
    open_incidents: i64,
) -> bool {
    state == SecurityState::Pending && observed == Some(baseline) && open_incidents == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use security_common::merkle::{ChangeKind, FileChange};
    use security_common::msg::UsbDevice;

    fn view(state: SecurityState) -> DeviceView {
        DeviceView {
            state,
            baseline_root: Some(Hex32([1; 32])),
            baseline_paths: ["config/app.conf".to_string(), "data/records.csv".to_string()].into(),
            open_incident_kinds: vec![],
        }
    }

    fn fim(root: u8) -> EventKind {
        fim_changes(root, &[("config/app.conf", ChangeKind::Modified)], false)
    }

    fn fim_changes(root: u8, changes: &[(&str, ChangeKind)], truncated: bool) -> EventKind {
        EventKind::FileIntegrity {
            root: Hex32([root; 32]),
            changes: changes
                .iter()
                .map(|(p, c)| FileChange {
                    path: (*p).to_string(),
                    change: *c,
                })
                .collect(),
            truncated,
        }
    }

    fn scan(verdict: FileVerdict) -> EventKind {
        EventKind::FileScan {
            path: "data/x.csv".into(),
            change: ChangeKind::Added,
            size: 1,
            sha256: Hex32([0; 32]),
            verdict,
            checks: vec![],
            contained: verdict == FileVerdict::Malicious,
            ruleset: "test".into(),
        }
    }

    #[test]
    fn usb_storage_is_judged_by_its_analysis() {
        use SecurityState::*;
        let stick = |action, verdict| EventKind::UsbScan {
            action,
            device: Box::new(UsbDevice {
                vendor_id: "1209".into(),
                product_id: "0001".into(),
                device_type: "08/06/50".into(),
                serial: None,
                devpath: "media/x".into(),
            }),
            interfaces: vec!["08/06/50".into()],
            content_root: None,
            files: 0,
            verdict,
            checks: vec![],
            inventory_root: Hex32([0; 32]),
            simulated: true,
        };
        assert_eq!(
            decide(&view(Trusted), &stick(UsbAction::Attached, FileVerdict::Clean)),
            Decision::Record
        );
        assert_eq!(
            decide(&view(Trusted), &stick(UsbAction::Attached, FileVerdict::Suspicious)),
            Decision::Incident {
                kind: "usb_suspicious",
                new_state: Suspicious
            }
        );
        assert_eq!(
            decide(&view(Trusted), &stick(UsbAction::Attached, FileVerdict::Malicious)),
            Decision::Incident {
                kind: "usb_malicious",
                new_state: Quarantined
            }
        );
        // Scoaterea unui stick nu reduce starea si nu deschide incidente.
        assert_eq!(
            decide(&view(Quarantined), &stick(UsbAction::Detached, FileVerdict::Clean)),
            Decision::Record
        );
    }

    #[test]
    fn new_files_are_judged_by_their_analysis() {
        use SecurityState::*;
        // Un fisier nou, in afara baseline-ului, nu mai inseamna carantina.
        let added = fim_changes(2, &[("data/q4-report.csv", ChangeKind::Added)], false);
        assert_eq!(decide(&view(Trusted), &added), Decision::Record);
        let removed_extra = fim_changes(1, &[("data/q4-report.csv", ChangeKind::Removed)], false);
        assert_eq!(decide(&view(Trusted), &removed_extra), Decision::Record);
        // Un fisier aprobat sters, sau o lista trunchiata, raman modificare neaprobata.
        for ev in [
            fim_changes(2, &[("data/records.csv", ChangeKind::Removed)], false),
            fim_changes(
                2,
                &[
                    ("data/q4-report.csv", ChangeKind::Added),
                    ("config/app.conf", ChangeKind::Modified),
                ],
                false,
            ),
            fim_changes(2, &[("data/q4-report.csv", ChangeKind::Added)], true),
            fim_changes(2, &[], false),
        ] {
            assert_eq!(
                decide(&view(Trusted), &ev),
                Decision::Incident {
                    kind: "unapproved_change",
                    new_state: Quarantined
                }
            );
        }
        assert_eq!(decide(&view(Trusted), &scan(FileVerdict::Clean)), Decision::Record);
        assert_eq!(
            decide(&view(Trusted), &scan(FileVerdict::Suspicious)),
            Decision::Incident {
                kind: "suspicious_file",
                new_state: Suspicious
            }
        );
        assert_eq!(
            decide(&view(Trusted), &scan(FileVerdict::Malicious)),
            Decision::Incident {
                kind: "malware_detected",
                new_state: Quarantined
            }
        );
        // Un fisier malitios dupa unul suspect escaladeaza; invers, nu coboara.
        let mut s = view(Suspicious);
        s.open_incident_kinds = vec!["suspicious_file".into()];
        assert_eq!(
            decide(&s, &scan(FileVerdict::Malicious)),
            Decision::Incident {
                kind: "malware_detected",
                new_state: Quarantined
            }
        );
        let mut q = view(Quarantined);
        q.open_incident_kinds = vec!["malware_detected".into()];
        assert_eq!(
            decide(&q, &scan(FileVerdict::Suspicious)),
            Decision::Incident {
                kind: "suspicious_file",
                new_state: Quarantined
            }
        );
    }

    fn usb(verdict: UsbVerdict) -> EventKind {
        EventKind::Usb {
            action: UsbAction::Attached,
            device: UsbDevice {
                vendor_id: "dead".into(),
                product_id: "beef".into(),
                device_type: "usb_device".into(),
                serial: None,
                devpath: "/devices/x".into(),
            },
            verdict,
            simulated: true,
        }
    }

    #[test]
    fn rules_table() {
        use SecurityState::*;
        assert_eq!(
            decide(&view(Trusted), &fim(2)),
            Decision::Incident {
                kind: "unapproved_change",
                new_state: Quarantined
            }
        );
        assert_eq!(decide(&view(Trusted), &fim(1)), Decision::Record);
        assert_eq!(
            decide(&view(Trusted), &usb(UsbVerdict::Unknown)),
            Decision::Incident {
                kind: "usb_unknown",
                new_state: Suspicious
            }
        );
        assert_eq!(decide(&view(Trusted), &usb(UsbVerdict::Allowed)), Decision::Record);
        let url = EventKind::Url {
            host: "x".into(),
            sanitized_url: "https://x/".into(),
            verdict: UrlVerdict::Blocked,
            list_version: 1,
        };
        assert_eq!(
            decide(&view(Trusted), &url),
            Decision::Incident {
                kind: "url_blocked",
                new_state: Suspicious
            }
        );
        let unsafe_entry = EventKind::ScanFailed {
            reason: "symlink".into(),
            violation: true,
        };
        assert_eq!(
            decide(&view(Trusted), &unsafe_entry),
            Decision::Incident {
                kind: "unsafe_entry",
                new_state: Quarantined
            }
        );
        let unstable = EventKind::ScanFailed {
            reason: "busy".into(),
            violation: false,
        };
        assert_eq!(decide(&view(Trusted), &unstable), Decision::Record);
        // Fara baseline aprobat nu exista "modificare neaprobata".
        let mut pending = view(Pending);
        pending.baseline_root = None;
        pending.baseline_paths.clear();
        assert_eq!(decide(&pending, &fim(2)), Decision::Record);
    }

    #[test]
    fn informative_events_never_lower_and_no_duplicates() {
        use SecurityState::*;
        // USB necunoscut nu scoate un dispozitiv din carantina; incidentul se inregistreaza.
        assert_eq!(
            decide(&view(Quarantined), &usb(UsbVerdict::Unknown)),
            Decision::Incident {
                kind: "usb_unknown",
                new_state: Quarantined
            }
        );
        assert_eq!(decide(&view(Quarantined), &fim(1)), Decision::Record);
        assert_eq!(decide(&view(Recovering), &fim(2)), Decision::Record);
        let mut q = view(Quarantined);
        q.open_incident_kinds = vec!["unapproved_change".into()];
        assert_eq!(decide(&q, &fim(3)), Decision::Record);
        assert_eq!(escalate(Recovering, Quarantined), Recovering);
        assert_eq!(escalate(Suspicious, Quarantined), Quarantined);
        assert!(trusted_after_approval(Pending, Some(Hex32([1; 32])), Hex32([1; 32]), 0));
        assert!(!trusted_after_approval(
            Pending,
            Some(Hex32([2; 32])),
            Hex32([1; 32]),
            0
        ));
        assert!(!trusted_after_approval(
            Quarantined,
            Some(Hex32([1; 32])),
            Hex32([1; 32]),
            0
        ));
        assert!(!trusted_after_approval(
            Pending,
            Some(Hex32([1; 32])),
            Hex32([1; 32]),
            1
        ));
    }
}
