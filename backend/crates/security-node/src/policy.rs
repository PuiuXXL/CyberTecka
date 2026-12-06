//! Politica MVP v5: reguli deterministe, fara scoring (etapa 5).
//!
//! | Eveniment/conditie                                  | Decizie                                  |
//! |-----------------------------------------------------|------------------------------------------|
//! | Baseline aprobat si validat                         | `trusted`, daca nu exista incident deschis|
//! | Fisier din baseline modificat sau sters             | incident + `quarantined`                 |
//! | Fisier nou (in afara baseline-ului)                 | numai inregistrare: decide analiza lui   |
//! | Analiza fisierului: `suspicious`                    | incident `suspicious_file` + `suspicious`|
//! | Analiza fisierului: `malicious`                     | incident `malware_detected` + `quarantined`|
//! | USB fizic necunoscut (doar identificatori) sau URL din blocklist | incident + `suspicious`     |
//! | Stick analizat `clean` (nou sau cunoscut)           | numai inregistrare; unul nou poate fi adaugat de administrator |
//! | Stick analizat `suspicious`                         | `usb_suspicious` + `suspicious`          |
//! | Stick analizat `malicious`                          | `usb_malicious` + `quarantined`; agentul il scoate si intra in lockdown USB |
//! | Stick refuzat in lockdown (doar identificat)        | numai inregistrare (audit `usb_attach_refused`) |
//! | Ridicarea lockdown-ului USB                         | numai de nod, fara incident `usb_malicious` deschis |
//! | Restore verificat                                   | ramane blocat pana la reintegrare        |
//! | Detectie comportamentala `malicious` (EDR-lite)     | incident `behavior_<regula>` + `quarantined` |
//! | Detectie comportamentala `suspicious`               | incident `behavior_<regula>` + `suspicious` |
//! | Analiza / integritate pentru fisiere numite de un incident comportamental `malicious` deschis | numai inregistrare (legate de acel incident) |
//! | Snapshot cu fisiere noi numite de o detectie comportamentala | niciodata aprobat automat (v3)  |
//! | Incidente de fisier din ultimele 30 s, cu toate fisierele numite de o detectie `malicious` | inchise ca parte a ei (faza 2) |
//! | Ordin de oprire a unui proces (`kill_process`)      | numai un proces numit de o detectie a dispozitivului (faza 2) |
//! | Detectie de retea `malicious` (`c2_connection`, `beaconing` catre un IOC) | incident `behavior_<regula>` + `quarantined`; izolarea de retea a gazdei, inregistrata de nod (faza 3) |
//! | Conexiune refuzata in izolare (`net_refused`)       | numai inregistrare (audit `net_connection_refused`) |
//! | Ridicarea izolarii de retea                         | numai de nod, cu incidentul care a declansat-o remediat (faza 3) |
//! | Reintegrare                                         | in plus: niciun proces semnalat in viata, nicio persistenta ramasa (faza 2), izolarea de retea ridicata (faza 3) |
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
//! v4: identitatea unui stick (nou sau cunoscut) este informativa: un stick nou
//! `clean` nu deschide incident si poate fi adaugat in stocul de incredere de un
//! administrator; verdictul vine din interfete, structura si continut. Lockdown-ul
//! USB (comunicarea USB taiata) il declanseaza agentul imediat, fara sa astepte
//! nodul (fail-closed, si offline); nodul il inregistreaza, il reimpune daca
//! agentul raporteaza ca nu il aplica si este singurul care il poate ridica.
//!
//! v5 (EDR-lite, faza 1): evenimentul generic `Behavior` (regula, tehnici MITRE
//! ATT&CK, verdict, dovezi, fisiere, proces, raspunsul local). Prima regula este
//! `ransomware` (T1486): un val de fisiere existente rescrise sau redenumite cu
//! continut criptat, in fereastra agentului. Incidentul este `behavior_<regula>`.
//! Analizele si schimbarile de integritate ale fisierelor numite de un incident
//! comportamental `malicious` deschis se inregistreaza fara incident nou: un atac,
//! un incident. Carantina este deja nivelul maxim, deci corelarea nu reduce nimic;
//! fisierele nenumite (lista agentului este limitata) deschid incidentele obisnuite.
//!
//! v5, faza 2 (aceeasi versiune): regulile pe procese (`exec_from_writable`,
//! `shell_from_document`, `persistence`) refolosesc evenimentul `Behavior`, deci
//! incidentele lor sunt tot `behavior_<regula>`. Nodul ordona oprirea unui proces
//! (`KillProcess`) si mutarea persistentei in seif (`RemovePersistence`); agentul
//! reverifica tot. Un val vazut in mai multe scanari poate deschide incidente de
//! fisier inaintea detectiei: cele din [`FOLD_WINDOW`] ale caror fisiere sunt toate
//! numite de detectia `malicious` se inchid ca parte a ei.
//!
//! v5, faza 3 (aceeasi versiune): regulile de retea (`c2_connection`, `beaconing`)
//! deschid tot `behavior_<regula>`. Un verdict `malicious` al unei reguli de retea
//! izoleaza gazda ([`security_common::msg::isolating_rule`]): agentul o aplica
//! imediat, nodul o inregistreaza, o reimpune daca agentul raporteaza ca nu o aplica
//! si este singurul care o ridica, numai cu incidentul care a declansat-o remediat.
//! Un dispozitiv izolat nu este niciodata reintegrat (nici promovat la `trusted`).
//!
//! Evenimentele informative nu pot reduce starea. Escaladarea nu coboara
//! niciodata severitatea; `recovering` ramane `recovering` pana la reintegrare.

use std::collections::BTreeSet;

use security_common::msg::{
    BehaviorVerdict, EventKind, FileVerdict, Hex32, SecurityState, UrlVerdict, UsbAction, UsbVerdict,
};
use uuid::Uuid;

/// Versiunea politicii aplicate.
pub const POLICY_VERSION: i32 = 5;

/// Incidentele de fisier mai noi decat atat se pot inchide ca parte a unei detectii
/// comportamentale malitioase care le numeste toate fisierele.
pub const FOLD_WINDOW: std::time::Duration = std::time::Duration::from_secs(30);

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
    /// Fisierele numite de incidentele comportamentale `malicious` deschise.
    pub behavior_paths: BTreeSet<String>,
}

/// Decizia pentru un eveniment nou (deja deduplicat).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Numai inregistrare.
    Record,
    /// Incident nou si escaladare.
    Incident {
        /// Tipul incidentului (`behavior_<regula>` pentru detectiile comportamentale).
        kind: String,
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
    // Legat de un incident comportamental deschis: acelasi atac, fara incident nou.
    let covered = |path: &String| view.behavior_paths.contains(path);
    let (kind, target): (String, SecurityState) = match event {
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
                if !truncated && !changes.is_empty() && changes.iter().all(|c| covered(&c.path)) {
                    return Decision::Record;
                }
                ("unapproved_change".into(), SecurityState::Quarantined)
            }
            _ => return Decision::Record,
        },
        EventKind::UsbScan {
            action: UsbAction::Attached,
            verdict,
            ..
        } => match verdict {
            FileVerdict::Malicious => ("usb_malicious".into(), SecurityState::Quarantined),
            FileVerdict::Suspicious => ("usb_suspicious".into(), SecurityState::Suspicious),
            FileVerdict::Clean => return Decision::Record,
        },
        EventKind::FileScan { path, .. } if covered(path) => return Decision::Record,
        EventKind::FileScan { verdict, .. } => match verdict {
            FileVerdict::Malicious => ("malware_detected".into(), SecurityState::Quarantined),
            FileVerdict::Suspicious => ("suspicious_file".into(), SecurityState::Suspicious),
            FileVerdict::Clean => return Decision::Record,
        },
        // `rule_id` este validat (`[a-z][a-z0-9_]{0,31}`) inainte de decizie.
        EventKind::Behavior { rule_id, verdict, .. } => (
            format!("behavior_{rule_id}"),
            match verdict {
                BehaviorVerdict::Malicious => SecurityState::Quarantined,
                BehaviorVerdict::Suspicious => SecurityState::Suspicious,
            },
        ),
        EventKind::ScanFailed { violation: true, .. } => match view.baseline_root {
            Some(_) if view.state != SecurityState::Recovering => ("unsafe_entry".into(), SecurityState::Quarantined),
            _ => return Decision::Record,
        },
        EventKind::Usb {
            action: UsbAction::Attached,
            verdict: UsbVerdict::Unknown,
            ..
        } => ("usb_unknown".into(), SecurityState::Suspicious),
        EventKind::Url {
            verdict: UrlVerdict::Blocked,
            ..
        } => ("url_blocked".into(), SecurityState::Suspicious),
        // Refuzat in lockdown: endpoint-ul este deja blocat de incidentul care l-a declansat.
        EventKind::UsbRefused { .. } => return Decision::Record,
        // La fel o conexiune refuzata in izolarea de retea (procesul a fost deja oprit).
        EventKind::NetRefused { .. } => return Decision::Record,
        _ => return Decision::Record,
    };
    let new_state = escalate(view.state, target);
    // Fara incidente duplicate: acelasi tip deschis si starea deja la nivel.
    if view.open_incident_kinds.contains(&kind) && new_state == view.state {
        return Decision::Record;
    }
    Decision::Incident { kind, new_state }
}

/// Ridicarea lockdown-ului USB: refuzata cat timp incidentul USB malitios este
/// deschis. Intoarce motivul refuzului.
#[must_use]
pub fn usb_unlock_refusal(lockdown: bool, open_incident_kinds: &[String]) -> Option<String> {
    if !lockdown {
        return Some("no USB lockdown in force".into());
    }
    let open = open_incident_kinds.iter().filter(|k| *k == "usb_malicious").count();
    (open > 0)
        .then(|| format!("{open} malicious USB incident(s) still open: remediate before lifting the USB lockdown"))
}

/// Nodul reimpune lockdown-ul cand il are inregistrat, agentul raporteaza ca nu
/// il aplica si nu exista deja o comanda USB in asteptare (ridicare sau reimpunere).
#[must_use]
pub fn reassert_usb_lockdown(recorded: bool, agent_reports: bool, usb_command_pending: bool) -> bool {
    recorded && !agent_reports && !usb_command_pending
}

/// Ridicarea izolarii de retea: refuzata cat timp incidentul care a declansat-o
/// (`related_open`) sau un incident `behavior_c2_connection` este deschis, ori cat
/// timp agentul raporteaza procese semnalate inca in viata (`flagged`, din
/// ultimul heartbeat). Intoarce motivul refuzului.
#[must_use]
pub fn net_release_refusal(
    isolated: bool,
    related_open: bool,
    open_incident_kinds: &[String],
    flagged: Option<i32>,
) -> Option<String> {
    if !isolated {
        return Some("no network isolation in force".into());
    }
    if related_open {
        return Some(
            "the incident that engaged the network isolation is still open: remediate before lifting it".into(),
        );
    }
    let c2 = open_incident_kinds
        .iter()
        .filter(|k| *k == "behavior_c2_connection")
        .count();
    if c2 > 0 {
        return Some(format!(
            "{c2} C2 incident(s) still open: remediate before lifting the network isolation"
        ));
    }
    flagged.filter(|n| *n > 0).map(|n| {
        format!("{n} flagged process(es) still running on the endpoint: stop them before lifting the network isolation")
    })
}

/// Nodul reimpune izolarea de retea cand o are inregistrata (`recorded`, evenimentul
/// ei) si agentul fie nu o aplica, fie o leaga de alt eveniment (atunci agentul o
/// leaga de evenimentul nodului, ca ridicarea sa se potriveasca), si nicio comanda
/// de retea nu asteapta. Un agent vechi, fara evenimentul raportat, se crede pe cuvant.
#[must_use]
pub fn reassert_net_isolation(
    recorded: Option<Uuid>,
    agent_isolated: bool,
    agent_event: Option<Uuid>,
    net_command_pending: bool,
) -> bool {
    let Some(recorded) = recorded else {
        return false;
    };
    let matches = agent_isolated && agent_event.is_none_or(|e| e == recorded);
    !matches && !net_command_pending
}

/// Nodul adopta o izolare raportata de agent pe care nu o are inregistrata: agentul
/// a angajat-o, dar detectia nu a ajuns la nod (pierduta la umplerea cozii sau
/// neconstruita). Numai cu coada agentului goala (detectia nu mai e in drum: agentul
/// o pune in coada inainte sa aplice izolarea si citeste izolarea inaintea cozii in
/// heartbeat) si numai pentru o izolare pe care nodul nu a ridicat-o deja. Astfel
/// nodul ramane autoritatea: o inregistreaza si o ridica in aceleasi conditii.
#[must_use]
pub fn adopt_net_isolation(recorded: bool, agent_event: Option<Uuid>, queue_depth: u64, already_lifted: bool) -> bool {
    !recorded && agent_event.is_some() && queue_depth == 0 && !already_lifted
}

/// `pending -> trusted` dupa aprobare: radacina observata egala cu baseline-ul
/// aprobat, niciun incident deschis si nicio izolare de retea inregistrata.
#[must_use]
pub fn trusted_after_approval(
    state: SecurityState,
    observed: Option<Hex32>,
    baseline: Hex32,
    open_incidents: i64,
    isolated: bool,
) -> bool {
    state == SecurityState::Pending && observed == Some(baseline) && open_incidents == 0 && !isolated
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
            behavior_paths: BTreeSet::new(),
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
            label: None,
            known: false,
            fast_path: false,
            ejected: verdict == FileVerdict::Malicious,
            lockdown: verdict == FileVerdict::Malicious,
        };
        // Un stick nou si curat: numai inregistrare, fara incident (v4).
        assert_eq!(
            decide(&view(Trusted), &stick(UsbAction::Attached, FileVerdict::Clean)),
            Decision::Record
        );
        assert_eq!(
            decide(&view(Trusted), &stick(UsbAction::Attached, FileVerdict::Suspicious)),
            Decision::Incident {
                kind: "usb_suspicious".into(),
                new_state: Suspicious
            }
        );
        assert_eq!(
            decide(&view(Trusted), &stick(UsbAction::Attached, FileVerdict::Malicious)),
            Decision::Incident {
                kind: "usb_malicious".into(),
                new_state: Quarantined
            }
        );
        // Scoaterea unui stick nu reduce starea si nu deschide incidente.
        assert_eq!(
            decide(&view(Quarantined), &stick(UsbAction::Detached, FileVerdict::Clean)),
            Decision::Record
        );
        // Un stick refuzat in lockdown se inregistreaza; nu redeschide si nu reduce nimic.
        let refused = EventKind::UsbRefused {
            device: Box::new(UsbDevice {
                vendor_id: "1209".into(),
                product_id: "0003".into(),
                device_type: "08/06/50".into(),
                serial: Some("P".into()),
                devpath: "media/partner_stick".into(),
            }),
            interfaces: vec!["08/06/50".into()],
            label: None,
            lockdown_since: chrono::Utc::now(),
            lockdown_event: uuid::Uuid::new_v4(),
            simulated: true,
        };
        assert_eq!(decide(&view(Quarantined), &refused), Decision::Record);
    }

    #[test]
    fn only_the_node_lifts_the_usb_lockdown_after_remediation() {
        let open = |kinds: &[&str]| kinds.iter().map(|k| (*k).to_string()).collect::<Vec<_>>();
        // Incidentul USB malitios inca deschis: refuz, cu motiv.
        assert!(
            usb_unlock_refusal(true, &open(&["usb_malicious", "unapproved_change"]))
                .unwrap()
                .contains("still open")
        );
        // Remediat (alte incidente nu tin lockdown-ul USB): permis.
        assert_eq!(usb_unlock_refusal(true, &open(&["unapproved_change"])), None);
        assert_eq!(usb_unlock_refusal(true, &[]), None);
        // Nimic de ridicat.
        assert!(usb_unlock_refusal(false, &[]).is_some());
        // Reimpunerea: nodul are lockdown-ul, agentul spune ca nu il aplica.
        assert!(reassert_usb_lockdown(true, false, false));
        assert!(!reassert_usb_lockdown(true, true, false));
        assert!(!reassert_usb_lockdown(true, false, true));
        assert!(!reassert_usb_lockdown(false, false, false));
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
                    kind: "unapproved_change".into(),
                    new_state: Quarantined
                }
            );
        }
        assert_eq!(decide(&view(Trusted), &scan(FileVerdict::Clean)), Decision::Record);
        assert_eq!(
            decide(&view(Trusted), &scan(FileVerdict::Suspicious)),
            Decision::Incident {
                kind: "suspicious_file".into(),
                new_state: Suspicious
            }
        );
        assert_eq!(
            decide(&view(Trusted), &scan(FileVerdict::Malicious)),
            Decision::Incident {
                kind: "malware_detected".into(),
                new_state: Quarantined
            }
        );
        // Un fisier malitios dupa unul suspect escaladeaza; invers, nu coboara.
        let mut s = view(Suspicious);
        s.open_incident_kinds = vec!["suspicious_file".into()];
        assert_eq!(
            decide(&s, &scan(FileVerdict::Malicious)),
            Decision::Incident {
                kind: "malware_detected".into(),
                new_state: Quarantined
            }
        );
        let mut q = view(Quarantined);
        q.open_incident_kinds = vec!["malware_detected".into()];
        assert_eq!(
            decide(&q, &scan(FileVerdict::Suspicious)),
            Decision::Incident {
                kind: "suspicious_file".into(),
                new_state: Quarantined
            }
        );
    }

    fn behavior(verdict: BehaviorVerdict, paths: &[&str]) -> EventKind {
        security_common::msg::BehaviorDraft {
            rule_id: "ransomware".into(),
            title: "Ransomware behavior".into(),
            mitre: vec!["T1486".into()],
            verdict,
            evidence: vec!["3 existing files rewritten".into()],
            paths: paths.iter().map(|p| (*p).to_string()).collect(),
            process: None,
            lineage: vec![],
            response: vec![],
        }
        .into_event()
        .unwrap()
    }

    #[test]
    fn behavior_detections_open_one_incident_per_attack() {
        use SecurityState::*;
        let burst = [
            "config/app.conf",
            "data/records.csv",
            "data/records.csv.locked",
            "README_DECRYPT.txt",
        ];
        assert_eq!(
            decide(&view(Trusted), &behavior(BehaviorVerdict::Malicious, &burst)),
            Decision::Incident {
                kind: "behavior_ransomware".into(),
                new_state: Quarantined
            }
        );
        assert_eq!(
            decide(&view(Trusted), &behavior(BehaviorVerdict::Suspicious, &burst)),
            Decision::Incident {
                kind: "behavior_ransomware".into(),
                new_state: Suspicious
            }
        );
        // Dupa incidentul comportamental malitios, analizele si integritatea fisierelor
        // numite se leaga de el: inregistrare, fara incidente noi.
        let mut q = view(Quarantined);
        q.open_incident_kinds = vec!["behavior_ransomware".into()];
        q.behavior_paths = burst.iter().map(|p| (*p).to_string()).collect();
        let mut locked = scan(FileVerdict::Suspicious);
        if let EventKind::FileScan { path, .. } = &mut locked {
            *path = "data/records.csv.locked".into();
        }
        assert_eq!(decide(&q, &locked), Decision::Record);
        let removed = fim_changes(
            3,
            &[
                ("config/app.conf", ChangeKind::Removed),
                ("data/records.csv", ChangeKind::Removed),
            ],
            false,
        );
        assert_eq!(decide(&q, &removed), Decision::Record);
        // Un fisier nenumit, o lista trunchiata: incidentele obisnuite raman.
        assert_eq!(
            decide(&q, &scan(FileVerdict::Malicious)),
            Decision::Incident {
                kind: "malware_detected".into(),
                new_state: Quarantined
            }
        );
        let truncated = fim_changes(3, &[("config/app.conf", ChangeKind::Removed)], true);
        assert_eq!(
            decide(&q, &truncated),
            Decision::Incident {
                kind: "unapproved_change".into(),
                new_state: Quarantined
            }
        );
        // Fara incident comportamental deschis, aceleasi fisiere se judeca normal.
        assert_eq!(
            decide(&view(Trusted), &removed),
            Decision::Incident {
                kind: "unapproved_change".into(),
                new_state: Quarantined
            }
        );
        // Acelasi val raportat din nou (alt event_id): fara incident duplicat.
        assert_eq!(
            decide(&q, &behavior(BehaviorVerdict::Malicious, &burst)),
            Decision::Record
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
                kind: "unapproved_change".into(),
                new_state: Quarantined
            }
        );
        assert_eq!(decide(&view(Trusted), &fim(1)), Decision::Record);
        assert_eq!(
            decide(&view(Trusted), &usb(UsbVerdict::Unknown)),
            Decision::Incident {
                kind: "usb_unknown".into(),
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
                kind: "url_blocked".into(),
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
                kind: "unsafe_entry".into(),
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
                kind: "usb_unknown".into(),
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
        let root = Some(Hex32([1; 32]));
        assert!(trusted_after_approval(Pending, root, Hex32([1; 32]), 0, false));
        assert!(!trusted_after_approval(
            Pending,
            Some(Hex32([2; 32])),
            Hex32([1; 32]),
            0,
            false
        ));
        assert!(!trusted_after_approval(Quarantined, root, Hex32([1; 32]), 0, false));
        assert!(!trusted_after_approval(Pending, root, Hex32([1; 32]), 1, false));
        // Faza 3: o izolare de retea inregistrata impiedica promovarea.
        assert!(!trusted_after_approval(Pending, root, Hex32([1; 32]), 0, true));
    }

    fn net_behavior(rule: &str, verdict: BehaviorVerdict) -> EventKind {
        security_common::msg::BehaviorDraft {
            rule_id: rule.into(),
            title: rule.into(),
            mitre: vec!["T1071".into()],
            verdict,
            evidence: vec![],
            paths: vec![],
            process: None,
            lineage: vec![],
            response: vec![],
        }
        .into_event()
        .unwrap()
    }

    #[test]
    fn network_detections_open_their_incidents_and_refused_connections_are_recorded() {
        use SecurityState::*;
        assert_eq!(
            decide(
                &view(Trusted),
                &net_behavior("c2_connection", BehaviorVerdict::Malicious)
            ),
            Decision::Incident {
                kind: "behavior_c2_connection".into(),
                new_state: Quarantined
            }
        );
        assert_eq!(
            decide(&view(Trusted), &net_behavior("beaconing", BehaviorVerdict::Suspicious)),
            Decision::Incident {
                kind: "behavior_beaconing".into(),
                new_state: Suspicious
            }
        );
        // Un proces oprit in izolare: numai inregistrare (endpoint-ul e deja blocat).
        let refused = EventKind::NetRefused {
            process: Box::new(security_common::msg::ProcessRef {
                pid: 7,
                start_time: 70,
                exe: None,
                exe_sha256: None,
                cmdline: None,
                ppid: None,
            }),
            proto: "tcp".into(),
            local: "127.0.0.1:50000".into(),
            remote: "127.0.0.67:47445".into(),
            state: "established".into(),
            isolation_since: chrono::Utc::now(),
            isolation_event: uuid::Uuid::new_v4(),
            outcome: "killed".into(),
            detail: "killed".into(),
        };
        assert_eq!(decide(&view(Quarantined), &refused), Decision::Record);
        assert_eq!(decide(&view(Trusted), &refused), Decision::Record);
    }

    #[test]
    fn only_the_node_lifts_the_network_isolation_after_its_incident_is_resolved() {
        let open = |kinds: &[&str]| kinds.iter().map(|k| (*k).to_string()).collect::<Vec<_>>();
        // Incidentul care a declansat-o e deschis: refuz.
        assert!(
            net_release_refusal(true, true, &open(&["behavior_c2_connection"]), None)
                .unwrap()
                .contains("still open")
        );
        // Alt incident C2 deschis: tot refuz.
        assert!(net_release_refusal(true, false, &open(&["behavior_c2_connection"]), None).is_some());
        // Remediat (alte incidente nu tin izolarea): permis.
        assert_eq!(
            net_release_refusal(true, false, &open(&["unapproved_change"]), Some(0)),
            None
        );
        assert_eq!(net_release_refusal(true, false, &[], None), None);
        assert!(net_release_refusal(false, false, &[], None).is_some());
        // Un proces semnalat inca in viata: refuz (il opreste intai Repair).
        assert!(
            net_release_refusal(true, false, &[], Some(2))
                .unwrap()
                .contains("2 flagged process(es)")
        );
        // Reimpunerea: nodul o are, agentul spune ca nu o aplica, nicio comanda in asteptare.
        let (x, y) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        assert!(reassert_net_isolation(Some(x), false, None, false));
        assert!(!reassert_net_isolation(Some(x), true, Some(x), false));
        assert!(
            !reassert_net_isolation(Some(x), true, None, false),
            "older agent: believed"
        );
        assert!(!reassert_net_isolation(Some(x), false, None, true));
        assert!(!reassert_net_isolation(None, false, None, false));
        // Agentul o aplica legata de alt eveniment: nodul i-o trimite pe a lui (aliniere).
        assert!(reassert_net_isolation(Some(x), true, Some(y), false));
        assert!(!reassert_net_isolation(Some(x), true, Some(y), true));
        // Adoptarea: numai fara inregistrare, cu evenimentul raportat, cu coada goala,
        // si nu pentru o izolare pe care nodul a ridicat-o deja.
        assert!(adopt_net_isolation(false, Some(x), 0, false));
        assert!(!adopt_net_isolation(true, Some(x), 0, false));
        assert!(!adopt_net_isolation(false, None, 0, false));
        assert!(
            !adopt_net_isolation(false, Some(x), 1, false),
            "the detection may still be on its way"
        );
        assert!(!adopt_net_isolation(false, Some(x), 0, true));
    }
}
