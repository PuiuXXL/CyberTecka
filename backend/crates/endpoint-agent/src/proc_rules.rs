//! Regulile pe procese (EDR-lite, faza 2), evaluate la pornirea unui proces din
//! perimetrul endpoint-ului (vezi [`crate::procmon`]). Logica este pura, ca sa
//! poata fi testata fara procese reale.
//!
//! `exec_from_writable` (MITRE ATT&CK T1204.002 User Execution; T1091 pentru
//! mediul amovibil): un proces ruleaza un executabil sau un script aflat in
//! directorul monitorizat ori pe un stick.
//! - Directorul monitorizat este un director de date: acolo nu ar trebui sa
//!   ruleze nimic. Verdictul este `malicious` cand fisierul a fost semnalat de
//!   analiza per fisier (OWASP, hash, YARA, entropie) sau a aparut in ultimele
//!   [`RECENT_SECS`] secunde: scris si apoi rulat imediat este tiparul unui
//!   dropper (descarcare, apoi executie). Altfel `suspicious`: un fisier vechi,
//!   rulat de utilizator (propriul lui script), este neobisnuit, dar plauzibil.
//! - Pe mediul amovibil: `malicious` cand stick-ul a fost semnalat de agent sau
//!   nu mai este in inventar (provenienta necunoscuta); altfel `suspicious`
//!   (chiar si un stick curat care ruleaza cod merita privit, T1091).
//!
//! `shell_from_document` (T1059.004 Unix Shell, T1204.002): un vizualizator de
//! documente porneste un shell. `malicious`: un vizualizator nu are nevoie de
//! un shell pentru a afisa un document; tiparul este cel al unui macro sau al
//! unui exploit dintr-un atasament (regulile Sigma publice il trateaza ca
//! severitate mare). Raspunsul local opreste shell-ul si descendentii lui;
//! vizualizatorul ramane (poate tine alte documente deschise) si este semnalat
//! ca parinte: oprirea lui este decizia nodului. Numele vizualizatorului vine
//! din `argv[0]` (lista de laborator include `invoice-viewer`, numele probei);
//! un EDR real foloseste calea imaginii si semnatura ei.

use std::path::{Path, PathBuf};

use security_common::admin::RuleCheck;
use security_common::msg::{BehaviorVerdict, FileVerdict};

use crate::procmon::{base_name, inside, normalize};

/// Un fisier aparut sau schimbat mai recent de atat si rulat: tiparul unui dropper.
pub const RECENT_SECS: f64 = 600.0;

/// Shell-uri (dupa nume).
pub const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "fish", "tcsh", "csh"];
/// Vizualizatoare de documente (dupa nume). `invoice-viewer` este proba de laborator.
pub const DOC_VIEWERS: &[&str] = &[
    "invoice-viewer",
    "evince",
    "okular",
    "atril",
    "xreader",
    "zathura",
    "mupdf",
    "xpdf",
    "qpdfview",
    "soffice.bin",
    "soffice",
    "libreoffice",
    "oosplash",
    "abiword",
    "gnumeric",
];
/// Alte interpretoare care primesc un script ca argument.
const INTERPRETERS: &[&str] = &["perl", "ruby", "node", "php", "lua"];

/// Unde se afla fisierul rulat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Location {
    /// Directorul monitorizat al endpoint-ului.
    Monitored,
    /// Directorul stick-urilor simulate.
    Media,
}

impl Location {
    /// Numele din urma (`monitored`, `media`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Location::Monitored => "monitored",
            Location::Media => "media",
        }
    }
}

/// Fisierul rulat de un proces, intr-un director scriptibil.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetLoc {
    /// Calea absoluta (normalizata lexical).
    pub abs: PathBuf,
    /// Directorul.
    pub location: Location,
    /// Calea relativa la director.
    pub rel: String,
    /// `executable` sau `interpreter argument`.
    pub via: &'static str,
    /// Interpretorul, pentru un script.
    pub interpreter: Option<String>,
}

/// Shell (dupa numele dat)?
#[must_use]
pub fn is_shell(name: &str) -> bool {
    SHELLS.contains(&base_name(name))
}

/// Interpretor (shell, python*, perl...)?
#[must_use]
pub fn is_interpreter(name: &str) -> bool {
    let n = base_name(name);
    is_shell(n) || n.starts_with("python") || INTERPRETERS.contains(&n)
}

/// Vizualizator de documente?
#[must_use]
pub fn is_viewer(name: &str) -> bool {
    DOC_VIEWERS.contains(&base_name(name))
}

fn classify(abs: &Path, monitored: &Path, media: Option<&Path>) -> Option<(Location, String)> {
    if let Some(rel) = inside(abs, monitored) {
        return Some((Location::Monitored, rel));
    }
    media.and_then(|m| inside(abs, m)).map(|rel| (Location::Media, rel))
}

/// Fisierul rulat: executabilul insusi (un binar lasat in director) sau scriptul
/// dat unui interpretor (`sh monitored/x.sh`, cu shebang sau explicit). Codul
/// dat direct (`sh -c`, `python -c`, `python -m`) nu are fisier.
#[must_use]
pub fn exec_target(
    args: &[String],
    exe: Option<&str>,
    cwd: Option<&Path>,
    monitored: &Path,
    media: Option<&Path>,
) -> Option<TargetLoc> {
    let exe = exe.map(|e| e.strip_suffix(" (deleted)").unwrap_or(e));
    if let Some(e) = exe
        && let Some((location, rel)) = classify(Path::new(e), monitored, media)
    {
        return Some(TargetLoc {
            abs: normalize(Path::new(e)),
            location,
            rel,
            via: "executable",
            interpreter: None,
        });
    }
    let interpreter = exe
        .filter(|e| is_interpreter(e))
        .or_else(|| args.first().map(String::as_str).filter(|a| is_interpreter(a)))?;
    for a in args.iter().skip(1) {
        if matches!(a.as_str(), "-c" | "-e" | "-m" | "--command" | "-E") {
            return None;
        }
        if a.starts_with('-') {
            continue;
        }
        let p = Path::new(a);
        let abs = if p.is_absolute() {
            normalize(p)
        } else {
            normalize(&cwd?.join(p))
        };
        let (location, rel) = classify(&abs, monitored, media)?;
        return Some(TargetLoc {
            abs,
            location,
            rel,
            via: "interpreter argument",
            interpreter: Some(interpreter.to_string()),
        });
    }
    None
}

/// Ce stie agentul despre fisierul rulat.
#[derive(Clone, Debug, Default)]
pub struct ExecFacts {
    /// Verdictul analizei per fisier (`None`: neanalizat).
    pub analysis: Option<FileVerdict>,
    /// Verificarile esuate ale analizei.
    pub failed: Vec<String>,
    /// Secunde de la aparitia sau schimbarea fisierului.
    pub age_s: Option<f64>,
    /// Stick-ul (mediu amovibil).
    pub stick: Option<String>,
    /// Verdictul stick-ului (`None`: nu mai este in inventar).
    pub stick_verdict: Option<FileVerdict>,
    /// Stick-ul este in stocul de incredere.
    pub stick_known: bool,
}

fn check(id: &str, title: &str, matched: bool, detail: String, mitre: &[&str]) -> RuleCheck {
    RuleCheck {
        id: id.into(),
        title: title.into(),
        matched,
        detail,
        mitre: mitre.iter().map(|m| (*m).to_string()).collect(),
    }
}

/// Titlul si tehnicile regulii `exec_from_writable`, dupa locatie.
#[must_use]
pub fn exec_title(location: Location) -> (&'static str, Vec<String>) {
    match location {
        Location::Monitored => ("Execution from a writable folder", vec!["T1204.002".into()]),
        Location::Media => (
            "Execution from removable media",
            vec!["T1091".into(), "T1204.002".into()],
        ),
    }
}

/// Verdictul `exec_from_writable` si verificarile, una cate una.
#[must_use]
pub fn exec_verdict(t: &TargetLoc, f: &ExecFacts) -> (BehaviorVerdict, Vec<RuleCheck>) {
    match t.location {
        Location::Monitored => {
            let flagged = matches!(f.analysis, Some(FileVerdict::Suspicious | FileVerdict::Malicious));
            let recent = f.age_s.is_some_and(|a| a <= RECENT_SECS);
            let checks = vec![
                check(
                    "exec.location",
                    "Runs a file from a user-writable data folder",
                    true,
                    format!(
                        "{} ({}) is in the endpoint's monitored folder, which holds data, not programs",
                        t.rel, t.via
                    ),
                    &["T1204.002"],
                ),
                check(
                    "exec.analysis",
                    "File flagged by the per-file analysis",
                    flagged,
                    match f.analysis {
                        Some(v) if flagged => format!(
                            "{}: {}",
                            verdict_name(v),
                            if f.failed.is_empty() {
                                "flagged".to_string()
                            } else {
                                f.failed.join(", ")
                            }
                        ),
                        Some(_) => "clean: OWASP, hash and YARA found nothing".into(),
                        None => "not analysed".into(),
                    },
                    &[],
                ),
                check(
                    "exec.recent",
                    "File appeared or changed in the last 10 minutes",
                    recent,
                    match f.age_s {
                        Some(a) => format!(
                            "written {a:.1} s before the agent saw it run (dropper pattern: write, then execute)"
                        ),
                        None => "time unknown".into(),
                    },
                    &[],
                ),
            ];
            let verdict = if flagged || recent {
                BehaviorVerdict::Malicious
            } else {
                BehaviorVerdict::Suspicious
            };
            (verdict, checks)
        }
        Location::Media => {
            let flagged = !matches!(f.stick_verdict, Some(FileVerdict::Clean));
            let checks = vec![
                check(
                    "exec.location",
                    "Runs a file from removable media",
                    true,
                    format!("{} ({}) is on a removable device", t.rel, t.via),
                    &["T1091", "T1204.002"],
                ),
                check(
                    "exec.device",
                    "Device flagged or no longer in the inventory",
                    flagged,
                    match (f.stick.as_deref(), f.stick_verdict) {
                        (Some(s), Some(v)) => format!("{s}: analysed {}", verdict_name(v)),
                        (Some(s), None) => format!("{s}: not in the hardware inventory (provenance unknown)"),
                        _ => "unknown device".into(),
                    },
                    &[],
                ),
                check(
                    "exec.trusted",
                    "Device in the endpoint's trust store",
                    f.stick_known,
                    if f.stick_known {
                        "known device: running code from it is still unusual".into()
                    } else {
                        "new device".into()
                    },
                    &[],
                ),
            ];
            let verdict = if flagged {
                BehaviorVerdict::Malicious
            } else {
                BehaviorVerdict::Suspicious
            };
            (verdict, checks)
        }
    }
}

/// Numele unui verdict de fisier.
#[must_use]
pub fn verdict_name(v: FileVerdict) -> &'static str {
    match v {
        FileVerdict::Clean => "clean",
        FileVerdict::Suspicious => "suspicious",
        FileVerdict::Malicious => "malicious",
    }
}

/// Titlul si tehnicile regulii `shell_from_document`.
pub const DOC_TITLE: &str = "Document viewer spawned a shell";
/// Tehnicile MITRE ATT&CK ale regulii `shell_from_document`.
pub const DOC_MITRE: [&str; 2] = ["T1059.004", "T1204.002"];

/// Un shell pornit de un vizualizator de documente? Intoarce verificarile.
#[must_use]
pub fn document_shell(
    child_name: &str,
    child_exe: Option<&str>,
    child_args: &[String],
    parent_name: &str,
    parent_exe: Option<&str>,
    parent_cmdline: Option<&str>,
) -> Option<Vec<RuleCheck>> {
    let shell = is_shell(child_name) || child_exe.is_some_and(is_shell);
    let viewer = is_viewer(parent_name) || parent_exe.is_some_and(is_viewer);
    if !shell || !viewer {
        return None;
    }
    let inline = child_args.iter().position(|a| a == "-c");
    Some(vec![
        check(
            "doc.shell",
            "The new process is a command shell",
            true,
            format!(
                "{child_name}{}",
                child_exe.map(|e| format!(" ({e})")).unwrap_or_default()
            ),
            &["T1059.004"],
        ),
        check(
            "doc.parent",
            "Its parent is a document viewer",
            true,
            format!(
                "{parent_name}{}",
                parent_cmdline.map(|c| format!(" · {c}")).unwrap_or_default()
            ),
            &["T1204.002"],
        ),
        check(
            "doc.inline",
            "The shell runs an inline command (-c)",
            inline.is_some(),
            inline
                .and_then(|i| child_args.get(i + 1))
                .map_or_else(|| "no inline command".to_string(), |c| c.clone()),
            &[],
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    const MON: &str = "/lab/agents/a1/monitored";
    const MEDIA: &str = "/lab/agents/a1/media";

    fn target(args: &[&str], exe: &str, cwd: &str) -> Option<TargetLoc> {
        exec_target(
            &s(args),
            Some(exe),
            Some(Path::new(cwd)),
            Path::new(MON),
            Some(Path::new(MEDIA)),
        )
    }

    #[test]
    fn finds_scripts_and_binaries_in_the_writable_folders() {
        // `sh monitored/x.sh` rulat din directorul de laborator: scriptul, relativ la cwd.
        let t = target(
            &["/bin/sh", "monitored/invoice-update.sh"],
            "/usr/bin/bash",
            "/lab/agents/a1",
        )
        .unwrap();
        assert_eq!(
            (t.location, t.rel.as_str(), t.via),
            (Location::Monitored, "invoice-update.sh", "interpreter argument")
        );
        assert_eq!(t.interpreter.as_deref(), Some("/usr/bin/bash"));
        // Un binar lasat in director (sters intre timp: ` (deleted)`).
        let t = target(&["./x"], "/lab/agents/a1/monitored/data/x (deleted)", "/tmp").unwrap();
        assert_eq!((t.rel.as_str(), t.via), ("data/x", "executable"));
        // Optiunile interpretorului se sar; `..` se rezolva lexical.
        let t = target(
            &["python3", "-u", "../media/stick/run.py"],
            "/usr/bin/python3.12",
            "/lab/agents/a1/monitored",
        )
        .unwrap();
        assert_eq!((t.location, t.rel.as_str()), (Location::Media, "stick/run.py"));
        // Cod direct, alte directoare, sau un program obisnuit: nimic.
        assert!(
            target(
                &["sh", "-c", "sleep 1; monitored/x.sh"],
                "/usr/bin/bash",
                "/lab/agents/a1"
            )
            .is_none()
        );
        assert!(
            target(
                &["python3", "-m", "http.server"],
                "/usr/bin/python3",
                "/lab/agents/a1/monitored"
            )
            .is_none()
        );
        assert!(target(&["sh", "/home/user/script.sh"], "/usr/bin/bash", "/lab").is_none());
        assert!(target(&["sleep", "30"], "/usr/bin/sleep", "/lab/agents/a1/monitored").is_none());
        assert!(target(&["sh", "/lab/agents/a1/monitored-old/x.sh"], "/usr/bin/bash", "/").is_none());
        assert!(target(&["cat", "monitored/x.sh"], "/usr/bin/cat", "/lab/agents/a1").is_none());
    }

    fn mon() -> TargetLoc {
        TargetLoc {
            abs: PathBuf::from(MON).join("invoice-update.sh"),
            location: Location::Monitored,
            rel: "invoice-update.sh".into(),
            via: "interpreter argument",
            interpreter: Some("/usr/bin/bash".into()),
        }
    }

    #[test]
    fn exec_verdict_is_malicious_for_flagged_or_fresh_files_else_suspicious() {
        let fresh_flagged = ExecFacts {
            analysis: Some(FileVerdict::Suspicious),
            failed: vec!["owasp.executable_content".into()],
            age_s: Some(0.3),
            ..ExecFacts::default()
        };
        let (v, checks) = exec_verdict(&mon(), &fresh_flagged);
        assert_eq!(v, BehaviorVerdict::Malicious);
        assert_eq!(checks.iter().map(|c| c.matched).collect::<Vec<_>>(), [true, true, true]);
        assert!(checks[1].detail.contains("owasp.executable_content"));
        // Curat, dar scris acum un minut: tiparul dropper-ului.
        let fresh_clean = ExecFacts {
            analysis: Some(FileVerdict::Clean),
            age_s: Some(60.0),
            ..ExecFacts::default()
        };
        assert_eq!(exec_verdict(&mon(), &fresh_clean).0, BehaviorVerdict::Malicious);
        // Vechi si curat: neobisnuit, nu dovada.
        let old_clean = ExecFacts {
            analysis: Some(FileVerdict::Clean),
            age_s: Some(3600.0),
            ..ExecFacts::default()
        };
        assert_eq!(exec_verdict(&mon(), &old_clean).0, BehaviorVerdict::Suspicious);
        // Mediu amovibil: stick semnalat sau disparut -> malicious; curat -> suspicious.
        let media = TargetLoc {
            location: Location::Media,
            rel: "partner_stick/run.sh".into(),
            ..mon()
        };
        let stick = |v: Option<FileVerdict>, known| ExecFacts {
            stick: Some("partner_stick".into()),
            stick_verdict: v,
            stick_known: known,
            ..ExecFacts::default()
        };
        assert_eq!(
            exec_verdict(&media, &stick(Some(FileVerdict::Clean), true)).0,
            BehaviorVerdict::Suspicious
        );
        assert_eq!(
            exec_verdict(&media, &stick(Some(FileVerdict::Malicious), false)).0,
            BehaviorVerdict::Malicious
        );
        assert_eq!(exec_verdict(&media, &stick(None, false)).0, BehaviorVerdict::Malicious);
        assert_eq!(exec_title(Location::Media).1, ["T1091", "T1204.002"]);
    }

    #[test]
    fn shell_from_a_document_viewer() {
        let checks = document_shell(
            "sh",
            Some("/usr/bin/bash"),
            &s(&["/bin/sh", "-c", "sleep 300; true"]),
            "invoice-viewer",
            Some("/opt/lab/securityctl"),
            Some("invoice-viewer invoice-2026-12.pdf"),
        )
        .unwrap();
        assert_eq!(checks.len(), 3);
        assert!(checks.iter().all(|c| c.matched));
        assert_eq!(checks[2].detail, "sleep 300; true");
        // Dupa calea executabilului, chiar cu alt argv[0].
        assert!(document_shell("x", Some("/usr/bin/dash"), &[], "y", Some("/usr/bin/evince"), None).is_some());
        // Un shell pornit de un terminal sau un vizualizator care porneste altceva: nimic.
        assert!(document_shell("bash", Some("/usr/bin/bash"), &[], "gnome-terminal", None, None).is_none());
        assert!(document_shell("xdg-open", Some("/usr/bin/xdg-open"), &[], "evince", None, None).is_none());
        assert!(is_interpreter("/usr/bin/python3.12") && is_interpreter("node") && !is_interpreter("sleep"));
    }
}
