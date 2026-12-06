//! Detectii comportamentale (EDR-lite, faza 1): regula de ransomware, MITRE
//! ATT&CK T1486 (Data Encrypted for Impact), peste observatiile FIM.
//!
//! O fereastra glisanta de [`WINDOW_MS`] peste schimbarile vazute de scanarile
//! directorului monitorizat. Watcher-ul cere o scanare dupa 0,5 s de liniste,
//! deci regula vede un val la cateva sute de milisecunde dupa ce s-a petrecut;
//! un val mai lung decat o scanare se aduna din mai multe scanari. In fereastra
//! se numara:
//! - fisierele existente afectate: rescrise, redenumite sau sterse (prima
//!   observatie a caii in fereastra este `modified` sau `removed`; un fisier
//!   creat si sters in fereastra nu conteaza);
//! - fisierele scrise cu dovezi de criptare: continut care pare criptat
//!   (entropie, [`crate::scan::Entropy`]) sau o extensie tipica de ransomware;
//! - notele de rascumparare, dupa nume.
//!
//! Verdictul:
//! - `malicious`: un val (cel putin [`MIN_FILES`] fisiere existente afectate) si
//!   cel putin [`MIN_EVIDENCE`] fisiere scrise cu dovezi de criptare; nota este o
//!   dovada in plus;
//! - `suspicious`: un val cu o singura dovada sau numai cu o nota; ori, fara val,
//!   o nota langa un fisier cu dovezi.
//!
//! Garzi impotriva alarmelor false: un val de fisiere noi (copiere, descarcare,
//! dezarhivare) nu afecteaza fisiere existente; entropia se judeca numai de la
//! [`crate::scan::ENTROPY_MIN_BYTES`] si nu pentru formatele comprimate sau media
//! (semnatura); lista de extensii este scurta si nu contine `.lock` (`Cargo.lock`,
//! `yarn.lock`). Ramane o euristica: cineva care cripteaza legitim, in loc, mai
//! multe fisiere (de exemplu cu `gpg` urmat de stergere) arata la fel.
//!
//! Laborator: trei endpoint-uri ruleaza pe aceeasi masina, deci regula vede
//! numai directorul monitorizat al acestui agent. O implementare reala ar urmari
//! intreaga gazda.
//!
//! Faza 2 (atribuirea procesului): cand senzorul de procese gaseste un singur
//! proces din perimetru care tine deschis directorul monitorizat, valul se
//! atribuie lui si pragul scade la [`MIN_FILES_ATTRIBUTED`] fisiere existente
//! (tot cu cel putin [`MIN_EVIDENCE`] copii cu dovezi de criptare). Un proces
//! cunoscut care inlocuieste fisiere existente cu copii criptate este un semnal
//! mai precis decat un val anonim; pragul mai mic ii permite agentului sa
//! opreasca procesul inainte sa termine (contoarele per proces ale produselor
//! anti-ransomware urmeaza aceeasi idee). Fara atribuire, pragul ramane [`MIN_FILES`].

use std::collections::{HashMap, VecDeque};

use chrono::{DateTime, TimeDelta, Utc};
use security_common::admin::{BurstFile, BurstTrace};
use security_common::limits::{MAX_FILES, MAX_REPORTED_CHANGES};
use security_common::merkle::ChangeKind;
use security_common::msg::{BehaviorVerdict, FileVerdict};

use crate::scan::{ENTROPY_MIN_BYTES, ENTROPY_THRESHOLD, Entropy};

/// Identificatorul regulii (incidentul nodului devine `behavior_ransomware`).
pub const RULE_ID: &str = "ransomware";
/// Titlul regulii.
pub const TITLE: &str = "Ransomware behavior: files encrypted in a burst";
/// Tehnica MITRE ATT&CK.
pub const MITRE: &str = "T1486";
/// Fereastra glisanta, in milisecunde.
pub const WINDOW_MS: i64 = 10_000;
/// Fisiere existente afectate (rescrise, redenumite, sterse) care fac un val.
/// Fixture-ul demo are trei fisiere: proba le cripteaza pe toate.
pub const MIN_FILES: usize = 3;
/// Fisiere scrise cu dovezi de criptare cerute pentru `malicious`.
pub const MIN_EVIDENCE: usize = 2;
/// Pragul valului cand schimbarile sunt atribuite unui singur proces (faza 2).
pub const MIN_FILES_ATTRIBUTED: usize = 2;
/// Observatii retinute in fereastra (memorie limitata si la un val foarte mare).
const MAX_WINDOW: usize = 2 * MAX_FILES;

/// Extensii tipice de ransomware (ultima extensie a numelui, fara diferenta de majuscule).
pub const RANSOM_EXTENSIONS: &[&str] = &[
    "locked",
    "encrypted",
    "enc",
    "crypt",
    "crypted",
    "crypto",
    "cry",
    "ransom",
    "rnsm",
    "wncry",
    "wnry",
    "wcry",
    "locky",
    "zepto",
    "cerber",
    "lockbit",
    "akira",
    "djvu",
];

/// Inceputuri tipice ale numelui unei note de rascumparare (fara diferenta de majuscule).
const NOTE_PREFIXES: &[&str] = &[
    "readme_decrypt",
    "readme-decrypt",
    "decrypt_instructions",
    "decrypt-instructions",
    "how_to_decrypt",
    "how-to-decrypt",
    "how_to_recover",
    "how-to-recover",
    "how_to_restore",
    "how-to-restore",
    "restore_my_files",
    "restore-my-files",
    "recover_files",
    "recovery_instructions",
    "your_files_are_encrypted",
    "!readme",
    "_readme",
];

/// O schimbare vazuta de o scanare, cu ce a masurat analiza fisierului.
#[derive(Clone, Debug)]
pub struct Observation {
    /// Momentul scanarii.
    pub at: DateTime<Utc>,
    /// Calea relativa.
    pub path: String,
    /// Adaugat, modificat sau sters.
    pub change: ChangeKind,
    /// Dimensiunea continutului nou (daca a fost analizat).
    pub size: Option<u64>,
    /// Entropia continutului nou (daca a fost analizat).
    pub entropy: Option<Entropy>,
    /// Verdictul analizei fisierului.
    pub verdict: Option<FileVerdict>,
    /// Mutat in seiful de carantina.
    pub contained: bool,
}

/// O detectie: verdictul, rationamentul pentru consola si textul evenimentului.
#[derive(Clone, Debug)]
pub struct Finding {
    /// Verdictul.
    pub verdict: BehaviorVerdict,
    /// Fereastra, pragurile si fisierele.
    pub burst: BurstTrace,
    /// Dovezile, in engleza (le afiseaza consola).
    pub evidence: Vec<String>,
    /// Fisierele implicate: cele afectate, apoi cele scrise.
    pub paths: Vec<String>,
}

/// Regula de ransomware: fereastra glisanta si ultimul verdict raportat pentru valul curent.
#[derive(Debug, Default)]
pub struct Detector {
    window: VecDeque<Observation>,
    /// Ce s-a raportat deja pentru valul din fereastra (un val, un eveniment;
    /// altul numai daca verdictul creste).
    reported: Option<BehaviorVerdict>,
}

fn name_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn extension(path: &str) -> Option<String> {
    let name = name_of(path);
    let (stem, ext) = name.rsplit_once('.')?;
    (!stem.is_empty() && !ext.is_empty()).then(|| ext.to_ascii_lowercase())
}

/// Extensie tipica de ransomware?
#[must_use]
pub fn ransom_extension(path: &str) -> bool {
    extension(path).is_some_and(|e| RANSOM_EXTENSIONS.contains(&e.as_str()))
}

/// Nume tipic de nota de rascumparare (`README_DECRYPT.txt`, `HOW_TO_RECOVER_FILES.html`)?
#[must_use]
pub fn ransom_note(path: &str) -> bool {
    let name = name_of(path).to_ascii_lowercase();
    NOTE_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// Fisierul existent din care pare redenumit `to`: aceeasi cale plus o extensie
/// (`a.csv` -> `a.csv.locked`) sau acelasi nume cu alta extensie (`a.csv` -> `a.enc`).
fn renamed_from<'a>(to: &str, removed: &[&'a str]) -> Option<&'a str> {
    if let Some(p) = removed
        .iter()
        .find(|p| to.len() > p.len() + 1 && to.starts_with(**p) && to.as_bytes()[p.len()] == b'.')
    {
        return Some(p);
    }
    let base = |p: &str| p.rsplit_once('.').map_or(p.to_string(), |(b, _)| b.to_string());
    removed.iter().find(|p| base(p) == base(to) && **p != to).copied()
}

impl Detector {
    /// Renunta la observatiile mai vechi decat fereastra; o fereastra goala incheie valul.
    fn evict(&mut self, now: DateTime<Utc>) {
        let cutoff = now - TimeDelta::milliseconds(WINDOW_MS);
        while self.window.front().is_some_and(|o| o.at < cutoff) {
            self.window.pop_front();
        }
        if self.window.is_empty() {
            self.reported = None;
        }
    }

    /// Adauga observatiile unei scanari si evalueaza regula. Intoarce o detectie
    /// numai pentru un val nou sau unul al carui verdict a crescut.
    pub fn observe(&mut self, now: DateTime<Utc>, batch: Vec<Observation>) -> Option<Finding> {
        self.observe_with(now, batch, false)
    }

    /// Ca [`Detector::observe`]; `attributed`: schimbarile vin de la un singur
    /// proces identificat (pragul valului devine [`MIN_FILES_ATTRIBUTED`]).
    pub fn observe_with(&mut self, now: DateTime<Utc>, batch: Vec<Observation>, attributed: bool) -> Option<Finding> {
        self.evict(now);
        self.window.extend(batch);
        while self.window.len() > MAX_WINDOW {
            self.window.pop_front();
        }
        let finding = evaluate(&self.window, attributed)?;
        if self.reported.is_some_and(|r| r >= finding.verdict) {
            return None;
        }
        self.reported = Some(finding.verdict);
        Some(finding)
    }

    /// Un val este in desfasurare: s-a raportat o detectie in fereastra curenta
    /// sau fereastra contine scrieri cu dovezi de criptare. Cat dureaza, agentul nu
    /// propune snapshot-uri (nimic scris acum nu poate deveni baseline).
    pub fn active(&mut self, now: DateTime<Utc>) -> bool {
        self.evict(now);
        self.reported.is_some()
            || self.window.iter().any(|o| {
                o.change != ChangeKind::Removed && (o.entropy.is_some_and(|e| e.encrypted) || ransom_extension(&o.path))
            })
    }

    /// Resetarea de laborator: fereastra si valul uitate.
    pub fn reset(&mut self) {
        self.window.clear();
        self.reported = None;
    }
}

/// Starea unei cai in fereastra: prima schimbare (exista inainte?) si ultima observatie.
struct PathState<'a> {
    first: ChangeKind,
    last: &'a Observation,
}

fn evaluate(window: &VecDeque<Observation>, attributed: bool) -> Option<Finding> {
    let min_files = if attributed { MIN_FILES_ATTRIBUTED } else { MIN_FILES };
    let mut order: Vec<&str> = Vec::new();
    let mut paths: HashMap<&str, PathState<'_>> = HashMap::new();
    for o in window {
        paths
            .entry(o.path.as_str())
            .and_modify(|s| s.last = o)
            .or_insert_with(|| {
                order.push(o.path.as_str());
                PathState {
                    first: o.change,
                    last: o,
                }
            });
    }
    let affected: Vec<&str> = order
        .iter()
        .copied()
        .filter(|p| paths[p].first != ChangeKind::Added)
        .collect();
    let removed: Vec<&str> = affected
        .iter()
        .copied()
        .filter(|p| paths[p].last.change == ChangeKind::Removed)
        .collect();
    let written: Vec<&str> = order
        .iter()
        .copied()
        .filter(|p| paths[p].last.change != ChangeKind::Removed)
        .collect();

    let mut files = Vec::new();
    let (mut evidence_files, mut notes, mut encrypted, mut renamed) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for p in &order {
        let o = paths[p].last;
        let written_now = o.change != ChangeKind::Removed;
        let from = (written_now && o.change == ChangeKind::Added)
            .then(|| renamed_from(p, &removed))
            .flatten();
        let is_encrypted = written_now && o.entropy.is_some_and(|e| e.encrypted);
        let is_ext = written_now && ransom_extension(p);
        let is_note = o.change == ChangeKind::Added && ransom_note(p);
        if is_encrypted || is_ext {
            evidence_files.push(*p);
        }
        if is_encrypted {
            encrypted.push((*p, o.entropy.map_or(0.0, |e| e.bits)));
        }
        if is_ext {
            renamed.push((from, *p));
        }
        if is_note {
            notes.push(*p);
        }
        files.push(BurstFile {
            path: (*p).to_string(),
            change: o.change,
            at: o.at,
            size: o.size,
            entropy: o.entropy.map(|e| (e.bits * 1000.0).round() / 1000.0),
            encrypted: is_encrypted,
            container: o.entropy.and_then(|e| e.container).map(str::to_string),
            renamed_from: from.map(str::to_string),
            ransom_extension: is_ext,
            ransom_note: is_note,
            verdict: o.verdict,
            contained: o.contained,
        });
    }

    let burst = affected.len() >= min_files;
    let verdict = if burst && evidence_files.len() >= MIN_EVIDENCE {
        BehaviorVerdict::Malicious
    } else if (burst && (!evidence_files.is_empty() || !notes.is_empty()))
        || (!notes.is_empty() && !evidence_files.is_empty())
    {
        BehaviorVerdict::Suspicious
    } else {
        return None;
    };

    let first_at = window.iter().map(|o| o.at).min()?;
    let last_at = window.iter().map(|o| o.at).max()?;
    let span = (last_at - first_at).num_milliseconds() as f64 / 1000.0;
    let when = if span < 0.001 {
        "seen in one scan".to_string()
    } else {
        format!("within {span:.1} s")
    };
    let mut evidence = vec![format!(
        "{} existing file{} rewritten, renamed or deleted, {when} (rule: at least {min_files} within {} s{})",
        affected.len(),
        if affected.len() == 1 { "" } else { "s" },
        WINDOW_MS / 1000,
        if attributed { ", by one attributed process" } else { "" }
    )];
    if !encrypted.is_empty() {
        let lo = encrypted.iter().map(|e| e.1).fold(f64::INFINITY, f64::min);
        let hi = encrypted.iter().map(|e| e.1).fold(0.0, f64::max);
        evidence.push(format!(
            "{} new file{} look{} encrypted: {lo:.2}-{hi:.2} bits/byte (threshold {ENTROPY_THRESHOLD}, at least {ENTROPY_MIN_BYTES} bytes, no compressed signature)",
            encrypted.len(),
            if encrypted.len() == 1 { "" } else { "s" },
            if encrypted.len() == 1 { "s" } else { "" },
        ));
    }
    if !renamed.is_empty() {
        let mut exts: Vec<String> = renamed.iter().filter_map(|(_, to)| extension(to)).collect();
        exts.sort();
        exts.dedup();
        evidence.push(format!(
            "{} file{} with a ransomware extension ({})",
            renamed.len(),
            if renamed.len() == 1 { "" } else { "s" },
            exts.iter().map(|e| format!(".{e}")).collect::<Vec<_>>().join(", ")
        ));
    }
    for n in notes.iter().take(3) {
        evidence.push(format!("ransom note: {n}"));
    }
    // Cateva perechi concrete: original -> copia criptata.
    for (from, to) in renamed.iter().take(6) {
        let bits = encrypted
            .iter()
            .find(|e| e.0 == *to)
            .map(|e| format!(" · {:.2} bits/byte", e.1));
        evidence.push(match from {
            Some(f) => format!("{f} -> {to}{}", bits.unwrap_or_default()),
            None => format!("{to}{}", bits.unwrap_or_default()),
        });
    }

    let mut involved: Vec<String> = affected.iter().map(|p| (*p).to_string()).collect();
    involved.extend(written.iter().map(|p| (*p).to_string()));
    files.truncate(MAX_REPORTED_CHANGES);
    Some(Finding {
        verdict,
        burst: BurstTrace {
            window_ms: WINDOW_MS as u64,
            min_files: min_files as u32,
            min_evidence: MIN_EVIDENCE as u32,
            entropy_threshold: ENTROPY_THRESHOLD,
            entropy_min_bytes: ENTROPY_MIN_BYTES as u64,
            first_at,
            last_at,
            affected: affected.len() as u32,
            evidence_files: evidence_files.len() as u32,
            files,
        },
        evidence,
        paths: involved,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-06T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn at(ms: i64) -> DateTime<Utc> {
        t0() + TimeDelta::milliseconds(ms)
    }

    fn high() -> Entropy {
        Entropy {
            bits: 7.68,
            size: 621,
            container: None,
            encrypted: true,
        }
    }

    fn text() -> Entropy {
        Entropy {
            bits: 4.4,
            size: 900,
            container: None,
            encrypted: false,
        }
    }

    fn obs(ms: i64, path: &str, change: ChangeKind, entropy: Option<Entropy>) -> Observation {
        Observation {
            at: at(ms),
            path: path.into(),
            change,
            size: entropy.map(|e| e.size as u64),
            entropy,
            verdict: None,
            contained: false,
        }
    }

    /// Ce face proba de ransomware cu fixture-ul: copie criptata `.locked`, originalul sters, nota.
    fn ransomware(ms: i64, files: &[&str]) -> Vec<Observation> {
        let mut v: Vec<Observation> = files
            .iter()
            .flat_map(|f| {
                [
                    obs(ms, f, ChangeKind::Removed, None),
                    obs(ms, &format!("{f}.locked"), ChangeKind::Added, Some(high())),
                ]
            })
            .collect();
        v.push(obs(ms, "README_DECRYPT.txt", ChangeKind::Added, Some(text())));
        v
    }

    const FIXTURE: [&str; 3] = ["README.txt", "config/app.conf", "data/records.csv"];

    #[test]
    fn the_lab_sample_is_malicious_in_one_scan_with_full_evidence() {
        let mut d = Detector::default();
        let f = d.observe(at(0), ransomware(0, &FIXTURE)).expect("detection");
        assert_eq!(f.verdict, BehaviorVerdict::Malicious);
        assert_eq!(f.burst.affected, 3);
        assert_eq!(f.burst.evidence_files, 3);
        let locked = f
            .burst
            .files
            .iter()
            .find(|x| x.path == "data/records.csv.locked")
            .unwrap();
        assert!(locked.encrypted && locked.ransom_extension);
        assert_eq!(locked.renamed_from.as_deref(), Some("data/records.csv"));
        assert!(
            f.burst
                .files
                .iter()
                .any(|x| x.ransom_note && x.path == "README_DECRYPT.txt")
        );
        assert!(f.evidence[0].starts_with("3 existing files rewritten, renamed or deleted, seen in one scan"));
        assert!(f.evidence.iter().any(|e| e.contains("ransom note: README_DECRYPT.txt")));
        assert!(
            f.evidence
                .iter()
                .any(|e| e.contains("data/records.csv -> data/records.csv.locked"))
        );
        assert!(f.evidence.iter().any(|e| e.contains("(.locked)")));
        // Toate caile: originalele afectate, apoi fisierele scrise.
        assert_eq!(f.paths.len(), 7);
        assert_eq!(&f.paths[..3], &FIXTURE.map(String::from));
        // Acelasi val nu produce al doilea eveniment.
        assert!(d.observe(at(500), vec![]).is_none());
        assert!(d.active(at(500)));
    }

    #[test]
    fn a_burst_split_across_scans_is_summed_within_the_window() {
        let mut d = Detector::default();
        // Prima scanare vede un singur fisier: sub prag.
        let first = ransomware(0, &FIXTURE[..1]);
        assert!(d.observe(at(0), first[..2].to_vec()).is_none());
        // A doua, 0,7 s mai tarziu, restul: valul este complet.
        let f = d.observe(at(700), ransomware(700, &FIXTURE[1..])).expect("detection");
        assert_eq!(f.verdict, BehaviorVerdict::Malicious);
        assert_eq!(f.burst.affected, 3);
        assert!(f.evidence[0].contains("within 0.7 s"));
    }

    #[test]
    fn thresholds_and_window_edges() {
        // Doua fisiere afectate: sub pragul valului (dar nota langa fisiere criptate: suspicious).
        let mut d = Detector::default();
        let f = d.observe(at(0), ransomware(0, &FIXTURE[..2])).unwrap();
        assert_eq!(f.verdict, BehaviorVerdict::Suspicious);
        // Fara nota, doua fisiere nu fac nimic.
        let mut d = Detector::default();
        let mut two = ransomware(0, &FIXTURE[..2]);
        two.pop();
        assert!(d.observe(at(0), two).is_none());
        // Trei fisiere, dar al treilea dupa fereastra de 10 s: nu este acelasi val.
        let mut d = Detector::default();
        let mut early = ransomware(0, &FIXTURE[..2]);
        early.pop();
        assert!(d.observe(at(0), early).is_none());
        let mut late = ransomware(10_001, &FIXTURE[2..]);
        late.pop();
        assert!(d.observe(at(10_001), late).is_none());
        // La limita ferestrei (exact 10 s) observatiile se aduna.
        let mut d = Detector::default();
        let mut early = ransomware(0, &FIXTURE[..2]);
        early.pop();
        assert!(d.observe(at(0), early).is_none());
        let mut edge = ransomware(10_000, &FIXTURE[2..]);
        edge.pop();
        assert_eq!(d.observe(at(10_000), edge).unwrap().verdict, BehaviorVerdict::Malicious);
    }

    #[test]
    fn a_burst_with_one_piece_of_evidence_is_suspicious_and_escalates_once() {
        let mut d = Detector::default();
        // Trei fisiere rescrise in loc, unul singur cu continut criptat.
        let batch = vec![
            obs(0, "a.txt", ChangeKind::Modified, Some(high())),
            obs(0, "b.txt", ChangeKind::Modified, Some(text())),
            obs(0, "c.txt", ChangeKind::Modified, Some(text())),
        ];
        assert_eq!(d.observe(at(0), batch).unwrap().verdict, BehaviorVerdict::Suspicious);
        // Inca o scriere criptata in acelasi val: verdictul creste, un eveniment nou.
        let f = d.observe(at(800), vec![obs(800, "b.txt", ChangeKind::Modified, Some(high()))]);
        assert_eq!(f.unwrap().verdict, BehaviorVerdict::Malicious);
        assert!(
            d.observe(at(900), vec![obs(900, "c.txt", ChangeKind::Modified, Some(high()))])
                .is_none()
        );
        // Dupa 10 s de liniste valul se incheie: un val nou se raporteaza din nou.
        assert!(!d.active(at(11_000)));
        let f = d.observe(at(20_000), ransomware(20_000, &FIXTURE));
        assert_eq!(f.unwrap().verdict, BehaviorVerdict::Malicious);
    }

    #[test]
    fn false_positive_guards() {
        // Un val de fisiere noi, chiar criptate (backup-uri .gpg descarcate): nimic existent atins.
        let mut d = Detector::default();
        let copy: Vec<_> = (0..10)
            .map(|i| obs(0, &format!("data/backup-{i}.gpg"), ChangeKind::Added, Some(high())))
            .collect();
        assert!(d.observe(at(0), copy).is_none());
        assert!(d.active(at(0)), "encrypted-looking writes still hold snapshots back");
        // Editari normale ale mai multor fisiere existente: fara dovezi de criptare.
        let mut d = Detector::default();
        let edits: Vec<_> = (0..10)
            .map(|i| obs(0, &format!("data/r{i}.csv"), ChangeKind::Modified, Some(text())))
            .collect();
        assert!(d.observe(at(0), edits).is_none());
        assert!(!d.active(at(0)));
        // Arhive rescrise: entropie mare, dar semnatura ZIP (masurarea nu le marcheaza `encrypted`).
        let zip = Entropy {
            bits: 7.95,
            size: 4096,
            container: Some("ZIP archive"),
            encrypted: false,
        };
        let mut d = Detector::default();
        let zips: Vec<_> = (0..5)
            .map(|i| obs(0, &format!("data/a{i}.docx"), ChangeKind::Modified, Some(zip)))
            .collect();
        assert!(d.observe(at(0), zips).is_none());
        // Stergeri in masa fara dovezi (curatenie, nu criptare).
        let mut d = Detector::default();
        let gone: Vec<_> = (0..5)
            .map(|i| obs(0, &format!("tmp{i}.txt"), ChangeKind::Removed, None))
            .collect();
        assert!(d.observe(at(0), gone).is_none());
        // Un fisier creat si sters in fereastra nu este "existent afectat".
        let mut d = Detector::default();
        let churn = vec![
            obs(0, "a.locked", ChangeKind::Added, Some(high())),
            obs(0, "b.locked", ChangeKind::Added, Some(high())),
            obs(0, "c.locked", ChangeKind::Added, Some(high())),
        ];
        assert!(d.observe(at(0), churn).is_none());
        let removed: Vec<_> = ["a.locked", "b.locked", "c.locked"]
            .iter()
            .map(|p| obs(300, p, ChangeKind::Removed, None))
            .collect();
        assert!(d.observe(at(300), removed).is_none());
    }

    #[test]
    fn extensions_notes_and_renames() {
        assert!(ransom_extension("data/x.csv.locked") && ransom_extension("A.ENC") && ransom_extension("b.wncry"));
        for ok in [
            "Cargo.lock",
            "yarn.lock",
            "x.csv",
            ".locked",
            "locked",
            "data/report.pdf",
        ] {
            assert!(!ransom_extension(ok), "{ok}");
        }
        assert!(ransom_note("README_DECRYPT.txt") && ransom_note("docs/HOW_TO_RECOVER_FILES.html"));
        assert!(ransom_note("!README!.txt") && ransom_note("how-to-decrypt.hta"));
        assert!(!ransom_note("README.txt") && !ransom_note("decrypt.py"));
        let removed = ["data/records.csv", "config/app.conf"];
        assert_eq!(
            renamed_from("data/records.csv.locked", &removed),
            Some("data/records.csv")
        );
        assert_eq!(renamed_from("config/app.enc", &removed), Some("config/app.conf"));
        assert_eq!(renamed_from("data/other.csv.locked", &removed), None);
        assert_eq!(renamed_from("other/records.csv.locked", &removed), None);
    }

    #[test]
    fn an_attributed_burst_needs_two_files_an_anonymous_one_three() {
        // Doua fisiere criptate si redenumite, fara nota: anonim nu ajunge.
        let mut two = ransomware(0, &FIXTURE[..2]);
        two.pop();
        let mut d = Detector::default();
        assert!(d.observe(at(0), two.clone()).is_none());
        // Atribuite unui singur proces (descriptor deschis in director): malicious.
        let mut d = Detector::default();
        let f = d.observe_with(at(0), two, true).expect("detection");
        assert_eq!(f.verdict, BehaviorVerdict::Malicious);
        assert_eq!(f.burst.min_files, MIN_FILES_ATTRIBUTED as u32);
        assert!(f.evidence[0].contains("at least 2 within 10 s, by one attributed process"));
        // Un singur fisier, chiar atribuit, nu este un val.
        let mut one = ransomware(0, &FIXTURE[..1]);
        one.pop();
        let mut d = Detector::default();
        assert!(d.observe_with(at(0), one, true).is_none());
        // Editari obisnuite atribuite: fara dovezi de criptare, nimic.
        let mut d = Detector::default();
        let edits = vec![
            obs(0, "a.txt", ChangeKind::Modified, Some(text())),
            obs(0, "b.txt", ChangeKind::Modified, Some(text())),
        ];
        assert!(d.observe_with(at(0), edits, true).is_none());
    }

    #[test]
    fn reset_forgets_the_window() {
        let mut d = Detector::default();
        assert!(d.observe(at(0), ransomware(0, &FIXTURE)).is_some());
        d.reset();
        assert!(!d.active(at(1)));
        assert!(d.observe(at(2), ransomware(2, &FIXTURE)).is_some());
    }
}
