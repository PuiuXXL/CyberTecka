//! Manifest si arbore Merkle (etapa 4).
//!
//! ```text
//! file_hash = SHA256(continut)
//! frunza    = SHA256(0x00 || len_u32_be(path) || path || size_u64_be || file_hash)
//! parinte   = SHA256(0x01 || stanga || dreapta); ultimul nod se dubleaza la nivel impar
//! gol       = SHA256(0x02)
//! ```
//!
//! Frunzele sunt in ordinea sortarii cailor dupa octeti. Un singur fisier are
//! radacina egala cu frunza lui. Permisiunile nu fac parte din dovada.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::limits::{MAX_FILE_SIZE, MAX_FILES, MAX_SNAPSHOT_SIZE};
use crate::msg::Hex32;
use crate::paths;

/// SHA-256 al continutului.
#[must_use]
pub fn file_hash(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// SHA-256 citit in bucati (executabile mari), fara a tine tot continutul in memorie.
pub fn hash_reader(mut r: impl std::io::Read) -> std::io::Result<[u8; 32]> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match r.read(&mut buf) {
            Ok(0) => return Ok(h.finalize().into()),
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Hash-ul unei frunze.
#[must_use]
pub fn leaf_hash(path: &str, size: u64, file_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update((path.len() as u32).to_be_bytes());
    h.update(path.as_bytes());
    h.update(size.to_be_bytes());
    h.update(file_hash);
    h.finalize().into()
}

/// Hash-ul unui nod parinte.
#[must_use]
pub fn parent_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Radacina arborelui gol.
#[must_use]
pub fn empty_root() -> [u8; 32] {
    Sha256::digest([0x02]).into()
}

/// Radacina pentru frunze deja ordonate.
#[must_use]
pub fn root_of_leaves(mut level: Vec<[u8; 32]>) -> [u8; 32] {
    if level.is_empty() {
        return empty_root();
    }
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = level[level.len() - 1];
            level.push(last);
        }
        level = level
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[l, r]| parent_hash(l, r))
            .collect();
    }
    level[0]
}

/// O intrare de manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestEntry {
    /// Cale relativa normalizata.
    pub path: String,
    /// Dimensiunea in octeti.
    pub size: u64,
    /// `SHA256(continut)`.
    pub file_hash: Hex32,
}

/// Tipul unei modificari fata de un manifest anterior.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Fisier nou.
    Added,
    /// Continut sau dimensiune schimbate.
    Modified,
    /// Fisier sters (o redenumire apare ca sters + adaugat).
    Removed,
}

/// O modificare raportata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileChange {
    /// Calea.
    pub path: String,
    /// Tipul.
    pub change: ChangeKind,
}

/// Manifest validat: cai unice, sortate dupa octeti, in limitele MVP.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<ManifestEntry>", into = "Vec<ManifestEntry>")]
pub struct Manifest {
    entries: Vec<ManifestEntry>,
}

impl TryFrom<Vec<ManifestEntry>> for Manifest {
    type Error = Error;

    fn try_from(entries: Vec<ManifestEntry>) -> Result<Self> {
        Manifest::new(entries)
    }
}

impl From<Manifest> for Vec<ManifestEntry> {
    fn from(m: Manifest) -> Self {
        m.entries
    }
}

impl Manifest {
    /// Valideaza si sorteaza intrarile.
    pub fn new(mut entries: Vec<ManifestEntry>) -> Result<Self> {
        if entries.len() > MAX_FILES {
            return Err(Error::Limit(format!("more than {MAX_FILES} files")));
        }
        let mut total: u64 = 0;
        for e in &entries {
            paths::validate(&e.path)?;
            if e.size > MAX_FILE_SIZE {
                return Err(Error::Limit(format!("file larger than {MAX_FILE_SIZE} bytes")));
            }
            total += e.size;
        }
        if total > MAX_SNAPSHOT_SIZE {
            return Err(Error::Limit(format!("snapshot larger than {MAX_SNAPSHOT_SIZE} bytes")));
        }
        entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        if entries.windows(2).any(|w| w[0].path == w[1].path) {
            return Err(Error::Invalid("duplicate path in manifest".into()));
        }
        Ok(Self { entries })
    }

    /// Intrarile, sortate.
    #[must_use]
    pub fn entries(&self) -> &[ManifestEntry] {
        &self.entries
    }

    /// Numarul de fisiere.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` pentru manifestul gol.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Dimensiunea totala.
    #[must_use]
    pub fn total_size(&self) -> u64 {
        self.entries.iter().map(|e| e.size).sum()
    }

    /// Radacina Merkle.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        root_of_leaves(
            self.entries
                .iter()
                .map(|e| leaf_hash(&e.path, e.size, &e.file_hash.0))
                .collect(),
        )
    }

    /// Modificarile lui `self` fata de `previous`, in ordinea cailor.
    #[must_use]
    pub fn diff(&self, previous: &Manifest) -> Vec<FileChange> {
        let old: BTreeMap<&str, &ManifestEntry> = previous.entries.iter().map(|e| (e.path.as_str(), e)).collect();
        let new: BTreeMap<&str, &ManifestEntry> = self.entries.iter().map(|e| (e.path.as_str(), e)).collect();
        let mut out = Vec::new();
        for (p, e) in &new {
            match old.get(p) {
                None => out.push(FileChange {
                    path: (*p).to_string(),
                    change: ChangeKind::Added,
                }),
                Some(o) if o.size != e.size || o.file_hash != e.file_hash => {
                    out.push(FileChange {
                        path: (*p).to_string(),
                        change: ChangeKind::Modified,
                    });
                }
                Some(_) => {}
            }
        }
        for p in old.keys().filter(|p| !new.contains_key(*p)) {
            out.push(FileChange {
                path: (*p).to_string(),
                change: ChangeKind::Removed,
            });
        }
        out.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, data: &[u8]) -> ManifestEntry {
        ManifestEntry {
            path: path.into(),
            size: data.len() as u64,
            file_hash: Hex32(file_hash(data)),
        }
    }

    #[test]
    fn empty_single_and_odd_trees() {
        assert_eq!(Manifest::default().root(), empty_root());
        let one = Manifest::new(vec![entry("a", b"x")]).unwrap();
        assert_eq!(one.root(), leaf_hash("a", 1, &file_hash(b"x")));
        let three = Manifest::new(vec![entry("c", b"3"), entry("a", b"1"), entry("b", b"2")]).unwrap();
        let l: Vec<_> = ["a", "b", "c"]
            .iter()
            .zip([b"1", b"2", b"3"])
            .map(|(p, d)| leaf_hash(p, 1, &file_hash(d)))
            .collect();
        let expected = parent_hash(&parent_hash(&l[0], &l[1]), &parent_hash(&l[2], &l[2]));
        assert_eq!(three.root(), expected);
        assert_eq!(three.entries()[0].path, "a");
    }

    #[test]
    fn deterministic_and_sensitive_to_add_remove_rename_edit() {
        let base = Manifest::new(vec![entry("a.txt", b"1"), entry("dir/b.txt", b"2")]).unwrap();
        let shuffled = Manifest::new(vec![entry("dir/b.txt", b"2"), entry("a.txt", b"1")]).unwrap();
        assert_eq!(base.root(), shuffled.root());
        let edited = Manifest::new(vec![entry("a.txt", b"X"), entry("dir/b.txt", b"2")]).unwrap();
        let added = Manifest::new(vec![entry("a.txt", b"1"), entry("dir/b.txt", b"2"), entry("n", b"")]).unwrap();
        let removed = Manifest::new(vec![entry("a.txt", b"1")]).unwrap();
        let renamed = Manifest::new(vec![entry("a2.txt", b"1"), entry("dir/b.txt", b"2")]).unwrap();
        for m in [&edited, &added, &removed, &renamed] {
            assert_ne!(m.root(), base.root());
        }
        assert_eq!(
            edited.diff(&base),
            vec![FileChange {
                path: "a.txt".into(),
                change: ChangeKind::Modified
            }]
        );
        assert_eq!(
            renamed.diff(&base),
            vec![
                FileChange {
                    path: "a.txt".into(),
                    change: ChangeKind::Removed
                },
                FileChange {
                    path: "a2.txt".into(),
                    change: ChangeKind::Added
                },
            ]
        );
    }

    #[test]
    fn rejects_invalid_manifests() {
        assert!(Manifest::new(vec![entry("../x", b"")]).is_err());
        assert!(Manifest::new(vec![entry("a", b""), entry("a", b"")]).is_err());
        let mut big = entry("a", b"");
        big.size = MAX_FILE_SIZE + 1;
        assert!(Manifest::new(vec![big]).is_err());
        let too_many: Vec<_> = (0..=MAX_FILES).map(|i| entry(&format!("f{i}"), b"")).collect();
        assert!(Manifest::new(too_many).is_err());
    }
}
