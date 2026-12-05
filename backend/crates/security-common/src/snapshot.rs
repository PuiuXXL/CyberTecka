//! Scanarea directorului monitorizat si manifestul construit din aceiasi
//! octeti care se copiaza in snapshot (etapa 4).
//!
//! Limite: 1000 de fisiere, 10 MiB/fisier, 100 MiB/snapshot. Depasirea este
//! refuzata: nu exista snapshot partial "valid". Un fisier care se schimba in
//! timpul citirii se reincearca de un numar limitat de ori, apoi scanarea
//! esueaza cu `Unstable` (fara aprobare automata).

use crate::error::{Error, Result};
use crate::fsafe::SafeDir;
use crate::limits::{MAX_FILE_SIZE, MAX_SNAPSHOT_SIZE};
use crate::merkle::{Manifest, ManifestEntry, file_hash};
use crate::msg::Hex32;

const READ_ATTEMPTS: usize = 3;

fn read_stable(dir: &SafeDir, path: &str) -> Result<Vec<u8>> {
    let mut last = None;
    for _ in 0..READ_ATTEMPTS {
        match dir.read_file(path, MAX_FILE_SIZE) {
            Err(Error::Unstable(p)) => last = Some(p),
            other => return other,
        }
    }
    Err(Error::Unstable(last.unwrap_or_else(|| path.to_string())))
}

/// Scaneaza directorul; `sink` primeste fiecare intrare impreuna cu octetii
/// din care a fost calculat hash-ul ei.
pub fn scan(dir: &SafeDir, mut sink: impl FnMut(&ManifestEntry, &[u8]) -> Result<()>) -> Result<Manifest> {
    let mut entries = Vec::new();
    let mut total: u64 = 0;
    for path in dir.list_files()? {
        let data = read_stable(dir, &path)?;
        total += data.len() as u64;
        if total > MAX_SNAPSHOT_SIZE {
            return Err(Error::Limit(format!("snapshot larger than {MAX_SNAPSHOT_SIZE} bytes")));
        }
        let entry = ManifestEntry {
            path,
            size: data.len() as u64,
            file_hash: Hex32(file_hash(&data)),
        };
        sink(&entry, &data)?;
        entries.push(entry);
    }
    Manifest::new(entries)
}

/// Numai manifestul.
pub fn manifest(dir: &SafeDir) -> Result<Manifest> {
    scan(dir, |_, _| Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_matches_copied_bytes_and_limits() {
        let root = std::env::temp_dir().join(format!("snap-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(root.join("d")).unwrap();
        std::fs::write(root.join("x"), b"hello").unwrap();
        std::fs::write(root.join("d/y"), b"").unwrap();
        let dir = SafeDir::open(&root).unwrap();
        let mut copied = Vec::new();
        let m = scan(&dir, |e, d| {
            copied.push((e.path.clone(), d.to_vec()));
            Ok(())
        })
        .unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!(copied[0], ("d/y".to_string(), vec![]));
        assert_eq!(m.entries()[1].file_hash.0, file_hash(b"hello"));
        assert_eq!(manifest(&dir).unwrap().root(), m.root());
        let empty = std::env::temp_dir().join(format!("snap-empty-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&empty).unwrap();
        assert_eq!(
            manifest(&SafeDir::open(&empty).unwrap()).unwrap().root(),
            crate::merkle::empty_root()
        );
        std::fs::write(root.join("big"), vec![0u8; (MAX_FILE_SIZE + 1) as usize]).unwrap();
        assert!(matches!(manifest(&dir), Err(Error::Limit(_))));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&empty);
    }
}
