//! Acces la directorul monitorizat relativ la descriptor, fara urmarirea
//! symlink-urilor (etapa 4).
//!
//! Fiecare componenta a unei cai se deschide cu `openat(..., O_NOFOLLOW)`
//! relativ la descriptorul directorului parinte. Daca o componenta este
//! inlocuita in timpul operatiei cu un symlink, deschiderea esueaza (`ELOOP`
//! / `ENOTDIR`) in loc sa iasa din director. Symlink-urile si fisierele
//! speciale sunt refuzate; numai fisierele regulate sunt citite sau scrise.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use crate::error::{Error, Result};
use crate::limits::MAX_FILES;
use crate::paths::{self, TEMP_PREFIX};

const MAX_DEPTH: usize = 32;

fn dir_flags() -> OFlags {
    OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW
}

fn unsafe_or(e: Errno, path: &str) -> Error {
    match e {
        Errno::LOOP | Errno::NOTDIR | Errno::MLINK => {
            Error::Unsafe(format!("{path}: symlink or non-directory component"))
        }
        other => Error::Io(other.into()),
    }
}

/// Identitatea si versiunea unui fisier, pentru detectarea schimbarii in timpul citirii.
// Tipurile campurilor `stat` difera intre arhitecturi; conversiile sunt intentionate.
#[allow(clippy::unnecessary_cast)]
fn fingerprint(st: &Stat) -> (u64, u64, i64, u64, i64, u64) {
    (
        st.st_ino as u64,
        st.st_size as u64,
        st.st_mtime as i64,
        st.st_mtime_nsec as u64,
        st.st_ctime as i64,
        st.st_ctime_nsec as u64,
    )
}

/// Un director radacina deschis o singura data; toate operatiile raman in el.
#[derive(Debug)]
pub struct SafeDir {
    fd: OwnedFd,
}

impl SafeDir {
    /// Deschide radacina; ea insasi nu poate fi un symlink.
    pub fn open(path: &Path) -> Result<Self> {
        let fd = rustix::fs::open(path, dir_flags(), Mode::empty())
            .map_err(|e| unsafe_or(e, &path.display().to_string()))?;
        Ok(Self { fd })
    }

    /// Creeaza (daca lipseste) si deschide radacina.
    pub fn create(path: &Path) -> Result<Self> {
        std::fs::create_dir_all(path)?;
        Self::open(path)
    }

    fn reopen(&self) -> Result<OwnedFd> {
        Ok(rustix::fs::openat(&self.fd, ".", dir_flags(), Mode::empty())?)
    }

    fn child_dir(parent: &OwnedFd, name: &str, create: bool, shown: &str) -> Result<OwnedFd> {
        match rustix::fs::openat(parent, name, dir_flags(), Mode::empty()) {
            Ok(fd) => Ok(fd),
            Err(Errno::NOENT) if create => {
                match rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(0o755)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => return Err(unsafe_or(e, shown)),
                }
                rustix::fs::openat(parent, name, dir_flags(), Mode::empty()).map_err(|e| unsafe_or(e, shown))
            }
            Err(e) => Err(unsafe_or(e, shown)),
        }
    }

    /// Descriptorul directorului parinte si numele final al unei cai validate.
    fn parent_of<'p>(&self, rel: &'p str, create: bool) -> Result<(OwnedFd, &'p str)> {
        paths::validate(rel)?;
        let mut comps: Vec<&str> = paths::components(rel).collect();
        let name = comps.pop().ok_or_else(|| Error::Invalid("empty path".into()))?;
        let mut cur = self.reopen()?;
        for c in comps {
            cur = Self::child_dir(&cur, c, create, rel)?;
        }
        Ok((cur, name))
    }

    /// Toate fisierele regulate, recursiv, sortate dupa octeti. Refuza
    /// symlink-urile, fisierele speciale, numele non-UTF-8 si depasirea limitei.
    pub fn list_files(&self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        self.walk(self.reopen()?, String::new(), 0, &mut out)?;
        out.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        Ok(out)
    }

    fn walk(&self, dirfd: OwnedFd, prefix: String, depth: usize, out: &mut Vec<String>) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(Error::Limit("directory nesting too deep".into()));
        }
        let mut subdirs = Vec::new();
        {
            let mut dir = Dir::read_from(&dirfd)?;
            while let Some(entry) = dir.read() {
                let entry = entry?;
                let raw = entry.file_name().to_bytes();
                if raw == b"." || raw == b".." {
                    continue;
                }
                let name =
                    std::str::from_utf8(raw).map_err(|_| Error::Unsafe(format!("{prefix}: non-UTF-8 file name")))?;
                if paths::is_excluded_name(name) {
                    continue;
                }
                let rel = if prefix.is_empty() {
                    name.to_string()
                } else {
                    format!("{prefix}/{name}")
                };
                let st = rustix::fs::statat(&dirfd, name, AtFlags::SYMLINK_NOFOLLOW)?;
                match FileType::from_raw_mode(st.st_mode as _) {
                    FileType::RegularFile => {
                        paths::validate(&rel)?;
                        if out.len() >= MAX_FILES {
                            return Err(Error::Limit(format!("more than {MAX_FILES} files")));
                        }
                        out.push(rel);
                    }
                    FileType::Directory => subdirs.push((name.to_string(), rel)),
                    FileType::Symlink => return Err(Error::Unsafe(format!("{rel}: symlink"))),
                    _ => return Err(Error::Unsafe(format!("{rel}: special file"))),
                }
            }
        }
        for (name, rel) in subdirs {
            let child = Self::child_dir(&dirfd, &name, false, &rel)?;
            self.walk(child, rel, depth + 1, out)?;
        }
        Ok(())
    }

    /// Citeste un fisier regulat de cel mult `max` octeti; esueaza cu
    /// `Unstable` daca fisierul s-a schimbat in timpul citirii.
    pub fn read_file(&self, rel: &str, max: u64) -> Result<Vec<u8>> {
        let (parent, name) = self.parent_of(rel, false)?;
        let fd = rustix::fs::openat(
            &parent,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|e| match e {
            Errno::NOENT => Error::Unstable(format!("{rel}: disappeared")),
            other => unsafe_or(other, rel),
        })?;
        let before = rustix::fs::fstat(&fd)?;
        if FileType::from_raw_mode(before.st_mode as _) != FileType::RegularFile {
            return Err(Error::Unsafe(format!("{rel}: not a regular file")));
        }
        let size = before.st_size as u64;
        if size > max {
            return Err(Error::Limit(format!("{rel}: larger than {max} bytes")));
        }
        let mut file = File::from(fd);
        let mut data = Vec::with_capacity(size as usize);
        (&mut file).take(size + 1).read_to_end(&mut data)?;
        let after = rustix::fs::fstat(&file)?;
        if data.len() as u64 != size || fingerprint(&before) != fingerprint(&after) {
            return Err(Error::Unstable(rel.to_string()));
        }
        Ok(data)
    }

    /// Scrie atomic: fisier temporar in acelasi director (`O_EXCL|O_NOFOLLOW`,
    /// mod 0644, fara executabil/setuid), `fsync`, `renameat` peste tinta,
    /// `fsync` pe director. Directoarele lipsa se creeaza relativ la descriptor.
    pub fn write_file_atomic(&self, rel: &str, data: &[u8]) -> Result<()> {
        let (parent, name) = self.parent_of(rel, true)?;
        let tmp = format!("{TEMP_PREFIX}{}", uuid::Uuid::new_v4().simple());
        let fd = rustix::fs::openat(
            &parent,
            tmp.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
        )?;
        let result = (|| -> Result<()> {
            let mut file = File::from(fd);
            file.write_all(data)?;
            file.sync_all()?;
            rustix::fs::renameat(&parent, tmp.as_str(), &parent, name).map_err(|e| unsafe_or(e, rel))?;
            rustix::fs::fsync(&parent)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = rustix::fs::unlinkat(&parent, tmp.as_str(), AtFlags::empty());
        }
        result
    }

    /// Sterge un fisier (sau symlink) relativ la descriptor.
    pub fn remove_file(&self, rel: &str) -> Result<()> {
        let (parent, name) = self.parent_of(rel, false)?;
        rustix::fs::unlinkat(&parent, name, AtFlags::empty()).map_err(|e| unsafe_or(e, rel))?;
        rustix::fs::fsync(&parent)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("fsafe-{tag}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn lists_reads_writes_and_refuses_symlinks() {
        let root = tmpdir("basic");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("b.txt"), b"bee").unwrap();
        std::fs::write(root.join("sub/a.txt"), b"aye").unwrap();
        std::fs::write(root.join(format!("{TEMP_PREFIX}x")), b"tmp").unwrap();
        let d = SafeDir::open(&root).unwrap();
        assert_eq!(
            d.list_files().unwrap(),
            vec!["b.txt".to_string(), "sub/a.txt".to_string()]
        );
        assert_eq!(d.read_file("sub/a.txt", 10).unwrap(), b"aye");
        assert!(matches!(d.read_file("b.txt", 2), Err(Error::Limit(_))));
        d.write_file_atomic("new/deep/c.txt", b"sea").unwrap();
        assert_eq!(std::fs::read(root.join("new/deep/c.txt")).unwrap(), b"sea");
        d.remove_file("b.txt").unwrap();
        assert!(!root.join("b.txt").exists());

        // Symlink catre exteriorul directorului: refuzat la listare si citire.
        let outside = tmpdir("outside");
        std::fs::write(outside.join("secret"), b"s").unwrap();
        symlink(outside.join("secret"), root.join("link")).unwrap();
        assert!(matches!(d.list_files(), Err(Error::Unsafe(_))));
        assert!(matches!(d.read_file("link", 10), Err(Error::Unsafe(_))));
        std::fs::remove_file(root.join("link")).unwrap();
        // Componenta de director inlocuita cu un symlink: nu se iese din radacina.
        symlink(&outside, root.join("escape")).unwrap();
        assert!(matches!(d.read_file("escape/secret", 10), Err(Error::Unsafe(_))));
        assert!(matches!(
            d.write_file_atomic("escape/pwned", b"x"),
            Err(Error::Unsafe(_))
        ));
        assert!(!outside.join("pwned").exists());
        // Scrierea peste un symlink inlocuieste symlink-ul, nu tinta lui.
        std::fs::remove_file(root.join("escape")).unwrap();
        symlink(outside.join("secret"), root.join("victim")).unwrap();
        d.write_file_atomic("victim", b"restored").unwrap();
        assert_eq!(std::fs::read(outside.join("secret")).unwrap(), b"s");
        assert_eq!(std::fs::read(root.join("victim")).unwrap(), b"restored");
        assert!(d.read_file("../x", 1).is_err());
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn root_symlink_and_special_files_are_refused() {
        let root = tmpdir("special");
        let link = std::env::temp_dir().join(format!("fsafe-link-{}", uuid::Uuid::new_v4().simple()));
        symlink(&root, &link).unwrap();
        assert!(matches!(SafeDir::open(&link), Err(Error::Unsafe(_))));
        rustix::fs::mknodat(
            rustix::fs::CWD,
            root.join("fifo").as_path(),
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let d = SafeDir::open(&root).unwrap();
        assert!(matches!(d.list_files(), Err(Error::Unsafe(_))));
        assert!(matches!(d.read_file("fifo", 10), Err(Error::Unsafe(_))));
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_dir_all(&root);
    }
}
