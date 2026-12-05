//! Cai relative din directorul monitorizat (etapa 4).
//!
//! UTF-8, normalizate cu `/`, fara componente goale, `.` sau `..`, fara cai
//! absolute, NUL sau backslash. Ordinea canonica este sortarea dupa octeti.
//! Verificarea textuala nu inlocuieste accesul relativ la descriptor
//! (vezi [`crate::fsafe`]); ambele sunt necesare.

use crate::error::{Error, Result};
use crate::limits::MAX_PATH_LEN;

/// Prefixul fisierelor temporare ale restaurarii; excluse din scanari.
pub const TEMP_PREFIX: &str = ".ahpq-tmp-";

/// Valideaza o cale relativa normalizata.
pub fn validate(path: &str) -> Result<()> {
    if path.is_empty() || path.len() > MAX_PATH_LEN {
        return Err(Error::Invalid("path length".into()));
    }
    if path.starts_with('/') || path.contains('\0') || path.contains('\\') {
        return Err(Error::Invalid("absolute or non-normalized path".into()));
    }
    for c in path.split('/') {
        if c.is_empty() || c == "." || c == ".." {
            return Err(Error::Invalid("path component".into()));
        }
    }
    Ok(())
}

/// Componentele unei cai deja validate.
pub fn components(path: &str) -> impl Iterator<Item = &str> {
    path.split('/')
}

/// `true` pentru numele excluse din scanari (temporare ale agentului).
#[must_use]
pub fn is_excluded_name(name: &str) -> bool {
    name.starts_with(TEMP_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_and_rejects() {
        for ok in ["a", "a/b.txt", "dir/sub/file", "é/ü.txt"] {
            validate(ok).unwrap();
        }
        for bad in [
            "",
            "/etc/passwd",
            "a/../b",
            "..",
            ".",
            "a//b",
            "a/",
            "a\\b",
            "a/./b",
            "a\0b",
        ] {
            assert!(validate(bad).is_err(), "{bad:?} accepted");
        }
        assert!(validate(&"a".repeat(MAX_PATH_LEN + 1)).is_err());
    }
}
