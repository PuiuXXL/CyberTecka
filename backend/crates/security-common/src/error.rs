//! Erorile comune. Mesajele nu contin chei, tokenuri sau continut de fisiere.

use std::fmt;

/// Eroare comuna a serviciilor MVP.
#[derive(Debug)]
pub enum Error {
    /// Date invalide (mesaj, cale, configuratie, certificat).
    Invalid(String),
    /// O limita a fost depasita (refuz explicit, fara rezultat partial).
    Limit(String),
    /// Intrare nesigura in directorul monitorizat (symlink, fisier special).
    Unsafe(String),
    /// Un fisier s-a schimbat in timpul citirii, dupa reincercari limitate.
    Unstable(String),
    /// Eroare I/O.
    Io(std::io::Error),
    /// Eroare de transport mTLS/AHPQ.
    Transport(ahpq_transport::TransportError),
    /// Operatie refuzata (autorizare, stare, preconditii).
    Denied(String),
    /// Timeout.
    Timeout(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Invalid(m) => write!(f, "invalid: {m}"),
            Error::Limit(m) => write!(f, "limit exceeded: {m}"),
            Error::Unsafe(m) => write!(f, "unsafe filesystem entry: {m}"),
            Error::Unstable(m) => write!(f, "file changed while reading: {m}"),
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::Transport(e) => write!(f, "transport error: {e}"),
            Error::Denied(m) => write!(f, "denied: {m}"),
            Error::Timeout(m) => write!(f, "timeout: {m}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<rustix::io::Errno> for Error {
    fn from(e: rustix::io::Errno) -> Self {
        Error::Io(e.into())
    }
}

impl From<ahpq_transport::TransportError> for Error {
    fn from(e: ahpq_transport::TransportError) -> Self {
        Error::Transport(e)
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Invalid(format!("serialization: {e}"))
    }
}

/// Rezultat comun.
pub type Result<T> = std::result::Result<T, Error>;
