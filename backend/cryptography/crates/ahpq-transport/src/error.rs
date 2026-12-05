//! Erorile transportului.

use std::fmt;

/// Eroare de transport sau de pornire a sesiunii.
#[derive(Debug)]
pub enum TransportError {
    /// Socket sau fisier.
    Io(std::io::Error),
    /// TLS (handshake, verificarea certificatelor, exporter).
    Tls(rustls::Error),
    /// Eroare a nucleului AHPQ.
    Protocol(ahpq::Error),
    /// Un termen de transport a expirat (mTLS, frame partial, scriere).
    Timeout(&'static str),
    /// Identitatea peer-ului nu este autorizata explicit.
    Unauthorized(&'static str),
    /// Configuratie sau material criptografic invalid.
    Config(String),
    /// Nodul s-a inchis.
    Closed,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Io(e) => write!(f, "I/O error: {e}"),
            TransportError::Tls(e) => write!(f, "TLS error: {e}"),
            TransportError::Protocol(e) => write!(f, "AHPQ error: {e}"),
            TransportError::Timeout(what) => write!(f, "timeout: {what}"),
            TransportError::Unauthorized(what) => write!(f, "unauthorized peer: {what}"),
            TransportError::Config(m) => write!(f, "configuration error: {m}"),
            TransportError::Closed => write!(f, "node closed"),
        }
    }
}

impl std::error::Error for TransportError {}

impl From<std::io::Error> for TransportError {
    fn from(e: std::io::Error) -> Self {
        TransportError::Io(e)
    }
}

impl From<rustls::Error> for TransportError {
    fn from(e: rustls::Error) -> Self {
        TransportError::Tls(e)
    }
}

impl From<ahpq::Error> for TransportError {
    fn from(e: ahpq::Error) -> Self {
        TransportError::Protocol(e)
    }
}

impl From<TransportError> for ahpq::Error {
    fn from(e: TransportError) -> Self {
        match e {
            TransportError::Protocol(inner) => inner,
            TransportError::Timeout("partial frame") => ahpq::Error::Timeout(ahpq::error::TimeoutKind::Frame),
            other => ahpq::Error::Transport(other.to_string()),
        }
    }
}

/// Rezultat de transport.
pub type Result<T> = std::result::Result<T, TransportError>;
