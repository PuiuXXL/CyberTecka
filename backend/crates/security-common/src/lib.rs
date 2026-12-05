//! # security-common
//!
//! Componente comune ale MVP-ului Enterprise Security Overlay
//! (`docs/MVP-BACKEND.md`): contractul de mesaje versionat si validarea lui,
//! transportul mesajelor peste sesiuni AHPQ existente, manifestul Merkle,
//! accesul sigur la directorul monitorizat, identitatile din certificate,
//! configuratiile si administrarea locala prin socket Unix.
//!
//! Nu contine criptografie proprie: AHPQ si mTLS vin din `ahpq` si
//! `ahpq-transport`; SHA-256 din `sha2`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod admin;
pub mod config;
pub mod error;
pub mod fsafe;
pub mod http;
pub mod identity;
pub mod limits;
pub mod link;
pub mod merkle;
pub mod msg;
pub mod paths;
pub mod snapshot;

pub use error::{Error, Result};

/// Initializeaza logurile structurate (fara chei, tokenuri sau query string-uri).
pub fn init_logging(service: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_env("AHPQ_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let ansi = std::io::IsTerminal::is_terminal(&std::io::stderr());
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(ansi)
        .try_init();
    tracing::info!(service, "starting");
}
