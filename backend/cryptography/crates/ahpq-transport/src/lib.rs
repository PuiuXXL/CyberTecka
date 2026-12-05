//! # ahpq-transport
//!
//! Adaptorul de transport al profilului `AHPQ2-LAB-2`: TLS 1.3 cu autentificare
//! mutuala (rustls), flux ordonat unic, framing bounded si driverul async al
//! unei sesiuni [`ahpq::Session`].
//!
//! TLS este protectia standard de baza; AHPQ este stratul de cercetare din
//! interior. TLS trebuie sa se termine chiar in cele doua procese AHPQ.
//!
//! Module:
//! - [`pki`]: CA si certificate de laborator;
//! - [`tls`]: configuratii mTLS, pin pe identitate, exporteri dedicati;
//! - [`framing`]: citire/scriere de frame-uri cu termene si coada bounded;
//! - [`limits`]: limitarea ratei conexiunilor si a handshake-urilor;
//! - [`node`]: driverul unui nod si manerul aplicatiei.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod framing;
pub mod limits;
pub mod node;
pub mod pki;
pub mod tls;

pub use error::{Result, TransportError};
pub use limits::AcceptLimiter;
pub use node::{
    NodeHandle, WireEvent, accept_bob, accept_bob_authorized, accept_bob_stream, connect_alice, connect_alice_from,
    serve_bob, serve_bob_authorized,
};
pub use tls::{AuthorizedPeer, TlsInfo, TlsSettings};
