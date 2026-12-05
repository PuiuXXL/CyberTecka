//! # AHPQ2-LAB-2 — nucleul criptografic
//!
//! Implementare experimentala a profilului `AHPQ2-LAB-2` (suite = 2) din
//! README-ul proiectului: LWE 640x640 + FO, X25519 efemer, combinare
//! HKDF-SHA-384, record-uri AES-256-GCM, ratchet simetric directional, Full
//! Hybrid Rekey in sase mesaje si Matrix Ruin v2 (retragere controlata).
//!
//! **Experimental.** Parametrii LWE proprii, constructia FO si combinarea
//! hibrida necesita analiza criptografica independenta. Nu revendicam
//! IND-CCA2, 256 de biti de securitate sau rezistenta cuantica certificata.
//! Profilul ruleaza obligatoriu in interiorul unui canal TLS 1.3 cu
//! autentificare mutuala (vezi crate-ul `ahpq-transport`).
//!
//! Crate-ul este *sans-IO*: [`protocol::Session`] primeste frame-uri si
//! evenimente de timp si produce frame-uri de trimis. Transportul real se afla
//! in alt crate.
//!
//! Organizare:
//! - fundatie: [`params`], [`types`], [`codec`], [`rng`], [`clock`], [`secret`], [`primitives`], [`error`]
//! - [`lattice`]: matrice, CBD12, LWE, KEM FO (etapele 3-7)
//! - [`handshake`]: X25519, legarea TLS, envelope de control, transcript, KDF, confirmari (etapele 1, 8, 9)
//! - [`channel`]: framing, record-uri AES-GCM, stare de trafic, ratchet (etapele 10-11)
//! - [`protocol`]: tranzactia de rekey, retragerea epocii, masina de stari (etapele 12-14)

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod channel;
pub mod clock;
pub mod codec;
pub mod error;
pub mod frame;
pub mod handshake;
pub mod lattice;
pub mod params;
pub mod primitives;
pub mod protocol;
pub mod rng;
pub mod secret;
pub mod types;

pub use error::{Error, Result};
pub use protocol::{Session, SessionConfig, SessionEvent};
pub use types::{Direction, Op, Padding, RecordType, Role, Step};
