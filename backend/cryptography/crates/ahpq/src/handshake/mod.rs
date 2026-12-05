//! Stabilirea cheilor unei epoci: legarea de TLS, X25519, envelope-ul de
//! control, transcriptul, combinarea HKDF si confirmarile (etapele 1, 8, 9).

pub mod auth;
pub mod classical;
pub mod confirm;
pub mod control;
pub mod kdf;
pub mod transcript;

pub use auth::{ConnectionContext, Identity, KeyingMaterialExporter};
pub use classical::X25519Ephemeral;
pub use control::ControlHeader;
