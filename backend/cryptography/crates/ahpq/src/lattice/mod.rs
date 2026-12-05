//! Componenta post-cuantica experimentala: LWE nestructurat 640x640, q = 2^15,
//! bloc secret 16x16, zgomot CBD12 si KEM de tip FO (README §4-§6).

pub mod kem;
pub mod lwe;
pub mod matrix;
pub mod noise;

pub use kem::{KemSecretKey, decapsulate, encapsulate, encapsulate_det, keygen, keygen_det};
pub use lwe::{Ciphertext, PublicKey};
pub use matrix::Matrix;
