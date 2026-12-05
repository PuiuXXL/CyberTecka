//! Finished si commit (README §9.3).
//!
//! ```text
//! finished_A = HMAC-SHA384(F_A, "AHPQ2 confirm A" || TH)
//! finished_B = HMAC-SHA384(F_B, "AHPQ2 confirm B" || TH || finished_A)
//! commit_A   = HMAC-SHA384(C_A, "AHPQ2 commit" || TH || finished_A || finished_B)
//! ack_B      = HMAC-SHA384(C_B, "AHPQ2 ack" || TH || commit_A)
//! ```
//!
//! Confirmarea dovedeste posesia materialului derivat in contextul
//! autentificat. Verificarile se fac in timp constant.

use crate::params::HASH_LEN;
use crate::primitives::hmac_sha384;
use crate::secret::{Secret, ct_eq_slices};

/// `finished_A`.
#[must_use]
pub fn finished_a(f_a: &Secret<HASH_LEN>, th: &[u8; HASH_LEN]) -> [u8; HASH_LEN] {
    hmac_sha384(f_a.expose(), &[b"AHPQ2 confirm A", th])
}

/// `finished_B`.
#[must_use]
pub fn finished_b(f_b: &Secret<HASH_LEN>, th: &[u8; HASH_LEN], fin_a: &[u8; HASH_LEN]) -> [u8; HASH_LEN] {
    hmac_sha384(f_b.expose(), &[b"AHPQ2 confirm B", th, fin_a])
}

/// `commit_A`.
#[must_use]
pub fn commit_a(
    c_a: &Secret<HASH_LEN>,
    th: &[u8; HASH_LEN],
    fin_a: &[u8; HASH_LEN],
    fin_b: &[u8; HASH_LEN],
) -> [u8; HASH_LEN] {
    hmac_sha384(c_a.expose(), &[b"AHPQ2 commit", th, fin_a, fin_b])
}

/// `ack_B`.
#[must_use]
pub fn ack_b(c_b: &Secret<HASH_LEN>, th: &[u8; HASH_LEN], commit: &[u8; HASH_LEN]) -> [u8; HASH_LEN] {
    hmac_sha384(c_b.expose(), &[b"AHPQ2 ack", th, commit])
}

/// Comparatie in timp constant a unei valori de confirmare.
#[must_use]
pub fn verify(expected: &[u8; HASH_LEN], received: &[u8; HASH_LEN]) -> bool {
    ct_eq_slices(expected, received)
}
