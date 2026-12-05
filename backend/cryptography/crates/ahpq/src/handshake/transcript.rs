//! Transcript fara circularitate (README §9.1).
//!
//! ```text
//! TH = SHA-384("AHPQ2 transcript" || id_A || id_B || binding_hash || LP(E1) || LP(E2))
//! ```
//!
//! E1 si E2 sunt octetii E ai INIT si RESPONSE, fara tag-ul exterior. TH nu
//! include Finished, deci derivarea nu este circulara. Fiecare epoca are alt
//! transcript.

use crate::codec::lp;
use crate::error::Result;
use crate::handshake::auth::Identity;
use crate::params::HASH_LEN;
use crate::primitives::sha384;

/// Calculeaza TH.
pub fn transcript_hash(
    id_a: &Identity,
    id_b: &Identity,
    binding_hash: &[u8; HASH_LEN],
    e1: &[u8],
    e2: &[u8],
) -> Result<[u8; HASH_LEN]> {
    Ok(sha384(&[
        b"AHPQ2 transcript",
        id_a,
        id_b,
        binding_hash,
        &lp(e1)?,
        &lp(e2)?,
    ]))
}
