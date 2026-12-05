//! Adaptoare subtiri peste primitivele RustCrypto (README §15).
//!
//! Nu implementam SHA-3, SHA-2, HMAC, HKDF, AES, GHASH sau X25519 de la zero;
//! aici fixam doar modul exact in care profilul le foloseste.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha384};
use sha3::{Sha3_256, Sha3_512};
use shake::{ExtendableOutput, Shake256, Shake256Reader, Update};

use crate::error::{Error, Result};
use crate::params::HASH_LEN;
use crate::secret::Secret;

/// Cititor SHAKE256 peste concatenarea `parts`.
#[must_use]
pub fn shake256(parts: &[&[u8]]) -> Shake256Reader {
    let mut h = Shake256::default();
    for p in parts {
        Update::update(&mut h, p);
    }
    h.finalize_xof()
}

fn copy_out<const L: usize>(bytes: &[u8]) -> [u8; L] {
    let mut out = [0u8; L];
    out.copy_from_slice(bytes);
    out
}

/// SHA3-256 peste concatenarea `parts`.
#[must_use]
pub fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    copy_out(&h.finalize())
}

/// SHA3-512 peste concatenarea `parts`.
#[must_use]
pub fn sha3_512(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    copy_out(&h.finalize())
}

/// SHA-256 peste concatenarea `parts`.
#[must_use]
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    copy_out(&h.finalize())
}

/// SHA-384 peste concatenarea `parts`.
#[must_use]
pub fn sha384(parts: &[&[u8]]) -> [u8; 48] {
    let mut h = Sha384::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    copy_out(&h.finalize())
}

/// HMAC-SHA384(key, concatenarea `parts`).
#[must_use]
pub fn hmac_sha384(key: &[u8], parts: &[&[u8]]) -> [u8; 48] {
    // HMAC accepta orice lungime de cheie; esecul este imposibil aici.
    let mut mac = <Hmac<Sha384> as KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
    for p in parts {
        Mac::update(&mut mac, p);
    }
    copy_out(&mac.finalize().into_bytes())
}

/// Verificare HMAC-SHA384 in timp constant.
#[must_use]
pub fn hmac_sha384_verify(key: &[u8], parts: &[&[u8]], tag: &[u8]) -> bool {
    let mut mac = <Hmac<Sha384> as KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
    for p in parts {
        Mac::update(&mut mac, p);
    }
    mac.verify_slice(tag).is_ok()
}

/// `HKDF-Extract-SHA384(salt, IKM)` (RFC 5869).
#[must_use]
pub fn hkdf_extract_sha384(salt: &[u8], ikm: &[u8]) -> Secret<HASH_LEN> {
    let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
    let mut out = Secret::<HASH_LEN>::zero();
    out.expose_mut().copy_from_slice(&prk);
    out
}

/// `HKDF-Expand-SHA384(PRK, info, L)` cu `L = out.len()` (RFC 5869).
pub fn hkdf_expand_sha384(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    let hk = Hkdf::<Sha384>::from_prk(prk).map_err(|_| Error::Crypto("invalid HKDF PRK length"))?;
    hk.expand(info, out)
        .map_err(|_| Error::Crypto("invalid HKDF output length"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn known_answers() {
        // FIPS 202 / FIPS 180-4, mesajul gol si "abc".
        assert_eq!(
            sha3_256(&[b""]).to_vec(),
            h("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
        );
        assert_eq!(
            sha384(&[b"abc"]).to_vec(),
            h("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7")
        );
        let mut out = [0u8; 32];
        shake::XofReader::read(&mut shake256(&[b""]), &mut out);
        assert_eq!(
            out.to_vec(),
            h("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f")
        );
    }

    #[test]
    fn hmac_sha384_rfc4231_case2() {
        let tag = hmac_sha384(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        assert_eq!(
            tag.to_vec(),
            h("af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649")
        );
        assert!(hmac_sha384_verify(b"Jefe", &[b"what do ya want for nothing?"], &tag));
        assert!(!hmac_sha384_verify(b"Jefe", &[b"what do ya want for nothing!"], &tag));
    }
}
