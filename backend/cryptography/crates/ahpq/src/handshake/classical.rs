//! Etapa 8: X25519 efemer (README §7).
//!
//! Folosim biblioteca (clamping si decodare RFC 7748); nu implementam
//! aritmetica curbei. Rezultatul all-zero se verifica in timp constant si
//! abandoneaza schimbul. Perechile efemere nu se reutilizeaza: `agree`
//! consuma cheia privata.

use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::error::{Error, Result};
use crate::params::{SHARED_LEN, X25519_LEN};
use crate::rng::{SecureRandom, random_secret};
use crate::secret::Secret;

/// Pereche X25519 efemera, folosita o singura data.
pub struct X25519Ephemeral {
    secret: StaticSecret,
    public: [u8; X25519_LEN],
}

impl X25519Ephemeral {
    /// Genereaza o cheie privata noua din CSPRNG.
    pub fn generate(rng: &mut dyn SecureRandom) -> Result<Self> {
        let sk = random_secret::<32>(rng)?;
        Ok(Self::from_secret(&sk))
    }

    /// Construieste din octetii cheii private (vectori de test, worker INIT).
    #[must_use]
    pub fn from_secret(sk: &Secret<32>) -> Self {
        let secret = StaticSecret::from(*sk.expose());
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }

    /// Cheia publica `P = X25519(sk, 9)`, 32 de octeti.
    #[must_use]
    pub fn public(&self) -> &[u8; X25519_LEN] {
        &self.public
    }

    /// `X = X25519(sk, P_peer)`; esueaza daca rezultatul este all-zero.
    ///
    /// Consuma cheia privata; aceasta se sterge si pe calea de eroare.
    pub fn agree(self, peer_public: &[u8; X25519_LEN]) -> Result<Secret<SHARED_LEN>> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*peer_public));
        let out = Secret::new(shared.to_bytes());
        drop(shared);
        let zero = out.expose().ct_eq(&[0u8; SHARED_LEN]);
        if bool::from(zero) {
            return Err(Error::Crypto("X25519 result is all-zero"));
        }
        Ok(out)
    }
}

impl std::fmt::Debug for X25519Ephemeral {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("X25519Ephemeral(REDACTED)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    /// RFC 7748 §6.1.
    #[test]
    fn rfc7748_section_6_1() {
        let a = X25519Ephemeral::from_secret(&Secret::new(h32(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        )));
        let b = X25519Ephemeral::from_secret(&Secret::new(h32(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        )));
        assert_eq!(
            a.public(),
            &h32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_eq!(
            b.public(),
            &h32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );
        let pa = *a.public();
        let pb = *b.public();
        let k1 = a.agree(&pb).unwrap();
        let k2 = b.agree(&pa).unwrap();
        let expected = h32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(k1.expose(), &expected);
        assert_eq!(k2.expose(), &expected);
    }

    #[test]
    fn low_order_points_are_rejected() {
        // Punctul 0 si punctul de ordin 1 (u = 1) produc rezultat all-zero.
        let mut one = [0u8; 32];
        one[0] = 1;
        for p in [[0u8; 32], one] {
            let e = X25519Ephemeral::from_secret(&Secret::new([0x42; 32]));
            assert_eq!(e.agree(&p).unwrap_err(), Error::Crypto("X25519 result is all-zero"));
        }
    }
}
