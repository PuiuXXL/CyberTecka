//! Etapa 7: KEM propriu de tip Fujisaki-Okamoto cu respingere implicita (README §6).
//!
//! Acesta nu este FrodoKEM. D3 schimba `H(B)` din atasament in `H(seed_A || B)`.
//! Analiza FO trebuie refacuta pentru aceasta constructie concreta; nu
//! revendicam IND-CCA2.
//!
//! ```text
//! h_pk = SHA3-256(pk)
//! g    = SHA3-512(mu || h_pk);  k_bar = g[0:32];  coin_seed = g[32:64]
//! ct   = EncryptDet(pk, mu, coin_seed)
//! K    = SHA3-256(k_bar || SHA3-256(ct))
//! ```

use subtle::ConstantTimeEq;

use super::lwe::{self, Ciphertext, PublicKey};
use super::matrix::Matrix;
use crate::error::Result;
use crate::params::{SEED_LEN, SHARED_LEN};
use crate::primitives::{sha3_256, sha3_512};
use crate::rng::{SecureRandom, random_secret};
use crate::secret::Secret;

/// Cheia secreta KEM: S, z si cheia publica legata (inclusiv `seed_A`).
///
/// Nu poate fi folosita cu alt `seed_A`: decapsularea foloseste mereu pk-ul
/// propriu. Exista numai in memorie si se sterge la drop.
pub struct KemSecretKey {
    s: Matrix,
    z: Secret<32>,
    pk: PublicKey,
    h_pk: [u8; 32],
}

impl KemSecretKey {
    /// Cheia publica asociata.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.pk
    }
}

impl std::fmt::Debug for KemSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KemSecretKey(REDACTED)")
    }
}

/// KeyGen determinist din seed-uri explicite (vectori de test si worker INIT).
pub fn keygen_det(
    seed_a: [u8; SEED_LEN],
    seed_s: &Secret<SEED_LEN>,
    seed_e: &Secret<SEED_LEN>,
    z: Secret<32>,
) -> Result<KemSecretKey> {
    let (pk, s) = lwe::keygen_det(seed_a, seed_s, seed_e)?;
    let h_pk = pk.hash();
    Ok(KemSecretKey { s, z, pk, h_pk })
}

/// KeyGen cu `seed_S`, `seed_E`, `z` generate independent din CSPRNG.
pub fn keygen(seed_a: [u8; SEED_LEN], rng: &mut dyn SecureRandom) -> Result<KemSecretKey> {
    let seed_s = random_secret::<SEED_LEN>(rng)?;
    let seed_e = random_secret::<SEED_LEN>(rng)?;
    let z = random_secret::<32>(rng)?;
    keygen_det(seed_a, &seed_s, &seed_e, z)
}

/// Incapsulare determinista pentru un mu dat. Intoarce `(ct, K_LWE)`.
pub fn encapsulate_det(pk: &PublicKey, mu: &Secret<32>) -> Result<(Ciphertext, Secret<SHARED_LEN>)> {
    let h_pk = pk.hash();
    let g = Secret::new(sha3_512(&[mu.expose(), &h_pk]));
    let mut coin = Secret::<SEED_LEN>::zero();
    coin.expose_mut().copy_from_slice(&g.expose()[32..64]);
    let ct = lwe::encrypt_det(pk, mu, &coin)?;
    let h_ct = sha3_256(&[&ct.to_bytes()]);
    let k = Secret::new(sha3_256(&[&g.expose()[0..32], &h_ct]));
    Ok((ct, k))
}

/// Incapsulare: Bob alege mu uniform pe 32 de octeti.
pub fn encapsulate(pk: &PublicKey, rng: &mut dyn SecureRandom) -> Result<(Ciphertext, Secret<SHARED_LEN>)> {
    let mu = random_secret::<32>(rng)?;
    encapsulate_det(pk, &mu)
}

/// Decapsulare cu respingere implicita. Nu expune bitul `valid`.
///
/// Compara toti cei 20992 de octeti in timp constant si calculeaza ambele
/// rezultate; selectia nu foloseste `==` sau `if valid`. O eroare apare numai
/// pentru o nepotrivire interna de dimensiuni, imposibila cu tipurile
/// verificate, si nu depinde de validitatea ciphertext-ului.
pub fn decapsulate(sk: &KemSecretKey, ct: &Ciphertext) -> Result<Secret<SHARED_LEN>> {
    let mu_prime = lwe::decrypt(&sk.s, ct)?;
    let g_prime = Secret::new(sha3_512(&[mu_prime.expose(), &sk.h_pk]));
    let mut coin = Secret::<SEED_LEN>::zero();
    coin.expose_mut().copy_from_slice(&g_prime.expose()[32..64]);
    let re_ct = lwe::encrypt_det(&sk.pk, &mu_prime, &coin)?;

    let ct_bytes = ct.to_bytes();
    let re_bytes = re_ct.to_bytes();
    let valid = ct_bytes.as_slice().ct_eq(re_bytes.as_slice());

    let h_ct = sha3_256(&[&ct_bytes]);
    let good = Secret::new(sha3_256(&[&g_prime.expose()[0..32], &h_ct]));
    let bad = Secret::new(sha3_256(&[sk.z.expose(), &h_ct]));
    Ok(Secret::ct_select(valid, &good, &bad))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::OsRandom;

    #[test]
    fn roundtrip_with_os_rng() {
        let mut rng = OsRandom;
        let seed_a = crate::rng::random_array::<32>(&mut rng).unwrap();
        let sk = keygen(seed_a, &mut rng).unwrap();
        let (ct, k_bob) = encapsulate(sk.public_key(), &mut rng).unwrap();
        let k_alice = decapsulate(&sk, &ct).unwrap();
        assert_eq!(k_alice.expose(), k_bob.expose());
    }
}
