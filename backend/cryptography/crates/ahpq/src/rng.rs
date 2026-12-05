//! Aleatorietate (README §3).
//!
//! In productie, toata aleatorietatea provine din CSPRNG-ul sistemului de
//! operare; orice eroare opreste operatia. Seed-urile, cheile private si mu se
//! genereaza independent. Sursa este injectabila numai pentru teste: un RNG
//! determinist este permis doar acolo.

use crate::error::{Error, Result};
use crate::secret::Secret;

/// Sursa de octeti aleatori criptografic.
pub trait SecureRandom: Send {
    /// Umple `dest` complet sau intoarce eroare.
    fn fill(&mut self, dest: &mut [u8]) -> Result<()>;
}

/// CSPRNG-ul sistemului de operare (`getrandom`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRandom;

impl SecureRandom for OsRandom {
    fn fill(&mut self, dest: &mut [u8]) -> Result<()> {
        getrandom::fill(dest).map_err(|_| Error::Rng)
    }
}

/// Tablou public aleator (de exemplu `seed_A`, `session_id`, `transaction_id`).
pub fn random_array<const L: usize>(rng: &mut dyn SecureRandom) -> Result<[u8; L]> {
    let mut out = [0u8; L];
    rng.fill(&mut out)?;
    Ok(out)
}

/// Secret aleator, sters la drop.
pub fn random_secret<const L: usize>(rng: &mut dyn SecureRandom) -> Result<Secret<L>> {
    let mut out = Secret::<L>::zero();
    rng.fill(out.expose_mut())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_random_fills() {
        let a: [u8; 32] = random_array(&mut OsRandom).unwrap();
        let b: [u8; 32] = random_array(&mut OsRandom).unwrap();
        assert_ne!(a, b);
    }
}
