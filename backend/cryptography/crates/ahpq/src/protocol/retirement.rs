//! Etapa 13: Matrix Ruin v2 = retragere controlata (README §13).
//!
//! La punctul local de promovare, intr-o singura operatie de stare:
//! 1. epoca activa este inlocuita, iar cea veche este retrasa definitiv;
//! 2. nu mai exista lookup/fallback la cheile ei: un record vechi se respinge
//!    chiar daca tag-ul ar fi valid (nu mai exista cheie cu care sa fie verificat);
//! 3. T/K/IV vechi si starea AEAD se sterg (drop + zeroize); contoarele se
//!    reseteaza numai in obiectul noii epoci, cu chei noi;
//! 4. secretele LWE/X25519 si de confirmare au fost deja consumate de tranzactie.
//!
//! **Interzis** (si absent din API): `A_new = A_old + delta` la tag invalid,
//! ruin_seed din timp si pachet invalid, increment unilateral de epoch,
//! resetarea replay state cu aceeasi cheie/IV, "otravirea" matricei la replay.
//! Nu exista `set_epoch(n)`: singura cale de a schimba epoca este
//! `retire_old_epoch` cu un [`ConfirmedEpoch`], obtenibil numai din tranzitia valida.

use std::time::Instant;

use super::epoch::ActiveEpoch;
use super::rekey::ConfirmedEpoch;
use crate::error::{Error, Result};
use crate::types::Role;

/// Promoveaza `confirmed_new` si retrage `old`.
///
/// `old` este `None` numai la initializare (epoca 0). Epoca noua trebuie sa
/// fie exact `old + 1`; altfel promovarea este refuzata.
pub fn retire_old_epoch(
    old: Option<ActiveEpoch>,
    confirmed_new: ConfirmedEpoch,
    role: Role,
    now: Instant,
) -> Result<ActiveEpoch> {
    let expected = match &old {
        None => 0,
        Some(o) => o.epoch.checked_add(1).ok_or(Error::Limit("epoch exhausted"))?,
    };
    if confirmed_new.epoch() != expected {
        return Err(Error::Protocol("promotion must target exactly current + 1"));
    }
    let new = ActiveEpoch::from_confirmed(confirmed_new, role, now)?;
    // Retragerea: cheile vechi se sterg aici (TrafficKeys -> Secret::drop).
    drop(old);
    Ok(new)
}
