//! Etapa 11: ratchet simetric directional (README §11).
//!
//! ```text
//! T[d,g+1] = Expand(T[d,g], "update", TH || BE64(e) || byte(d) || BE32(g+1), 48)
//! ```
//!
//! Payload-ul KEY_UPDATE este `BE32(g+1)`, trimis sub cheia generatiei g, cu
//! urmatoarea secventa din g. Expeditorul trece apoi TX la g+1 (sequence = 0)
//! si sterge T/K/IV vechi. Receptorul autentifica update-ul cu RX(g), verifica
//! exact g+1, activeaza RX(g+1) si sterge RX(g). Fara ACK separat: transportul
//! este fiabil si ordonat (regula nu se transfera pe UDP).
//!
//! **Limitare esentiala:** detinatorul lui T[g] poate deriva T[g+1], T[g+2]
//! etc. Ratchet-ul protejeaza trecutul dupa stergere; nu recupereaza singur
//! securitatea dupa compromis.

use std::time::Instant;

use super::traffic::{RxState, TrafficKeys, TxState};
use crate::codec::{Reader, be32};
use crate::error::{Error, Result};
use crate::handshake::kdf::next_traffic_secret;
use crate::params::HASH_LEN;
use crate::types::Direction;

/// Payload-ul KEY_UPDATE: `BE32(g+1)`.
#[must_use]
pub fn key_update_payload(next_generation: u32) -> [u8; 4] {
    be32(next_generation)
}

/// Parseaza payload-ul KEY_UPDATE.
pub fn parse_key_update(payload: &[u8]) -> Result<u32> {
    let mut r = Reader::new(payload);
    let g = r.u32()?;
    r.finish()?;
    Ok(g)
}

/// `T[d,g] -> T[d,g+1]` si K/IV noi; eroare la `g = u32::MAX` (fara wrap).
pub fn advance(keys: &TrafficKeys, th: &[u8; HASH_LEN], epoch: u64, dir: Direction) -> Result<TrafficKeys> {
    let next = keys
        .generation()
        .checked_add(1)
        .ok_or(Error::Limit("generation exhausted"))?;
    let t = next_traffic_secret(keys.secret(), th, epoch, dir, next)?;
    TrafficKeys::derive(t, th, epoch, dir, next)
}

/// Trece TX la generatia urmatoare dupa ce KEY_UPDATE a fost pus in coada.
/// Cheile vechi se sterg la drop.
pub fn rotate_tx(tx: &mut TxState, th: &[u8; HASH_LEN], epoch: u64, now: Instant) -> Result<()> {
    let next = advance(&tx.keys, th, epoch, tx.dir)?;
    tx.keys = next;
    tx.next_seq = 0;
    tx.records = 0;
    tx.bytes = 0;
    tx.rotated_at = now;
    Ok(())
}

/// Trece RX la generatia anuntata, care trebuie sa fie exact g+1.
pub fn rotate_rx(rx: &mut RxState, th: &[u8; HASH_LEN], epoch: u64, announced: u32) -> Result<()> {
    let expected = rx
        .keys
        .generation()
        .checked_add(1)
        .ok_or(Error::Protocol("KEY_UPDATE would wrap generation"))?;
    if announced != expected {
        return Err(Error::Protocol("KEY_UPDATE must announce exactly g+1"));
    }
    let next = advance(&rx.keys, th, epoch, rx.dir)?;
    rx.keys = next;
    rx.expected_seq = 0;
    rx.records = 0;
    rx.bytes = 0;
    Ok(())
}
