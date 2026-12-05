//! Combinarea hibrida si schedule-ul exact (README §9.2, §11).
//!
//! ```text
//! IKM  = K_LWE[32] || X[32]                (exact 64 de octeti, in aceasta ordine)
//! salt = SHA-384("AHPQ2 extract" || TH)
//! PRK  = HKDF-Extract-SHA384(salt, IKM)
//!
//! Expand(secret, label, context, L) = HKDF-Expand-SHA384(secret, info, L)
//! info = "AHPQ2" || BE16(L) || LP(label) || LP(context)    (nu HKDF-Expand-Label din TLS)
//!
//! T[d,0] = Expand(PRK, "traffic", TH || BE64(e) || byte(d), 48)
//! F_A/F_B/C_A/C_B = Expand(PRK, "finished A"/"finished B"/"commit A"/"commit B", TH, 48)
//! ctx(d,g) = TH || BE64(e) || byte(d) || BE32(g)
//! K[d,g]   = Expand(T[d,g], "key", ctx(d,g), 32)
//! IV[d,g]  = Expand(T[d,g], "iv",  ctx(d,g), 12)
//! T[d,g+1] = Expand(T[d,g], "update", ctx(d,g+1), 48)
//! ```
//!
//! PRK, IKM, K_LWE si X se sterg dupa derivarea T/F/C. Nu se pastreaza un
//! master secret din care pot fi reconstruite secretele vechi.

use crate::codec::{be16, be32, be64, put_lp};
use crate::error::{Error, Result};
use crate::params::{AES_KEY_LEN, HASH_LEN, IV_LEN, SHARED_LEN};
use crate::primitives::{hkdf_expand_sha384, hkdf_extract_sha384, sha384};
use crate::secret::Secret;
use crate::types::Direction;

/// `Expand(secret, label, context, L)` cu `L = out.len()`.
pub fn expand_into(secret: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) -> Result<()> {
    let l = u16::try_from(out.len()).map_err(|_| Error::Crypto("Expand length exceeds u16"))?;
    if out.len() > 255 * HASH_LEN {
        return Err(Error::Crypto("Expand length exceeds HKDF limit"));
    }
    let mut info = Vec::with_capacity(5 + 2 + 8 + label.len() + context.len());
    info.extend_from_slice(b"AHPQ2");
    info.extend_from_slice(&be16(l));
    put_lp(&mut info, label)?;
    put_lp(&mut info, context)?;
    hkdf_expand_sha384(secret, &info, out)
}

fn expand48(secret: &[u8], label: &[u8], context: &[u8]) -> Result<Secret<HASH_LEN>> {
    let mut out = Secret::<HASH_LEN>::zero();
    expand_into(secret, label, context, out.expose_mut())?;
    Ok(out)
}

/// `ctx(d,g) = TH || BE64(e) || byte(d) || BE32(g)`.
#[must_use]
pub fn traffic_context(th: &[u8; HASH_LEN], epoch: u64, dir: Direction, generation: u32) -> Vec<u8> {
    let mut c = Vec::with_capacity(HASH_LEN + 8 + 1 + 4);
    c.extend_from_slice(th);
    c.extend_from_slice(&be64(epoch));
    c.push(dir.byte());
    c.extend_from_slice(&be32(generation));
    c
}

/// Cheile de confirmare ale unei tranzactii (sterse dupa tranzitie).
pub struct ConfirmKeys {
    /// `F_A`.
    pub f_a: Secret<HASH_LEN>,
    /// `F_B`.
    pub f_b: Secret<HASH_LEN>,
    /// `C_A`.
    pub c_a: Secret<HASH_LEN>,
    /// `C_B`.
    pub c_b: Secret<HASH_LEN>,
}

/// Secretele de trafic initiale ale unei epoci.
pub struct InitialTraffic {
    /// `TH`.
    pub th: [u8; HASH_LEN],
    /// `e = target_epoch`.
    pub epoch: u64,
    /// `T[0,0]` (A->B).
    pub t_ab: Secret<HASH_LEN>,
    /// `T[1,0]` (B->A).
    pub t_ba: Secret<HASH_LEN>,
}

/// Schedule-ul complet al unei epoci.
pub struct EpochSchedule {
    /// Secretele de trafic initiale.
    pub traffic: InitialTraffic,
    /// Cheile de confirmare.
    pub confirm: ConfirmKeys,
}

/// `PRK = HKDF-Extract-SHA384(SHA-384("AHPQ2 extract" || TH), K_LWE || X)`.
///
/// Sesiunea foloseste PRK numai in [`derive_schedule`] si il sterge imediat;
/// functia este publica pentru vectorii de test.
pub fn combine(k_lwe: &Secret<SHARED_LEN>, x: &Secret<SHARED_LEN>, th: &[u8; HASH_LEN]) -> Secret<HASH_LEN> {
    let mut ikm = Secret::<64>::zero();
    ikm.expose_mut()[..32].copy_from_slice(k_lwe.expose());
    ikm.expose_mut()[32..].copy_from_slice(x.expose());
    let salt = sha384(&[b"AHPQ2 extract", th]);
    hkdf_extract_sha384(&salt, ikm.expose())
}

/// Contextul lui `T[d,0]`: `TH || BE64(e) || byte(d)`.
fn initial_traffic_context(th: &[u8; HASH_LEN], epoch: u64, dir: Direction) -> Vec<u8> {
    let mut c = Vec::with_capacity(HASH_LEN + 9);
    c.extend_from_slice(th);
    c.extend_from_slice(&be64(epoch));
    c.push(dir.byte());
    c
}

/// Combina `K_LWE` si `X` si deriva T/F/C. Consuma secretele de intrare;
/// PRK si IKM se sterg inainte de return.
pub fn derive_schedule(
    k_lwe: Secret<SHARED_LEN>,
    x: Secret<SHARED_LEN>,
    th: [u8; HASH_LEN],
    epoch: u64,
) -> Result<EpochSchedule> {
    let prk = combine(&k_lwe, &x, &th);
    drop(k_lwe);
    drop(x);
    let t_ab = expand48(
        prk.expose(),
        b"traffic",
        &initial_traffic_context(&th, epoch, Direction::AliceToBob),
    )?;
    let t_ba = expand48(
        prk.expose(),
        b"traffic",
        &initial_traffic_context(&th, epoch, Direction::BobToAlice),
    )?;
    let confirm = ConfirmKeys {
        f_a: expand48(prk.expose(), b"finished A", &th)?,
        f_b: expand48(prk.expose(), b"finished B", &th)?,
        c_a: expand48(prk.expose(), b"commit A", &th)?,
        c_b: expand48(prk.expose(), b"commit B", &th)?,
    };
    drop(prk);
    Ok(EpochSchedule {
        traffic: InitialTraffic { th, epoch, t_ab, t_ba },
        confirm,
    })
}

/// `K[d,g]` si `IV[d,g]` din `T[d,g]`.
pub fn derive_key_iv(
    t: &Secret<HASH_LEN>,
    th: &[u8; HASH_LEN],
    epoch: u64,
    dir: Direction,
    generation: u32,
) -> Result<(Secret<AES_KEY_LEN>, Secret<IV_LEN>)> {
    let ctx = traffic_context(th, epoch, dir, generation);
    let mut key = Secret::<AES_KEY_LEN>::zero();
    let mut iv = Secret::<IV_LEN>::zero();
    expand_into(t.expose(), b"key", &ctx, key.expose_mut())?;
    expand_into(t.expose(), b"iv", &ctx, iv.expose_mut())?;
    Ok((key, iv))
}

/// `T[d,g+1] = Expand(T[d,g], "update", ctx(d,g+1), 48)`.
pub fn next_traffic_secret(
    t: &Secret<HASH_LEN>,
    th: &[u8; HASH_LEN],
    epoch: u64,
    dir: Direction,
    next_generation: u32,
) -> Result<Secret<HASH_LEN>> {
    expand48(t.expose(), b"update", &traffic_context(th, epoch, dir, next_generation))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_layout() {
        // Recalculam manual info pentru un caz mic si comparam cu HKDF direct.
        let secret = [7u8; 48];
        let mut a = [0u8; 12];
        expand_into(&secret, b"iv", b"ctx", &mut a).unwrap();
        let mut info = b"AHPQ2".to_vec();
        info.extend_from_slice(&[0, 12]);
        info.extend_from_slice(&[0, 0, 0, 2]);
        info.extend_from_slice(b"iv");
        info.extend_from_slice(&[0, 0, 0, 3]);
        info.extend_from_slice(b"ctx");
        let mut b = [0u8; 12];
        hkdf_expand_sha384(&secret, &info, &mut b).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn distinct_purposes_and_directions() {
        let s = derive_schedule(Secret::new([1; 32]), Secret::new([2; 32]), [3; 48], 0).unwrap();
        let t = &s.traffic;
        assert!(!t.t_ab.ct_eq(t.t_ba.expose()));
        assert!(!s.confirm.f_a.ct_eq(s.confirm.f_b.expose()));
        let (k0, _) = derive_key_iv(&t.t_ab, &t.th, 0, Direction::AliceToBob, 0).unwrap();
        let (k1, _) = derive_key_iv(&t.t_ba, &t.th, 0, Direction::BobToAlice, 0).unwrap();
        assert!(!k0.ct_eq(k1.expose()));
    }
}
