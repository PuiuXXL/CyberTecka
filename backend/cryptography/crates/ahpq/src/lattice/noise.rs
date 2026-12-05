//! Samplerul CBD12 exact (README §5.2).
//!
//! `Sample(seed, domain, count)` citeste `24 * count` octeti din
//! `SHAKE256(seed || domain)`. Pentru coeficientul i se insumeaza bitul cel mai
//! putin semnificativ din 12 + 12 octeti si se intoarce `(a - b) mod q`.
//! Se consuma intentionat un octet per bit: optimizarea prin impachetare ar
//! schimba vectorii si nu este permisa in aceasta suita. Fara respingere si
//! fara iteratii dependente de valori secrete.

use shake::XofReader;
use zeroize::Zeroize;

use super::matrix::Matrix;
use crate::params::{ETA, Q_MASK, SEED_LEN};
use crate::primitives::shake256;

/// Eticheta pentru S (KeyGen).
pub const DOMAIN_S: &[u8] = b"S";
/// Eticheta pentru E (KeyGen).
pub const DOMAIN_E: &[u8] = b"E";
/// Eticheta pentru S' (EncryptDet).
pub const DOMAIN_SP: &[u8] = b"Sp";
/// Eticheta pentru E' (EncryptDet).
pub const DOMAIN_EP: &[u8] = b"Ep";
/// Eticheta pentru E'' (EncryptDet).
pub const DOMAIN_EPP: &[u8] = b"Epp";

/// Octeti consumati per coeficient.
pub const BYTES_PER_COEFF: usize = 2 * ETA;

/// `Sample(seed, domain, count)` ca vector row-major de coeficienti canonici.
#[must_use]
pub fn sample(seed: &[u8; SEED_LEN], domain: &[u8], count: usize) -> Vec<u16> {
    let mut reader = shake256(&[seed, domain]);
    let mut block = [0u8; BYTES_PER_COEFF];
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        reader.read(&mut block);
        let a: u16 = block[..ETA].iter().map(|&x| u16::from(x & 1)).sum();
        let b: u16 = block[ETA..].iter().map(|&x| u16::from(x & 1)).sum();
        out.push(a.wrapping_sub(b) & Q_MASK);
    }
    block.zeroize();
    out
}

/// `Sample` intr-o matrice `rows x cols`, row-major.
#[must_use]
pub fn sample_matrix(seed: &[u8; SEED_LEN], domain: &[u8], rows: usize, cols: usize) -> Matrix {
    Matrix::from_reduced(rows, cols, sample(seed, domain, rows * cols))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_and_sign_encoding() {
        let v = sample(&[7u8; 32], DOMAIN_S, 4096);
        for &c in &v {
            let signed = if c >= 16384 { i32::from(c) - 32768 } else { i32::from(c) };
            assert!((-12..=12).contains(&signed), "coefficient {signed} out of range");
        }
        // -1 se stocheaza ca 32767; cu 4096 esantioane valoarea apare practic sigur.
        assert!(v.contains(&32767));
    }

    #[test]
    fn domains_are_separated_and_prefix_stable() {
        let s = sample(&[1u8; 32], DOMAIN_SP, 100);
        let e = sample(&[1u8; 32], DOMAIN_EP, 100);
        assert_ne!(s, e);
        // Acelasi flux SHAKE: un count mai mic este prefixul unui count mai mare.
        assert_eq!(sample(&[1u8; 32], DOMAIN_SP, 10), s[..10].to_vec());
    }
}
