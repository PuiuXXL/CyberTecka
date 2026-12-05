//! Matrice peste inelul `Z_q`, `q = 2^15` (README §5.1, §5.6).
//!
//! Dimensiunile sunt verificate la fiecare operatie. Coeficientii din memorie
//! sunt mereu canonici in `[0, 32767]`. Produsul acumuleaza in `u64` cu
//! adunare wrapping (corecta modulo 2^15 deoarece 2^15 divide 2^64) si aplica
//! masca. Buclele au limite publice; niciun indice nu deriva din secrete.
//!
//! `Matrix` nu implementeaza `Clone`: copiile sunt explicite (`duplicate`).
//! Datele se sterg la drop, chiar si pentru matricele publice.

use zeroize::Zeroize;

use crate::codec;
use crate::error::{Error, Result};
use crate::params::{HALF_Q, Q_MASK};

/// Matrice row-major cu coeficienti canonici mod q.
pub struct Matrix {
    rows: usize,
    cols: usize,
    data: Vec<u16>,
}

impl Matrix {
    /// Matrice nula.
    #[must_use]
    pub fn zeros(rows: usize, cols: usize) -> Self {
        Self {
            rows,
            cols,
            data: vec![0; rows * cols],
        }
    }

    /// Construieste din coeficienti, verificand lungimea si canonicitatea.
    pub fn from_coeffs(rows: usize, cols: usize, data: Vec<u16>) -> Result<Self> {
        if data.len() != rows * cols {
            return Err(Error::Parse("wrong coefficient count"));
        }
        if data.iter().any(|&c| c > Q_MASK) {
            return Err(Error::Parse("non-canonical coefficient"));
        }
        Ok(Self { rows, cols, data })
    }

    /// Construieste din coeficienti deja redusi (uz intern).
    pub(crate) fn from_reduced(rows: usize, cols: usize, data: Vec<u16>) -> Self {
        debug_assert_eq!(data.len(), rows * cols);
        debug_assert!(data.iter().all(|&c| c <= Q_MASK));
        Self { rows, cols, data }
    }

    /// Parseaza serializarea canonica u16 little-endian, row-major.
    pub fn decode(rows: usize, cols: usize, bytes: &[u8]) -> Result<Self> {
        let data = codec::decode_coeffs(bytes, rows * cols)?;
        Ok(Self { rows, cols, data })
    }

    /// Serializarea canonica u16 little-endian, row-major.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.data.len() * 2);
        self.encode_into(&mut out);
        out
    }

    /// Adauga serializarea canonica la `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        codec::encode_coeffs_into(&self.data, out);
    }

    /// Numarul de linii.
    #[must_use]
    pub fn rows(&self) -> usize {
        self.rows
    }

    /// Numarul de coloane.
    #[must_use]
    pub fn cols(&self) -> usize {
        self.cols
    }

    /// Coeficientii, row-major.
    #[must_use]
    pub fn coeffs(&self) -> &[u16] {
        &self.data
    }

    /// Coeficientul `(r, c)`.
    #[must_use]
    pub fn get(&self, r: usize, c: usize) -> u16 {
        self.data[r * self.cols + c]
    }

    /// Seteaza coeficientul `(r, c)` (redus mod q). Util pentru teste negative.
    pub fn set(&mut self, r: usize, c: usize, value: u16) {
        self.data[r * self.cols + c] = value & Q_MASK;
    }

    /// Copie explicita.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self {
            rows: self.rows,
            cols: self.cols,
            data: self.data.clone(),
        }
    }

    fn same_shape(&self, rhs: &Matrix) -> Result<()> {
        if self.rows == rhs.rows && self.cols == rhs.cols {
            Ok(())
        } else {
            Err(Error::Crypto("matrix dimension mismatch"))
        }
    }

    /// `self * rhs mod q`.
    pub fn mul(&self, rhs: &Matrix) -> Result<Matrix> {
        if self.cols != rhs.rows {
            return Err(Error::Crypto("matrix dimension mismatch"));
        }
        let (r, inner, c) = (self.rows, self.cols, rhs.cols);
        let mut out = vec![0u16; r * c];
        let mut acc = vec![0u64; c];
        for i in 0..r {
            acc.fill(0);
            let lrow = &self.data[i * inner..(i + 1) * inner];
            for (k, &a) in lrow.iter().enumerate() {
                let a = u64::from(a);
                let rrow = &rhs.data[k * c..(k + 1) * c];
                for (slot, &b) in acc.iter_mut().zip(rrow) {
                    *slot = slot.wrapping_add(a * u64::from(b));
                }
            }
            for (o, &s) in out[i * c..(i + 1) * c].iter_mut().zip(acc.iter()) {
                // Trunchiere intentionata: masca pastreaza 15 biti.
                *o = (s as u16) & Q_MASK;
            }
        }
        acc.zeroize();
        Ok(Matrix::from_reduced(r, c, out))
    }

    /// `self += rhs mod q`.
    pub fn add_assign(&mut self, rhs: &Matrix) -> Result<()> {
        self.same_shape(rhs)?;
        for (a, &b) in self.data.iter_mut().zip(&rhs.data) {
            *a = a.wrapping_add(b) & Q_MASK;
        }
        Ok(())
    }

    /// `self - rhs mod q`.
    pub fn sub(&self, rhs: &Matrix) -> Result<Matrix> {
        self.same_shape(rhs)?;
        let data = self
            .data
            .iter()
            .zip(&rhs.data)
            .map(|(&a, &b)| a.wrapping_sub(b) & Q_MASK)
            .collect();
        Ok(Matrix::from_reduced(self.rows, self.cols, data))
    }

    /// `self += (q/2) * bits mod q`, unde `bits` are coeficienti 0/1.
    pub fn add_scaled_bits(&mut self, bits: &Matrix) -> Result<()> {
        self.same_shape(bits)?;
        for (a, &b) in self.data.iter_mut().zip(&bits.data) {
            // b este 0 sau 1; inmultirea evita o ramura dependenta de secret.
            *a = a.wrapping_add(HALF_Q.wrapping_mul(b & 1)) & Q_MASK;
        }
        Ok(())
    }
}

impl Drop for Matrix {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

impl std::fmt::Debug for Matrix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Matrix({}x{}, REDACTED)", self.rows, self.cols)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(rows: usize, cols: usize, v: &[u16]) -> Matrix {
        Matrix::from_coeffs(rows, cols, v.to_vec()).unwrap()
    }

    #[test]
    fn small_product_and_wraparound() {
        let a = m(2, 2, &[1, 2, 3, 32767]);
        let b = m(2, 1, &[32767, 2]);
        let p = a.mul(&b).unwrap();
        // [1*32767 + 2*2, 3*32767 + 32767*2] mod 32768
        assert_eq!(
            p.coeffs(),
            &[(32767 + 4) % 32768, ((3 * 32767 + 32767 * 2) % 32768) as u16]
        );
        assert!(b.mul(&a).is_err());
    }

    #[test]
    fn add_sub_mod_q() {
        let mut a = m(1, 2, &[32767, 0]);
        let b = m(1, 2, &[1, 1]);
        a.add_assign(&b).unwrap();
        assert_eq!(a.coeffs(), &[0, 1]);
        let d = m(1, 2, &[0, 0]).sub(&b).unwrap();
        assert_eq!(d.coeffs(), &[32767, 32767]);
    }

    #[test]
    fn encode_decode_roundtrip_and_rejects() {
        let a = m(2, 2, &[0, 1, 0x7fff, 0x1234]);
        let bytes = a.encode();
        assert_eq!(bytes, vec![0, 0, 1, 0, 0xff, 0x7f, 0x34, 0x12]);
        assert_eq!(Matrix::decode(2, 2, &bytes).unwrap().coeffs(), a.coeffs());
        assert!(Matrix::decode(2, 2, &bytes[..7]).is_err());
        let mut bad = bytes.clone();
        bad[5] |= 0x80;
        assert!(Matrix::decode(2, 2, &bad).is_err());
        assert!(Matrix::from_coeffs(1, 1, vec![0x8000]).is_err());
    }
}
