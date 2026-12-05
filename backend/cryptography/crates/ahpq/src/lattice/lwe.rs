//! Etapele 3-6: matricea publica, KeyGen, EncryptDet si Decode (README §4-§5).
//!
//! ```text
//! A  = SHAKE256(seed_A) -> 640x640, LE16 & 0x7fff
//! B  = A*S + E                      (Alice)
//! U  = S'*A + E'                    (Bob)
//! V  = S'*B + E'' + 16384*M         (Bob)
//! W  = V - U*S = 16384*M + (S'E - E'S + E'')
//! ```

use shake::XofReader;

use super::matrix::Matrix;
use super::noise::{DOMAIN_E, DOMAIN_EP, DOMAIN_EPP, DOMAIN_S, DOMAIN_SP, sample_matrix};
use crate::codec::Reader;
use crate::error::Result;
use crate::params::{CT_BYTES, K, KK_BYTES, N, NK_BYTES, PK_BYTES, Q_MASK, SEED_LEN};
use crate::primitives::{sha3_256, shake256};
use crate::secret::Secret;

/// Etapa 3: `A[i] = LE16(SHAKE256(seed_A)[2i..2i+2]) & 0x7fff`, 640x640.
///
/// Reducerea este uniforma deoarece q divide 2^16. Nu se adauga eticheta sau
/// epoch la intrarea SHAKE in aceasta revizie.
#[must_use]
pub fn expand_a(seed_a: &[u8; SEED_LEN]) -> Matrix {
    let mut reader = shake256(&[seed_a]);
    let mut data = Vec::with_capacity(N * N);
    let mut chunk = [0u8; 2 * N];
    for _ in 0..N {
        reader.read(&mut chunk);
        data.extend(chunk.as_chunks::<2>().0.iter().map(|p| u16::from_le_bytes(*p) & Q_MASK));
    }
    Matrix::from_reduced(N, N, data)
}

/// Cheia publica LWE: `pk = seed_A || serialize(B)` (20512 octeti).
///
/// Pastreaza si A reconstruita din seed, pentru a nu o regenera la fiecare
/// operatie. A este publica; stergerea ei nu produce securitate.
pub struct PublicKey {
    seed_a: [u8; SEED_LEN],
    b: Matrix,
    a: Matrix,
    bytes: Vec<u8>,
}

impl PublicKey {
    /// Construieste din `seed_A` si B (640x16), reconstruind A.
    pub fn from_parts(seed_a: [u8; SEED_LEN], b: Matrix) -> Result<Self> {
        if b.rows() != N || b.cols() != K {
            return Err(crate::error::Error::Parse("B must be 640x16"));
        }
        let a = expand_a(&seed_a);
        Ok(Self::assemble(seed_a, b, a))
    }

    fn assemble(seed_a: [u8; SEED_LEN], b: Matrix, a: Matrix) -> Self {
        let mut bytes = Vec::with_capacity(PK_BYTES);
        bytes.extend_from_slice(&seed_a);
        b.encode_into(&mut bytes);
        Self { seed_a, b, a, bytes }
    }

    /// Parseaza `pk` (lungime exacta, coeficienti canonici).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let seed_a = r.array::<SEED_LEN>()?;
        let b = Matrix::decode(N, K, r.bytes(NK_BYTES)?)?;
        r.finish()?;
        Self::from_parts(seed_a, b)
    }

    /// Serializarea `seed_A || serialize(B)`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// `seed_A`.
    #[must_use]
    pub fn seed_a(&self) -> &[u8; SEED_LEN] {
        &self.seed_a
    }

    /// B.
    #[must_use]
    pub fn b(&self) -> &Matrix {
        &self.b
    }

    /// A reconstruita.
    #[must_use]
    pub fn a(&self) -> &Matrix {
        &self.a
    }

    /// `SHA3-256(pk)`: D3 leaga cheia de `seed_A || B`, nu doar de B.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        sha3_256(&[&self.bytes])
    }
}

/// Ciphertext-ul LWE `(U, V)`; `ct = serialize(U) || serialize(V)` (20992 octeti).
///
/// Diferit de ciphertext-ul AES al mesajelor aplicatiei.
pub struct Ciphertext {
    u: Matrix,
    v: Matrix,
}

impl Ciphertext {
    /// Construieste din U (16x640) si V (16x16).
    pub fn from_parts(u: Matrix, v: Matrix) -> Result<Self> {
        if u.rows() != K || u.cols() != N || v.rows() != K || v.cols() != K {
            return Err(crate::error::Error::Parse("U must be 16x640 and V 16x16"));
        }
        Ok(Self { u, v })
    }

    /// Parseaza `ct` (lungime exacta, coeficienti canonici).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let u = Matrix::decode(K, N, r.bytes(NK_BYTES)?)?;
        let v = Matrix::decode(K, K, r.bytes(KK_BYTES)?)?;
        r.finish()?;
        Ok(Self { u, v })
    }

    /// `serialize(U) || serialize(V)`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CT_BYTES);
        self.u.encode_into(&mut out);
        self.v.encode_into(&mut out);
        out
    }

    /// U.
    #[must_use]
    pub fn u(&self) -> &Matrix {
        &self.u
    }

    /// V.
    #[must_use]
    pub fn v(&self) -> &Matrix {
        &self.v
    }

    /// Acces mutabil la U (teste negative).
    pub fn u_mut(&mut self) -> &mut Matrix {
        &mut self.u
    }
}

/// Etapa 4: KeyGen determinist. Intoarce cheia publica si S.
///
/// E si seed-urile de zgomot nu sunt pastrate dupa calculul lui B.
pub fn keygen_det(
    seed_a: [u8; SEED_LEN],
    seed_s: &Secret<SEED_LEN>,
    seed_e: &Secret<SEED_LEN>,
) -> Result<(PublicKey, Matrix)> {
    let a = expand_a(&seed_a);
    let s = sample_matrix(seed_s.expose(), DOMAIN_S, N, K);
    let e = sample_matrix(seed_e.expose(), DOMAIN_E, N, K);
    let mut b = a.mul(&s)?;
    b.add_assign(&e)?;
    drop(e);
    Ok((PublicKey::assemble(seed_a, b, a), s))
}

/// `M[row, col] = (mu[i/8] >> (7 - i%8)) & 1`, `i = row*16 + col` (MSB-first).
#[must_use]
pub fn mu_to_bits(mu: &[u8; 32]) -> Matrix {
    let mut data = vec![0u16; K * K];
    for (i, slot) in data.iter_mut().enumerate() {
        *slot = u16::from((mu[i / 8] >> (7 - (i % 8))) & 1);
    }
    Matrix::from_reduced(K, K, data)
}

/// Regula de decodare a unui coeficient canonic: 1 pentru `8192 <= w < 24576`.
#[must_use]
pub fn decode_coeff(w: u16) -> u8 {
    (((u32::from(w) + 8192) >> 14) & 1) as u8
}

/// Recompune mu din W (16x16), in ordinea MSB-first.
#[must_use]
pub fn decode(w: &Matrix) -> Secret<32> {
    let mut mu = Secret::<32>::zero();
    for (i, &c) in w.coeffs().iter().enumerate().take(K * K) {
        mu.expose_mut()[i / 8] |= decode_coeff(c) << (7 - (i % 8));
    }
    mu
}

/// Etapa 5: `EncryptDet(pk, mu, coin_seed)`, fara apeluri RNG ascunse.
pub fn encrypt_det(pk: &PublicKey, mu: &Secret<32>, coin_seed: &Secret<SEED_LEN>) -> Result<Ciphertext> {
    let sp = sample_matrix(coin_seed.expose(), DOMAIN_SP, K, N);
    let ep = sample_matrix(coin_seed.expose(), DOMAIN_EP, K, N);
    let epp = sample_matrix(coin_seed.expose(), DOMAIN_EPP, K, K);
    let mut u = sp.mul(pk.a())?;
    u.add_assign(&ep)?;
    let mut v = sp.mul(pk.b())?;
    v.add_assign(&epp)?;
    let bits = mu_to_bits(mu.expose());
    v.add_scaled_bits(&bits)?;
    Ciphertext::from_parts(u, v)
}

/// Etapa 6: `mu' = Decode(V - U*S mod q)`.
///
/// Bufferele intermediare `U*S` si `W` se sterg la drop (`Matrix::drop`).
pub fn decrypt(s: &Matrix, ct: &Ciphertext) -> Result<Secret<32>> {
    let us = ct.u().mul(s)?;
    let w = ct.v().sub(&us)?;
    Ok(decode(&w))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_thresholds() {
        for (w, bit) in [
            (0, 0),
            (8191, 0),
            (8192, 1),
            (16384, 1),
            (24575, 1),
            (24576, 0),
            (32767, 0),
        ] {
            assert_eq!(decode_coeff(w), bit, "w = {w}");
        }
    }

    #[test]
    fn mu_bit_order_is_msb_first() {
        let mut mu = [0u8; 32];
        mu[0] = 0x80;
        mu[1] = 0x01;
        let m = mu_to_bits(&mu);
        assert_eq!(m.get(0, 0), 1);
        assert_eq!(m.get(0, 15), 1); // i = 15 -> octetul 1, bitul cel mai putin semnificativ
        assert_eq!(m.coeffs().iter().map(|&c| u32::from(c)).sum::<u32>(), 2);
        let mut mu2 = [0u8; 32];
        mu2[2] = 0x80; // i = 16 -> linia 1, coloana 0
        assert_eq!(mu_to_bits(&mu2).get(1, 0), 1);
    }

    #[test]
    fn decode_inverts_scaled_bits() {
        let mu = Secret::new([0xa5u8; 32]);
        let mut w = Matrix::zeros(K, K);
        w.add_scaled_bits(&mu_to_bits(mu.expose())).unwrap();
        assert_eq!(decode(&w).expose(), mu.expose());
    }
}
