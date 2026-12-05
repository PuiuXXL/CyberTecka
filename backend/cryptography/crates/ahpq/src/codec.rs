//! Codec binar explicit (README §3).
//!
//! Contoarele si lungimile de protocol sunt big-endian, fara semn. Coeficientii
//! matricelor sunt u16 little-endian, row-major, canonici in `[0, 32767]`.
//! Parsarea este bounded: fiecare citire verifica lungimea ramasa, fara panica
//! si fara alocari dictate de date neverificate.

use crate::error::{Error, Result};
use crate::params::Q_MASK;

/// Cititor bounded peste un slice.
#[derive(Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Creeaza un cititor la inceputul lui `buf`.
    #[must_use]
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Octeti necititi.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Citeste exact `n` octeti.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.remaining() {
            return Err(Error::Parse("truncated input"));
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    /// Citeste un tablou de lungime fixa.
    pub fn array<const L: usize>(&mut self) -> Result<[u8; L]> {
        let mut out = [0u8; L];
        out.copy_from_slice(self.bytes(L)?);
        Ok(out)
    }

    /// Citeste un `u8`.
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    /// Citeste un `u16` big-endian.
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// Citeste un `u32` big-endian.
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// Citeste un `u64` big-endian.
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// Restul octetilor.
    #[must_use]
    pub fn rest(&mut self) -> &'a [u8] {
        let out = &self.buf[self.pos..];
        self.pos = self.buf.len();
        out
    }

    /// Esueaza daca au ramas octeti: nu exista bytes trailing in aceasta suita.
    pub fn finish(&self) -> Result<()> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(Error::Parse("trailing bytes"))
        }
    }
}

/// `BE16(x)`.
#[must_use]
pub fn be16(x: u16) -> [u8; 2] {
    x.to_be_bytes()
}

/// `BE32(x)`.
#[must_use]
pub fn be32(x: u32) -> [u8; 4] {
    x.to_be_bytes()
}

/// `BE64(x)`.
#[must_use]
pub fn be64(x: u64) -> [u8; 8] {
    x.to_be_bytes()
}

/// Converteste o lungime la `u32`, fara trunchiere tacuta.
pub fn len_u32(len: usize) -> Result<u32> {
    u32::try_from(len).map_err(|_| Error::Limit("length does not fit in u32"))
}

/// `LP(x) = BE32(len(x)) || x`, adaugat la `out`.
pub fn put_lp(out: &mut Vec<u8>, x: &[u8]) -> Result<()> {
    out.extend_from_slice(&be32(len_u32(x.len())?));
    out.extend_from_slice(x);
    Ok(())
}

/// `LP(x)` ca vector nou.
pub fn lp(x: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(4 + x.len());
    put_lp(&mut out, x)?;
    Ok(out)
}

/// Serializeaza coeficienti canonici ca u16 little-endian.
pub fn encode_coeffs_into(coeffs: &[u16], out: &mut Vec<u8>) {
    out.reserve(coeffs.len() * 2);
    for &c in coeffs {
        debug_assert!(c <= Q_MASK, "non-canonical coefficient in memory");
        out.extend_from_slice(&c.to_le_bytes());
    }
}

/// Parseaza exact `count` coeficienti u16 little-endian canonici.
///
/// Un coeficient cu bitul 15 setat este respins, nu normalizat.
pub fn decode_coeffs(bytes: &[u8], count: usize) -> Result<Vec<u16>> {
    let expected = count.checked_mul(2).ok_or(Error::Parse("coefficient count overflow"))?;
    if bytes.len() != expected {
        return Err(Error::Parse("wrong matrix encoding length"));
    }
    let mut out = Vec::with_capacity(count);
    for pair in bytes.as_chunks::<2>().0 {
        let c = u16::from_le_bytes(*pair);
        if c > Q_MASK {
            return Err(Error::Parse("non-canonical coefficient"));
        }
        out.push(c);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_is_bounded() {
        let data = [0u8, 1, 2, 3, 4, 5, 6, 7, 8];
        let mut r = Reader::new(&data);
        assert_eq!(r.u8().unwrap(), 0);
        assert_eq!(r.u16().unwrap(), 0x0102);
        assert_eq!(r.u32().unwrap(), 0x0304_0506);
        assert!(r.u32().is_err());
        assert_eq!(r.remaining(), 2);
        assert!(r.finish().is_err());
        assert_eq!(r.bytes(2).unwrap(), &[7, 8]);
        r.finish().unwrap();
        assert!(r.u8().is_err());
    }

    #[test]
    fn lp_prefix() {
        assert_eq!(lp(b"ab").unwrap(), vec![0, 0, 0, 2, b'a', b'b']);
        assert_eq!(lp(b"").unwrap(), vec![0, 0, 0, 0]);
    }

    #[test]
    fn coefficients_little_endian_and_canonical() {
        let mut out = Vec::new();
        encode_coeffs_into(&[0x0001, 0x7fff], &mut out);
        assert_eq!(out, vec![0x01, 0x00, 0xff, 0x7f]);
        assert_eq!(decode_coeffs(&out, 2).unwrap(), vec![1, 0x7fff]);
        assert!(decode_coeffs(&[0x00, 0x80], 1).is_err());
        assert!(decode_coeffs(&[0x00], 1).is_err());
        assert!(decode_coeffs(&[0, 0, 0], 1).is_err());
    }
}
