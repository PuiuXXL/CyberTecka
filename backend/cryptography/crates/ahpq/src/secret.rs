//! Buffere secrete si comparatii in timp constant.
//!
//! `Secret<N>` nu implementeaza `Clone`, iar `Debug` nu afiseaza continutul.
//! Stergerea la drop este best-effort: reduce persistenta in bufferele
//! controlate, fara sa garanteze stergerea fizica a tuturor copiilor,
//! registrelor, swap-ului sau dump-urilor (README §13).

use std::fmt;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Tablou secret de lungime fixa, sters la drop.
pub struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Secret<N> {
    /// Preia octetii (copia sursa ramane in grija apelantului).
    #[must_use]
    pub fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Secret plin de zero, pentru umplere ulterioara.
    #[must_use]
    pub fn zero() -> Self {
        Self([0u8; N])
    }

    /// Copiaza dintr-un slice de lungime exacta.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        let mut out = Self::zero();
        if bytes.len() != N {
            return None;
        }
        out.0.copy_from_slice(bytes);
        Some(out)
    }

    /// Acces la octeti.
    #[must_use]
    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }

    /// Acces mutabil la octeti.
    pub fn expose_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }

    /// Comparatie in timp constant.
    #[must_use]
    pub fn ct_eq(&self, other: &[u8; N]) -> bool {
        bool::from(self.0.ct_eq(other))
    }

    /// Selectie in timp constant: `a` daca `choice == 1`, altfel `b`.
    #[must_use]
    pub fn ct_select(choice: Choice, a: &Self, b: &Self) -> Self {
        let mut out = Self::zero();
        for i in 0..N {
            out.0[i] = u8::conditional_select(&b.0[i], &a.0[i], choice);
        }
        out
    }
}

impl<const N: usize> Zeroize for Secret<N> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<const N: usize> ZeroizeOnDrop for Secret<N> {}

impl<const N: usize> fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret<{N}>(REDACTED)")
    }
}

/// Egalitate in timp constant pentru valori publice de lungime egala
/// (lungimea in sine este publica).
#[must_use]
pub fn ct_eq_slices(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_and_compare() {
        let a = Secret::new([1u8; 4]);
        let b = Secret::new([2u8; 4]);
        assert_eq!(Secret::ct_select(Choice::from(1), &a, &b).expose(), &[1u8; 4]);
        assert_eq!(Secret::ct_select(Choice::from(0), &a, &b).expose(), &[2u8; 4]);
        assert!(a.ct_eq(&[1u8; 4]));
        assert!(!a.ct_eq(&[1, 1, 1, 0]));
        assert!(ct_eq_slices(b"abc", b"abc"));
        assert!(!ct_eq_slices(b"abc", b"abd"));
        assert!(!ct_eq_slices(b"abc", b"ab"));
        assert_eq!(format!("{a:?}"), "Secret<4>(REDACTED)");
    }
}
