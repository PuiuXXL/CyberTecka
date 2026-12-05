//! Fluxul exterior (README §8.1).
//!
//! ```text
//! BE32(frame_len) || class:u8 || payload
//! frame_len = 1 + len(payload), 1 <= frame_len <= 65536
//! class = 0 control; 1 record AES-GCM
//! ```
//!
//! Lungimea se verifica inainte de alocare. Un read nu inseamna un mesaj:
//! [`FrameDecoder`] gestioneaza fragmentarea si coalescenta. Nu exista
//! resincronizare prin cautarea magic-ului in flux.

use crate::codec::be32;
use crate::error::{Error, Result};
use crate::params::{FRAME_PREFIX_LEN, MAX_FRAME_LEN};

/// Clasa unui frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameClass {
    /// `0`: mesaj de control autentificat cu HMAC legat de TLS.
    Control,
    /// `1`: record AES-256-GCM.
    Record,
}

impl FrameClass {
    /// Octetul `class`.
    #[must_use]
    pub fn byte(self) -> u8 {
        match self {
            FrameClass::Control => 0,
            FrameClass::Record => 1,
        }
    }

    /// Parseaza `class`; o clasa necunoscuta inchide conexiunea.
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            0 => Ok(FrameClass::Control),
            1 => Ok(FrameClass::Record),
            _ => Err(Error::Parse("unknown frame class")),
        }
    }
}

/// Un frame complet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    class: FrameClass,
    payload: Vec<u8>,
}

impl Frame {
    /// Construieste un frame, verificand `frame_len <= 65536`.
    pub fn new(class: FrameClass, payload: Vec<u8>) -> Result<Self> {
        if 1 + payload.len() > MAX_FRAME_LEN {
            return Err(Error::Limit("frame too large"));
        }
        Ok(Self { class, payload })
    }

    /// Clasa.
    #[must_use]
    pub fn class(&self) -> FrameClass {
        self.class
    }

    /// Payload-ul (fara prefix si clasa).
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// `frame_len = 1 + len(payload)`.
    #[must_use]
    pub fn frame_len(&self) -> u32 {
        // <= 65536 prin constructie.
        (1 + self.payload.len()) as u32
    }

    /// Octetii exacti de pe fir: `BE32(frame_len) || class || payload`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FRAME_PREFIX_LEN + 1 + self.payload.len());
        out.extend_from_slice(&be32(self.frame_len()));
        out.push(self.class.byte());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Valideaza prefixul de lungime inainte de orice alocare.
    pub fn parse_prefix(prefix: [u8; FRAME_PREFIX_LEN]) -> Result<usize> {
        let len = u32::from_be_bytes(prefix) as usize;
        if len == 0 || len > MAX_FRAME_LEN {
            return Err(Error::Parse("frame length out of bounds"));
        }
        Ok(len)
    }

    /// Construieste din corpul `class || payload` (lungimea deja validata).
    pub fn from_body(mut body: Vec<u8>) -> Result<Self> {
        if body.is_empty() || body.len() > MAX_FRAME_LEN {
            return Err(Error::Parse("frame length out of bounds"));
        }
        let class = FrameClass::from_byte(body[0])?;
        body.remove(0);
        Ok(Self { class, payload: body })
    }
}

/// Decodor incremental pentru un flux ordonat de octeti.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
}

impl FrameDecoder {
    /// Decodor gol.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adauga octeti primiti.
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// `true` daca exista un frame inceput si neterminat (EOF aici inchide).
    #[must_use]
    pub fn is_mid_frame(&self) -> bool {
        !self.buf.is_empty()
    }

    /// Extrage urmatorul frame complet, daca exista.
    pub fn next_frame(&mut self) -> Result<Option<Frame>> {
        if self.buf.len() < FRAME_PREFIX_LEN {
            return Ok(None);
        }
        let mut prefix = [0u8; FRAME_PREFIX_LEN];
        prefix.copy_from_slice(&self.buf[..FRAME_PREFIX_LEN]);
        let len = Frame::parse_prefix(prefix)?;
        if self.buf.len() < FRAME_PREFIX_LEN + len {
            return Ok(None);
        }
        let body = self.buf[FRAME_PREFIX_LEN..FRAME_PREFIX_LEN + len].to_vec();
        self.buf.drain(..FRAME_PREFIX_LEN + len);
        Frame::from_body(body).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_with_fragmentation() {
        let f1 = Frame::new(FrameClass::Control, vec![1, 2, 3]).unwrap();
        let f2 = Frame::new(FrameClass::Record, vec![]).unwrap();
        let mut wire = f1.encode();
        wire.extend(f2.encode());
        let mut d = FrameDecoder::new();
        let mut out = Vec::new();
        for b in wire {
            d.push(&[b]);
            while let Some(f) = d.next_frame().unwrap() {
                out.push(f);
            }
        }
        assert_eq!(out, vec![f1, f2]);
        assert!(!d.is_mid_frame());
    }

    #[test]
    fn rejects_bad_lengths_and_classes() {
        assert!(Frame::parse_prefix([0, 0, 0, 0]).is_err());
        assert!(Frame::parse_prefix([0, 1, 0, 1]).is_err());
        assert_eq!(Frame::parse_prefix([0, 1, 0, 0]).unwrap(), 65536);
        let mut d = FrameDecoder::new();
        d.push(&[0, 0, 0, 1, 7]);
        assert!(d.next_frame().is_err());
        assert!(Frame::new(FrameClass::Record, vec![0; 65536]).is_err());
        assert!(Frame::new(FrameClass::Record, vec![0; 65535]).is_ok());
    }
}
