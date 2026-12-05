//! Etapa 10: framing AES-256-GCM (README §10.1, §10.2).
//!
//! ```text
//! H = magic[4] || version:u16 || suite:u16 || session_id[32]
//!     || epoch:u64 || direction:u8 || generation:u32
//!     || sequence:u64 || type:u8 || ciphertext_len:u32            (66 octeti)
//! plaintext = BE32(payload_len) || payload || padding_bytes
//! frame_len = 1 + 66 + ciphertext_len + 16
//! AAD = BE32(frame_len) || 0x01 || H
//! N   = IV[d,g] XOR (0x00000000 || BE64(sequence))
//! ```
//!
//! Tag-ul de 128 de biti este produs si verificat de biblioteca AEAD. Nonce-ul
//! nu se transmite. Nu se deriva o alta cheie AES din nonce.

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use zeroize::Zeroizing;

use crate::codec::{Reader, be32, be64};
use crate::error::{Error, Result};
use crate::frame::{Frame, FrameClass};
use crate::params::{
    AES_KEY_LEN, GCM_TAG_LEN, IV_LEN, MAGIC, MAX_APP_PAYLOAD, MAX_PLAINTEXT, PADDING_BLOCK, RECORD_HEADER_LEN,
    SESSION_ID_LEN, SUITE, VERSION,
};
use crate::rng::SecureRandom;
use crate::secret::Secret;
use crate::types::{Direction, Padding, RecordType};

/// Header-ul unui record (public, autentificat ca AAD).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordHeader {
    /// `session_id`.
    pub session_id: [u8; SESSION_ID_LEN],
    /// `epoch`.
    pub epoch: u64,
    /// `direction`.
    pub direction: Direction,
    /// `generation`.
    pub generation: u32,
    /// `sequence`.
    pub sequence: u64,
    /// `type`.
    pub record_type: RecordType,
    /// `ciphertext_len` (exclude tag-ul).
    pub ciphertext_len: u32,
}

impl RecordHeader {
    /// Cei 66 de octeti ai lui H.
    #[must_use]
    pub fn encode(&self) -> [u8; RECORD_HEADER_LEN] {
        let mut h = [0u8; RECORD_HEADER_LEN];
        h[0..4].copy_from_slice(&MAGIC);
        h[4..6].copy_from_slice(&VERSION.to_be_bytes());
        h[6..8].copy_from_slice(&SUITE.to_be_bytes());
        h[8..40].copy_from_slice(&self.session_id);
        h[40..48].copy_from_slice(&be64(self.epoch));
        h[48] = self.direction.byte();
        h[49..53].copy_from_slice(&be32(self.generation));
        h[53..61].copy_from_slice(&be64(self.sequence));
        h[61] = self.record_type.byte();
        h[62..66].copy_from_slice(&be32(self.ciphertext_len));
        h
    }

    /// `frame_len = 1 + 66 + ciphertext_len + 16`.
    #[must_use]
    pub fn frame_len(&self) -> u32 {
        1 + RECORD_HEADER_LEN as u32 + self.ciphertext_len + GCM_TAG_LEN as u32
    }
}

/// Parseaza structural payload-ul unui frame class 1.
///
/// Orice eroare de aici este o lungime/codificare structural imposibila sau o
/// valoare necunoscuta si inchide conexiunea (README §10.3).
pub fn parse_record(frame: &Frame) -> Result<RecordHeader> {
    if frame.class() != FrameClass::Record {
        return Err(Error::Protocol("not a record frame"));
    }
    let p = frame.payload();
    if p.len() < RECORD_HEADER_LEN + GCM_TAG_LEN {
        return Err(Error::Parse("record too short"));
    }
    let mut r = Reader::new(&p[..RECORD_HEADER_LEN]);
    if r.array::<4>()? != MAGIC {
        return Err(Error::Parse("bad record magic"));
    }
    if r.u16()? != VERSION || r.u16()? != SUITE {
        return Err(Error::Parse("record version or suite mismatch"));
    }
    let session_id = r.array::<SESSION_ID_LEN>()?;
    let epoch = r.u64()?;
    let direction = Direction::from_byte(r.u8()?)?;
    let generation = r.u32()?;
    let sequence = r.u64()?;
    let record_type = RecordType::from_byte(r.u8()?)?;
    let ciphertext_len = r.u32()?;
    r.finish()?;
    if ciphertext_len as usize != p.len() - RECORD_HEADER_LEN - GCM_TAG_LEN {
        return Err(Error::Parse("ciphertext_len does not match frame"));
    }
    if (ciphertext_len as usize) < 4 || ciphertext_len as usize > MAX_PLAINTEXT {
        return Err(Error::Parse("ciphertext_len out of bounds"));
    }
    Ok(RecordHeader {
        session_id,
        epoch,
        direction,
        generation,
        sequence,
        record_type,
        ciphertext_len,
    })
}

/// Lungimea plaintext-ului pentru un payload si o politica de padding.
#[must_use]
pub fn plaintext_len(payload_len: usize, padding: Padding) -> usize {
    let base = 4 + payload_len;
    match padding {
        Padding::None => base,
        Padding::Block512 => base.div_ceil(PADDING_BLOCK) * PADDING_BLOCK,
    }
}

/// Verificare structurala, inainte de AEAD, a lui `ciphertext_len` fata de politica.
pub fn check_length_policy(ciphertext_len: u32, padding: Padding) -> Result<()> {
    let len = ciphertext_len as usize;
    let ok = match padding {
        Padding::None => (4..=4 + MAX_APP_PAYLOAD).contains(&len),
        Padding::Block512 => len >= PADDING_BLOCK && len.is_multiple_of(PADDING_BLOCK) && len <= MAX_PLAINTEXT,
    };
    if ok {
        Ok(())
    } else {
        Err(Error::Parse("ciphertext length impossible under padding policy"))
    }
}

/// `N = IV XOR (0^4 || BE64(sequence))`.
#[must_use]
pub fn nonce(iv: &Secret<IV_LEN>, sequence: u64) -> [u8; IV_LEN] {
    let mut n = *iv.expose();
    for (b, s) in n[4..].iter_mut().zip(be64(sequence)) {
        *b ^= s;
    }
    n
}

/// `AAD = BE32(frame_len) || 0x01 || H`.
#[must_use]
pub fn aad(header: &RecordHeader) -> [u8; 4 + 1 + RECORD_HEADER_LEN] {
    let mut a = [0u8; 4 + 1 + RECORD_HEADER_LEN];
    a[..4].copy_from_slice(&be32(header.frame_len()));
    a[4] = FrameClass::Record.byte();
    a[5..].copy_from_slice(&header.encode());
    a
}

/// Construieste `BE32(payload_len) || payload || padding_bytes` (padding din CSPRNG).
pub fn build_plaintext(payload: &[u8], padding: Padding, rng: &mut dyn SecureRandom) -> Result<Zeroizing<Vec<u8>>> {
    if payload.len() > MAX_APP_PAYLOAD {
        return Err(Error::PayloadTooLarge);
    }
    let total = plaintext_len(payload.len(), padding);
    let mut pt = Zeroizing::new(Vec::with_capacity(total));
    pt.extend_from_slice(&be32(payload.len() as u32));
    pt.extend_from_slice(payload);
    let pad = total - pt.len();
    if pad > 0 {
        let start = pt.len();
        pt.resize(total, 0);
        rng.fill(&mut pt[start..])?;
    }
    Ok(pt)
}

fn cipher(key: &Secret<AES_KEY_LEN>) -> Result<Aes256Gcm> {
    Aes256Gcm::new_from_slice(key.expose()).map_err(|_| Error::Crypto("AES-256 key length"))
}

/// Cripteaza un plaintext deja construit si produce frame-ul class 1.
///
/// `header.ciphertext_len` trebuie sa fie `plaintext.len()`.
pub fn seal(key: &Secret<AES_KEY_LEN>, iv: &Secret<IV_LEN>, header: &RecordHeader, plaintext: &[u8]) -> Result<Frame> {
    if header.ciphertext_len as usize != plaintext.len() {
        return Err(Error::Crypto("ciphertext_len mismatch"));
    }
    let n = nonce(iv, header.sequence);
    let a = aad(header);
    let mut payload = Vec::with_capacity(RECORD_HEADER_LEN + plaintext.len() + GCM_TAG_LEN);
    payload.extend_from_slice(&header.encode());
    payload.extend_from_slice(plaintext);
    let tag = cipher(key)?
        .encrypt_inout_detached(&Nonce::from(n), &a, (&mut payload[RECORD_HEADER_LEN..]).into())
        .map_err(|_| Error::Crypto("AES-GCM encryption"))?;
    payload.extend_from_slice(tag.as_slice());
    Frame::new(FrameClass::Record, payload)
}

/// Verifica tag-ul GCM si decripteaza. Un tag invalid intoarce `Auth`.
pub fn open(
    key: &Secret<AES_KEY_LEN>,
    iv: &Secret<IV_LEN>,
    header: &RecordHeader,
    frame: &Frame,
) -> Result<Zeroizing<Vec<u8>>> {
    let p = frame.payload();
    let ct_end = RECORD_HEADER_LEN + header.ciphertext_len as usize;
    if p.len() != ct_end + GCM_TAG_LEN {
        return Err(Error::Parse("record length mismatch"));
    }
    let mut buf = Zeroizing::new(p[RECORD_HEADER_LEN..ct_end].to_vec());
    let tag = Tag::try_from(&p[ct_end..]).map_err(|_| Error::Parse("tag length"))?;
    let n = nonce(iv, header.sequence);
    // AAD se recalculeaza din octetii primiti: frame_len si H sunt exact cei de pe fir.
    let mut a = [0u8; 4 + 1 + RECORD_HEADER_LEN];
    a[..4].copy_from_slice(&be32(frame.frame_len()));
    a[4] = FrameClass::Record.byte();
    a[5..].copy_from_slice(&p[..RECORD_HEADER_LEN]);
    cipher(key)?
        .decrypt_inout_detached(&Nonce::from(n), &a, buf.as_mut_slice().into(), &tag)
        .map_err(|_| Error::Auth("GCM tag"))?;
    Ok(buf)
}

/// Extrage payload-ul unui plaintext autentic si verifica structura lui:
/// lungimea declarata, lungimea exacta a padding-ului si limitele tipului.
pub fn parse_plaintext(pt: &[u8], padding: Padding, record_type: RecordType) -> Result<&[u8]> {
    let mut r = Reader::new(pt);
    let len = r.u32()? as usize;
    if len > MAX_APP_PAYLOAD {
        return Err(Error::Protocol("payload length exceeds maximum"));
    }
    if pt.len() != plaintext_len(len, padding) {
        return Err(Error::Protocol("padding length does not match policy"));
    }
    let payload = r.bytes(len)?;
    let ok = match record_type {
        RecordType::Application => true,
        RecordType::KeyUpdate => len == 4,
        RecordType::Close => len == 0,
    };
    if !ok {
        return Err(Error::Protocol("payload invalid for record type"));
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Zeros;
    impl SecureRandom for Zeros {
        fn fill(&mut self, dest: &mut [u8]) -> Result<()> {
            dest.fill(0xee);
            Ok(())
        }
    }

    fn header(len: usize) -> RecordHeader {
        RecordHeader {
            session_id: [7; 32],
            epoch: 3,
            direction: Direction::BobToAlice,
            generation: 2,
            sequence: 9,
            record_type: RecordType::Application,
            ciphertext_len: len as u32,
        }
    }

    #[test]
    fn padding_lengths() {
        assert_eq!(plaintext_len(0, Padding::None), 4);
        assert_eq!(plaintext_len(0, Padding::Block512), 512);
        assert_eq!(plaintext_len(508, Padding::Block512), 512);
        assert_eq!(plaintext_len(509, Padding::Block512), 1024);
        assert_eq!(plaintext_len(MAX_APP_PAYLOAD, Padding::Block512), MAX_PLAINTEXT);
        assert!(check_length_policy(513, Padding::Block512).is_err());
        assert!(check_length_policy(3, Padding::None).is_err());
    }

    #[test]
    fn seal_open_and_tamper() {
        let key = Secret::new([1u8; 32]);
        let iv = Secret::new([2u8; 12]);
        let pt = build_plaintext(b"hello", Padding::Block512, &mut Zeros).unwrap();
        let h = header(pt.len());
        let f = seal(&key, &iv, &h, &pt).unwrap();
        assert_eq!(f.frame_len(), h.frame_len());
        let parsed = parse_record(&f).unwrap();
        assert_eq!(parsed, h);
        let out = open(&key, &iv, &parsed, &f).unwrap();
        assert_eq!(
            parse_plaintext(&out, Padding::Block512, RecordType::Application).unwrap(),
            b"hello"
        );
        // Orice octet modificat (header, ciphertext, tag) esueaza.
        for i in [0usize, 40, 61, 66, 70, f.payload().len() - 1] {
            let mut p = f.payload().to_vec();
            p[i] ^= 1;
            let g = Frame::new(FrameClass::Record, p).unwrap();
            let res = parse_record(&g).and_then(|hh| open(&key, &iv, &hh, &g).map(|_| ()));
            assert!(res.is_err(), "tampering at {i} accepted");
        }
    }

    #[test]
    fn nonce_xor_layout() {
        let iv = Secret::new([0u8; 12]);
        assert_eq!(nonce(&iv, 0x0102), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2]);
    }
}
