//! Control envelope autentificat (README §8.3).
//!
//! ```text
//! E = magic[4] || version:u16 || suite:u16 || op:u8
//!     || session_id[32] || base_epoch:u64 || target_epoch:u64
//!     || transaction_id[16] || step:u8 || body_len:u32 || body
//! auth_tag = HMAC-SHA384(auth_sender, "AHPQ2 control" || BE32(frame_len) || 0x00 || E)
//! payload(class 0) = E || auth_tag
//! ```
//!
//! La receptie: intai framing-ul si limitele publice, apoi MAC-ul cu cheia
//! rolului expeditorului (in timp constant), apoi campurile comune si body-ul
//! canonic. Abia dupa acestea se aloca matricele sau se executa LWE/X25519.

use crate::codec::{Reader, be16, be32, be64, len_u32};
use crate::error::{Error, Result};
use crate::frame::{Frame, FrameClass};
use crate::lattice::{Ciphertext, Matrix};
use crate::params::{
    CONFIRM_BODY_LEN, CONTROL_FIXED_LEN, CONTROL_TAG_LEN, HASH_LEN, INIT_BODY_LEN, K, KK_BYTES, MAGIC, N, NK_BYTES,
    RESPONSE_BODY_LEN, SEED_LEN, SESSION_ID_LEN, SUITE, TRANSACTION_ID_LEN, VERSION, X25519_LEN,
};
use crate::primitives::{hmac_sha384, hmac_sha384_verify};
use crate::secret::Secret;
use crate::types::{Op, Padding, Step};

const CONTROL_LABEL: &[u8] = b"AHPQ2 control";

/// Campurile comune ale celor sase mesaje ale unei tranzactii (toate publice).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlHeader {
    /// `op`.
    pub op: Op,
    /// `session_id`.
    pub session_id: [u8; SESSION_ID_LEN],
    /// `base_epoch`.
    pub base_epoch: u64,
    /// `target_epoch`.
    pub target_epoch: u64,
    /// `transaction_id`.
    pub transaction_id: [u8; TRANSACTION_ID_LEN],
}

/// Serializeaza `E` (fara tag).
pub fn encode_envelope(h: &ControlHeader, step: Step, body: &[u8]) -> Result<Vec<u8>> {
    let mut e = Vec::with_capacity(CONTROL_FIXED_LEN + body.len());
    e.extend_from_slice(&MAGIC);
    e.extend_from_slice(&be16(VERSION));
    e.extend_from_slice(&be16(SUITE));
    e.push(h.op.byte());
    e.extend_from_slice(&h.session_id);
    e.extend_from_slice(&be64(h.base_epoch));
    e.extend_from_slice(&be64(h.target_epoch));
    e.extend_from_slice(&h.transaction_id);
    e.push(step.byte());
    e.extend_from_slice(&be32(len_u32(body.len())?));
    e.extend_from_slice(body);
    Ok(e)
}

fn frame_len_for(e_len: usize) -> Result<u32> {
    len_u32(1 + e_len + CONTROL_TAG_LEN)
}

/// Adauga tag-ul HMAC legat de TLS si produce frame-ul class 0.
pub fn seal(e: &[u8], sender_key: &Secret<HASH_LEN>) -> Result<Frame> {
    let frame_len = frame_len_for(e.len())?;
    let tag = hmac_sha384(sender_key.expose(), &[CONTROL_LABEL, &be32(frame_len), &[0x00], e]);
    let mut payload = Vec::with_capacity(e.len() + CONTROL_TAG_LEN);
    payload.extend_from_slice(e);
    payload.extend_from_slice(&tag);
    Frame::new(FrameClass::Control, payload)
}

/// Verifica limitele publice si MAC-ul; intoarce `E` autentic.
pub fn open<'a>(frame: &'a Frame, sender_key: &Secret<HASH_LEN>) -> Result<&'a [u8]> {
    if frame.class() != FrameClass::Control {
        return Err(Error::Protocol("not a control frame"));
    }
    let payload = frame.payload();
    if payload.len() < CONTROL_FIXED_LEN + CONTROL_TAG_LEN {
        return Err(Error::Parse("control frame too short"));
    }
    let (e, tag) = payload.split_at(payload.len() - CONTROL_TAG_LEN);
    let frame_len = be32(frame.frame_len());
    if !hmac_sha384_verify(sender_key.expose(), &[CONTROL_LABEL, &frame_len, &[0x00], e], tag) {
        return Err(Error::Auth("control MAC"));
    }
    Ok(e)
}

/// Un envelope parsat.
#[derive(Debug)]
pub struct Envelope<'a> {
    /// Campurile comune.
    pub header: ControlHeader,
    /// Pasul.
    pub step: Step,
    /// Body-ul (lungime verificata fata de `body_len`).
    pub body: &'a [u8],
}

/// Parseaza `E` autentic: versiune/suita exacte (fara downgrade), op/epoci
/// coerente, `body_len` exact, fara bytes trailing.
pub fn parse_envelope(e: &[u8]) -> Result<Envelope<'_>> {
    let mut r = Reader::new(e);
    if r.array::<4>()? != MAGIC {
        return Err(Error::Parse("bad magic"));
    }
    if r.u16()? != VERSION || r.u16()? != SUITE {
        return Err(Error::Protocol("version or suite mismatch"));
    }
    let op = Op::from_byte(r.u8()?)?;
    let session_id = r.array::<SESSION_ID_LEN>()?;
    let base_epoch = r.u64()?;
    let target_epoch = r.u64()?;
    let transaction_id = r.array::<TRANSACTION_ID_LEN>()?;
    let step = Step::from_byte(r.u8()?)?;
    let body_len = r.u32()? as usize;
    let body = r.bytes(body_len)?;
    r.finish()?;
    match op {
        Op::Init if base_epoch != 0 || target_epoch != 0 => {
            return Err(Error::Protocol("init must have base = target = 0"));
        }
        Op::Rekey if base_epoch.checked_add(1) != Some(target_epoch) => {
            return Err(Error::Protocol("rekey must target base + 1"));
        }
        _ => {}
    }
    let expected = match step {
        Step::Init => INIT_BODY_LEN,
        Step::Response => RESPONSE_BODY_LEN,
        _ => CONFIRM_BODY_LEN,
    };
    if body.len() != expected {
        return Err(Error::Parse("wrong control body length"));
    }
    Ok(Envelope {
        header: ControlHeader {
            op,
            session_id,
            base_epoch,
            target_epoch,
            transaction_id,
        },
        step,
        body,
    })
}

/// Body INIT: `seed_A[32] || padding:u16 || B[20480] || P_A[32]`.
pub struct InitBody {
    /// `seed_A` proaspat al epocii.
    pub seed_a: [u8; SEED_LEN],
    /// Padding-ul propus (0 sau 512).
    pub padding: Padding,
    /// B (640x16, canonic).
    pub b: Matrix,
    /// `P_A`.
    pub p_a: [u8; X25519_LEN],
}

/// Serializeaza body-ul INIT.
#[must_use]
pub fn encode_init_body(seed_a: &[u8; SEED_LEN], padding: Padding, b: &Matrix, p_a: &[u8; X25519_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(INIT_BODY_LEN);
    out.extend_from_slice(seed_a);
    out.extend_from_slice(&be16(padding.wire()));
    b.encode_into(&mut out);
    out.extend_from_slice(p_a);
    out
}

/// Parseaza body-ul INIT (lungime si coeficienti canonici).
pub fn parse_init_body(body: &[u8]) -> Result<InitBody> {
    if body.len() != INIT_BODY_LEN {
        return Err(Error::Parse("wrong INIT body length"));
    }
    let mut r = Reader::new(body);
    let seed_a = r.array::<SEED_LEN>()?;
    let padding = Padding::from_wire(r.u16()?)?;
    let b = Matrix::decode(N, K, r.bytes(NK_BYTES)?)?;
    let p_a = r.array::<X25519_LEN>()?;
    r.finish()?;
    Ok(InitBody {
        seed_a,
        padding,
        b,
        p_a,
    })
}

/// Body RESPONSE: `U[20480] || V[512] || P_B[32]`.
pub struct ResponseBody {
    /// Ciphertext-ul LWE (U, V).
    pub ct: Ciphertext,
    /// `P_B`.
    pub p_b: [u8; X25519_LEN],
}

/// Serializeaza body-ul RESPONSE.
#[must_use]
pub fn encode_response_body(ct: &Ciphertext, p_b: &[u8; X25519_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RESPONSE_BODY_LEN);
    out.extend_from_slice(&ct.to_bytes());
    out.extend_from_slice(p_b);
    out
}

/// Parseaza body-ul RESPONSE.
pub fn parse_response_body(body: &[u8]) -> Result<ResponseBody> {
    if body.len() != RESPONSE_BODY_LEN {
        return Err(Error::Parse("wrong RESPONSE body length"));
    }
    let mut r = Reader::new(body);
    let ct = Ciphertext::from_bytes(r.bytes(NK_BYTES + KK_BYTES)?)?;
    let p_b = r.array::<X25519_LEN>()?;
    r.finish()?;
    Ok(ResponseBody { ct, p_b })
}

/// Parseaza body-ul unei confirmari (48 de octeti).
pub fn parse_confirm_body(body: &[u8]) -> Result<[u8; HASH_LEN]> {
    let mut r = Reader::new(body);
    let v = r.array::<HASH_LEN>()?;
    r.finish()?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> ControlHeader {
        ControlHeader {
            op: Op::Init,
            session_id: [0x77; 32],
            base_epoch: 0,
            target_epoch: 0,
            transaction_id: [0x88; 16],
        }
    }

    #[test]
    fn seal_open_roundtrip_and_role_binding() {
        let ka = Secret::new([1u8; 48]);
        let kb = Secret::new([2u8; 48]);
        let e = encode_envelope(&header(), Step::KeyConfirmA, &[9u8; 48]).unwrap();
        assert_eq!(e.len(), CONTROL_FIXED_LEN + 48);
        let f = seal(&e, &ka).unwrap();
        assert_eq!(open(&f, &ka).unwrap(), e.as_slice());
        assert_eq!(open(&f, &kb).unwrap_err(), Error::Auth("control MAC"));
        let env = parse_envelope(&e).unwrap();
        assert_eq!(env.header, header());
        assert_eq!(env.step, Step::KeyConfirmA);
    }

    #[test]
    fn rejects_downgrade_and_trailing() {
        let mut e = encode_envelope(&header(), Step::KeyConfirmA, &[9u8; 48]).unwrap();
        e[7] = 1; // suite = 1
        assert!(parse_envelope(&e).is_err());
        let mut e = encode_envelope(&header(), Step::KeyConfirmA, &[9u8; 48]).unwrap();
        e.push(0);
        assert!(parse_envelope(&e).is_err());
        let mut h = header();
        h.target_epoch = 1;
        let e = encode_envelope(&h, Step::KeyConfirmA, &[9u8; 48]).unwrap();
        assert!(parse_envelope(&e).is_err());
    }
}
