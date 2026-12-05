//! README §16.1, §16.5: parsere bounded, fara panica, cu intrari aleatoare,
//! trunchiate sau necanonice (fuzz determinist pe stable; tintele cargo-fuzz
//! sunt in `fuzz/`).

mod common;

use ahpq::channel::record;
use ahpq::error::Error;
use ahpq::frame::{Frame, FrameClass, FrameDecoder};
use ahpq::handshake::control;
use ahpq::params::{CONTROL_FIXED_LEN, CONTROL_TAG_LEN, INIT_BODY_LEN, RESPONSE_BODY_LEN};
use ahpq::rng::SecureRandom;
use ahpq::secret::Secret;
use common::*;

fn random_bytes(rng: &mut TestRng, max: usize) -> Vec<u8> {
    let mut len = [0u8; 4];
    rng.fill(&mut len).unwrap();
    let n = u32::from_le_bytes(len) as usize % (max + 1);
    let mut out = vec![0u8; n];
    rng.fill(&mut out).unwrap();
    out
}

#[test]
fn frame_decoder_never_panics_and_bounds_lengths() {
    let mut rng = TestRng::new(7);
    for _ in 0..2000 {
        let mut d = FrameDecoder::new();
        d.push(&random_bytes(&mut rng, 300));
        while let Ok(Some(_)) = d.next_frame() {}
    }
    // Lungime peste 65536 respinsa inainte de orice alocare a corpului.
    let mut d = FrameDecoder::new();
    d.push(&[0x00, 0x01, 0x00, 0x01]);
    assert_eq!(d.next_frame(), Err(Error::Parse("frame length out of bounds")));
    let mut d = FrameDecoder::new();
    d.push(&[0x00, 0x00, 0x00, 0x00]);
    assert!(d.next_frame().is_err());
    // EOF in mijlocul unui frame este detectabil.
    let mut d = FrameDecoder::new();
    d.push(&[0x00, 0x00, 0x00, 0x05, 0x00, 0x01]);
    assert_eq!(d.next_frame(), Ok(None));
    assert!(d.is_mid_frame());
}

#[test]
fn control_parsers_never_panic() {
    let mut rng = TestRng::new(8);
    let key = Secret::new([1u8; 48]);
    for _ in 0..3000 {
        let p = random_bytes(&mut rng, 400);
        let f = Frame::new(FrameClass::Control, p.clone()).unwrap();
        let _ = control::open(&f, &key);
        let _ = control::parse_envelope(&p);
        let _ = control::parse_init_body(&p);
        let _ = control::parse_response_body(&p);
        let _ = control::parse_confirm_body(&p);
    }
    assert!(
        control::open(
            &Frame::new(FrameClass::Control, vec![0; CONTROL_FIXED_LEN + CONTROL_TAG_LEN - 1]).unwrap(),
            &key
        )
        .is_err()
    );
}

#[test]
fn init_and_response_bodies_reject_malformed_encodings() {
    let good_init = vec![0u8; INIT_BODY_LEN];
    assert!(control::parse_init_body(&good_init).is_ok());
    assert!(control::parse_init_body(&good_init[..INIT_BODY_LEN - 1]).is_err());
    let mut long = good_init.clone();
    long.push(0);
    assert!(control::parse_init_body(&long).is_err());
    let mut high = good_init.clone();
    high[32 + 2 + 1] = 0x80; // primul coeficient al lui B cu bitul 15 setat
    assert!(control::parse_init_body(&high).is_err());
    let mut bad_padding = good_init.clone();
    bad_padding[33] = 1; // padding = 1
    assert!(control::parse_init_body(&bad_padding).is_err());

    let good_resp = vec![0u8; RESPONSE_BODY_LEN];
    assert!(control::parse_response_body(&good_resp).is_ok());
    assert!(control::parse_response_body(&good_resp[1..]).is_err());
    let mut high = good_resp.clone();
    high[20480 + 1] = 0xff; // primul coeficient al lui V
    assert!(control::parse_response_body(&high).is_err());
}

#[test]
fn record_parser_never_panics() {
    let mut rng = TestRng::new(9);
    for _ in 0..3000 {
        let f = Frame::new(FrameClass::Record, random_bytes(&mut rng, 200)).unwrap();
        if let Ok(h) = record::parse_record(&f) {
            let _ = record::open(&Secret::new([0; 32]), &Secret::new([0; 12]), &h, &f);
        }
    }
    for len in [0usize, 1, 65, 66, 81, 82, 85] {
        let _ = record::parse_record(&Frame::new(FrameClass::Record, vec![0; len]).unwrap());
    }
}

/// Fuzz al evenimentelor masinii de stari: frame-uri aleatoare sau alterate
/// in orice stare. Nicio panica; orice eroare fatala inchide sesiunea.
#[test]
fn state_machine_survives_random_events() {
    let mut rng = TestRng::new(10);
    for round in 0..60 {
        let mut p = if round % 2 == 0 {
            Pair::established()
        } else {
            Pair::with_defaults()
        };
        if round % 3 == 0 {
            let _ = p.alice.initiate_rekey();
        }
        let mut captured = take_frames(&mut p.alice);
        let _ = p.alice.send_application(b"x");
        captured.extend(take_frames(&mut p.alice));
        for step in 0..20 {
            let mut choice = [0u8; 2];
            rng.fill(&mut choice).unwrap();
            let frame = match choice[0] % 3 {
                0 if !captured.is_empty() => {
                    let f = &captured[choice[1] as usize % captured.len()];
                    let idx = (step * 31 + usize::from(choice[1])) % f.payload().len().max(1);
                    if f.payload().is_empty() {
                        f.clone()
                    } else {
                        tamper(f, idx, choice[1] | 1)
                    }
                }
                1 => Frame::new(FrameClass::Control, random_bytes(&mut rng, 200)).unwrap(),
                _ => Frame::new(FrameClass::Record, random_bytes(&mut rng, 200)).unwrap(),
            };
            let target = if choice[1] & 1 == 0 { &mut p.bob } else { &mut p.alice };
            match target.handle_frame(&frame) {
                Ok(()) => {}
                Err(e) if e.is_fatal() => assert!(target.is_closed(), "{e:?}"),
                Err(e) => panic!("unexpected non-fatal error from handle_frame: {e:?}"),
            }
            let _ = target.on_timer();
        }
    }
}
