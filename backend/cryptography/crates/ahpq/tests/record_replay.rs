//! README §16.3: record-uri, padding, AAD, replay, respingeri si termenul RX.

mod common;

use std::collections::HashSet;
use std::time::Duration;

use ahpq::channel::record;
use ahpq::error::{Error, TimeoutKind};
use ahpq::frame::{Frame, FrameClass};
use ahpq::handshake::kdf;
use ahpq::params::{MAX_APP_PAYLOAD, MAX_PLAINTEXT, RECORD_HEADER_LEN};
use ahpq::protocol::{CloseReason, SessionConfig, StateKind};
use ahpq::secret::Secret;
use ahpq::{Direction, Padding, RecordType};
use common::*;

fn padded() -> SessionConfig {
    SessionConfig {
        padding: Padding::Block512,
        ..SessionConfig::default()
    }
}

#[test]
fn application_both_directions_without_padding() {
    let mut p = Pair::established();
    for payload in [vec![], b"salut Bob".to_vec(), vec![0x5a; MAX_APP_PAYLOAD]] {
        p.alice.send_application(&payload).unwrap();
        let f = take_frames(&mut p.alice);
        assert_eq!(record_header(&f[0]).ciphertext_len as usize, 4 + payload.len());
        deliver(&mut p.bob, &f).unwrap();
        assert_eq!(app_messages(&mut p.bob), vec![payload.clone()]);

        p.bob.send_application(&payload).unwrap();
        p.flush_all().unwrap();
        assert_eq!(app_messages(&mut p.alice), vec![payload]);
    }
    assert_eq!(
        p.alice.send_application(&vec![0; MAX_APP_PAYLOAD + 1]),
        Err(Error::PayloadTooLarge)
    );
    assert_eq!(
        p.alice.state(),
        StateKind::Active,
        "a too-large payload is refused locally, not fatal"
    );
}

#[test]
fn padding_512_lengths_at_the_boundaries() {
    let mut p = Pair::established_with(padded(), SessionConfig::default());
    assert_eq!(p.bob.padding(), Some(Padding::Block512));
    for (len, expected_ct) in [
        (0usize, 512usize),
        (508, 512),
        (509, 1024),
        (MAX_APP_PAYLOAD, MAX_PLAINTEXT),
    ] {
        let payload = vec![7u8; len];
        p.alice.send_application(&payload).unwrap();
        let f = take_frames(&mut p.alice);
        let h = record_header(&f[0]);
        assert_eq!(h.ciphertext_len as usize, expected_ct);
        assert_eq!(f[0].frame_len() as usize, 1 + RECORD_HEADER_LEN + expected_ct + 16);
        deliver(&mut p.bob, &f).unwrap();
        assert_eq!(app_messages(&mut p.bob), vec![payload.clone()]);
        p.bob.send_application(&payload).unwrap();
        p.flush_all().unwrap();
        assert_eq!(app_messages(&mut p.alice), vec![payload]);
    }
}

#[test]
fn padding_policy_rejected_by_bob_closes() {
    let bob_cfg = SessionConfig {
        accept_padding: ahpq::protocol::PaddingPolicy {
            allow_none: true,
            allow_block512: false,
        },
        ..SessionConfig::default()
    };
    let mut p = Pair::new(padded(), bob_cfg);
    p.alice.initiate_rekey().unwrap();
    let err = deliver(&mut p.bob, &take_frames(&mut p.alice)).unwrap_err();
    assert_eq!(err, Error::Protocol("padding not allowed by local policy"));
    assert!(p.bob.is_closed());
}

#[test]
fn header_field_mismatch_is_rejected_without_state_change() {
    let mut p = Pair::established();
    p.alice.send_application(b"m0").unwrap();
    let f = take_frames(&mut p.alice).remove(0);
    // session_id (8), epoch (40..48), directie (48), generatie (49..53), secventa (53..61):
    // nepotrivire inainte de AEAD -> respins si consumat.
    for (idx, xor) in [(8usize, 1u8), (47, 1), (48, 1), (52, 1), (60, 1)] {
        deliver(&mut p.bob, &[tamper(&f, idx, xor)]).unwrap();
        assert_eq!(p.bob.state(), StateKind::Active);
        assert_eq!(p.bob.test_rx_expected_sequence(), Some(0));
    }
    // type (61) si ciphertext/tag: AAD/GCM invalid -> respins.
    let last = f.payload().len() - 1;
    for idx in [61usize, RECORD_HEADER_LEN, RECORD_HEADER_LEN + 3, last] {
        deliver(&mut p.bob, &[tamper(&f, idx, 1)]).unwrap();
    }
    let evs = events(&mut p.bob);
    assert_eq!(rejected(&evs), 9);
    assert!(app_messages(&mut p.bob).is_empty());
    // Originalul este inca acceptat, exact o data.
    deliver(&mut p.bob, std::slice::from_ref(&f)).unwrap();
    assert_eq!(app_messages(&mut p.bob), vec![b"m0".to_vec()]);
    assert_eq!(p.bob.rejected_records(), 9);
}

#[test]
fn structurally_impossible_records_close() {
    for (idx, xor) in [(0usize, 1u8), (5, 1), (7, 1), (48, 2), (61, 4), (65, 1)] {
        let mut p = Pair::established();
        p.alice.send_application(b"x").unwrap();
        let f = take_frames(&mut p.alice).remove(0);
        let err = deliver(&mut p.bob, &[tamper(&f, idx, xor)]).unwrap_err();
        assert!(matches!(err, Error::Parse(_)), "byte {idx}: {err:?}");
        assert!(p.bob.is_closed());
    }
}

#[test]
fn replay_and_out_of_order_are_rejected_then_recovered() {
    let mut p = Pair::established();
    p.alice.send_application(b"first").unwrap();
    p.alice.send_application(b"second").unwrap();
    let f = take_frames(&mut p.alice);
    // Secventa prea mare: respinsa, contorul nu se schimba.
    deliver(&mut p.bob, &[f[1].clone()]).unwrap();
    assert_eq!(p.bob.test_rx_expected_sequence(), Some(0));
    deliver(&mut p.bob, &[f[0].clone()]).unwrap();
    // Replay: respins.
    deliver(&mut p.bob, &[f[0].clone()]).unwrap();
    deliver(&mut p.bob, &[f[1].clone()]).unwrap();
    assert_eq!(app_messages(&mut p.bob), vec![b"first".to_vec(), b"second".to_vec()]);
    assert_eq!(p.bob.rejected_records(), 2);
    assert_eq!(p.bob.test_rx_expected_sequence(), Some(2));
}

#[test]
fn rx_stall_deadline_is_not_extended_and_closes() {
    let mut p = Pair::established();
    p.alice.send_application(b"a").unwrap();
    let f = take_frames(&mut p.alice).remove(0);
    deliver(&mut p.bob, &[tamper(&f, RECORD_HEADER_LEN, 1)]).unwrap();
    p.clock.advance(Duration::from_secs(9));
    // Alte respingeri nu prelungesc termenul.
    deliver(&mut p.bob, &[tamper(&f, RECORD_HEADER_LEN, 2)]).unwrap();
    p.clock.advance(Duration::from_secs(1));
    assert_eq!(p.bob.on_timer(), Err(Error::Timeout(TimeoutKind::RxStall)));
    assert!(p.bob.is_closed());
    assert_eq!(p.bob.test_rx_expected_sequence(), None);
}

#[test]
fn valid_expected_record_disarms_rx_stall() {
    let mut p = Pair::established();
    p.alice.send_application(b"a").unwrap();
    let f = take_frames(&mut p.alice).remove(0);
    deliver(&mut p.bob, &[tamper(&f, RECORD_HEADER_LEN, 1)]).unwrap();
    p.clock.advance(Duration::from_secs(5));
    deliver(&mut p.bob, &[f]).unwrap();
    p.clock.advance(Duration::from_secs(20));
    p.bob.on_timer().unwrap();
    assert_eq!(p.bob.state(), StateKind::Active);
}

#[test]
fn thirty_second_rejection_closes_and_counter_never_resets() {
    let mut p = Pair::established();
    let mut total = 0;
    // Respingeri intercalate cu mesaje valide, ratchet si rekey: contorul nu se reseteaza.
    for round in 0..3 {
        p.alice.send_application(b"v").unwrap();
        let f = take_frames(&mut p.alice).remove(0);
        for i in 0..10 {
            deliver(&mut p.bob, &[tamper(&f, RECORD_HEADER_LEN + i, 1)]).unwrap();
            total += 1;
        }
        deliver(&mut p.bob, &[f]).unwrap();
        match round {
            0 => {
                p.alice.update_tx().unwrap();
                p.flush_all().unwrap();
            }
            1 => p.handshake(),
            _ => {}
        }
        assert_eq!(p.bob.rejected_records(), total);
    }
    p.alice.send_application(b"v").unwrap();
    let f = take_frames(&mut p.alice).remove(0);
    deliver(&mut p.bob, &[tamper(&f, RECORD_HEADER_LEN, 1)]).unwrap();
    assert_eq!(p.bob.rejected_records(), 31);
    let err = deliver(&mut p.bob, &[tamper(&f, RECORD_HEADER_LEN, 2)]).unwrap_err();
    assert_eq!(err, Error::Limit("too many rejected records"));
    assert!(p.bob.is_closed());
}

#[test]
fn record_before_initialisation_is_a_protocol_error() {
    let mut p = Pair::established();
    p.alice.send_application(b"x").unwrap();
    let f = take_frames(&mut p.alice);
    let mut q = Pair::with_defaults();
    assert_eq!(
        deliver(&mut q.bob, &f).unwrap_err(),
        Error::Protocol("record not allowed in this state")
    );
    assert!(q.bob.is_closed());
}

/// Un record autentic (cheia reala, prin compromitere simulata) cu plaintext
/// semantic invalid inchide conexiunea.
#[test]
fn authentic_but_semantically_invalid_plaintext_closes() {
    let cases: [(RecordType, Vec<u8>); 3] = [
        (RecordType::Close, vec![0, 0, 0, 1, 0xff]),       // CLOSE cu payload
        (RecordType::KeyUpdate, vec![0, 0, 0, 2, 0, 1]),   // KEY_UPDATE de 2 octeti
        (RecordType::Application, vec![0, 0, 0, 9, 1, 2]), // lungime declarata gresita
    ];
    for (rtype, pt) in cases {
        let mut p = Pair::established();
        let (th, epoch) = p.alice.test_epoch_context().unwrap();
        let t = Secret::new(p.alice.test_tx_traffic_secret().unwrap());
        let (k, iv) = kdf::derive_key_iv(&t, &th, epoch, Direction::AliceToBob, 0).unwrap();
        let h = record::RecordHeader {
            session_id: p.alice.session_id().unwrap(),
            epoch,
            direction: Direction::AliceToBob,
            generation: 0,
            sequence: 0,
            record_type: rtype,
            ciphertext_len: pt.len() as u32,
        };
        let f = record::seal(&k, &iv, &h, &pt).unwrap();
        let err = deliver(&mut p.bob, &[f]).unwrap_err();
        assert!(matches!(err, Error::Protocol(_)), "{rtype:?}: {err:?}");
        assert!(matches!(p.bob.close_reason(), Some(CloseReason::Error(_))));
    }
}

#[test]
fn close_record_closes_peer_and_late_input_is_refused() {
    let mut p = Pair::established();
    p.bob.close().unwrap();
    assert!(p.bob.is_closed());
    let f = take_frames(&mut p.bob);
    assert_eq!(record_header(&f[0]).record_type, RecordType::Close);
    deliver(&mut p.alice, &f).unwrap();
    assert_eq!(p.alice.close_reason(), Some(&CloseReason::Peer));
    assert_eq!(p.alice.send_application(b"x"), Err(Error::Closed));
    assert_eq!(p.alice.handle_frame(&f[0]), Err(Error::Closed));
}

/// Instrumentare: niciun `(epoch, directie, generatie, secventa)` nu se repeta
/// pe toata durata unei sesiuni (cheia si nonce-ul sunt functii ale acestora).
#[test]
fn no_key_nonce_pair_ever_repeats() {
    let cfg = SessionConfig {
        limits: ahpq::channel::Limits {
            max_records: 8,
            max_bytes: 1 << 26,
        },
        ..SessionConfig::default()
    };
    let mut p = Pair::established_with(cfg, cfg);
    let mut seen = HashSet::new();
    let mut check = |frames: &[Frame]| {
        for f in frames.iter().filter(|f| f.class() == FrameClass::Record) {
            let h = record_header(f);
            assert!(
                seen.insert((h.epoch, h.direction.byte(), h.generation, h.sequence)),
                "nonce reuse: {h:?}"
            );
        }
    };
    for i in 0..60u32 {
        p.alice.send_application(&i.to_be_bytes()).unwrap();
        p.bob.send_application(&i.to_be_bytes()).unwrap();
        if i % 7 == 0 {
            p.alice.update_tx().unwrap();
        }
        if i % 20 == 19 {
            p.alice.initiate_rekey().unwrap();
        }
        let ab = take_frames(&mut p.alice);
        let ba = take_frames(&mut p.bob);
        check(&ab);
        check(&ba);
        deliver(&mut p.bob, &ab).unwrap();
        deliver(&mut p.alice, &ba).unwrap();
        loop {
            let ab = take_frames(&mut p.alice);
            let ba = take_frames(&mut p.bob);
            if ab.is_empty() && ba.is_empty() {
                break;
            }
            check(&ab);
            check(&ba);
            deliver(&mut p.bob, &ab).unwrap();
            deliver(&mut p.alice, &ba).unwrap();
        }
    }
    assert_eq!(p.alice.epoch(), Some(3));
    assert_eq!(app_messages(&mut p.bob).len(), 60);
}
