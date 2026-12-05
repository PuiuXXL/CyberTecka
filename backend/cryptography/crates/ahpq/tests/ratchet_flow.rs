//! README §11, §10.4, §16.3: ratchet directional, bugete si epuizarea generatiilor.

mod common;

use std::time::Duration;

use ahpq::channel::{Limits, record};
use ahpq::error::Error;
use ahpq::handshake::kdf;
use ahpq::protocol::{SessionConfig, SessionEvent, StateKind};
use ahpq::secret::Secret;
use ahpq::{Direction, RecordType};
use common::*;

#[test]
fn key_update_then_application_uses_new_generation() {
    let mut p = Pair::established();
    p.alice.send_application(b"g0").unwrap();
    p.alice.update_tx().unwrap();
    p.alice.send_application(b"g1").unwrap();
    let f = take_frames(&mut p.alice);
    let hs: Vec<_> = f.iter().map(record_header).collect();
    assert_eq!(
        (hs[0].generation, hs[0].sequence, hs[0].record_type),
        (0, 0, RecordType::Application)
    );
    assert_eq!(
        (hs[1].generation, hs[1].sequence, hs[1].record_type),
        (0, 1, RecordType::KeyUpdate)
    );
    assert_eq!(
        (hs[2].generation, hs[2].sequence, hs[2].record_type),
        (1, 0, RecordType::Application)
    );
    deliver(&mut p.bob, &f).unwrap();
    assert_eq!(app_messages(&mut p.bob), vec![b"g0".to_vec(), b"g1".to_vec()]);
    assert_eq!(p.bob.rx_generation(), Some(1));
    // Un update A->B nu roteste B->A.
    assert_eq!(p.bob.tx_generation(), Some(0));
    assert_eq!(p.alice.rx_generation(), Some(0));
}

#[test]
fn simultaneous_updates_in_both_directions() {
    let mut p = Pair::established();
    for i in 0..5u8 {
        p.alice.update_tx().unwrap();
        p.bob.update_tx().unwrap();
        p.alice.send_application(&[i]).unwrap();
        p.bob.send_application(&[i]).unwrap();
        p.flush_all().unwrap();
        assert_eq!(app_messages(&mut p.alice), vec![vec![i]]);
        assert_eq!(app_messages(&mut p.bob), vec![vec![i]]);
    }
    assert_eq!(p.alice.tx_generation(), Some(5));
    assert_eq!(p.bob.rx_generation(), Some(5));
}

#[test]
fn duplicate_update_and_generation_jumps_are_rejected() {
    let mut p = Pair::established();
    p.alice.update_tx().unwrap();
    let ku = take_frames(&mut p.alice);
    deliver(&mut p.bob, &ku).unwrap();
    // Duplicat: generatia 0 nu mai exista la RX.
    deliver(&mut p.bob, &ku).unwrap();
    assert_eq!(p.bob.rejected_records(), 1);
    // Header nou fara update / salt de generatie: Alice sare la g=3 fara KEY_UPDATE.
    p.alice.test_force_tx_generation(3).unwrap();
    p.alice.send_application(b"jump").unwrap();
    deliver(&mut p.bob, &take_frames(&mut p.alice)).unwrap();
    assert_eq!(p.bob.rejected_records(), 2);
    assert!(app_messages(&mut p.bob).is_empty());
    assert_eq!(p.bob.state(), StateKind::Active);
}

fn forged_key_update(p: &Pair, generation: u32, announced: u32) -> ahpq::frame::Frame {
    // Compromitere simulata: cheile reale ale lui Alice pentru generatia curenta.
    let (th, epoch) = p.alice.test_epoch_context().unwrap();
    let t = Secret::new(p.alice.test_tx_traffic_secret().unwrap());
    let (k, iv) = kdf::derive_key_iv(&t, &th, epoch, Direction::AliceToBob, generation).unwrap();
    let mut pt = vec![0, 0, 0, 4];
    pt.extend_from_slice(&announced.to_be_bytes());
    let h = record::RecordHeader {
        session_id: p.alice.session_id().unwrap(),
        epoch,
        direction: Direction::AliceToBob,
        generation,
        sequence: p.alice.test_tx_next_sequence().unwrap(),
        record_type: RecordType::KeyUpdate,
        ciphertext_len: 8,
    };
    record::seal(&k, &iv, &h, &pt).unwrap()
}

#[test]
fn authentic_update_skipping_a_generation_closes() {
    let mut p = Pair::established();
    let f = forged_key_update(&p, 0, 2);
    assert_eq!(
        deliver(&mut p.bob, &[f]).unwrap_err(),
        Error::Protocol("KEY_UPDATE must announce exactly g+1")
    );
    assert!(p.bob.is_closed());
}

#[test]
fn generation_exhaustion_alice_rekeys_bob_closes_no_wrap() {
    // Alice la u32::MAX: suspenda TX si initiaza full rekey, fara KEY_UPDATE.
    let mut p = Pair::established();
    p.alice.test_force_tx_generation(u32::MAX).unwrap();
    p.bob.test_force_rx_generation(u32::MAX).unwrap();
    p.alice.send_application(b"last in budget").unwrap();
    p.flush_all().unwrap();
    assert_eq!(app_messages(&mut p.bob), vec![b"last in budget".to_vec()]);
    p.alice.update_tx().unwrap();
    assert!(
        take_frames(&mut p.alice).is_empty(),
        "no KEY_UPDATE may wrap the generation"
    );
    assert!(p.alice.wants_init());
    assert_eq!(p.alice.send_application(b"x"), Err(Error::NotReady));
    p.handshake();
    assert_eq!(p.alice.epoch(), Some(1));
    assert_eq!(p.alice.tx_generation(), Some(0));

    // Bob la u32::MAX: nu poate initia rekey, inchide.
    let mut q = Pair::established();
    q.bob.test_force_tx_generation(u32::MAX).unwrap();
    assert_eq!(
        q.bob.update_tx(),
        Err(Error::Limit("TX generation exhausted; Bob cannot initiate rekey"))
    );
    assert!(q.bob.is_closed());
    assert!(take_frames(&mut q.bob).is_empty());

    // RX la generatia maxima: un update care ar face wrap inchide.
    let mut r = Pair::established();
    r.alice.test_force_tx_generation(u32::MAX).unwrap();
    r.bob.test_force_rx_generation(u32::MAX).unwrap();
    let f = forged_key_update(&r, u32::MAX, 0);
    assert_eq!(
        deliver(&mut r.bob, &[f]).unwrap_err(),
        Error::Protocol("KEY_UPDATE would wrap generation")
    );
}

#[test]
fn record_budget_triggers_update_before_violation() {
    let limits = Limits {
        max_records: 4,
        max_bytes: 1 << 26,
    };
    let cfg = SessionConfig {
        limits,
        ..SessionConfig::default()
    };
    let mut p = Pair::established_with(cfg, cfg);
    let mut per_gen = std::collections::HashMap::<u32, u64>::new();
    for i in 0..20u8 {
        p.alice.send_application(&[i]).unwrap();
        for f in take_frames(&mut p.alice) {
            let h = record_header(&f);
            *per_gen.entry(h.generation).or_default() += 1;
            deliver(&mut p.bob, &[f]).unwrap();
        }
    }
    assert!(per_gen.values().all(|&n| n <= limits.max_records), "{per_gen:?}");
    assert!(p.alice.tx_generation().unwrap() >= 6);
    assert_eq!(app_messages(&mut p.bob).len(), 20);
}

#[test]
fn byte_budget_triggers_update_and_rx_rejects_authentic_overflow() {
    let small = Limits {
        max_records: 1 << 16,
        max_bytes: 2048,
    };
    let cfg = SessionConfig {
        limits: small,
        ..SessionConfig::default()
    };
    let mut p = Pair::established_with(cfg, cfg);
    for _ in 0..10 {
        p.alice.send_application(&[0u8; 600]).unwrap();
    }
    p.flush_all().unwrap();
    assert_eq!(app_messages(&mut p.bob).len(), 10);
    assert!(p.alice.tx_generation().unwrap() >= 4);

    // Receptor mai strict decat emitatorul: depasirea autentificata inchide.
    let strict = SessionConfig {
        limits: Limits {
            max_records: 3,
            max_bytes: 1 << 26,
        },
        ..SessionConfig::default()
    };
    let mut q = Pair::established_with(SessionConfig::default(), strict);
    for _ in 0..3 {
        q.alice.send_application(b"ok").unwrap();
    }
    q.flush_all().unwrap();
    q.alice.send_application(b"over").unwrap();
    let err = q.flush_all().unwrap_err();
    assert_eq!(err, Error::Limit("authenticated record exceeds RX key budget"));
}

#[test]
fn ratchet_timer_rotates_tx_only() {
    let mut p = Pair::established();
    p.clock.advance(Duration::from_secs(4));
    p.bob.on_timer().unwrap();
    assert!(take_frames(&mut p.bob).is_empty());
    p.clock.advance(Duration::from_secs(1));
    p.bob.on_timer().unwrap();
    let f = take_frames(&mut p.bob);
    assert_eq!(record_header(&f[0]).record_type, RecordType::KeyUpdate);
    deliver(&mut p.alice, &f).unwrap();
    assert_eq!(p.alice.rx_generation(), Some(1));
    assert!(events(&mut p.bob).contains(&SessionEvent::TxGenerationAdvanced { generation: 1 }));
    // Un receptor fara mesaje noi nu avanseaza RX pe baza propriului ceas.
    assert_eq!(p.bob.rx_generation(), Some(0));
}

/// Limitarea esentiala: cine cunoaste T[g] calculeaza T[g+1], T[g+2]...
/// Full rekey foloseste RNG nou, fara dependenta de T[g]. Nu este o demonstratie PCS.
#[test]
fn compromised_traffic_secret_predicts_future_ratchet_but_not_rekey() {
    let mut p = Pair::established();
    let (th, epoch) = p.alice.test_epoch_context().unwrap();
    let stolen = Secret::new(p.alice.test_tx_traffic_secret().unwrap());
    let t1 = kdf::next_traffic_secret(&stolen, &th, epoch, Direction::AliceToBob, 1).unwrap();
    let t2 = kdf::next_traffic_secret(&t1, &th, epoch, Direction::AliceToBob, 2).unwrap();
    p.alice.update_tx().unwrap();
    assert_eq!(&p.alice.test_tx_traffic_secret().unwrap(), t1.expose());
    p.alice.update_tx().unwrap();
    assert_eq!(&p.alice.test_tx_traffic_secret().unwrap(), t2.expose());
    p.flush_all().unwrap();
    p.handshake();
    let (th_new, e_new) = p.alice.test_epoch_context().unwrap();
    assert_eq!(e_new, 1);
    let after = p.alice.test_tx_traffic_secret().unwrap();
    for (g, t) in [(1u32, &t1), (2, &t2)] {
        assert_ne!(&after, t.expose());
        let guess = kdf::next_traffic_secret(t, &th_new, e_new, Direction::AliceToBob, g + 1).unwrap();
        assert_ne!(&after, guess.expose());
    }
}
