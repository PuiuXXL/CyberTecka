//! README §12-§14, §16.4: tranzitia completa, barierele, cursele si retragerea.

mod common;

use std::time::Duration;

use ahpq::error::Error;
use ahpq::frame::{Frame, FrameClass};
use ahpq::handshake::control::{self, ControlHeader};
use ahpq::protocol::{CloseReason, SessionConfig, SessionEvent, StateKind};
use ahpq::{Op, Padding, RecordType, Role, Step};
use common::*;

fn control_step(f: &Frame) -> Step {
    assert_eq!(f.class(), FrameClass::Control);
    let e = &f.payload()[..f.payload().len() - 48];
    control::parse_envelope(e).unwrap().step
}

#[test]
fn initial_handshake_uses_six_messages_and_epoch_zero() {
    let mut p = Pair::with_defaults();
    assert_eq!(p.alice.state(), StateKind::ReadyInit);
    assert_eq!(p.bob.state(), StateKind::WaitInit);
    assert_eq!(p.alice.send_application(b"x"), Err(Error::NotReady));
    p.alice.initiate_rekey().unwrap();
    let mut steps = Vec::new();
    for _ in 0..3 {
        let ab = take_frames(&mut p.alice);
        steps.extend(ab.iter().map(control_step));
        deliver(&mut p.bob, &ab).unwrap();
        let ba = take_frames(&mut p.bob);
        steps.extend(ba.iter().map(control_step));
        deliver(&mut p.alice, &ba).unwrap();
    }
    assert_eq!(
        steps,
        vec![
            Step::Init,
            Step::Response,
            Step::KeyConfirmA,
            Step::KeyConfirmB,
            Step::Commit,
            Step::CommitAck
        ]
    );
    assert_eq!((p.alice.epoch(), p.bob.epoch()), (Some(0), Some(0)));
    assert_eq!(p.alice.session_id(), p.bob.session_id());
    assert!(events(&mut p.alice).contains(&SessionEvent::EpochActivated { epoch: 0 }));
}

#[test]
fn full_cycle_traffic_ratchet_rekey_traffic() {
    let mut p = Pair::established();
    for round in 0..4u64 {
        p.alice.send_application(format!("A{round}").as_bytes()).unwrap();
        p.bob.send_application(format!("B{round}").as_bytes()).unwrap();
        p.alice.update_tx().unwrap();
        p.bob.update_tx().unwrap();
        p.alice.send_application(b"after update").unwrap();
        p.flush_all().unwrap();
        assert_eq!(app_messages(&mut p.bob).len(), 2);
        assert_eq!(app_messages(&mut p.alice).len(), 1);
        p.handshake();
        assert_eq!(p.alice.epoch(), Some(round + 1));
        assert_eq!((p.alice.tx_generation(), p.bob.rx_generation()), (Some(0), Some(0)));
    }
}

#[test]
fn old_epoch_record_with_valid_tag_is_rejected_after_retirement() {
    let mut p = Pair::established();
    p.alice.send_application(b"sent in epoch 0").unwrap();
    let old = take_frames(&mut p.alice);
    p.handshake();
    assert_eq!(p.bob.epoch(), Some(1));
    deliver(&mut p.bob, &old).unwrap();
    assert!(app_messages(&mut p.bob).is_empty());
    assert_eq!(p.bob.rejected_records(), 1);
    assert_eq!(p.bob.state(), StateKind::Active);
}

#[test]
fn in_flight_data_before_barriers_is_accepted() {
    let mut p = Pair::established();
    // A->B: aplicatia lui Alice serializata inaintea INIT ajunge inaintea barierei.
    p.alice.send_application(b"A before INIT").unwrap();
    // B->A: Bob trimite inainte sa primeasca INIT; Alice e deja in WaitResponse.
    p.bob.send_application(b"B before RESPONSE").unwrap();
    p.alice.initiate_rekey().unwrap();
    assert_eq!(p.alice.state(), StateKind::WaitResponse);
    assert_eq!(p.alice.send_application(b"blocked"), Err(Error::NotReady));
    let b_frames = take_frames(&mut p.bob);
    deliver(&mut p.alice, &b_frames).unwrap();
    assert_eq!(app_messages(&mut p.alice), vec![b"B before RESPONSE".to_vec()]);
    p.flush_all().unwrap();
    assert_eq!(app_messages(&mut p.bob), vec![b"A before INIT".to_vec()]);
    assert_eq!(p.alice.epoch(), Some(1));
}

/// Cursa obligatorie din README §16.4.
#[test]
fn mandatory_race_old_update_and_application_before_response() {
    let mut p = Pair::established();
    p.bob.update_tx().unwrap();
    p.bob.send_application(b"old epoch, new generation").unwrap();
    p.alice.initiate_rekey().unwrap();
    deliver(&mut p.bob, &take_frames(&mut p.alice)).unwrap();
    let ba = take_frames(&mut p.bob);
    let kinds: Vec<_> = ba
        .iter()
        .map(|f| match f.class() {
            FrameClass::Record => format!("{:?}", record_header(f).record_type),
            FrameClass::Control => format!("{:?}", control_step(f)),
        })
        .collect();
    assert_eq!(kinds, vec!["KeyUpdate", "Application", "Response"]);
    deliver(&mut p.alice, &ba).unwrap();
    assert_eq!(app_messages(&mut p.alice), vec![b"old epoch, new generation".to_vec()]);
    assert_eq!(p.alice.state(), StateKind::WaitConfirmB);
    p.flush_all().unwrap();
    assert_eq!(p.alice.epoch(), Some(1));
}

#[test]
fn old_key_update_after_response_is_an_error() {
    let mut p = Pair::established();
    p.bob.update_tx().unwrap();
    let ku = take_frames(&mut p.bob);
    p.alice.initiate_rekey().unwrap();
    deliver(&mut p.bob, &take_frames(&mut p.alice)).unwrap();
    let resp = take_frames(&mut p.bob);
    // Livram RESPONSE inaintea update-ului vechi (ordine imposibila pe un flux sanatos).
    deliver(&mut p.alice, &resp).unwrap();
    let err = deliver(&mut p.alice, &ku).unwrap_err();
    assert_eq!(err, Error::Protocol("record not allowed in this state"));
    assert!(p.alice.is_closed());
}

#[test]
fn old_close_before_barrier_closes_alice() {
    let mut p = Pair::established();
    p.alice.initiate_rekey().unwrap();
    let _init = take_frames(&mut p.alice);
    p.bob.close().unwrap();
    deliver(&mut p.alice, &take_frames(&mut p.bob)).unwrap();
    assert_eq!(p.alice.close_reason(), Some(&CloseReason::Peer));
}

#[test]
fn old_data_after_barrier_is_refused() {
    let mut p = Pair::established();
    p.alice.send_application(b"held back").unwrap();
    let held = take_frames(&mut p.alice);
    p.alice.initiate_rekey().unwrap();
    deliver(&mut p.bob, &take_frames(&mut p.alice)).unwrap();
    assert_eq!(p.bob.state(), StateKind::WaitConfirmA);
    assert_eq!(
        deliver(&mut p.bob, &held).unwrap_err(),
        Error::Protocol("record not allowed in this state")
    );
}

#[test]
fn timers_full_rekey_has_priority_over_update() {
    let mut p = Pair::established();
    p.clock.advance(Duration::from_secs(60));
    p.alice.on_timer().unwrap();
    assert!(
        take_frames(&mut p.alice).is_empty(),
        "no KEY_UPDATE when full rekey is due"
    );
    assert!(p.alice.wants_init());
    assert_eq!(p.alice.send_application(b"x"), Err(Error::NotReady));
    // Bob nu initiaza niciodata; doar ratchet-ul lui ruleaza.
    p.bob.on_timer().unwrap();
    assert!(!p.bob.wants_init());
    assert_eq!(
        record_header(&take_frames(&mut p.bob)[0]).record_type,
        RecordType::KeyUpdate
    );
    p.handshake();
}

#[test]
fn byte_volume_triggers_rekey_at_alice() {
    let cfg = SessionConfig {
        rekey_bytes: 4000,
        ..SessionConfig::default()
    };
    let mut p = Pair::established_with(cfg, SessionConfig::default());
    for _ in 0..4 {
        p.alice.send_application(&[1u8; 1000]).unwrap();
    }
    assert_eq!(p.alice.send_application(&[1u8; 1000]), Err(Error::NotReady));
    assert!(p.alice.wants_init());
    p.flush_all().unwrap();
    p.handshake();
    assert_eq!(p.alice.epoch(), Some(1));
}

#[test]
fn only_alice_initiates() {
    let mut p = Pair::established();
    assert_eq!(
        p.bob.initiate_rekey(),
        Err(Error::Config("only Alice initiates epochs"))
    );
    assert_eq!(p.bob.state(), StateKind::Active);
}

#[test]
fn padding_512_is_kept_across_rekey() {
    let cfg = SessionConfig {
        padding: Padding::Block512,
        ..SessionConfig::default()
    };
    let mut p = Pair::established_with(cfg, SessionConfig::default());
    p.handshake();
    p.alice.send_application(b"p").unwrap();
    assert_eq!(record_header(&take_frames(&mut p.alice)[0]).ciphertext_len, 512);
}

// --- Controale forjate cu cheile reale ale conexiunii (rol, campuri, epoci) ---

fn forged_control(sender: Role, header: &ControlHeader, step: Step, body: &[u8]) -> Frame {
    let e = control::encode_envelope(header, step, body).unwrap();
    control::seal(&e, conn().control_key(sender)).unwrap()
}

fn rekey_header(p: &Pair) -> ControlHeader {
    let e = p.bob.epoch().unwrap();
    ControlHeader {
        op: Op::Rekey,
        session_id: p.bob.session_id().unwrap(),
        base_epoch: e,
        target_epoch: e + 1,
        transaction_id: [9; 16],
    }
}

#[test]
fn duplicate_and_out_of_state_controls_close() {
    let mut p = Pair::established();
    p.alice.initiate_rekey().unwrap();
    let init = take_frames(&mut p.alice);
    deliver(&mut p.bob, &init).unwrap();
    assert_eq!(
        deliver(&mut p.bob, &init).unwrap_err(),
        Error::Protocol("control message out of state")
    );
    assert!(p.bob.is_closed());
}

#[test]
fn wrong_transaction_id_and_target_epoch_are_refused() {
    // RESPONSE cu alt transaction_id.
    let mut p = Pair::established();
    p.alice.initiate_rekey().unwrap();
    deliver(&mut p.bob, &take_frames(&mut p.alice)).unwrap();
    let resp = take_frames(&mut p.bob).remove(0);
    let e = &resp.payload()[..resp.payload().len() - 48];
    let env = control::parse_envelope(e).unwrap();
    let mut h = env.header;
    h.transaction_id[0] ^= 1;
    let forged = forged_control(Role::Bob, &h, Step::Response, env.body);
    assert_eq!(
        deliver(&mut p.alice, &[forged]).unwrap_err(),
        Error::Protocol("control fields do not match the transaction")
    );

    // INIT pentru e+2 si INIT cu base gresit.
    for (base_delta, target_delta) in [(0u64, 2u64), (1, 2)] {
        let mut q = Pair::established();
        let mut h = rekey_header(&q);
        h.base_epoch += base_delta;
        h.target_epoch = q.bob.epoch().unwrap() + target_delta;
        let body = vec![0u8; ahpq::params::INIT_BODY_LEN];
        let err = deliver(&mut q.bob, &[forged_control(Role::Alice, &h, Step::Init, &body)]).unwrap_err();
        assert!(matches!(err, Error::Protocol(_)), "{err:?}");
        assert!(q.bob.is_closed());
    }
}

#[test]
fn suite_downgrade_and_session_id_mismatch_close() {
    let mut p = Pair::established();
    p.alice.initiate_rekey().unwrap();
    let init = take_frames(&mut p.alice).remove(0);
    let mut e = init.payload()[..init.payload().len() - 48].to_vec();
    e[7] = 1; // suite = 1
    let downgraded = control::seal(&e, conn().control_key(Role::Alice)).unwrap();
    assert_eq!(
        deliver(&mut p.bob, &[downgraded]).unwrap_err(),
        Error::Protocol("version or suite mismatch")
    );

    let mut q = Pair::established();
    let mut h = rekey_header(&q);
    h.session_id[0] ^= 1;
    let f = forged_control(Role::Alice, &h, Step::Init, &vec![0u8; ahpq::params::INIT_BODY_LEN]);
    assert_eq!(
        deliver(&mut q.bob, &[f]).unwrap_err(),
        Error::Protocol("session_id mismatch")
    );
}

#[test]
fn control_mac_binds_role_and_connection() {
    // Rol inversat: INIT-ul lui Alice reflectat inapoi la Alice.
    let mut p = Pair::established();
    p.alice.initiate_rekey().unwrap();
    let init = take_frames(&mut p.alice);
    assert_eq!(deliver(&mut p.alice, &init).unwrap_err(), Error::Auth("control MAC"));

    // Control copiat pe alt TLS exporter (alt E_control).
    let mut q = Pair::with_defaults();
    q.alice.initiate_rekey().unwrap();
    let init = take_frames(&mut q.alice);
    let other_conn_bob = ahpq::Session::new(
        Role::Bob,
        conn_with(0xbb),
        SessionConfig::default(),
        Box::new(TestRng::new(9)),
        std::sync::Arc::new(q.clock.clone()),
    );
    let mut other = other_conn_bob.unwrap();
    assert_eq!(deliver(&mut other, &init).unwrap_err(), Error::Auth("control MAC"));
    assert!(other.is_closed());
}
