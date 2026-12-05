//! README §12.3, §16.4: oprire dupa fiecare mesaj, termene independente,
//! rezultate intarziate ale workerului si absenta rollback-ului.

mod common;

use std::time::Duration;

use ahpq::error::{Error, TimeoutKind};
use ahpq::frame::Frame;
use ahpq::handshake::control::ControlHeader;
use ahpq::protocol::{CloseReason, InitJob, SessionConfig, StateKind};
use ahpq::secret::Secret;
use ahpq::{Op, Padding};
use common::*;

/// Ruleaza tranzactia livrand numai primele `k` mesaje (1..=6).
fn run_until(p: &mut Pair, k: usize) {
    p.alice.initiate_rekey().unwrap();
    let mut delivered = 0;
    while delivered < k {
        let (from_alice, frames) = {
            let ab = take_frames(&mut p.alice);
            if ab.is_empty() {
                (false, take_frames(&mut p.bob))
            } else {
                (true, ab)
            }
        };
        assert_eq!(frames.len(), 1, "exactly one control in flight");
        if from_alice {
            deliver(&mut p.bob, &frames).unwrap();
        } else {
            deliver(&mut p.alice, &frames).unwrap();
        }
        delivered += 1;
    }
    // Mesajul urmator (daca exista) se pierde odata cu transportul.
    let _ = take_frames(&mut p.alice);
    let _ = take_frames(&mut p.bob);
}

#[test]
fn stop_after_each_message_of_initialisation() {
    for k in 0..6 {
        let mut p = Pair::with_defaults();
        run_until(&mut p, k);
        // Nicio parte nu are aplicatie cu cheie neconfirmata.
        assert_eq!(p.alice.send_application(b"x"), Err(Error::NotReady));
        if k < 5 {
            assert_eq!(p.bob.send_application(b"x"), Err(Error::NotReady));
        }
        p.clock.advance(Duration::from_secs(10));
        let ra = p.alice.on_timer();
        assert!(
            matches!(ra, Err(Error::Timeout(TimeoutKind::Transaction))),
            "k={k}: {ra:?}"
        );
        let rb = p.bob.on_timer();
        if k == 0 {
            assert_eq!(rb, Err(Error::Timeout(TimeoutKind::Startup)));
        } else if k < 5 {
            assert_eq!(rb, Err(Error::Timeout(TimeoutKind::Transaction)));
        } else {
            // Bob a promovat dupa commit; observa eroarea transportului si inchide.
            assert_eq!(p.bob.state(), StateKind::Active);
            p.bob.abort(Error::Transport("peer closed".into()));
        }
        assert!(p.alice.is_closed() && p.bob.is_closed(), "k={k}");
    }
}

#[test]
fn stop_after_each_message_of_rekey_never_rolls_back() {
    for k in 0..6 {
        let mut p = Pair::established();
        run_until(&mut p, k);
        assert_eq!(p.alice.send_application(b"x"), Err(Error::NotReady));
        if (1..5).contains(&k) {
            assert_eq!(p.bob.send_application(b"x"), Err(Error::NotReady));
        }
        p.clock.advance(Duration::from_secs(10));
        assert_eq!(
            p.alice.on_timer(),
            Err(Error::Timeout(TimeoutKind::Transaction)),
            "k={k}"
        );
        // Fara rollback la epoca veche: dupa timeout nu exista nicio epoca activa.
        assert_eq!(p.alice.epoch(), None);
        let _ = p.bob.on_timer();
        if !p.bob.is_closed() {
            p.bob.abort(Error::Transport("peer closed".into()));
        }
        assert_eq!(p.bob.epoch(), None);
    }
}

#[test]
fn tampered_control_at_each_step_closes_immediately() {
    for k in 0..6 {
        // Tranzactia ruleaza normal pana la mesajul k, care soseste alterat.
        let mut q = Pair::established();
        q.alice.initiate_rekey().unwrap();
        let mut sender_is_alice = true;
        for i in 0..=k {
            let frames = if sender_is_alice {
                take_frames(&mut q.alice)
            } else {
                take_frames(&mut q.bob)
            };
            let target = if sender_is_alice { &mut q.bob } else { &mut q.alice };
            if i == k {
                let bad: Vec<Frame> = frames.iter().map(|f| tamper(f, 20, 1)).collect();
                assert_eq!(deliver(target, &bad).unwrap_err(), Error::Auth("control MAC"));
                assert!(target.is_closed());
            } else {
                deliver(target, &frames).unwrap();
            }
            sender_is_alice = !sender_is_alice;
        }
    }
}

#[test]
fn startup_timeouts_for_both_roles() {
    let mut p = Pair::with_defaults();
    p.clock.advance(Duration::from_secs(10));
    assert_eq!(p.bob.on_timer(), Err(Error::Timeout(TimeoutKind::Startup)));
    assert_eq!(p.alice.initiate_rekey(), Err(Error::Timeout(TimeoutKind::Startup)));
    assert!(p.alice.is_closed());
}

#[test]
fn prepare_init_timeout_is_not_extended_by_traffic() {
    let mut p = Pair::established();
    let job = p.alice.begin_init().unwrap();
    assert_eq!(p.alice.state(), StateKind::PreparingInit);
    p.clock.advance(Duration::from_secs(6));
    // Traficul primit in PreparingInit este acceptat, dar nu prelungeste pregatirea.
    p.bob.send_application(b"during preparation").unwrap();
    p.flush_all().unwrap();
    assert_eq!(app_messages(&mut p.alice), vec![b"during preparation".to_vec()]);
    p.clock.advance(Duration::from_secs(4));
    let prepared = job.compute().unwrap();
    assert_eq!(
        p.alice.finish_init(prepared),
        Err(Error::Timeout(TimeoutKind::PrepareInit))
    );
    assert!(p.alice.is_closed());
}

#[test]
fn transaction_deadline_is_not_restarted_by_response() {
    let mut p = Pair::established();
    p.alice.initiate_rekey().unwrap();
    p.clock.advance(Duration::from_secs(6));
    deliver(&mut p.bob, &take_frames(&mut p.alice)).unwrap();
    p.clock.advance(Duration::from_secs(4));
    // Termenul lui Alice: 10 s de la enqueue INIT, chiar daca RESPONSE soseste acum.
    let err = deliver(&mut p.alice, &take_frames(&mut p.bob)).unwrap_err();
    assert_eq!(err, Error::Timeout(TimeoutKind::Transaction));
    // Termenul lui Bob a pornit la acceptarea INIT: inca 6 s.
    p.bob.on_timer().unwrap();
    p.clock.advance(Duration::from_secs(6));
    assert_eq!(p.bob.on_timer(), Err(Error::Timeout(TimeoutKind::Transaction)));
}

#[test]
fn late_and_stale_worker_results_cannot_reactivate() {
    // Rezultat pentru alt transaction_id: Stale, nefatal.
    let mut p = Pair::established();
    let job = p.alice.begin_init().unwrap();
    let e = p.alice.epoch().unwrap();
    let other = InitJob::from_parts(
        ControlHeader {
            op: Op::Rekey,
            session_id: p.alice.session_id().unwrap(),
            base_epoch: e,
            target_epoch: e + 1,
            transaction_id: [0xee; 16],
        },
        Padding::None,
        [1; 32],
        Secret::new([2; 32]),
        Secret::new([3; 32]),
        Secret::new([4; 32]),
        Secret::new([5; 32]),
    );
    assert_eq!(p.alice.finish_init(other.compute().unwrap()), Err(Error::Stale));
    assert_eq!(p.alice.state(), StateKind::PreparingInit);

    // Rezultat intarziat dupa Closed: refuzat, sesiunea ramane inchisa.
    let prepared = job.compute().unwrap();
    p.alice.abort(Error::Transport("incident".into()));
    assert_eq!(p.alice.finish_init(prepared), Err(Error::Closed));
    assert!(p.alice.is_closed());
    assert!(take_frames(&mut p.alice).is_empty());
}

#[test]
fn fatal_error_wipes_active_and_pending_and_sends_nothing() {
    let mut p = Pair::established();
    p.alice.send_application(b"queued before failure").unwrap();
    p.alice.initiate_rekey().unwrap();
    // Un control invalid inchide: outbox-ul nu se mai trimite, nu exista ABORT.
    let bogus = tamper(&take_frames(&mut p.alice)[1], 3, 1);
    let _ = deliver(&mut p.bob, &[bogus]);
    assert!(p.bob.is_closed());
    assert!(matches!(p.bob.close_reason(), Some(CloseReason::Error(Error::Auth(_)))));
    assert!(take_frames(&mut p.bob).is_empty());
    assert_eq!(p.bob.epoch(), None);
    assert_eq!(p.bob.next_deadline(), None);
}

#[test]
fn invalid_configuration_is_refused() {
    let bad = SessionConfig {
        transaction_timeout: Duration::from_secs(11),
        ..SessionConfig::default()
    };
    let r = ahpq::Session::new(
        ahpq::Role::Alice,
        conn(),
        bad,
        Box::new(TestRng::new(1)),
        std::sync::Arc::new(ahpq::clock::ManualClock::new()),
    );
    assert!(matches!(r, Err(Error::Config(_))));
}
