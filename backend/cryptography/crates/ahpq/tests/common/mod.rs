//! Harness comun pentru testele de integrare ale nucleului.
//!
//! Doua obiecte `Session` separate, fiecare cu propriul RNG si propriile
//! secrete; singurul lucru comun este contextul conexiunii (acelasi exporter
//! TLS, ca intr-o conexiune reala) si ceasul manual. Frame-urile trec prin
//! octetii de pe fir si prin `FrameDecoder`.

#![allow(dead_code)]

use std::sync::Arc;

use ahpq::channel::record;
use ahpq::clock::ManualClock;
use ahpq::frame::{Frame, FrameDecoder};
use ahpq::handshake::ConnectionContext;
use ahpq::protocol::{Session, SessionConfig, SessionEvent, StateKind};
use ahpq::rng::SecureRandom;
use ahpq::secret::Secret;
use ahpq::{Result, Role};

/// RNG determinist (splitmix64), permis doar in teste.
pub struct TestRng(u64);

impl TestRng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }
}

impl SecureRandom for TestRng {
    fn fill(&mut self, dest: &mut [u8]) -> Result<()> {
        for chunk in dest.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

pub const ID_A: [u8; 32] = [0x55; 32];
pub const ID_B: [u8; 32] = [0x66; 32];

/// Contextul unei conexiuni cu exporteri sintetici.
pub fn conn_with(e_control: u8) -> ConnectionContext {
    ConnectionContext::from_exported(ID_A, ID_B, &[0x99; 32], Secret::new([e_control; 48])).unwrap()
}

pub fn conn() -> ConnectionContext {
    conn_with(0xaa)
}

pub struct Pair {
    pub alice: Session,
    pub bob: Session,
    pub clock: ManualClock,
}

impl Pair {
    pub fn new(cfg_a: SessionConfig, cfg_b: SessionConfig) -> Self {
        let clock = ManualClock::new();
        let alice = Session::new(
            Role::Alice,
            conn(),
            cfg_a,
            Box::new(TestRng::new(1)),
            Arc::new(clock.clone()),
        )
        .unwrap();
        let bob = Session::new(
            Role::Bob,
            conn(),
            cfg_b,
            Box::new(TestRng::new(2)),
            Arc::new(clock.clone()),
        )
        .unwrap();
        Self { alice, bob, clock }
    }

    pub fn with_defaults() -> Self {
        Self::new(SessionConfig::default(), SessionConfig::default())
    }

    /// Pereche cu epoca 0 deja activa.
    pub fn established() -> Self {
        let mut p = Self::with_defaults();
        p.handshake();
        p
    }

    pub fn established_with(cfg_a: SessionConfig, cfg_b: SessionConfig) -> Self {
        let mut p = Self::new(cfg_a, cfg_b);
        p.handshake();
        p
    }

    /// Initializare sau rekey complet, livrand toate frame-urile in ordine.
    pub fn handshake(&mut self) {
        self.alice.initiate_rekey().unwrap();
        self.flush_all().unwrap();
        assert_eq!(self.alice.state(), StateKind::Active);
        assert_eq!(self.bob.state(), StateKind::Active);
        assert_eq!(self.alice.epoch(), self.bob.epoch());
    }

    /// Livreaza A->B si B->A pana nu mai exista frame-uri.
    pub fn flush_all(&mut self) -> Result<()> {
        loop {
            let ab = take_frames(&mut self.alice);
            let ba = take_frames(&mut self.bob);
            if ab.is_empty() && ba.is_empty() {
                return Ok(());
            }
            deliver(&mut self.bob, &ab)?;
            deliver(&mut self.alice, &ba)?;
        }
    }
}

/// Toate frame-urile din outbox, decodate din octetii de pe fir.
pub fn take_frames(s: &mut Session) -> Vec<Frame> {
    let mut dec = FrameDecoder::new();
    while let Some(bytes) = s.poll_transmit() {
        dec.push(&bytes);
    }
    let mut out = Vec::new();
    while let Some(f) = dec.next_frame().unwrap() {
        out.push(f);
    }
    assert!(!dec.is_mid_frame());
    out
}

pub fn deliver(s: &mut Session, frames: &[Frame]) -> Result<()> {
    for f in frames {
        s.handle_frame(f)?;
    }
    Ok(())
}

pub fn events(s: &mut Session) -> Vec<SessionEvent> {
    std::iter::from_fn(|| s.poll_event()).collect()
}

pub fn app_messages(s: &mut Session) -> Vec<Vec<u8>> {
    events(s)
        .into_iter()
        .filter_map(|e| match e {
            SessionEvent::Application(d) => Some(d),
            _ => None,
        })
        .collect()
}

pub fn rejected(evs: &[SessionEvent]) -> usize {
    evs.iter()
        .filter(|e| matches!(e, SessionEvent::RecordRejected { .. }))
        .count()
}

/// Header-ul unui frame class 1.
pub fn record_header(f: &Frame) -> record::RecordHeader {
    record::parse_record(f).unwrap()
}

/// Copie a frame-ului cu un octet al payload-ului modificat.
pub fn tamper(f: &Frame, index: usize, xor: u8) -> Frame {
    let mut p = f.payload().to_vec();
    p[index] ^= xor;
    Frame::new(f.class(), p).unwrap()
}
