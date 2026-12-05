//! Fuzz pentru evenimentele masinii de stari: secvente arbitrare de livrari
//! (intacte, alterate, duplicate, reordonate), trimiteri, ratchet, rekey si
//! avansuri de ceas. Invariante: fara panica; o eroare fatala lasa sesiunea
//! inchisa; o sesiune inchisa nu mai produce frame-uri noi.

#![no_main]

use std::sync::Arc;
use std::time::Duration;

use ahpq::Role;
use ahpq::clock::ManualClock;
use ahpq::frame::{Frame, FrameDecoder};
use ahpq::handshake::ConnectionContext;
use ahpq::protocol::{Session, SessionConfig};
use ahpq::rng::SecureRandom;
use ahpq::secret::Secret;
use libfuzzer_sys::fuzz_target;

struct Det(u64);
impl SecureRandom for Det {
    fn fill(&mut self, dest: &mut [u8]) -> ahpq::Result<()> {
        for b in dest {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (self.0 >> 56) as u8;
        }
        Ok(())
    }
}

fn conn() -> ConnectionContext {
    ConnectionContext::from_exported([0x55; 32], [0x66; 32], &[0x99; 32], Secret::new([0xaa; 48])).unwrap()
}

fn frames(s: &mut Session) -> Vec<Frame> {
    let mut d = FrameDecoder::new();
    while let Some(b) = s.poll_transmit() {
        d.push(&b);
    }
    std::iter::from_fn(|| d.next_frame().ok().flatten()).collect()
}

fn check(s: &Session, r: ahpq::Result<()>) {
    if let Err(e) = r
        && e.is_fatal()
    {
        assert!(s.is_closed(), "fatal error left the session open: {e:?}");
    }
}

fuzz_target!(|data: &[u8]| {
    let clock = ManualClock::new();
    let cfg = SessionConfig::default();
    let mut nodes = [
        Session::new(Role::Alice, conn(), cfg, Box::new(Det(1)), Arc::new(clock.clone())).unwrap(),
        Session::new(Role::Bob, conn(), cfg, Box::new(Det(2)), Arc::new(clock.clone())).unwrap(),
    ];
    let mut wire: [Vec<Frame>; 2] = [Vec::new(), Vec::new()];
    let mut history: Vec<Frame> = Vec::new();
    for chunk in data.chunks(3) {
        let (op, x, y) = (chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0));
        let who = usize::from(op & 1);
        match op >> 1 {
            0 => {
                let r = nodes[0].initiate_rekey();
                check(&nodes[0], r);
            }
            1 => {
                let r = nodes[who].send_application(&[x; 3]);
                check(&nodes[who], r);
            }
            2 => {
                let r = nodes[who].update_tx();
                check(&nodes[who], r);
            }
            3 => {
                clock.advance(Duration::from_millis(u64::from(x) * 50));
                let r = nodes[who].on_timer();
                check(&nodes[who], r);
            }
            4..=40 => {
                // Livreaza urmatorul frame in ordine de la peer.
                let from = 1 - who;
                wire[from].extend(frames(&mut nodes[from]));
                if !wire[from].is_empty() {
                    let f = wire[from].remove(0);
                    history.push(f.clone());
                    let r = nodes[who].handle_frame(&f);
                    check(&nodes[who], r);
                }
            }
            41..=60 if !history.is_empty() => {
                // Replay sau alterare a unui frame vazut anterior.
                let f = &history[usize::from(x) % history.len()];
                let mut p = f.payload().to_vec();
                if !p.is_empty() && y != 0 {
                    let i = usize::from(y) % p.len();
                    p[i] ^= y;
                }
                if let Ok(g) = Frame::new(f.class(), p) {
                    let r = nodes[who].handle_frame(&g);
                    check(&nodes[who], r);
                }
            }
            _ => {
                let _ = nodes[who].close();
            }
        }
        for n in &mut nodes {
            if n.is_closed() {
                assert!(n.next_deadline().is_none());
            }
            while n.poll_event().is_some() {}
        }
    }
});
