//! Benchmark (README §16.5): randamentul record-urilor AES-256-GCM prin
//! sesiune (seal + framing + open + verificari), cu si fara padding.
//!
//! `cargo bench -p ahpq --bench records`

use std::sync::Arc;
use std::time::Instant;

use ahpq::clock::SystemClock;
use ahpq::frame::FrameDecoder;
use ahpq::handshake::ConnectionContext;
use ahpq::params::MAX_APP_PAYLOAD;
use ahpq::protocol::{Session, SessionConfig, SessionEvent};
use ahpq::rng::OsRandom;
use ahpq::secret::Secret;
use ahpq::{Padding, Role};

fn conn() -> ConnectionContext {
    ConnectionContext::from_exported([1; 32], [2; 32], &[3; 32], Secret::new([4; 48])).unwrap()
}

fn pump(from: &mut Session, to: &mut Session) {
    let mut dec = FrameDecoder::new();
    while let Some(b) = from.poll_transmit() {
        dec.push(&b);
    }
    while let Some(f) = dec.next_frame().unwrap() {
        to.handle_frame(&f).unwrap();
    }
}

fn established(padding: Padding) -> (Session, Session) {
    let cfg = SessionConfig {
        padding,
        rekey_bytes: u64::MAX,
        ..SessionConfig::default()
    };
    let mut a = Session::new(Role::Alice, conn(), cfg, Box::new(OsRandom), Arc::new(SystemClock)).unwrap();
    let mut b = Session::new(Role::Bob, conn(), cfg, Box::new(OsRandom), Arc::new(SystemClock)).unwrap();
    a.initiate_rekey().unwrap();
    for _ in 0..3 {
        pump(&mut a, &mut b);
        pump(&mut b, &mut a);
    }
    (a, b)
}

fn main() {
    for (padding, size) in [
        (Padding::None, 64usize),
        (Padding::None, 1024),
        (Padding::None, MAX_APP_PAYLOAD),
        (Padding::Block512, 64),
        (Padding::Block512, MAX_APP_PAYLOAD),
    ] {
        let (mut a, mut b) = established(padding);
        let payload = vec![0x5au8; size];
        let n = (64 * 1024 * 1024 / size.max(1024)).max(1000);
        let start = Instant::now();
        for _ in 0..n {
            a.send_application(&payload).unwrap();
            pump(&mut a, &mut b);
            while let Some(ev) = b.poll_event() {
                std::hint::black_box(&ev);
                if let SessionEvent::Closed(r) = ev {
                    panic!("closed: {r:?}");
                }
            }
        }
        let secs = start.elapsed().as_secs_f64();
        let mib = (n * size) as f64 / (1024.0 * 1024.0);
        println!(
            "{padding:?} payload {size:>5} B: {:>9.1} MiB/s, {:>9.0} records/s, TX generation reached {}",
            mib / secs,
            n as f64 / secs,
            a.tx_generation().unwrap_or(0)
        );
    }
}
