//! Benchmark (README §16.5): KeyGen, incapsulare, decapsulare, pauza de rekey
//! si memoria maxima. Rezultatele depind de hardware: se publica impreuna cu
//! configuratia, nu se reutilizeaza ca promisiune.
//!
//! `cargo bench -p ahpq --bench lwe`

use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ahpq::Role;
use ahpq::clock::SystemClock;
use ahpq::frame::FrameDecoder;
use ahpq::handshake::ConnectionContext;
use ahpq::lattice::{self, lwe};
use ahpq::protocol::{Session, SessionConfig};
use ahpq::rng::{OsRandom, random_array};
use ahpq::secret::Secret;

fn measure(name: &str, iters: u32, mut f: impl FnMut()) {
    f(); // incalzire
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let per = start.elapsed() / iters;
    println!(
        "{name:<38} {:>10.3} ms/op  ({iters} iterations)",
        per.as_secs_f64() * 1e3
    );
}

fn hardware() -> String {
    let cpu = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("model name"))
                .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string())
        })
        .unwrap_or_else(|| "unknown CPU".into());
    let threads = std::thread::available_parallelism().map_or(0, std::num::NonZero::get);
    format!(
        "{cpu}, {threads} hardware threads, {} {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

fn conn() -> ConnectionContext {
    ConnectionContext::from_exported([1; 32], [2; 32], &[3; 32], Secret::new([4; 48])).unwrap()
}

fn pump(from: &mut Session, to: &mut Session) -> bool {
    let mut dec = FrameDecoder::new();
    let mut moved = false;
    while let Some(b) = from.poll_transmit() {
        dec.push(&b);
        moved = true;
    }
    while let Some(f) = dec.next_frame().unwrap() {
        to.handle_frame(&f).unwrap();
    }
    moved
}

fn main() {
    println!("AHPQ2-LAB-2 LWE/KEM benchmark — {}", hardware());
    let mut rng = OsRandom;
    let seed_a = random_array::<32>(&mut rng).unwrap();
    measure("expand A (SHAKE256, 800 KiB)", 50, || {
        black_box(lwe::expand_a(black_box(&seed_a)));
    });
    measure("KeyGen (A*S + E)", 20, || {
        black_box(lattice::keygen(seed_a, &mut OsRandom).unwrap());
    });
    let sk = lattice::keygen(seed_a, &mut rng).unwrap();
    let pk = lattice::PublicKey::from_bytes(sk.public_key().as_bytes()).unwrap();
    measure("Encapsulate (Bob, incl. FO)", 20, || {
        black_box(lattice::encapsulate(&pk, &mut OsRandom).unwrap());
    });
    measure("PublicKey::from_bytes (rebuild A)", 20, || {
        black_box(lattice::PublicKey::from_bytes(sk.public_key().as_bytes()).unwrap());
    });
    let (ct, _) = lattice::encapsulate(&pk, &mut rng).unwrap();
    measure("Decapsulate (Alice, re-encryption)", 20, || {
        black_box(lattice::decapsulate(&sk, &ct).unwrap());
    });

    // Pauza de rekey: de la initierea lui Alice pana la promovarea ambelor parti,
    // in memorie (fara latenta de retea).
    let mut alice = Session::new(
        Role::Alice,
        conn(),
        SessionConfig::default(),
        Box::new(OsRandom),
        Arc::new(SystemClock),
    )
    .unwrap();
    let mut bob = Session::new(
        Role::Bob,
        conn(),
        SessionConfig::default(),
        Box::new(OsRandom),
        Arc::new(SystemClock),
    )
    .unwrap();
    alice.initiate_rekey().unwrap();
    while pump(&mut alice, &mut bob) | pump(&mut bob, &mut alice) {}
    let mut total = Duration::ZERO;
    let rounds = 10;
    for _ in 0..rounds {
        let start = Instant::now();
        alice.initiate_rekey().unwrap();
        while pump(&mut alice, &mut bob) | pump(&mut bob, &mut alice) {}
        total += start.elapsed();
    }
    assert_eq!(alice.epoch(), Some(rounds));
    println!(
        "{:<38} {:>10.3} ms/op  ({rounds} rekeys, both nodes, one thread)",
        "Full Hybrid Rekey pause",
        total.as_secs_f64() * 1e3 / rounds as f64
    );
    if let Some(kib) = peak_rss_kib() {
        println!(
            "{:<38} {:>10} KiB (process VmHWM, active + pending, both nodes)",
            "peak resident memory", kib
        );
    }
}
