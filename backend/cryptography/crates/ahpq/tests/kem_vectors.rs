//! README §16.0-§16.2: vectori compacti, KEM, referinta independenta simpla,
//! praguri de decodare, respingere implicita si schedule-ul complet.

use ahpq::handshake::{ConnectionContext, ControlHeader, X25519Ephemeral, control, kdf, transcript};
use ahpq::lattice::{self, Ciphertext, Matrix, PublicKey, lwe, noise};
use ahpq::primitives::{sha3_256, shake256};
use ahpq::rng::{OsRandom, random_array};
use ahpq::secret::Secret;
use ahpq::{Direction, Op, Padding, Step};

fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

fn h32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

const RFC7748_A: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const RFC7748_B: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";

fn base_sk() -> lattice::KemSecretKey {
    lattice::keygen_det(
        [0; 32],
        &Secret::new([0x11; 32]),
        &Secret::new([0x22; 32]),
        Secret::new([0x33; 32]),
    )
    .unwrap()
}

// --- Referinta independenta simpla (nu reutilizeaza functiile de productie) ---

fn ref_matmul(a: &[u16], ar: usize, ac: usize, b: &[u16], bc: usize) -> Vec<u16> {
    let mut out = vec![0u16; ar * bc];
    for i in 0..ar {
        for j in 0..bc {
            let mut s: i64 = 0;
            for k in 0..ac {
                s += i64::from(a[i * ac + k]) * i64::from(b[k * bc + j]);
            }
            out[i * bc + j] = s.rem_euclid(32768) as u16;
        }
    }
    out
}

fn wrapping_u16_matmul(a: &[u16], ar: usize, ac: usize, b: &[u16], bc: usize) -> Vec<u16> {
    // Varianta u16 wrapping din codul atasat: echivalenta modulo 2^15.
    let mut out = vec![0u16; ar * bc];
    for i in 0..ar {
        for j in 0..bc {
            let mut s: u16 = 0;
            for k in 0..ac {
                s = s.wrapping_add(a[i * ac + k].wrapping_mul(b[k * bc + j]));
            }
            out[i * bc + j] = s & 0x7fff;
        }
    }
    out
}

fn ref_sample(seed: &[u8; 32], domain: &[u8], count: usize) -> Vec<u16> {
    let mut raw = vec![0u8; 24 * count];
    shake::XofReader::read(&mut shake256(&[seed, domain]), &mut raw);
    (0..count)
        .map(|i| {
            let base = 24 * i;
            let a: i32 = (0..12).map(|j| i32::from(raw[base + j] & 1)).sum();
            let b: i32 = (0..12).map(|j| i32::from(raw[base + 12 + j] & 1)).sum();
            (a - b).rem_euclid(32768) as u16
        })
        .collect()
}

// --- Vectori compacti din README §16.0 ---------------------------------------

#[test]
fn compact_lwe_and_kem_vectors() {
    let a = lwe::expand_a(&[0u8; 32]);
    assert_eq!(
        hx(&sha3_256(&[&a.encode()])),
        "f8a7087a3183107b173c41671e628913ed0d916b669dac1074ae94f39b888a2a"
    );
    let sk = base_sk();
    assert_eq!(
        hx(&sk.public_key().hash()),
        "085faa60a39431a36a8c9b83ba6570ea18d2c7fc6cee3778e86a6ca9854b7720"
    );
    let (ct, k) = lattice::encapsulate_det(sk.public_key(), &Secret::new([0x44; 32])).unwrap();
    assert_eq!(
        hx(&sha3_256(&[&ct.to_bytes()])),
        "5b03a52b20a266fb316ee592eece5ca7d4bd7740bc7c8ef6599f8e4a55904335"
    );
    assert_eq!(
        hx(k.expose()),
        "856656db219455f2841863951f5393532e743135fc1c93f8f703f7f6f9d48ca8"
    );
    // mu' = mu si recriptarea coincide: decapsularea alege ramura buna.
    assert_eq!(lattice::decapsulate(&sk, &ct).unwrap().expose(), k.expose());
}

#[test]
fn compact_schedule_vectors() {
    let sk = base_sk();
    let xa = X25519Ephemeral::from_secret(&Secret::new(h32(RFC7748_A)));
    let xb = X25519Ephemeral::from_secret(&Secret::new(h32(RFC7748_B)));
    let conn = ConnectionContext::from_exported([0x55; 32], [0x66; 32], &[0x99; 32], Secret::new([0xaa; 48])).unwrap();
    let hdr = ControlHeader {
        op: Op::Init,
        session_id: [0x77; 32],
        base_epoch: 0,
        target_epoch: 0,
        transaction_id: [0x88; 16],
    };
    let pk = sk.public_key();
    let e1 = control::encode_envelope(
        &hdr,
        Step::Init,
        &control::encode_init_body(pk.seed_a(), Padding::None, pk.b(), xa.public()),
    )
    .unwrap();
    let (ct, k_lwe) = lattice::encapsulate_det(pk, &Secret::new([0x44; 32])).unwrap();
    let e2 = control::encode_envelope(&hdr, Step::Response, &control::encode_response_body(&ct, xb.public())).unwrap();
    let th = transcript::transcript_hash(conn.id_a(), conn.id_b(), conn.binding_hash(), &e1, &e2).unwrap();
    assert_eq!(
        hx(&th),
        "4028e12463d08bdb0a9c17ec5d65eabae588f316d88c557c99274d4ee000d74fa66c5e2de8ae20a9792cca5e861c49d8"
    );
    let pb = *xb.public();
    let x = xa.agree(&pb).unwrap();
    assert_eq!(
        hx(x.expose()),
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    );
    let prk = kdf::combine(&k_lwe, &x, &th);
    assert_eq!(
        hx(prk.expose()),
        "2b5f1b53a5bc20dfc2d915a69b65e0d4825e0dc5c9286af64071ecc0e58be51d33aad92746b9f1e514b1ae1a3e76d618"
    );
    let sched = kdf::derive_schedule(k_lwe, x, th, 0).unwrap();
    let (k, iv) = kdf::derive_key_iv(&sched.traffic.t_ab, &th, 0, Direction::AliceToBob, 0).unwrap();
    assert_eq!(
        hx(k.expose()),
        "086f4d58597886dd19092aec377b81550a51634a728f1e82d5a1135205a83253"
    );
    assert_eq!(hx(iv.expose()), "47f5bb47bfa499b26b7c52cd");
}

// --- Respingere implicita ------------------------------------------------------

#[test]
fn implicit_rejection_selects_z_branch_deterministically() {
    let sk = base_sk();
    let (ct, k_good) = lattice::encapsulate_det(sk.public_key(), &Secret::new([0x44; 32])).unwrap();
    let mut bytes = ct.to_bytes();
    // U[0,0] = (U[0,0] + 1) mod q, re-serializat canonic.
    let u00 = u16::from_le_bytes([bytes[0], bytes[1]]);
    bytes[..2].copy_from_slice(&((u00 + 1) & 0x7fff).to_le_bytes());
    let ct_bad = Ciphertext::from_bytes(&bytes).unwrap();
    // Decodarea produce acelasi mu, dar recriptarea difera.
    let k1 = lattice::decapsulate(&sk, &ct_bad).unwrap();
    let k2 = lattice::decapsulate(&sk, &ct_bad).unwrap();
    let expected = sha3_256(&[&[0x33u8; 32], &sha3_256(&[&bytes])]);
    assert_eq!(k1.expose(), &expected);
    assert_eq!(k1.expose(), k2.expose());
    assert_ne!(k1.expose(), k_good.expose());
}

#[test]
fn secret_key_is_bound_to_its_seed_a() {
    let sk = base_sk();
    // Acelasi S/E, alt seed_A: ciphertext-ul pentru alta cheie publica este respins implicit.
    let other = lattice::keygen_det(
        [1; 32],
        &Secret::new([0x11; 32]),
        &Secret::new([0x22; 32]),
        Secret::new([0x33; 32]),
    )
    .unwrap();
    let (ct, k_other) = lattice::encapsulate_det(other.public_key(), &Secret::new([0x44; 32])).unwrap();
    let k = lattice::decapsulate(&sk, &ct).unwrap();
    assert_ne!(k.expose(), k_other.expose());
    assert_eq!(k.expose(), &sha3_256(&[&[0x33u8; 32], &sha3_256(&[&ct.to_bytes()])]));
}

// --- Referinta independenta ----------------------------------------------------

#[test]
fn samplers_match_scalar_reference_for_every_domain() {
    for (seed, domain, count) in [
        ([0x11u8; 32], noise::DOMAIN_S, 640 * 16),
        ([0x22; 32], noise::DOMAIN_E, 640 * 16),
        ([0x5a; 32], noise::DOMAIN_SP, 16 * 640),
        ([0x5a; 32], noise::DOMAIN_EP, 16 * 640),
        ([0x5a; 32], noise::DOMAIN_EPP, 16 * 16),
    ] {
        assert_eq!(noise::sample(&seed, domain, count), ref_sample(&seed, domain, count));
    }
}

#[test]
fn matrix_products_match_reference_and_wrapping_variant() {
    let a = lwe::expand_a(&[0u8; 32]);
    let s = noise::sample_matrix(&[0x11; 32], noise::DOMAIN_S, 640, 16);
    let prod = a.mul(&s).unwrap();
    assert_eq!(
        prod.coeffs(),
        ref_matmul(a.coeffs(), 640, 640, s.coeffs(), 16).as_slice()
    );
    assert_eq!(
        prod.coeffs(),
        wrapping_u16_matmul(a.coeffs(), 640, 640, s.coeffs(), 16).as_slice()
    );
    let sp = noise::sample_matrix(&[0x5a; 32], noise::DOMAIN_SP, 16, 640);
    let u = sp.mul(&a).unwrap();
    assert_eq!(u.coeffs(), ref_matmul(sp.coeffs(), 16, 640, a.coeffs(), 640).as_slice());
}

#[test]
fn full_kem_matches_reference_pipeline() {
    // B, U, V recalculate cu referinta independenta si comparate octet cu octet.
    let sk = base_sk();
    let pk = sk.public_key();
    let a = ref_matmul(
        lwe::expand_a(&[0u8; 32]).coeffs(),
        640,
        640,
        &ref_sample(&[0x11; 32], b"S", 10240),
        16,
    );
    let e = ref_sample(&[0x22; 32], b"E", 10240);
    let b: Vec<u16> = a.iter().zip(&e).map(|(&x, &y)| (x + y) & 0x7fff).collect();
    assert_eq!(pk.b().coeffs(), b.as_slice());

    let mu = [0x44u8; 32];
    let g = ahpq::primitives::sha3_512(&[&mu, &pk.hash()]);
    let coin: [u8; 32] = g[32..].try_into().unwrap();
    let sp = ref_sample(&coin, b"Sp", 10240);
    let ep = ref_sample(&coin, b"Ep", 10240);
    let epp = ref_sample(&coin, b"Epp", 256);
    let u: Vec<u16> = ref_matmul(&sp, 16, 640, pk.a().coeffs(), 640)
        .iter()
        .zip(&ep)
        .map(|(&x, &y)| (x + y) & 0x7fff)
        .collect();
    let mut v: Vec<u16> = ref_matmul(&sp, 16, 640, &b, 16)
        .iter()
        .zip(&epp)
        .map(|(&x, &y)| (x + y) & 0x7fff)
        .collect();
    for (i, c) in v.iter_mut().enumerate() {
        let bit = (mu[i / 8] >> (7 - (i % 8))) & 1;
        *c = (*c + 16384 * u16::from(bit)) & 0x7fff;
    }
    let (ct, _) = lattice::encapsulate_det(pk, &Secret::new(mu)).unwrap();
    assert_eq!(ct.u().coeffs(), u.as_slice());
    assert_eq!(ct.v().coeffs(), v.as_slice());
}

#[test]
fn w_identity_cancels_s_prime_a_s_on_small_matrices() {
    // W = V - U*S = 16384*M + (S'E - E'S + E'') pe dimensiuni mici.
    let a = Matrix::from_coeffs(4, 4, (0..16).map(|i| (i * 2731 + 7) as u16 & 0x7fff).collect()).unwrap();
    let s = Matrix::from_coeffs(4, 2, vec![1, 32767, 2, 0, 32766, 3, 0, 1]).unwrap();
    let e = Matrix::from_coeffs(4, 2, vec![0, 1, 32767, 2, 1, 0, 32765, 4]).unwrap();
    let mut b = a.mul(&s).unwrap();
    b.add_assign(&e).unwrap();
    let sp = Matrix::from_coeffs(2, 4, vec![1, 0, 32767, 2, 3, 32766, 1, 0]).unwrap();
    let ep = Matrix::from_coeffs(2, 4, vec![2, 32767, 0, 1, 0, 1, 1, 32767]).unwrap();
    let epp = Matrix::from_coeffs(2, 2, vec![1, 32767, 0, 2]).unwrap();
    let m = Matrix::from_coeffs(2, 2, vec![1, 0, 0, 1]).unwrap();
    let mut u = sp.mul(&a).unwrap();
    u.add_assign(&ep).unwrap();
    let mut v = sp.mul(&b).unwrap();
    v.add_assign(&epp).unwrap();
    v.add_scaled_bits(&m).unwrap();
    let w = v.sub(&u.mul(&s).unwrap()).unwrap();
    let mut expected = sp.mul(&e).unwrap().sub(&ep.mul(&s).unwrap()).unwrap();
    expected.add_assign(&epp).unwrap();
    expected.add_scaled_bits(&m).unwrap();
    assert_eq!(w.coeffs(), expected.coeffs());
}

// --- Decodare -----------------------------------------------------------------

#[test]
fn decode_thresholds_and_bit_order() {
    for (w, bit) in [
        (0u16, 0u8),
        (8191, 0),
        (8192, 1),
        (16384, 1),
        (24575, 1),
        (24576, 0),
        (32767, 0),
    ] {
        assert_eq!(lwe::decode_coeff(w), bit);
    }
    for (byte_index, value, row, col) in [
        (0usize, 0x80u8, 0usize, 0usize),
        (0, 0x01, 0, 7),
        (1, 0x01, 0, 15),
        (2, 0x80, 1, 0),
    ] {
        let mut mu = [0u8; 32];
        mu[byte_index] = value;
        let m = lwe::mu_to_bits(&mu);
        assert_eq!(m.get(row, col), 1, "mu[{byte_index}] = {value:#x}");
        assert_eq!(m.coeffs().iter().filter(|&&c| c == 1).count(), 1);
    }
}

#[test]
fn roundtrips_over_many_independent_seeds() {
    let mut rng = OsRandom;
    let mut failures = 0;
    let runs = 48;
    for _ in 0..runs {
        let sk = lattice::keygen(random_array(&mut rng).unwrap(), &mut rng).unwrap();
        let (ct, k) = lattice::encapsulate(sk.public_key(), &mut rng).unwrap();
        if lattice::decapsulate(&sk, &ct).unwrap().expose() != k.expose() {
            failures += 1;
        }
    }
    // Inregistram esecurile fara a le ascunde; absenta lor nu demonstreaza o
    // probabilitate de esec astronomic de mica.
    println!("roundtrip failures: {failures}/{runs}");
    assert_eq!(failures, 0);
}

// --- Erori publice de parsare ------------------------------------------------

#[test]
fn malformed_lwe_encodings_are_public_errors_without_panic() {
    let sk = base_sk();
    let (ct, _) = lattice::encapsulate_det(sk.public_key(), &Secret::new([0x44; 32])).unwrap();
    let good = ct.to_bytes();
    assert!(Ciphertext::from_bytes(&good[..good.len() - 1]).is_err()); // lungime impara
    assert!(Ciphertext::from_bytes(&good[..good.len() - 2]).is_err()); // trunchiat
    let mut long = good.clone();
    long.extend_from_slice(&[0, 0]);
    assert!(Ciphertext::from_bytes(&long).is_err()); // prea mare
    let mut high = good.clone();
    high[1] |= 0x80; // coeficient >= q
    assert!(Ciphertext::from_bytes(&high).is_err());
    assert!(Ciphertext::from_bytes(&[]).is_err());

    let pk = sk.public_key().as_bytes().to_vec();
    assert!(PublicKey::from_bytes(&pk[..pk.len() - 1]).is_err());
    let mut bad = pk.clone();
    bad[33] |= 0x80;
    assert!(PublicKey::from_bytes(&bad).is_err());
    assert_eq!(PublicKey::from_bytes(&pk).unwrap().hash(), sk.public_key().hash());
}
