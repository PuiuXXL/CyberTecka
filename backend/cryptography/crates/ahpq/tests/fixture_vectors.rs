//! Comparatie octet cu octet cu fixture-urile complete
//! `tests/vectors/AHPQ2-LAB-2-vectors.json`, generate de referinta Python
//! independenta (`tools/reference/ahpq_ref.py`) si verificate separat cu
//! Node/OpenSSL pentru AES-GCM, X25519 si HKDF.

use ahpq::channel::record::{self, RecordHeader};
use ahpq::handshake::{ConnectionContext, ControlHeader, X25519Ephemeral, auth, confirm, control, kdf};
use ahpq::lattice::{self, Ciphertext, lwe, noise};
use ahpq::primitives::{sha3_256, sha3_512};
use ahpq::protocol::rekey::{self, InitJob};
use ahpq::rng::SecureRandom;
use ahpq::secret::Secret;
use ahpq::{Direction, Op, Padding, RecordType, Role, Step};
use serde_json::Value;

fn fixtures() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/AHPQ2-LAB-2-vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("fixture file")).unwrap()
}

fn b(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn a<const L: usize>(v: &Value) -> [u8; L] {
    b(v).try_into().unwrap()
}

fn coeffs(v: &Value) -> Vec<u16> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_u64().unwrap() as u16)
        .collect()
}

struct FillByte(u8);
impl SecureRandom for FillByte {
    fn fill(&mut self, dest: &mut [u8]) -> ahpq::Result<()> {
        dest.fill(self.0);
        Ok(())
    }
}

#[test]
fn lattice_fixtures() {
    let v = fixtures();
    let i = &v["inputs"];
    let l = &v["lattice"];
    let seed_a = a::<32>(&i["seed_A"]);
    let a_mat = lwe::expand_a(&seed_a);
    assert_eq!(&a_mat.coeffs()[..16], coeffs(&l["A_first16"]).as_slice());
    assert_eq!(sha3_256(&[&a_mat.encode()]).to_vec(), b(&l["A_sha3_256"]));
    let s = noise::sample(&a(&i["seed_S"]), noise::DOMAIN_S, 640 * 16);
    let e = noise::sample(&a(&i["seed_E"]), noise::DOMAIN_E, 640 * 16);
    assert_eq!(&s[..16], coeffs(&l["S_first16"]).as_slice());
    assert_eq!(&e[..16], coeffs(&l["E_first16"]).as_slice());

    let (pk, s_mat) = lwe::keygen_det(seed_a, &Secret::new(a(&i["seed_S"])), &Secret::new(a(&i["seed_E"]))).unwrap();
    assert_eq!(sha3_256(&[&s_mat.encode()]).to_vec(), b(&l["S_sha3_256"]));
    assert_eq!(pk.as_bytes(), b(&l["pk"]).as_slice());

    let mu = a::<32>(&i["mu"]);
    let g = sha3_512(&[&mu, &pk.hash()]);
    assert_eq!(g.to_vec(), b(&l["g"]));
    let coin = a::<32>(&l["coin_seed"]);
    assert_eq!(&g[32..], &coin);
    assert_eq!(
        &noise::sample(&coin, noise::DOMAIN_SP, 16)[..],
        coeffs(&l["Sp_first16"]).as_slice()
    );
    assert_eq!(
        &noise::sample(&coin, noise::DOMAIN_EP, 16)[..],
        coeffs(&l["Ep_first16"]).as_slice()
    );
    assert_eq!(
        &noise::sample(&coin, noise::DOMAIN_EPP, 16)[..],
        coeffs(&l["Epp_first16"]).as_slice()
    );

    let (ct, k) = lattice::encapsulate_det(&pk, &Secret::new(mu)).unwrap();
    assert_eq!(ct.to_bytes(), b(&l["ct"]));
    assert_eq!(k.expose().to_vec(), b(&l["K_LWE"]));
    let w = ct.v().sub(&ct.u().mul(&s_mat).unwrap()).unwrap();
    assert_eq!(&w.coeffs()[..16], coeffs(&l["W_first16"]).as_slice());
    assert_eq!(lwe::decrypt(&s_mat, &ct).unwrap().expose().to_vec(), b(&l["mu_prime"]));

    let sk = lattice::keygen_det(
        seed_a,
        &Secret::new(a(&i["seed_S"])),
        &Secret::new(a(&i["seed_E"])),
        Secret::new(a(&i["z"])),
    )
    .unwrap();
    assert_eq!(
        lattice::decapsulate(&sk, &ct).unwrap().expose().to_vec(),
        b(&l["K_LWE"])
    );
    let neg = &v["lattice_negative"];
    let ct_bad = Ciphertext::from_bytes(&b(&neg["ct"])).unwrap();
    assert_eq!(
        lwe::decrypt(&s_mat, &ct_bad).unwrap().expose().to_vec(),
        b(&neg["mu_prime"])
    );
    assert_eq!(
        lattice::decapsulate(&sk, &ct_bad).unwrap().expose().to_vec(),
        b(&neg["K_LWE_implicit"])
    );
}

fn conn(v: &Value) -> ConnectionContext {
    let i = &v["inputs"];
    ConnectionContext::from_exported(
        a(&i["id_A"]),
        a(&i["id_B"]),
        &a(&i["B_conn"]),
        Secret::new(a(&i["E_control"])),
    )
    .unwrap()
}

#[test]
fn connection_and_x25519_fixtures() {
    let v = fixtures();
    let i = &v["inputs"];
    let c = &v["connection"];
    assert_eq!(
        auth::exporter_context(&a(&i["id_A"]), &a(&i["id_B"])).to_vec(),
        b(&c["export_ctx"])
    );
    let ctx = conn(&v);
    assert_eq!(ctx.binding_hash().to_vec(), b(&c["binding_hash"]));
    assert_eq!(ctx.control_key(Role::Alice).expose().to_vec(), b(&c["auth_A"]));
    assert_eq!(ctx.control_key(Role::Bob).expose().to_vec(), b(&c["auth_B"]));

    let xa = X25519Ephemeral::from_secret(&Secret::new(a(&i["x25519_a"])));
    let xb = X25519Ephemeral::from_secret(&Secret::new(a(&i["x25519_b"])));
    assert_eq!(xa.public().to_vec(), b(&v["x25519"]["P_A"]));
    assert_eq!(xb.public().to_vec(), b(&v["x25519"]["P_B"]));
    assert_eq!(
        xa.agree(&a(&v["x25519"]["P_B"])).unwrap().expose().to_vec(),
        b(&v["x25519"]["X"])
    );
}

/// Cele sase frame-uri de control, reproduse prin pasii reali ai tranzactiei.
#[test]
fn six_control_frames_and_schedule_fixtures() {
    let v = fixtures();
    let i = &v["inputs"];
    let s = &v["schedule"];
    let ctx = conn(&v);
    let header = ControlHeader {
        op: Op::Init,
        session_id: a(&i["session_id"]),
        base_epoch: 0,
        target_epoch: 0,
        transaction_id: a(&i["transaction_id"]),
    };
    let frames: Vec<Vec<u8>> = v["control_frames"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| b(&f["frame"]))
        .collect();

    let prepared = InitJob::from_parts(
        header,
        Padding::None,
        a(&i["seed_A"]),
        Secret::new(a(&i["seed_S"])),
        Secret::new(a(&i["seed_E"])),
        Secret::new(a(&i["z"])),
        Secret::new(a(&i["x25519_a"])),
    )
    .compute()
    .unwrap();
    let e1 = prepared.envelope().to_vec();
    assert_eq!(e1, b(&s["E1"]));
    assert_eq!(
        control::seal(&e1, ctx.control_key(Role::Alice)).unwrap().encode(),
        frames[0]
    );

    let init = control::parse_init_body(control::parse_envelope(&e1).unwrap().body).unwrap();
    let (bob, e2) = rekey::bob_respond_det(
        &ctx,
        &header,
        init,
        &e1,
        &Secret::new(a(&i["mu"])),
        &Secret::new(a(&i["x25519_b"])),
    )
    .unwrap();
    assert_eq!(e2, b(&s["E2"]));
    assert_eq!(
        control::seal(&e2, ctx.control_key(Role::Bob)).unwrap().encode(),
        frames[1]
    );

    let resp = control::parse_response_body(control::parse_envelope(&e2).unwrap().body).unwrap();
    let (alice, fin_a) = prepared.into_waiting().on_response(&ctx, resp, &e2).unwrap();
    assert_eq!(fin_a.to_vec(), b(&v["confirm"]["finished_A"]));
    let seal = |step: Step, body: &[u8], sender: Role| {
        control::seal(
            &control::encode_envelope(&header, step, body).unwrap(),
            ctx.control_key(sender),
        )
        .unwrap()
        .encode()
    };
    assert_eq!(seal(Step::KeyConfirmA, &fin_a, Role::Alice), frames[2]);
    let (bob, fin_b) = bob.on_confirm_a(&fin_a).unwrap();
    assert_eq!(seal(Step::KeyConfirmB, &fin_b, Role::Bob), frames[3]);
    let (alice, commit) = alice.on_confirm_b(&fin_b).unwrap();
    assert_eq!(seal(Step::Commit, &commit, Role::Alice), frames[4]);
    let (confirmed_b, ack) = bob.on_commit(&commit).unwrap();
    assert_eq!(seal(Step::CommitAck, &ack, Role::Bob), frames[5]);
    let confirmed_a = alice.on_ack(&ack).unwrap();
    assert_eq!((confirmed_a.epoch(), confirmed_b.epoch()), (0, 0));

    // Schedule-ul complet, recalculat explicit.
    let th: [u8; 48] = a(&s["TH"]);
    let k_lwe = Secret::new(a(&v["lattice"]["K_LWE"]));
    let x = Secret::new(a(&v["x25519"]["X"]));
    assert_eq!(kdf::combine(&k_lwe, &x, &th).expose().to_vec(), b(&s["PRK"]));
    let sched = kdf::derive_schedule(k_lwe, x, th, 0).unwrap();
    for (got, name) in [
        (&sched.traffic.t_ab, "T_AB_0"),
        (&sched.traffic.t_ba, "T_BA_0"),
        (&sched.confirm.f_a, "F_A"),
        (&sched.confirm.f_b, "F_B"),
        (&sched.confirm.c_a, "C_A"),
        (&sched.confirm.c_b, "C_B"),
    ] {
        assert_eq!(got.expose().to_vec(), b(&s[name]), "{name}");
    }
    let (k_ab0, iv_ab0) = kdf::derive_key_iv(&sched.traffic.t_ab, &th, 0, Direction::AliceToBob, 0).unwrap();
    let (k_ba0, iv_ba0) = kdf::derive_key_iv(&sched.traffic.t_ba, &th, 0, Direction::BobToAlice, 0).unwrap();
    let t_ab1 = kdf::next_traffic_secret(&sched.traffic.t_ab, &th, 0, Direction::AliceToBob, 1).unwrap();
    let (k_ab1, iv_ab1) = kdf::derive_key_iv(&t_ab1, &th, 0, Direction::AliceToBob, 1).unwrap();
    assert_eq!(k_ab0.expose().to_vec(), b(&s["K_AB_0"]));
    assert_eq!(iv_ab0.expose().to_vec(), b(&s["IV_AB_0"]));
    assert_eq!(k_ba0.expose().to_vec(), b(&s["K_BA_0"]));
    assert_eq!(iv_ba0.expose().to_vec(), b(&s["IV_BA_0"]));
    assert_eq!(t_ab1.expose().to_vec(), b(&s["T_AB_1"]));
    assert_eq!(k_ab1.expose().to_vec(), b(&s["K_AB_1"]));
    assert_eq!(iv_ab1.expose().to_vec(), b(&s["IV_AB_1"]));
    assert_eq!(
        confirm::finished_b(&sched.confirm.f_b, &th, &fin_a).to_vec(),
        b(&v["confirm"]["finished_B"])
    );
}

#[test]
fn record_fixtures() {
    let v = fixtures();
    let s = &v["schedule"];
    let sid = a::<32>(&v["inputs"]["session_id"]);
    let keys = |d: u64, g: u64| -> (Secret<32>, Secret<12>) {
        let (k, iv) = match (d, g) {
            (0, 0) => ("K_AB_0", "IV_AB_0"),
            (0, 1) => ("K_AB_1", "IV_AB_1"),
            (1, 0) => ("K_BA_0", "IV_BA_0"),
            _ => unreachable!(),
        };
        (Secret::new(a(&s[k])), Secret::new(a(&s[iv])))
    };
    let mut all: Vec<&Value> = v["records"].as_array().unwrap().iter().collect();
    all.push(&v["records_padding_512"]);
    for r in all {
        let d = r["direction"].as_u64().unwrap();
        let g = r["generation"].as_u64().unwrap();
        let (k, iv) = keys(d, g);
        let padding = if r["padding"].as_u64().unwrap() == 512 {
            Padding::Block512
        } else {
            Padding::None
        };
        let pad_byte = b(&r["padding_byte"])[0];
        let payload = b(&r["payload"]);
        let pt = record::build_plaintext(&payload, padding, &mut FillByte(pad_byte)).unwrap();
        let h = RecordHeader {
            session_id: sid,
            epoch: 0,
            direction: Direction::from_byte(d as u8).unwrap(),
            generation: g as u32,
            sequence: r["sequence"].as_u64().unwrap(),
            record_type: RecordType::from_byte(r["type"].as_u64().unwrap() as u8).unwrap(),
            ciphertext_len: pt.len() as u32,
        };
        let frame = record::seal(&k, &iv, &h, &pt).unwrap();
        assert_eq!(frame.encode(), b(&r["frame"]), "{}", r["name"]);
        // Si invers: parsare, AEAD, plaintext.
        let parsed = record::parse_record(&frame).unwrap();
        let opened = record::open(&k, &iv, &parsed, &frame).unwrap();
        assert_eq!(
            record::parse_plaintext(&opened, padding, h.record_type).unwrap(),
            payload.as_slice()
        );
    }
}
