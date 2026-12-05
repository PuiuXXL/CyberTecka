//! Fuzz pentru toate parserele publice: fara panica, overflow, alocari
//! nebounded sau bucle nebounded.

#![no_main]

use ahpq::channel::record;
use ahpq::frame::{Frame, FrameClass, FrameDecoder};
use ahpq::handshake::control;
use ahpq::lattice::{Ciphertext, PublicKey};
use ahpq::secret::Secret;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut d = FrameDecoder::new();
    d.push(data);
    while let Ok(Some(f)) = d.next_frame() {
        let _ = control::open(&f, &Secret::new([0u8; 48]));
        if let Ok(h) = record::parse_record(&f) {
            let _ = record::check_length_policy(h.ciphertext_len, ahpq::Padding::Block512);
            let _ = record::open(&Secret::new([0u8; 32]), &Secret::new([0u8; 12]), &h, &f);
        }
    }
    if let Ok(env) = control::parse_envelope(data) {
        let _ = control::parse_init_body(env.body);
        let _ = control::parse_response_body(env.body);
        let _ = control::parse_confirm_body(env.body);
    }
    let _ = control::parse_init_body(data);
    let _ = control::parse_response_body(data);
    let _ = Ciphertext::from_bytes(data);
    let _ = PublicKey::from_bytes(data);
    let _ = record::parse_plaintext(data, ahpq::Padding::None, ahpq::RecordType::Application);
    if data.len() < 65536
        && let Ok(f) = Frame::new(FrameClass::Record, data.to_vec())
    {
        let _ = record::parse_record(&f);
    }
});
