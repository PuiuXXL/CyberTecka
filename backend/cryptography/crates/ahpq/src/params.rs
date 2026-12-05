//! Constante normative ale profilului `AHPQ2-LAB-2` (README §3).
//!
//! Schimbarea oricarei valori de aici cere un alt identificator de suita si
//! vectori noi. Valorile de timp si de volum sunt alegeri de laborator, nu
//! limite demonstrate.

use std::time::Duration;

// --- Identificare -----------------------------------------------------------

/// Octetii ASCII `AHP2`.
pub const MAGIC: [u8; 4] = *b"AHP2";
/// Versiunea protocolului.
pub const VERSION: u16 = 2;
/// Identificatorul suitei. Nu exista negociere sau fallback la suite=1.
pub const SUITE: u16 = 2;
/// Numele suitei.
pub const SUITE_NAME: &str = "AHPQ2-LAB-2";

// --- LWE --------------------------------------------------------------------

/// Dimensiunea LWE `n = m`.
pub const N: usize = 640;
/// Latimea blocului secret.
pub const K: usize = 16;
/// Modulul `q = 2^15` (inel, nu corp: q nu este prim).
pub const Q: u32 = 32768;
/// Masca pentru reducerea mod q.
pub const Q_MASK: u16 = 0x7fff;
/// Parametrul CBD (eta = 12, varianta 6).
pub const ETA: usize = 12;
/// `q/2`, factorul de codificare al bitilor lui mu.
pub const HALF_Q: u16 = 16384;

/// Seed-uri, z, mu: fiecare 32 de octeti.
pub const SEED_LEN: usize = 32;
/// K_LWE si rezultatul X25519.
pub const SHARED_LEN: usize = 32;
/// Hash transcript / PRK / traffic secret / Finished.
pub const HASH_LEN: usize = 48;
/// Cheie AES-256.
pub const AES_KEY_LEN: usize = 32;
/// IV / nonce AES-GCM.
pub const IV_LEN: usize = 12;
/// Tag GCM.
pub const GCM_TAG_LEN: usize = 16;
/// `session_id`.
pub const SESSION_ID_LEN: usize = 32;
/// `transaction_id`.
pub const TRANSACTION_ID_LEN: usize = 16;
/// Cheie publica X25519 (RFC 7748).
pub const X25519_LEN: usize = 32;
/// Identitatea unui nod: SHA-256 al certificatului leaf DER.
pub const IDENTITY_LEN: usize = 32;

/// Octeti de iesire SHAKE256 pentru matricea A (800 KiB).
pub const A_BYTES: usize = N * N * 2;
/// Serializarea unei matrice 640x16 sau 16x640.
pub const NK_BYTES: usize = N * K * 2;
/// Serializarea unei matrice 16x16.
pub const KK_BYTES: usize = K * K * 2;
/// `pk = seed_A || serialize(B)`.
pub const PK_BYTES: usize = SEED_LEN + NK_BYTES;
/// `ct = serialize(U) || serialize(V)`.
pub const CT_BYTES: usize = NK_BYTES + KK_BYTES;

// --- Framing ----------------------------------------------------------------

/// Payload maxim de aplicatie.
pub const MAX_APP_PAYLOAD: usize = 16384;
/// Corp plaintext maxim cu padding (rotunjirea lui 4 + 16384 la 512).
pub const MAX_PLAINTEXT: usize = 16896;
/// `frame_len` maxim (dupa prefixul de lungime).
pub const MAX_FRAME_LEN: usize = 65536;
/// Prefixul exterior `BE32(frame_len)`.
pub const FRAME_PREFIX_LEN: usize = 4;
/// Header-ul unui record AES-GCM.
pub const RECORD_HEADER_LEN: usize = 66;
/// Partea fixa a envelope-ului de control, inainte de body.
pub const CONTROL_FIXED_LEN: usize = 78;
/// HMAC-SHA384 peste envelope.
pub const CONTROL_TAG_LEN: usize = 48;
/// Blocul de padding.
pub const PADDING_BLOCK: usize = 512;

/// Body INIT: `seed_A || padding:u16 || B || P_A`.
pub const INIT_BODY_LEN: usize = SEED_LEN + 2 + NK_BYTES + X25519_LEN;
/// Body RESPONSE: `U || V || P_B`.
pub const RESPONSE_BODY_LEN: usize = NK_BYTES + KK_BYTES + X25519_LEN;
/// Body KEY_CONFIRM_A/B, REKEY_COMMIT, COMMIT_ACK.
pub const CONFIRM_BODY_LEN: usize = HASH_LEN;

// --- Bugete (README §10.4) --------------------------------------------------

/// Record-uri maxime per cheie directionala/generatie.
pub const MAX_RECORDS_PER_KEY: u64 = 1 << 16;
/// Octeti de plaintext AEAD maximi per cheie directionala/generatie.
pub const MAX_BYTES_PER_KEY: u64 = 1 << 26;
/// Rezerva de octeti pentru KEY_UPDATE.
pub const KEY_UPDATE_RESERVE_BYTES: u64 = 512;
/// Record-uri respinse maxime pe conexiune; a 32-a respingere inchide.
pub const MAX_REJECTED_RECORDS: u32 = 32;
/// Coada de scriere maxima, inclusiv frame-ul partial transmis.
pub const WRITE_QUEUE_LIMIT: usize = 1 << 20;

// --- Timp (ceas monoton local) ----------------------------------------------

/// Termenul tranzactiei AHPQ.
pub const TRANSACTION_TIMEOUT: Duration = Duration::from_secs(10);
/// Handshake mTLS.
pub const MTLS_TIMEOUT: Duration = Duration::from_secs(10);
/// Asteptarea/pregatirea INIT initial; pregatirea INIT la rekey.
pub const INIT_TIMEOUT: Duration = Duration::from_secs(10);
/// Frame incomplet, de la primul octet.
pub const FRAME_TIMEOUT: Duration = Duration::from_secs(10);
/// Recuperarea RX dupa un record respins.
pub const RX_STALL_TIMEOUT: Duration = Duration::from_secs(10);

/// Interval orientativ pentru ratchet-ul simetric TX.
pub const DEFAULT_RATCHET_INTERVAL: Duration = Duration::from_secs(5);
/// Interval orientativ pentru Full Hybrid Rekey (numai Alice).
pub const DEFAULT_REKEY_INTERVAL: Duration = Duration::from_secs(60);
/// Volum AEAD trimis de Alice intr-o epoca dupa care initiaza rekey.
pub const DEFAULT_REKEY_BYTES: u64 = 1 << 28;

// --- Etichete TLS-Exporter (README §8.2) ------------------------------------

/// Exporter pentru valoarea publica de legare la conexiune.
pub const EXPORTER_BINDING_LABEL: &[u8] = b"EXPORTER-AHPQ2-LAB-2-binding";
/// Exporter pentru secretul cheilor MAC de control.
pub const EXPORTER_CONTROL_LABEL: &[u8] = b"EXPORTER-AHPQ2-LAB-2-control";
/// Lungimea contextului exporterilor: `BE16(2) || BE16(2) || id_A || id_B`.
pub const EXPORTER_CONTEXT_LEN: usize = 4 + 2 * IDENTITY_LEN;
/// Lungimea lui `B_conn`.
pub const BINDING_LEN: usize = 32;
/// Lungimea lui `E_control`.
pub const CONTROL_SECRET_LEN: usize = 48;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_sizes_match_readme() {
        assert_eq!(A_BYTES, 819_200);
        assert_eq!(NK_BYTES, 20_480);
        assert_eq!(KK_BYTES, 512);
        assert_eq!(PK_BYTES, 20_512);
        assert_eq!(CT_BYTES, 20_992);
        assert_eq!(INIT_BODY_LEN, 20_546);
        assert_eq!(RESPONSE_BODY_LEN, 21_024);
        assert_eq!(EXPORTER_CONTEXT_LEN, 68);
        assert_eq!(
            MAX_PLAINTEXT,
            (4 + MAX_APP_PAYLOAD).div_ceil(PADDING_BLOCK) * PADDING_BLOCK
        );
        assert_eq!(4 + 2 + 2 + 1 + 32 + 8 + 8 + 16 + 1 + 4, CONTROL_FIXED_LEN);
        assert_eq!(4 + 2 + 2 + 32 + 8 + 1 + 4 + 8 + 1 + 4, RECORD_HEADER_LEN);
    }
}
