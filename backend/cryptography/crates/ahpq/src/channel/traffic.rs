//! Stare TX/RX directionala, secvente si bugete (README §10.2-§10.4).
//!
//! Cheia si IV-ul sunt fixe pe `(session_id, epoch, direction, generation)`.
//! Secventa porneste de la 0, independent in fiecare directie si generatie;
//! fiecare record (inclusiv KEY_UPDATE/CLOSE) consuma un numar. Secventa se
//! rezerva inainte de criptare. Starea nu este clonabila: exista un singur
//! emitator per directie.

use std::time::Instant;

use zeroize::Zeroizing;

use super::record::{self, RecordHeader};
use crate::error::{Error, Result};
use crate::frame::Frame;
use crate::handshake::kdf::derive_key_iv;
use crate::params::{
    AES_KEY_LEN, HASH_LEN, IV_LEN, KEY_UPDATE_RESERVE_BYTES, MAX_BYTES_PER_KEY, MAX_RECORDS_PER_KEY, SESSION_ID_LEN,
};
use crate::rng::SecureRandom;
use crate::secret::Secret;
use crate::types::{Direction, Padding, RecordType};

/// Bugetele per cheie directionala/generatie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Record-uri maxime (implicit 2^16).
    pub max_records: u64,
    /// Octeti de plaintext AEAD maximi (implicit 2^26), inclusiv prefixul si padding-ul.
    pub max_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_records: MAX_RECORDS_PER_KEY,
            max_bytes: MAX_BYTES_PER_KEY,
        }
    }
}

impl Limits {
    /// Verifica ca limitele configurate nu depasesc pragurile profilului.
    pub fn validate(&self) -> Result<()> {
        if self.max_records < 2 || self.max_records > MAX_RECORDS_PER_KEY {
            return Err(Error::Config("max_records must be in [2, 2^16]"));
        }
        if self.max_bytes < 2 * KEY_UPDATE_RESERVE_BYTES || self.max_bytes > MAX_BYTES_PER_KEY {
            return Err(Error::Config("max_bytes must be in [1024, 2^26]"));
        }
        Ok(())
    }
}

/// `T[d,g]`, `K[d,g]`, `IV[d,g]` pentru o generatie.
pub struct TrafficKeys {
    generation: u32,
    secret: Secret<HASH_LEN>,
    key: Secret<AES_KEY_LEN>,
    iv: Secret<IV_LEN>,
}

impl TrafficKeys {
    /// Deriva K/IV din `T[d,g]`.
    pub fn derive(
        secret: Secret<HASH_LEN>,
        th: &[u8; HASH_LEN],
        epoch: u64,
        dir: Direction,
        generation: u32,
    ) -> Result<Self> {
        let (key, iv) = derive_key_iv(&secret, th, epoch, dir, generation)?;
        Ok(Self {
            generation,
            secret,
            key,
            iv,
        })
    }

    /// Generatia.
    #[must_use]
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// `T[d,g]`.
    #[must_use]
    pub fn secret(&self) -> &Secret<HASH_LEN> {
        &self.secret
    }

    /// `K[d,g]`.
    #[must_use]
    pub fn key(&self) -> &Secret<AES_KEY_LEN> {
        &self.key
    }

    /// `IV[d,g]`.
    #[must_use]
    pub fn iv(&self) -> &Secret<IV_LEN> {
        &self.iv
    }
}

/// Contextul public al record-urilor unei epoci.
#[derive(Clone, Copy, Debug)]
pub struct RecordContext<'a> {
    /// `session_id`.
    pub session_id: &'a [u8; SESSION_ID_LEN],
    /// `epoch`.
    pub epoch: u64,
    /// Politica de padding a sesiunii.
    pub padding: Padding,
}

/// Starea emitatorului intr-o directie.
pub struct TxState {
    pub(crate) dir: Direction,
    pub(crate) keys: TrafficKeys,
    pub(crate) next_seq: u64,
    pub(crate) records: u64,
    pub(crate) bytes: u64,
    pub(crate) rotated_at: Instant,
}

impl TxState {
    /// Generatia 0 a unei epoci noi.
    pub fn new(dir: Direction, keys: TrafficKeys, now: Instant) -> Self {
        Self {
            dir,
            keys,
            next_seq: 0,
            records: 0,
            bytes: 0,
            rotated_at: now,
        }
    }

    /// Generatia curenta.
    #[must_use]
    pub fn generation(&self) -> u32 {
        self.keys.generation
    }

    /// Urmatoarea secventa.
    #[must_use]
    pub fn next_sequence(&self) -> u64 {
        self.next_seq
    }

    /// Momentul ultimei rotatii (sau al activarii epocii).
    #[must_use]
    pub fn rotated_at(&self) -> Instant {
        self.rotated_at
    }

    /// `true` daca un record de `pt_len` octeti incape; cu `reserve`, ramane
    /// loc si pentru un KEY_UPDATE (un record si 512 octeti).
    #[must_use]
    pub fn fits(&self, pt_len: usize, reserve: bool, limits: &Limits) -> bool {
        let (extra_records, extra_bytes) = if reserve { (1, KEY_UPDATE_RESERVE_BYTES) } else { (0, 0) };
        self.records + 1 + extra_records <= limits.max_records
            && self.bytes + pt_len as u64 + extra_bytes <= limits.max_bytes
    }

    /// Construieste, rezerva secventa si cripteaza un record.
    ///
    /// Bugetul trebuie verificat de apelant (`fits`). Daca scrierea esueaza
    /// dupa criptare, conexiunea se inchide: starea nu se reutilizeaza.
    pub fn seal(
        &mut self,
        ctx: &RecordContext<'_>,
        record_type: RecordType,
        payload: &[u8],
        rng: &mut dyn SecureRandom,
        limits: &Limits,
    ) -> Result<Frame> {
        let pt = record::build_plaintext(payload, ctx.padding, rng)?;
        if !self.fits(pt.len(), false, limits) {
            return Err(Error::Limit("TX key budget exhausted"));
        }
        let sequence = self.next_seq;
        self.next_seq = self.next_seq.checked_add(1).ok_or(Error::Limit("sequence exhausted"))?;
        self.records += 1;
        self.bytes += pt.len() as u64;
        let header = RecordHeader {
            session_id: *ctx.session_id,
            epoch: ctx.epoch,
            direction: self.dir,
            generation: self.keys.generation,
            sequence,
            record_type,
            ciphertext_len: pt.len() as u32,
        };
        record::seal(&self.keys.key, &self.keys.iv, &header, &pt)
    }

    /// Carlig de test: sare la o generatie data (ambele noduri trebuie sa il aplice).
    #[cfg(feature = "test-hooks")]
    pub fn force_generation(&mut self, th: &[u8; HASH_LEN], epoch: u64, generation: u32) -> Result<()> {
        let t = crate::handshake::kdf::next_traffic_secret(&self.keys.secret, th, epoch, self.dir, generation)?;
        self.keys = TrafficKeys::derive(t, th, epoch, self.dir, generation)?;
        self.next_seq = 0;
        self.records = 0;
        self.bytes = 0;
        Ok(())
    }

    /// Carlig de test: consuma artificial bugetul.
    #[cfg(feature = "test-hooks")]
    pub fn force_usage(&mut self, records: u64, bytes: u64) {
        self.records = records;
        self.bytes = bytes;
    }
}

/// Starea receptorului intr-o directie.
pub struct RxState {
    pub(crate) dir: Direction,
    pub(crate) keys: TrafficKeys,
    pub(crate) expected_seq: u64,
    pub(crate) records: u64,
    pub(crate) bytes: u64,
}

impl RxState {
    /// Generatia 0 a unei epoci noi.
    pub fn new(dir: Direction, keys: TrafficKeys) -> Self {
        Self {
            dir,
            keys,
            expected_seq: 0,
            records: 0,
            bytes: 0,
        }
    }

    /// Generatia curenta.
    #[must_use]
    pub fn generation(&self) -> u32 {
        self.keys.generation
    }

    /// Secventa asteptata.
    #[must_use]
    pub fn expected_sequence(&self) -> u64 {
        self.expected_seq
    }

    /// Verificarile dinaintea AEAD: session, epoch, directie, generatie, secventa.
    #[must_use]
    pub fn matches(&self, h: &RecordHeader, session_id: &[u8; SESSION_ID_LEN], epoch: u64) -> bool {
        &h.session_id == session_id
            && h.epoch == epoch
            && h.direction == self.dir
            && h.generation == self.keys.generation
            && h.sequence == self.expected_seq
    }

    /// Verifica tag-ul GCM si decripteaza, fara a modifica starea.
    pub fn open(&self, h: &RecordHeader, frame: &Frame) -> Result<Zeroizing<Vec<u8>>> {
        record::open(&self.keys.key, &self.keys.iv, h, frame)
    }

    /// `true` daca un record autentic de `pt_len` octeti respecta bugetul.
    #[must_use]
    pub fn within_budget(&self, pt_len: usize, limits: &Limits) -> bool {
        self.records < limits.max_records && self.bytes + pt_len as u64 <= limits.max_bytes
    }

    /// Avanseaza contoarele dupa un record autentic si semantic valid.
    pub fn accept(&mut self, pt_len: usize) {
        self.expected_seq += 1;
        self.records += 1;
        self.bytes += pt_len as u64;
    }

    /// Carlig de test: sare la o generatie data (ambele noduri trebuie sa il aplice).
    #[cfg(feature = "test-hooks")]
    pub fn force_generation(&mut self, th: &[u8; HASH_LEN], epoch: u64, generation: u32) -> Result<()> {
        let t = crate::handshake::kdf::next_traffic_secret(&self.keys.secret, th, epoch, self.dir, generation)?;
        self.keys = TrafficKeys::derive(t, th, epoch, self.dir, generation)?;
        self.expected_seq = 0;
        self.records = 0;
        self.bytes = 0;
        Ok(())
    }
}
