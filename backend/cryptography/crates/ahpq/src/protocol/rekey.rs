//! Etapa 12: tranzactia in sase mesaje (README §12).
//!
//! Fiecare pas consuma starea pending anterioara si produce urmatoarea; nu
//! exista cale de intoarcere. `ConfirmedEpoch` nu poate fi construit decat de
//! ultimul pas valid al tranzactiei (Alice: ACK verificat; Bob: commit verificat).
//!
//! La fiecare schimb complet se genereaza de la zero seed_A, seed_S, seed_E, z,
//! mu, a si b. Noua IKM nu contine vechiul traffic secret.

use crate::error::{Error, Result};
use crate::handshake::confirm;
use crate::handshake::control::{self, ControlHeader, InitBody, ResponseBody};
use crate::handshake::kdf::{ConfirmKeys, EpochSchedule, InitialTraffic, derive_schedule};
use crate::handshake::transcript::transcript_hash;
use crate::handshake::{ConnectionContext, X25519Ephemeral};
use crate::lattice::{self, KemSecretKey, PublicKey};
use crate::params::{HASH_LEN, SEED_LEN, TRANSACTION_ID_LEN};
use crate::rng::{SecureRandom, random_array, random_secret};
use crate::secret::Secret;
use crate::types::{Padding, Step};

/// Materialul aleator al unui INIT, gata de calcul intr-un worker.
///
/// Nu contine stare de trafic si nici cheile de control ale conexiunii:
/// workerul intoarce numai rezultatul pentru `transaction_id`-ul sau.
pub struct InitJob {
    header: ControlHeader,
    padding: Padding,
    seed_a: [u8; SEED_LEN],
    seed_s: Secret<SEED_LEN>,
    seed_e: Secret<SEED_LEN>,
    z: Secret<32>,
    x_secret: Secret<32>,
}

impl InitJob {
    /// Genereaza independent seed_A, seed_S, seed_E, z si cheia X25519 a.
    pub fn generate(header: ControlHeader, padding: Padding, rng: &mut dyn SecureRandom) -> Result<Self> {
        Ok(Self {
            header,
            padding,
            seed_a: random_array(rng)?,
            seed_s: random_secret(rng)?,
            seed_e: random_secret(rng)?,
            z: random_secret(rng)?,
            x_secret: random_secret(rng)?,
        })
    }

    /// Construieste din valori explicite (vectori deterministi).
    #[must_use]
    pub fn from_parts(
        header: ControlHeader,
        padding: Padding,
        seed_a: [u8; SEED_LEN],
        seed_s: Secret<SEED_LEN>,
        seed_e: Secret<SEED_LEN>,
        z: Secret<32>,
        x_secret: Secret<32>,
    ) -> Self {
        Self {
            header,
            padding,
            seed_a,
            seed_s,
            seed_e,
            z,
            x_secret,
        }
    }

    /// `transaction_id`-ul tranzactiei careia ii apartine.
    #[must_use]
    pub fn transaction_id(&self) -> &[u8; TRANSACTION_ID_LEN] {
        &self.header.transaction_id
    }

    /// KeyGen LWE + X25519 + E1. Operatie scumpa, fara acces la sesiune.
    pub fn compute(self) -> Result<PreparedInit> {
        let InitJob {
            header,
            padding,
            seed_a,
            seed_s,
            seed_e,
            z,
            x_secret,
        } = self;
        let kem_sk = lattice::keygen_det(seed_a, &seed_s, &seed_e, z)?;
        drop(seed_s);
        drop(seed_e);
        let x = X25519Ephemeral::from_secret(&x_secret);
        drop(x_secret);
        let pk = kem_sk.public_key();
        let body = control::encode_init_body(pk.seed_a(), padding, pk.b(), x.public());
        let e1 = control::encode_envelope(&header, Step::Init, &body)?;
        Ok(PreparedInit {
            header,
            padding,
            kem_sk,
            x,
            e1,
        })
    }
}

impl std::fmt::Debug for InitJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitJob")
            .field("header", &self.header)
            .finish_non_exhaustive()
    }
}

/// Rezultatul unui [`InitJob`]: cheile pending ale lui Alice si E1.
pub struct PreparedInit {
    header: ControlHeader,
    padding: Padding,
    kem_sk: KemSecretKey,
    x: X25519Ephemeral,
    e1: Vec<u8>,
}

impl PreparedInit {
    /// `transaction_id`.
    #[must_use]
    pub fn transaction_id(&self) -> &[u8; TRANSACTION_ID_LEN] {
        &self.header.transaction_id
    }

    /// Octetii E1 (fara tag).
    #[must_use]
    pub fn envelope(&self) -> &[u8] {
        &self.e1
    }

    /// Padding-ul propus.
    #[must_use]
    pub fn padding(&self) -> Padding {
        self.padding
    }

    /// Trece in asteptarea RESPONSE.
    #[must_use]
    pub fn into_waiting(self) -> AliceAwaitResponse {
        AliceAwaitResponse {
            header: self.header,
            kem_sk: self.kem_sk,
            x: self.x,
            e1: self.e1,
        }
    }
}

/// Alice, WaitResponse: S, z si a pentru schimbul in curs.
pub struct AliceAwaitResponse {
    header: ControlHeader,
    kem_sk: KemSecretKey,
    x: X25519Ephemeral,
    e1: Vec<u8>,
}

impl AliceAwaitResponse {
    /// Campurile comune ale tranzactiei.
    #[must_use]
    pub fn header(&self) -> &ControlHeader {
        &self.header
    }

    /// Etapele 6-9 la Alice: decapsulare, X25519, TH, schedule, `finished_A`.
    ///
    /// S/z si a se sterg aici: nu mai sunt utile dupa decapsulare.
    pub fn on_response(
        self,
        conn: &ConnectionContext,
        resp: ResponseBody,
        e2: &[u8],
    ) -> Result<(AliceAwaitConfirmB, [u8; HASH_LEN])> {
        let AliceAwaitResponse { header, kem_sk, x, e1 } = self;
        let k_lwe = lattice::decapsulate(&kem_sk, &resp.ct)?;
        drop(kem_sk);
        let x_shared = x.agree(&resp.p_b)?;
        let th = transcript_hash(conn.id_a(), conn.id_b(), conn.binding_hash(), &e1, e2)?;
        let schedule = derive_schedule(k_lwe, x_shared, th, header.target_epoch)?;
        let fin_a = confirm::finished_a(&schedule.confirm.f_a, &th);
        Ok((
            AliceAwaitConfirmB {
                header,
                schedule,
                fin_a,
            },
            fin_a,
        ))
    }
}

/// Alice, WaitConfirmB.
pub struct AliceAwaitConfirmB {
    header: ControlHeader,
    schedule: EpochSchedule,
    fin_a: [u8; HASH_LEN],
}

impl AliceAwaitConfirmB {
    /// Campurile comune ale tranzactiei.
    #[must_use]
    pub fn header(&self) -> &ControlHeader {
        &self.header
    }

    /// Verifica `finished_B` si produce `commit_A`.
    pub fn on_confirm_b(self, fin_b: &[u8; HASH_LEN]) -> Result<(AliceAwaitAck, [u8; HASH_LEN])> {
        let th = self.schedule.traffic.th;
        let expected = confirm::finished_b(&self.schedule.confirm.f_b, &th, &self.fin_a);
        if !confirm::verify(&expected, fin_b) {
            return Err(Error::Auth("key confirmation"));
        }
        let commit = confirm::commit_a(&self.schedule.confirm.c_a, &th, &self.fin_a, fin_b);
        let EpochSchedule {
            traffic,
            confirm: ConfirmKeys { c_b, .. },
        } = self.schedule;
        Ok((
            AliceAwaitAck {
                header: self.header,
                traffic,
                c_b,
                commit,
            },
            commit,
        ))
    }
}

/// Alice, WaitAck.
pub struct AliceAwaitAck {
    header: ControlHeader,
    traffic: InitialTraffic,
    c_b: Secret<HASH_LEN>,
    commit: [u8; HASH_LEN],
}

impl AliceAwaitAck {
    /// Campurile comune ale tranzactiei.
    #[must_use]
    pub fn header(&self) -> &ControlHeader {
        &self.header
    }

    /// Verifica `ack_B`; numai acum epoca este confirmata pentru Alice.
    pub fn on_ack(self, ack: &[u8; HASH_LEN]) -> Result<ConfirmedEpoch> {
        let expected = confirm::ack_b(&self.c_b, &self.traffic.th, &self.commit);
        if !confirm::verify(&expected, ack) {
            return Err(Error::Auth("commit acknowledgement"));
        }
        Ok(ConfirmedEpoch { traffic: self.traffic })
    }
}

/// Etapele 5, 8, 9 la Bob, determinist (mu si b explicite).
pub fn bob_respond_det(
    conn: &ConnectionContext,
    header: &ControlHeader,
    init: InitBody,
    e1: &[u8],
    mu: &Secret<32>,
    x_secret: &Secret<32>,
) -> Result<(BobAwaitConfirmA, Vec<u8>)> {
    let pk = PublicKey::from_parts(init.seed_a, init.b)?;
    let (ct, k_lwe) = lattice::encapsulate_det(&pk, mu)?;
    drop(pk);
    let x_eph = X25519Ephemeral::from_secret(x_secret);
    let p_b = *x_eph.public();
    let x_shared = x_eph.agree(&init.p_a)?;
    let e2 = control::encode_envelope(header, Step::Response, &control::encode_response_body(&ct, &p_b))?;
    let th = transcript_hash(conn.id_a(), conn.id_b(), conn.binding_hash(), e1, &e2)?;
    let schedule = derive_schedule(k_lwe, x_shared, th, header.target_epoch)?;
    Ok((
        BobAwaitConfirmA {
            header: *header,
            schedule,
        },
        e2,
    ))
}

/// Etapele 5, 8, 9 la Bob: mu si b proaspete din CSPRNG. Intoarce E2.
pub fn bob_respond(
    conn: &ConnectionContext,
    header: &ControlHeader,
    init: InitBody,
    e1: &[u8],
    rng: &mut dyn SecureRandom,
) -> Result<(BobAwaitConfirmA, Vec<u8>)> {
    let mu = random_secret::<32>(rng)?;
    let b = random_secret::<32>(rng)?;
    bob_respond_det(conn, header, init, e1, &mu, &b)
}

/// Bob, WaitConfirmA.
pub struct BobAwaitConfirmA {
    header: ControlHeader,
    schedule: EpochSchedule,
}

impl BobAwaitConfirmA {
    /// Campurile comune ale tranzactiei.
    #[must_use]
    pub fn header(&self) -> &ControlHeader {
        &self.header
    }

    /// Verifica `finished_A` si produce `finished_B`.
    pub fn on_confirm_a(self, fin_a: &[u8; HASH_LEN]) -> Result<(BobAwaitCommit, [u8; HASH_LEN])> {
        let th = self.schedule.traffic.th;
        let expected = confirm::finished_a(&self.schedule.confirm.f_a, &th);
        if !confirm::verify(&expected, fin_a) {
            return Err(Error::Auth("key confirmation"));
        }
        let fin_b = confirm::finished_b(&self.schedule.confirm.f_b, &th, fin_a);
        let EpochSchedule {
            traffic,
            confirm: ConfirmKeys { c_a, c_b, .. },
        } = self.schedule;
        Ok((
            BobAwaitCommit {
                header: self.header,
                traffic,
                c_a,
                c_b,
                fin_a: *fin_a,
                fin_b,
            },
            fin_b,
        ))
    }
}

/// Bob, WaitCommit.
pub struct BobAwaitCommit {
    header: ControlHeader,
    traffic: InitialTraffic,
    c_a: Secret<HASH_LEN>,
    c_b: Secret<HASH_LEN>,
    fin_a: [u8; HASH_LEN],
    fin_b: [u8; HASH_LEN],
}

impl BobAwaitCommit {
    /// Campurile comune ale tranzactiei.
    #[must_use]
    pub fn header(&self) -> &ControlHeader {
        &self.header
    }

    /// Verifica `commit_A`, produce `ack_B`; epoca este confirmata pentru Bob.
    pub fn on_commit(self, commit: &[u8; HASH_LEN]) -> Result<(ConfirmedEpoch, [u8; HASH_LEN])> {
        let th = self.traffic.th;
        let expected = confirm::commit_a(&self.c_a, &th, &self.fin_a, &self.fin_b);
        if !confirm::verify(&expected, commit) {
            return Err(Error::Auth("commit"));
        }
        let ack = confirm::ack_b(&self.c_b, &th, commit);
        Ok((ConfirmedEpoch { traffic: self.traffic }, ack))
    }
}

/// O epoca noua confirmat valid. Se poate obtine numai din tranzitia valida.
pub struct ConfirmedEpoch {
    traffic: InitialTraffic,
}

impl ConfirmedEpoch {
    /// Numarul epocii.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.traffic.epoch
    }

    pub(crate) fn into_traffic(self) -> InitialTraffic {
        self.traffic
    }
}
