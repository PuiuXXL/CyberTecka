//! Etapa 14: masina de stari si ownership (README §12-§14).
//!
//! `Session` este sans-IO: primeste frame-uri complete si evenimente de timp,
//! produce frame-uri de trimis (in ordine) si evenimente pentru aplicatie.
//! Detine `ActiveEpoch`, cel mult o tranzactie pending (in starea curenta),
//! cheile auth_A/auth_B ale conexiunii, `rejected_records`,
//! `rx_stall_deadline` si termenele locale.
//!
//! Reguli de baza:
//! - orice eroare fatala inchide sesiunea si sterge active + pending, fara
//!   rollback si fara a trimite ceva sub chei vechi;
//! - in `Closed` orice intrare este respinsa; reconectarea creeaza alt obiect;
//! - nicio aplicatie nu se livreaza sau trimite cu o cheie neconfirmata;
//! - pregatirea/pending de full rekey suspenda initierea de record-uri TX noi.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::config::SessionConfig;
use super::epoch::ActiveEpoch;
use super::rekey::{
    self, AliceAwaitAck, AliceAwaitConfirmB, AliceAwaitResponse, BobAwaitCommit, BobAwaitConfirmA, ConfirmedEpoch,
    InitJob, PreparedInit,
};
use super::retirement::retire_old_epoch;
use crate::channel::record::{self, plaintext_len};
use crate::channel::{RecordContext, ratchet};
use crate::clock::{Clock, SystemClock};
use crate::error::{Error, Result, TimeoutKind};
use crate::frame::{Frame, FrameClass};
use crate::handshake::ConnectionContext;
use crate::handshake::control::{self, ControlHeader, Envelope};
use crate::params::{MAX_APP_PAYLOAD, MAX_REJECTED_RECORDS, SESSION_ID_LEN};
use crate::rng::{OsRandom, SecureRandom, random_array};
use crate::types::{Op, Padding, RecordType, Role, Step};

/// Motivul inchiderii.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloseReason {
    /// Inchidere locala ceruta de aplicatie.
    Local,
    /// CLOSE valid primit de la peer.
    Peer,
    /// Eroare fatala (diagnostic local; nu se trimite pe retea).
    Error(Error),
}

/// Evenimente pentru aplicatie.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionEvent {
    /// Payload de aplicatie autentic, livrat exact o data.
    Application(Vec<u8>),
    /// O epoca a fost confirmata si promovata (cea veche a fost retrasa).
    EpochActivated {
        /// Epoca noua.
        epoch: u64,
    },
    /// TX a trecut la o generatie noua (KEY_UPDATE trimis).
    TxGenerationAdvanced {
        /// Generatia noua.
        generation: u32,
    },
    /// RX a trecut la o generatie noua (KEY_UPDATE primit).
    RxGenerationAdvanced {
        /// Generatia noua.
        generation: u32,
    },
    /// Un record bine format a fost respins (nepotrivire sau tag invalid).
    RecordRejected {
        /// Total respingeri pe conexiune.
        total: u32,
    },
    /// Sesiunea s-a inchis.
    Closed(CloseReason),
}

/// Starea vizibila din exterior.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateKind {
    /// Alice: dupa mTLS, inainte de INIT initial.
    ReadyInit,
    /// Alice: bariera TX ridicata, INIT in pregatire.
    PreparingInit,
    /// Alice: INIT trimis.
    WaitResponse,
    /// Alice: KEY_CONFIRM_A trimis.
    WaitConfirmB,
    /// Alice: REKEY_COMMIT trimis.
    WaitAck,
    /// Bob: dupa mTLS, asteapta INIT initial.
    WaitInit,
    /// Bob: RESPONSE trimis.
    WaitConfirmA,
    /// Bob: KEY_CONFIRM_B trimis.
    WaitCommit,
    /// Epoca activa.
    Active,
    /// Inchis.
    Closed,
}

enum State {
    ReadyInit,
    PreparingInit { header: ControlHeader },
    WaitResponse(Box<AliceAwaitResponse>),
    WaitConfirmB(Box<AliceAwaitConfirmB>),
    WaitAck(Box<AliceAwaitAck>),
    WaitInit,
    WaitConfirmA(Box<BobAwaitConfirmA>),
    WaitCommit(Box<BobAwaitCommit>),
    Active,
    Closed,
}

fn due(base: Instant, after: Duration, now: Instant) -> bool {
    base.checked_add(after).is_some_and(|t| now >= t)
}

/// O sesiune AHPQ pe o conexiune mTLS.
pub struct Session {
    role: Role,
    config: SessionConfig,
    conn: Option<ConnectionContext>,
    rng: Box<dyn SecureRandom>,
    clock: Arc<dyn Clock>,
    state: State,
    session_id: Option<[u8; SESSION_ID_LEN]>,
    padding: Option<Padding>,
    active: Option<ActiveEpoch>,
    rejected_records: u32,
    rx_stall_deadline: Option<Instant>,
    startup_deadline: Option<Instant>,
    prepare_deadline: Option<Instant>,
    transaction_deadline: Option<Instant>,
    rekey_requested: bool,
    outbox: VecDeque<Vec<u8>>,
    outbox_bytes: usize,
    events: VecDeque<SessionEvent>,
    close_reason: Option<CloseReason>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("role", &self.role)
            .field("state", &self.state())
            .field("epoch", &self.epoch())
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Creeaza sesiunea imediat dupa mTLS si autorizarea identitatilor.
    ///
    /// Alice genereaza `session_id` o singura data pe conexiune; Bob il
    /// fixeaza din primul INIT autentic. Ambele roluri au `init_timeout`
    /// pentru INIT-ul initial (pregatire, respectiv acceptare).
    pub fn new(
        role: Role,
        conn: ConnectionContext,
        config: SessionConfig,
        mut rng: Box<dyn SecureRandom>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        config.validate()?;
        let now = clock.now();
        let session_id = match role {
            Role::Alice => Some(random_array::<SESSION_ID_LEN>(&mut *rng)?),
            Role::Bob => None,
        };
        Ok(Self {
            role,
            config,
            conn: Some(conn),
            rng,
            clock,
            state: match role {
                Role::Alice => State::ReadyInit,
                Role::Bob => State::WaitInit,
            },
            session_id,
            padding: None,
            active: None,
            rejected_records: 0,
            rx_stall_deadline: None,
            startup_deadline: now.checked_add(config.init_timeout),
            prepare_deadline: None,
            transaction_deadline: None,
            rekey_requested: false,
            outbox: VecDeque::new(),
            outbox_bytes: 0,
            events: VecDeque::new(),
            close_reason: None,
        })
    }

    /// Sesiune cu CSPRNG-ul OS, ceas monoton de sistem si configuratia data.
    pub fn with_os_rng(role: Role, conn: ConnectionContext, config: SessionConfig) -> Result<Self> {
        Self::new(role, conn, config, Box::new(OsRandom), Arc::new(SystemClock))
    }

    // --- Observabilitate (fara acces la chei) --------------------------------

    /// Rolul.
    #[must_use]
    pub fn role(&self) -> Role {
        self.role
    }

    /// Starea curenta.
    #[must_use]
    pub fn state(&self) -> StateKind {
        if self.close_reason.is_some() {
            return StateKind::Closed;
        }
        match self.state {
            State::ReadyInit => StateKind::ReadyInit,
            State::PreparingInit { .. } => StateKind::PreparingInit,
            State::WaitResponse(_) => StateKind::WaitResponse,
            State::WaitConfirmB(_) => StateKind::WaitConfirmB,
            State::WaitAck(_) => StateKind::WaitAck,
            State::WaitInit => StateKind::WaitInit,
            State::WaitConfirmA(_) => StateKind::WaitConfirmA,
            State::WaitCommit(_) => StateKind::WaitCommit,
            State::Active => StateKind::Active,
            State::Closed => StateKind::Closed,
        }
    }

    /// `true` daca sesiunea este inchisa.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.close_reason.is_some()
    }

    /// Motivul inchiderii, daca exista.
    #[must_use]
    pub fn close_reason(&self) -> Option<&CloseReason> {
        self.close_reason.as_ref()
    }

    /// Epoca activa.
    #[must_use]
    pub fn epoch(&self) -> Option<u64> {
        self.active.as_ref().map(|a| a.epoch)
    }

    /// `session_id` (public).
    #[must_use]
    pub fn session_id(&self) -> Option<[u8; SESSION_ID_LEN]> {
        self.session_id
    }

    /// Padding-ul sesiunii.
    #[must_use]
    pub fn padding(&self) -> Option<Padding> {
        self.padding
    }

    /// Generatia TX activa.
    #[must_use]
    pub fn tx_generation(&self) -> Option<u32> {
        self.active.as_ref().map(|a| a.tx.generation())
    }

    /// Generatia RX activa.
    #[must_use]
    pub fn rx_generation(&self) -> Option<u32> {
        self.active.as_ref().map(|a| a.rx.generation())
    }

    /// Record-uri respinse pe conexiune.
    #[must_use]
    pub fn rejected_records(&self) -> u32 {
        self.rejected_records
    }

    /// `true` daca Alice trebuie sa porneasca un INIT (initial sau rekey).
    #[must_use]
    pub fn wants_init(&self) -> bool {
        self.role == Role::Alice
            && self.close_reason.is_none()
            && (matches!(self.state, State::ReadyInit) || (matches!(self.state, State::Active) && self.rekey_requested))
    }

    /// `true` daca o cerere de aplicatie poate fi serializata acum.
    #[must_use]
    pub fn can_send_application(&self) -> bool {
        self.close_reason.is_none()
            && matches!(self.state, State::Active)
            && !self.rekey_requested
            && self.active.is_some()
    }

    // --- Iesiri ----------------------------------------------------------------

    /// Urmatorul frame de trimis (octetii exacti), in ordinea serializarii.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        let f = self.outbox.pop_front()?;
        self.outbox_bytes -= f.len();
        Some(f)
    }

    /// Octeti in asteptare in outbox.
    #[must_use]
    pub fn pending_output_bytes(&self) -> usize {
        self.outbox_bytes
    }

    /// Urmatorul eveniment pentru aplicatie.
    pub fn poll_event(&mut self) -> Option<SessionEvent> {
        self.events.pop_front()
    }

    /// Cel mai apropiat termen sau timer local.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        if self.close_reason.is_some() {
            return None;
        }
        let mut next = [
            self.startup_deadline,
            self.prepare_deadline,
            self.transaction_deadline,
            self.rx_stall_deadline,
        ]
        .into_iter()
        .flatten()
        .min();
        if let (State::Active, Some(a), false) = (&self.state, &self.active, self.rekey_requested) {
            let mut timers = vec![a.tx.rotated_at().checked_add(self.config.ratchet_interval)];
            if self.role == Role::Alice {
                timers.push(a.activated_at.checked_add(self.config.rekey_interval));
            }
            for t in timers.into_iter().flatten() {
                next = Some(next.map_or(t, |n| n.min(t)));
            }
        }
        next
    }

    // --- Intrari ---------------------------------------------------------------

    /// Proceseaza un frame complet primit.
    pub fn handle_frame(&mut self, frame: &Frame) -> Result<()> {
        self.ensure_open()?;
        let r = self.handle_frame_inner(frame);
        self.guard(r)
    }

    /// Verifica termenele si ruleaza timerele de ratchet/rekey.
    pub fn on_timer(&mut self) -> Result<()> {
        if self.close_reason.is_some() {
            return Ok(());
        }
        let r = self.on_timer_inner();
        self.guard(r)
    }

    /// Cripteaza si pune in coada un payload de aplicatie.
    ///
    /// `NotReady` inseamna ca TX este suspendat (rekey sau initializare):
    /// cererea ramane in coada bounded a apelantului, fara secventa rezervata.
    pub fn send_application(&mut self, data: &[u8]) -> Result<()> {
        self.ensure_open()?;
        if data.len() > MAX_APP_PAYLOAD {
            return Err(Error::PayloadTooLarge);
        }
        if !self.can_send_application() {
            return Err(Error::NotReady);
        }
        let r = self.send_record(RecordType::Application, data);
        self.guard(r)
    }

    /// Ratchet TX explicit (KEY_UPDATE).
    pub fn update_tx(&mut self) -> Result<()> {
        self.ensure_open()?;
        if !self.can_send_application() {
            return Err(Error::NotReady);
        }
        let r = self.update_tx_inner();
        self.guard(r)
    }

    /// Alice: cere un Full Hybrid Rekey (efectiv la urmatorul `begin_init`).
    pub fn request_rekey(&mut self) -> Result<()> {
        self.ensure_open()?;
        if self.role != Role::Alice {
            return Err(Error::Config("only Alice initiates epochs"));
        }
        if !matches!(self.state, State::Active) {
            return Err(Error::NotReady);
        }
        self.rekey_requested = true;
        Ok(())
    }

    /// Alice: ridica bariera TX, trece in `PreparingInit` si intoarce munca
    /// LWE/X25519, care poate rula intr-un worker.
    pub fn begin_init(&mut self) -> Result<InitJob> {
        self.ensure_open()?;
        if self.role != Role::Alice {
            return Err(Error::Config("only Alice initiates epochs"));
        }
        let r = self.begin_init_inner();
        self.guard(r)
    }

    /// Alice: preia rezultatul workerului si pune INIT in coada.
    ///
    /// Un rezultat pentru alt `transaction_id` este `Stale`; dupa `Closed`,
    /// un rezultat intarziat nu poate reactiva sesiunea.
    pub fn finish_init(&mut self, prepared: PreparedInit) -> Result<()> {
        self.ensure_open()?;
        let r = self.finish_init_inner(prepared);
        self.guard(r)
    }

    /// Alice: `begin_init` + calcul sincron + `finish_init`.
    pub fn initiate_rekey(&mut self) -> Result<()> {
        let job = self.begin_init()?;
        let prepared = job.compute();
        let prepared = self.guard(prepared)?;
        self.finish_init(prepared)
    }

    /// Inchidere locala: trimite CLOSE daca bariera o permite, apoi sterge starea.
    ///
    /// In timpul unei tranzactii nu se trimite CLOSE sub epoca veche: se
    /// inchide local transportul si se executa cleanup.
    pub fn close(&mut self) -> Result<()> {
        if self.close_reason.is_some() {
            return Ok(());
        }
        match self.close_inner() {
            Ok(()) => {
                self.enter_closed(CloseReason::Local, true);
                Ok(())
            }
            Err(e) => self.guard(Err(e)),
        }
    }

    /// Transportul a raportat EOF/eroare sau un incident: inchide fara CLOSE.
    pub fn abort(&mut self, reason: Error) {
        self.enter_closed(CloseReason::Error(reason), false);
    }

    // --- Implementare ----------------------------------------------------------

    fn ensure_open(&self) -> Result<()> {
        if self.close_reason.is_some() {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }

    fn guard<T>(&mut self, r: Result<T>) -> Result<T> {
        if let Err(e) = &r
            && e.is_fatal()
        {
            self.enter_closed(CloseReason::Error(e.clone()), false);
        }
        r
    }

    fn enter_closed(&mut self, reason: CloseReason, flush: bool) {
        if self.close_reason.is_some() {
            return;
        }
        // Cleanup: pending (in starea curenta), epoca activa si cheile de
        // control se sterg la drop.
        self.state = State::Closed;
        self.active = None;
        self.conn = None;
        self.rekey_requested = false;
        self.startup_deadline = None;
        self.prepare_deadline = None;
        self.transaction_deadline = None;
        self.rx_stall_deadline = None;
        if !flush {
            self.outbox.clear();
            self.outbox_bytes = 0;
        }
        self.events.push_back(SessionEvent::Closed(reason.clone()));
        self.close_reason = Some(reason);
    }

    fn check_deadlines(&self, now: Instant) -> Result<()> {
        let checks = [
            (self.startup_deadline, TimeoutKind::Startup),
            (self.prepare_deadline, TimeoutKind::PrepareInit),
            (self.transaction_deadline, TimeoutKind::Transaction),
            (self.rx_stall_deadline, TimeoutKind::RxStall),
        ];
        for (deadline, kind) in checks {
            if deadline.is_some_and(|d| now >= d) {
                return Err(Error::Timeout(kind));
            }
        }
        Ok(())
    }

    fn push_frame(&mut self, frame: &Frame) {
        let bytes = frame.encode();
        self.outbox_bytes += bytes.len();
        self.outbox.push_back(bytes);
    }

    fn conn(&self) -> Result<&ConnectionContext> {
        self.conn.as_ref().ok_or(Error::Closed)
    }

    fn handle_frame_inner(&mut self, frame: &Frame) -> Result<()> {
        let now = self.clock.now();
        self.check_deadlines(now)?;
        match frame.class() {
            FrameClass::Control => self.on_control(frame),
            FrameClass::Record => self.on_record(frame, now),
        }
    }

    fn on_timer_inner(&mut self) -> Result<()> {
        let now = self.clock.now();
        self.check_deadlines(now)?;
        if !matches!(self.state, State::Active) {
            return Ok(());
        }
        let Some(a) = self.active.as_ref() else {
            return Ok(());
        };
        let (activated_at, bytes_sent, rotated_at, epoch) = (a.activated_at, a.bytes_sent, a.tx.rotated_at(), a.epoch);
        if self.role == Role::Alice
            && !self.rekey_requested
            && (due(activated_at, self.config.rekey_interval, now) || bytes_sent >= self.config.rekey_bytes)
        {
            if epoch == u64::MAX {
                return Err(Error::Limit("epoch exhausted; reconnect for a new session"));
            }
            // Full rekey are prioritate fata de un update scadent simultan.
            self.rekey_requested = true;
        }
        if !self.rekey_requested && due(rotated_at, self.config.ratchet_interval, now) {
            self.update_tx_inner()?;
        }
        Ok(())
    }

    // --- Record-uri (class 1) ---------------------------------------------------

    fn record_rx_allowed(&self) -> bool {
        self.active.is_some()
            && match self.state {
                State::Active => true,
                // Numai rekey: Alice accepta RX(e) pana la bariera RESPONSE.
                State::PreparingInit { .. } | State::WaitResponse(_) => self.role == Role::Alice,
                _ => false,
            }
    }

    fn reject(&mut self, now: Instant) -> Result<()> {
        self.rejected_records = self.rejected_records.saturating_add(1);
        self.events.push_back(SessionEvent::RecordRejected {
            total: self.rejected_records,
        });
        if self.rejected_records >= MAX_REJECTED_RECORDS {
            return Err(Error::Limit("too many rejected records"));
        }
        if self.rx_stall_deadline.is_none() {
            self.rx_stall_deadline = now.checked_add(self.config.rx_stall_timeout);
        }
        Ok(())
    }

    fn on_record(&mut self, frame: &Frame, now: Instant) -> Result<()> {
        if !self.record_rx_allowed() {
            return Err(Error::Protocol("record not allowed in this state"));
        }
        let header = record::parse_record(frame)?;
        let padding = self.padding.ok_or(Error::Protocol("no negotiated padding"))?;
        record::check_length_policy(header.ciphertext_len, padding)?;
        let session_id = self.session_id.ok_or(Error::Protocol("no session id"))?;
        let limits = self.config.limits;
        let active = self.active.as_mut().ok_or(Error::Protocol("no active epoch"))?;

        if !active.rx.matches(&header, &session_id, active.epoch) {
            return self.reject(now);
        }
        let pt = match active.rx.open(&header, frame) {
            Ok(pt) => pt,
            Err(_) => return self.reject(now),
        };
        // Record autentic: de aici, orice abatere este eroare de protocol.
        if !active.rx.within_budget(pt.len(), &limits) {
            return Err(Error::Limit("authenticated record exceeds RX key budget"));
        }
        let payload = record::parse_plaintext(&pt, padding, header.record_type)?;
        let announced = match header.record_type {
            RecordType::KeyUpdate => Some(ratchet::parse_key_update(payload)?),
            _ => None,
        };
        active.rx.accept(pt.len());
        self.rx_stall_deadline = None;
        match header.record_type {
            RecordType::Application => {
                self.events.push_back(SessionEvent::Application(payload.to_vec()));
            }
            RecordType::KeyUpdate => {
                let g = announced.ok_or(Error::Protocol("missing KEY_UPDATE value"))?;
                ratchet::rotate_rx(&mut active.rx, &active.th, active.epoch, g)?;
                self.events
                    .push_back(SessionEvent::RxGenerationAdvanced { generation: g });
            }
            RecordType::Close => {
                drop(pt);
                self.enter_closed(CloseReason::Peer, false);
            }
        }
        Ok(())
    }

    fn seal_and_push(&mut self, record_type: RecordType, payload: &[u8]) -> Result<()> {
        let session_id = self.session_id.ok_or(Error::Protocol("no session id"))?;
        let padding = self.padding.ok_or(Error::Protocol("no negotiated padding"))?;
        let active = self.active.as_mut().ok_or(Error::Protocol("no active epoch"))?;
        let ctx = RecordContext {
            session_id: &session_id,
            epoch: active.epoch,
            padding,
        };
        let frame = active
            .tx
            .seal(&ctx, record_type, payload, &mut *self.rng, &self.config.limits)?;
        active.bytes_sent += plaintext_len(payload.len(), padding) as u64;
        self.push_frame(&frame);
        Ok(())
    }

    fn send_record(&mut self, record_type: RecordType, payload: &[u8]) -> Result<()> {
        let padding = self.padding.ok_or(Error::Protocol("no negotiated padding"))?;
        let pt_len = plaintext_len(payload.len(), padding);
        let fits =
            self.active
                .as_ref()
                .ok_or(Error::Protocol("no active epoch"))?
                .tx
                .fits(pt_len, true, &self.config.limits);
        if !fits {
            // Bugetul cere mai intai update-ul (rezerva KEY_UPDATE ramane).
            self.update_tx_inner()?;
            if !self.can_send_application() {
                return Err(Error::NotReady);
            }
        }
        self.seal_and_push(record_type, payload)?;
        if self.role == Role::Alice
            && self
                .active
                .as_ref()
                .is_some_and(|a| a.bytes_sent >= self.config.rekey_bytes)
        {
            self.rekey_requested = true;
        }
        Ok(())
    }

    fn update_tx_inner(&mut self) -> Result<()> {
        let now = self.clock.now();
        let (generation, epoch) = {
            let a = self.active.as_ref().ok_or(Error::Protocol("no active epoch"))?;
            (a.tx.generation(), a.epoch)
        };
        let Some(next) = generation.checked_add(1) else {
            return match self.role {
                Role::Alice if epoch == u64::MAX => Err(Error::Limit("epoch exhausted; reconnect for a new session")),
                Role::Alice => {
                    // Fara wrap: Alice suspenda TX si initiaza full rekey.
                    self.rekey_requested = true;
                    Ok(())
                }
                Role::Bob => Err(Error::Limit("TX generation exhausted; Bob cannot initiate rekey")),
            };
        };
        self.seal_and_push(RecordType::KeyUpdate, &ratchet::key_update_payload(next))?;
        let active = self.active.as_mut().ok_or(Error::Protocol("no active epoch"))?;
        ratchet::rotate_tx(&mut active.tx, &active.th, active.epoch, now)?;
        self.events
            .push_back(SessionEvent::TxGenerationAdvanced { generation: next });
        Ok(())
    }

    fn close_inner(&mut self) -> Result<()> {
        if !matches!(self.state, State::Active) || self.active.is_none() {
            return Ok(());
        }
        let padding = self.padding.ok_or(Error::Protocol("no negotiated padding"))?;
        let pt_len = plaintext_len(0, padding);
        let (fits, generation) = {
            let a = self.active.as_ref().ok_or(Error::Protocol("no active epoch"))?;
            (a.tx.fits(pt_len, true, &self.config.limits), a.tx.generation())
        };
        if !fits {
            if generation == u32::MAX {
                // Nu exista buget pentru CLOSE: inchidere locala fara record.
                return Ok(());
            }
            self.update_tx_inner()?;
        }
        self.seal_and_push(RecordType::Close, &[])
    }

    // --- Initiere (Alice) ------------------------------------------------------

    fn begin_init_inner(&mut self) -> Result<InitJob> {
        let initial = match self.state {
            State::ReadyInit => true,
            State::Active => false,
            _ => return Err(Error::NotReady),
        };
        let now = self.clock.now();
        self.check_deadlines(now)?;
        let (op, base_epoch, target_epoch) = if initial {
            (Op::Init, 0, 0)
        } else {
            let e = self.epoch().ok_or(Error::Protocol("no active epoch"))?;
            let t = e
                .checked_add(1)
                .ok_or(Error::Limit("epoch exhausted; reconnect for a new session"))?;
            (Op::Rekey, e, t)
        };
        let session_id = self.session_id.ok_or(Error::Protocol("no session id"))?;
        let padding = if initial {
            self.config.padding
        } else {
            self.padding.ok_or(Error::Protocol("no padding"))?
        };
        let transaction_id = random_array(&mut *self.rng)?;
        let header = ControlHeader {
            op,
            session_id,
            base_epoch,
            target_epoch,
            transaction_id,
        };
        let job = InitJob::generate(header, padding, &mut *self.rng)?;
        self.state = State::PreparingInit { header };
        if !initial {
            self.prepare_deadline = now.checked_add(self.config.init_timeout);
        }
        self.rekey_requested = false;
        Ok(job)
    }

    fn finish_init_inner(&mut self, prepared: PreparedInit) -> Result<()> {
        match &self.state {
            State::PreparingInit { header } if &header.transaction_id == prepared.transaction_id() => {}
            _ => return Err(Error::Stale),
        }
        let now = self.clock.now();
        self.check_deadlines(now)?;
        let frame = control::seal(prepared.envelope(), self.conn()?.control_key(Role::Alice))?;
        if self.active.is_none() {
            self.padding = Some(prepared.padding());
        }
        self.push_frame(&frame);
        self.startup_deadline = None;
        self.prepare_deadline = None;
        self.transaction_deadline = now.checked_add(self.config.transaction_timeout);
        self.state = State::WaitResponse(Box::new(prepared.into_waiting()));
        Ok(())
    }

    // --- Control (class 0) -----------------------------------------------------

    fn on_control(&mut self, frame: &Frame) -> Result<()> {
        let sender = self.role.peer();
        // Ordinea: framing/limite publice, MAC-ul expeditorului, apoi campurile.
        let e = control::open(frame, self.conn()?.control_key(sender))?;
        let env = control::parse_envelope(e)?;
        if env.step.sender() != sender {
            return Err(Error::Protocol("control step from wrong role"));
        }
        // Orice eroare de aici inchide sesiunea: starea temporara Closed este finala.
        let prev = std::mem::replace(&mut self.state, State::Closed);
        let next = match (prev, env.step) {
            (State::WaitInit, Step::Init) => self.bob_on_init(&env, e, true)?,
            (State::Active, Step::Init) if self.role == Role::Bob => self.bob_on_init(&env, e, false)?,
            (State::WaitResponse(t), Step::Response) => self.alice_on_response(*t, &env, e)?,
            (State::WaitConfirmA(t), Step::KeyConfirmA) => self.bob_on_confirm_a(*t, &env)?,
            (State::WaitConfirmB(t), Step::KeyConfirmB) => self.alice_on_confirm_b(*t, &env)?,
            (State::WaitCommit(t), Step::Commit) => self.bob_on_commit(*t, &env)?,
            (State::WaitAck(t), Step::CommitAck) => self.alice_on_ack(*t, &env)?,
            _ => return Err(Error::Protocol("control message out of state")),
        };
        self.state = next;
        Ok(())
    }

    fn send_control(&mut self, header: &ControlHeader, step: Step, body: &[u8]) -> Result<()> {
        let e = control::encode_envelope(header, step, body)?;
        let frame = control::seal(&e, self.conn()?.control_key(self.role))?;
        // Rezultatul unei operatii terminate dupa expirare este eliminat.
        self.check_deadlines(self.clock.now())?;
        self.push_frame(&frame);
        Ok(())
    }

    fn promote(&mut self, confirmed: ConfirmedEpoch) -> Result<()> {
        self.check_deadlines(self.clock.now())?;
        let now = self.clock.now();
        let new = retire_old_epoch(self.active.take(), confirmed, self.role, now)?;
        let epoch = new.epoch;
        self.active = Some(new);
        self.transaction_deadline = None;
        self.rekey_requested = false;
        self.events.push_back(SessionEvent::EpochActivated { epoch });
        Ok(())
    }

    fn bob_on_init(&mut self, env: &Envelope<'_>, e1: &[u8], initial: bool) -> Result<State> {
        let h = env.header;
        if initial {
            if h.op != Op::Init {
                return Err(Error::Protocol("first INIT must use op = 0"));
            }
        } else {
            if h.op != Op::Rekey {
                return Err(Error::Protocol("rekey INIT must use op = 1"));
            }
            if Some(h.session_id) != self.session_id {
                return Err(Error::Protocol("session_id mismatch"));
            }
            if Some(h.base_epoch) != self.epoch() {
                return Err(Error::Protocol("rekey base must equal current epoch"));
            }
        }
        let init = control::parse_init_body(env.body)?;
        let padding = init.padding;
        if initial {
            if !self.config.accept_padding.allows(padding) {
                return Err(Error::Protocol("padding not allowed by local policy"));
            }
        } else if Some(padding) != self.padding {
            return Err(Error::Protocol("rekey must keep the session padding"));
        }
        // INIT autentic acceptat: TX Bob suspendat, termenul tranzactiei porneste.
        let now = self.clock.now();
        self.startup_deadline = None;
        self.transaction_deadline = now.checked_add(self.config.transaction_timeout);
        let conn = self.conn.as_ref().ok_or(Error::Closed)?;
        let (next, e2) = rekey::bob_respond(conn, &h, init, e1, &mut *self.rng)?;
        if initial {
            self.session_id = Some(h.session_id);
            self.padding = Some(padding);
        }
        let frame = control::seal(&e2, self.conn()?.control_key(Role::Bob))?;
        self.check_deadlines(self.clock.now())?;
        self.push_frame(&frame);
        Ok(State::WaitConfirmA(Box::new(next)))
    }

    fn alice_on_response(&mut self, t: AliceAwaitResponse, env: &Envelope<'_>, e2: &[u8]) -> Result<State> {
        if &env.header != t.header() {
            return Err(Error::Protocol("control fields do not match the transaction"));
        }
        let resp = control::parse_response_body(env.body)?;
        let (next, fin_a) = t.on_response(self.conn()?, resp, e2)?;
        let header = *next.header();
        self.send_control(&header, Step::KeyConfirmA, &fin_a)?;
        Ok(State::WaitConfirmB(Box::new(next)))
    }

    fn bob_on_confirm_a(&mut self, t: BobAwaitConfirmA, env: &Envelope<'_>) -> Result<State> {
        if &env.header != t.header() {
            return Err(Error::Protocol("control fields do not match the transaction"));
        }
        let fin_a = control::parse_confirm_body(env.body)?;
        let header = *t.header();
        let (next, fin_b) = t.on_confirm_a(&fin_a)?;
        self.send_control(&header, Step::KeyConfirmB, &fin_b)?;
        Ok(State::WaitCommit(Box::new(next)))
    }

    fn alice_on_confirm_b(&mut self, t: AliceAwaitConfirmB, env: &Envelope<'_>) -> Result<State> {
        if &env.header != t.header() {
            return Err(Error::Protocol("control fields do not match the transaction"));
        }
        let fin_b = control::parse_confirm_body(env.body)?;
        let header = *t.header();
        let (next, commit) = t.on_confirm_b(&fin_b)?;
        // Alice nu expediaza inca aplicatie in noua epoca.
        self.send_control(&header, Step::Commit, &commit)?;
        Ok(State::WaitAck(Box::new(next)))
    }

    fn bob_on_commit(&mut self, t: BobAwaitCommit, env: &Envelope<'_>) -> Result<State> {
        if &env.header != t.header() {
            return Err(Error::Protocol("control fields do not match the transaction"));
        }
        let commit = control::parse_confirm_body(env.body)?;
        let header = *t.header();
        let (confirmed, ack) = t.on_commit(&commit)?;
        // ACK se ordoneaza inaintea oricarei aplicatii noi, apoi promovare.
        self.send_control(&header, Step::CommitAck, &ack)?;
        self.promote(confirmed)?;
        Ok(State::Active)
    }

    fn alice_on_ack(&mut self, t: AliceAwaitAck, env: &Envelope<'_>) -> Result<State> {
        if &env.header != t.header() {
            return Err(Error::Protocol("control fields do not match the transaction"));
        }
        let ack = control::parse_confirm_body(env.body)?;
        let confirmed = t.on_ack(&ack)?;
        self.promote(confirmed)?;
        Ok(State::Active)
    }
}

/// Carlige de test (feature `test-hooks`): fixture-uri pentru generatii si
/// bugete fara miliarde de operatii, si compromiterea simulata a lui T[g].
#[cfg(feature = "test-hooks")]
impl Session {
    /// Sare TX la generatia `g` (peer-ul trebuie sa aplice acelasi salt pe RX).
    pub fn test_force_tx_generation(&mut self, g: u32) -> Result<()> {
        let a = self.active.as_mut().ok_or(Error::NotReady)?;
        a.tx.force_generation(&a.th, a.epoch, g)
    }

    /// Sare RX la generatia `g`.
    pub fn test_force_rx_generation(&mut self, g: u32) -> Result<()> {
        let a = self.active.as_mut().ok_or(Error::NotReady)?;
        a.rx.force_generation(&a.th, a.epoch, g)
    }

    /// Fixeaza consumul bugetului TX curent.
    pub fn test_force_tx_usage(&mut self, records: u64, bytes: u64) {
        if let Some(a) = self.active.as_mut() {
            a.tx.force_usage(records, bytes);
        }
    }

    /// Copie a lui T[d,g] pentru TX (compromitere simulata).
    #[must_use]
    pub fn test_tx_traffic_secret(&self) -> Option<[u8; 48]> {
        self.active.as_ref().map(|a| *a.tx.keys.secret().expose())
    }

    /// TH si epoca activa.
    #[must_use]
    pub fn test_epoch_context(&self) -> Option<([u8; 48], u64)> {
        self.active.as_ref().map(|a| (a.th, a.epoch))
    }

    /// Urmatoarea secventa TX.
    #[must_use]
    pub fn test_tx_next_sequence(&self) -> Option<u64> {
        self.active.as_ref().map(|a| a.tx.next_sequence())
    }

    /// Secventa RX asteptata.
    #[must_use]
    pub fn test_rx_expected_sequence(&self) -> Option<u64> {
        self.active.as_ref().map(|a| a.rx.expected_sequence())
    }
}
