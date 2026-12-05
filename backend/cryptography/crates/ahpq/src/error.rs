//! Erori AHPQ.
//!
//! Diagnosticul local distinge cauzele (pentru teste), dar nu contine
//! niciodata valori secrete si nu este trimis pe retea. Un esec FO nu are o
//! varianta proprie: se observa numai ca esec generic de confirmare.

use std::fmt;

/// Termenul care a expirat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeoutKind {
    /// Alice: pregatirea INIT initial; Bob: acceptarea INIT initial.
    Startup,
    /// Alice: pregatirea INIT de rekey.
    PrepareInit,
    /// Tranzactia AHPQ (de la INIT pana la promovarea locala).
    Transaction,
    /// Recuperarea RX dupa un record respins.
    RxStall,
    /// Frame incomplet in transport.
    Frame,
    /// Handshake mTLS.
    Handshake,
}

/// Eroarea unei operatii AHPQ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Eroare publica de parsare (lungime, codificare necanonica, octeti in plus).
    Parse(&'static str),
    /// Incalcare de protocol: mesaj in afara starii, campuri nepotrivite, bariera.
    Protocol(&'static str),
    /// Esec de autentificare: MAC de control, Finished, commit, ACK, tag GCM.
    Auth(&'static str),
    /// Esec criptografic local (de exemplu rezultat X25519 all-zero).
    Crypto(&'static str),
    /// Un termen monoton a expirat.
    Timeout(TimeoutKind),
    /// Buget sau limita depasita.
    Limit(&'static str),
    /// CSPRNG-ul sistemului a esuat.
    Rng,
    /// Sesiunea este inchisa; orice intrare este respinsa.
    Closed,
    /// Operatia nu este permisa in starea curenta (de exemplu TX suspendat);
    /// apelantul pastreaza cererea in coada lui bounded.
    NotReady,
    /// Rezultatul unui worker apartine unei tranzactii care nu mai este pending.
    Stale,
    /// Payload de aplicatie peste 16384 octeti; refuzat local, nu inchide.
    PayloadTooLarge,
    /// Configuratie invalida.
    Config(&'static str),
    /// Eroare de transport (TLS, socket, coada de scriere).
    Transport(String),
}

impl Error {
    /// `true` daca eroarea inchide conexiunea.
    ///
    /// `NotReady`, `Stale` si `Config` sunt erori locale ale apelantului; un
    /// payload de aplicatie prea mare este refuzat fara a inchide sesiunea.
    #[must_use]
    pub fn is_fatal(&self) -> bool {
        !matches!(
            self,
            Error::NotReady | Error::Stale | Error::Config(_) | Error::PayloadTooLarge
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Parse(m) => write!(f, "parse error: {m}"),
            Error::Protocol(m) => write!(f, "protocol error: {m}"),
            Error::Auth(m) => write!(f, "authentication failure: {m}"),
            Error::Crypto(m) => write!(f, "cryptographic failure: {m}"),
            Error::Timeout(k) => write!(f, "timeout expired: {k:?}"),
            Error::Limit(m) => write!(f, "limit exceeded: {m}"),
            Error::Rng => write!(f, "operating system CSPRNG failure"),
            Error::Closed => write!(f, "session closed"),
            Error::NotReady => write!(f, "operation not allowed in current state"),
            Error::Stale => write!(f, "stale worker result discarded"),
            Error::PayloadTooLarge => write!(f, "application payload exceeds 16384 bytes"),
            Error::Config(m) => write!(f, "invalid configuration: {m}"),
            Error::Transport(m) => write!(f, "transport error: {m}"),
        }
    }
}

impl std::error::Error for Error {}

/// Rezultat AHPQ.
pub type Result<T> = std::result::Result<T, Error>;
