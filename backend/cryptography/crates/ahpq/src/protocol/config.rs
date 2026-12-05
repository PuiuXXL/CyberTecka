//! Configuratia locala a unei sesiuni.
//!
//! Intervalele de ratchet/rekey sunt valori de demo, configurabile local; nu
//! trebuie sa coincida intre noduri. Termenele nu pot depasi 10 s, iar
//! bugetele nu pot depasi pragurile profilului.

use std::time::Duration;

use crate::channel::Limits;
use crate::error::{Error, Result};
use crate::params::{
    DEFAULT_RATCHET_INTERVAL, DEFAULT_REKEY_BYTES, DEFAULT_REKEY_INTERVAL, INIT_TIMEOUT, RX_STALL_TIMEOUT,
    TRANSACTION_TIMEOUT,
};
use crate::types::Padding;

/// Politica de padding acceptata de Bob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaddingPolicy {
    /// Accepta padding = 0.
    pub allow_none: bool,
    /// Accepta padding = 512.
    pub allow_block512: bool,
}

impl PaddingPolicy {
    /// `true` daca politica permite `p`.
    #[must_use]
    pub fn allows(&self, p: Padding) -> bool {
        match p {
            Padding::None => self.allow_none,
            Padding::Block512 => self.allow_block512,
        }
    }
}

impl Default for PaddingPolicy {
    fn default() -> Self {
        Self {
            allow_none: true,
            allow_block512: true,
        }
    }
}

/// Configuratia sesiunii.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionConfig {
    /// Alice: padding-ul propus in INIT initial.
    pub padding: Padding,
    /// Bob: setarile de padding acceptate; altfel inchide.
    pub accept_padding: PaddingPolicy,
    /// Interval orientativ de ratchet TX (implicit 5 s).
    pub ratchet_interval: Duration,
    /// Alice: interval orientativ de Full Hybrid Rekey (implicit 60 s).
    pub rekey_interval: Duration,
    /// Alice: volum AEAD trimis in epoca dupa care initiaza rekey (implicit 2^28).
    pub rekey_bytes: u64,
    /// Bugetele per cheie.
    pub limits: Limits,
    /// Termenul tranzactiei (maximum 10 s).
    pub transaction_timeout: Duration,
    /// Termenul de pregatire/acceptare INIT (maximum 10 s).
    pub init_timeout: Duration,
    /// Termenul de recuperare RX dupa o respingere (maximum 10 s).
    pub rx_stall_timeout: Duration,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            padding: Padding::None,
            accept_padding: PaddingPolicy::default(),
            ratchet_interval: DEFAULT_RATCHET_INTERVAL,
            rekey_interval: DEFAULT_REKEY_INTERVAL,
            rekey_bytes: DEFAULT_REKEY_BYTES,
            limits: Limits::default(),
            transaction_timeout: TRANSACTION_TIMEOUT,
            init_timeout: INIT_TIMEOUT,
            rx_stall_timeout: RX_STALL_TIMEOUT,
        }
    }
}

impl SessionConfig {
    /// Verifica limitele profilului.
    pub fn validate(&self) -> Result<()> {
        self.limits.validate()?;
        let max = Duration::from_secs(10);
        for t in [self.transaction_timeout, self.init_timeout, self.rx_stall_timeout] {
            if t.is_zero() || t > max {
                return Err(Error::Config("timeouts must be in (0, 10 s]"));
            }
        }
        if self.ratchet_interval.is_zero() || self.rekey_interval.is_zero() || self.rekey_bytes == 0 {
            return Err(Error::Config("ratchet/rekey triggers must be positive"));
        }
        Ok(())
    }
}
