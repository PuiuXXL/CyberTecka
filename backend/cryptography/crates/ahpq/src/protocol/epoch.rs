//! Epoca activa: TH si obiectele TX/RX separate (README §15).
//!
//! A si seed-ul nu se pastreaza: sunt publice si nu mai sunt necesare dupa
//! tranzactie. API-ul de aplicatie nu primeste acces la chei sau la contoare.

use std::time::Instant;

use super::rekey::ConfirmedEpoch;
use crate::channel::{RxState, TrafficKeys, TxState};
use crate::error::Result;
use crate::handshake::kdf::InitialTraffic;
use crate::params::HASH_LEN;
use crate::types::{Direction, Role};

/// Starea de trafic a epocii active.
pub struct ActiveEpoch {
    pub(crate) epoch: u64,
    pub(crate) th: [u8; HASH_LEN],
    pub(crate) tx: TxState,
    pub(crate) rx: RxState,
    pub(crate) activated_at: Instant,
    /// Octeti AEAD trimisi de acest nod in epoca (declansatorul de rekey al lui Alice).
    pub(crate) bytes_sent: u64,
}

impl ActiveEpoch {
    /// Activeaza o epoca confirmata: generatii TX/RX = 0, secvente = 0.
    pub(crate) fn from_confirmed(confirmed: ConfirmedEpoch, role: Role, now: Instant) -> Result<Self> {
        let InitialTraffic { th, epoch, t_ab, t_ba } = confirmed.into_traffic();
        let (t_tx, t_rx) = match role {
            Role::Alice => (t_ab, t_ba),
            Role::Bob => (t_ba, t_ab),
        };
        let tx_dir = role.tx_direction();
        let rx_dir = role.rx_direction();
        let tx = TxState::new(tx_dir, TrafficKeys::derive(t_tx, &th, epoch, tx_dir, 0)?, now);
        let rx = RxState::new(rx_dir, TrafficKeys::derive(t_rx, &th, epoch, rx_dir, 0)?);
        Ok(Self {
            epoch,
            th,
            tx,
            rx,
            activated_at: now,
            bytes_sent: 0,
        })
    }

    /// Numarul epocii.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Directia TX.
    #[must_use]
    pub fn tx_direction(&self) -> Direction {
        self.tx.dir
    }
}
