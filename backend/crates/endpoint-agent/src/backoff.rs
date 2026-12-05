//! Backoff exponential cu jitter, limitat la [1 s, 10 s] (etapa 3).
//!
//! Comun reconectarii la noduri si retrimiterii evenimentelor fara `EventAck`.

use std::time::Duration;

use security_common::limits::{BACKOFF_MAX, BACKOFF_MIN};

const MAX_DOUBLINGS: u32 = 3;

/// `base` plus pana la o secunda de jitter, limitat la [1 s, 10 s].
#[must_use]
pub fn with_jitter(base: Duration) -> Duration {
    let b = ahpq::rng::random_array::<2>(&mut ahpq::rng::OsRandom).unwrap_or_default();
    let extra = u64::from(u16::from_le_bytes(b)) % 1000;
    (base + Duration::from_millis(extra)).clamp(BACKOFF_MIN, BACKOFF_MAX)
}

/// Starea unei serii de reincercari.
#[derive(Debug, Default)]
pub struct Backoff {
    attempt: u32,
}

impl Backoff {
    /// Serie noua.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reia seria de la inceput (dupa un succes).
    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    /// Urmatoarea asteptare: 1 s, 2 s, 4 s, 8 s (apoi constant), plus jitter.
    pub fn next_delay(&mut self) -> Duration {
        let base = BACKOFF_MIN * 2u32.pow(self.attempt.min(MAX_DOUBLINGS));
        self.attempt = self.attempt.saturating_add(1);
        with_jitter(base)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delays_grow_and_stay_within_bounds() {
        let mut b = Backoff::new();
        let delays: Vec<Duration> = (0..8).map(|_| b.next_delay()).collect();
        assert!(
            delays.iter().all(|d| (BACKOFF_MIN..=BACKOFF_MAX).contains(d)),
            "{delays:?}"
        );
        assert!(delays[0] < Duration::from_secs(2));
        assert!(delays[3] >= Duration::from_secs(8));
        b.reset();
        assert!(b.next_delay() < Duration::from_secs(2));
        assert_eq!(with_jitter(Duration::from_secs(60)), BACKOFF_MAX);
    }
}
