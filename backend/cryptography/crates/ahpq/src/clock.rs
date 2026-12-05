//! Ceas monoton local (README §12.3).
//!
//! Nodurile nu compara timestamp-uri si nu trebuie sa expire simultan. Sesiunea
//! citeste ceasul inainte si dupa operatiile criptografice lungi, astfel incat
//! rezultatul unei operatii terminate dupa expirare sa fie eliminat.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Sursa de timp monoton.
pub trait Clock: Send + Sync {
    /// Momentul curent.
    fn now(&self) -> Instant;
}

/// `Instant::now()`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Ceas controlat manual, pentru teste de termene fara `sleep`.
#[derive(Debug, Clone)]
pub struct ManualClock {
    now: Arc<Mutex<Instant>>,
}

impl ManualClock {
    /// Porneste de la `Instant::now()`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            now: Arc::new(Mutex::new(Instant::now())),
        }
    }

    /// Avanseaza ceasul.
    pub fn advance(&self, by: Duration) {
        let mut guard = self.now.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard += by;
    }
}

impl Default for ManualClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        *self.now.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}
