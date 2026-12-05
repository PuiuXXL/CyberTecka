//! Limitarea separata a ratei conexiunilor si a alocarilor de handshake
//! (README §10.4).
//!
//! Fiecare conexiune admisa detine un slot pana la inchidere; intre doua
//! admiteri exista un interval minim. Alocarile unei conexiuni sunt deja
//! bounded de nucleu (frame <= 64 KiB, o singura tranzactie pending, matrice
//! alocate numai dupa MAC-ul de control).

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// Limitator pentru conexiunile acceptate de Bob.
#[derive(Debug)]
pub struct AcceptLimiter {
    slots: Arc<Semaphore>,
    min_interval: Duration,
    last: Mutex<Option<Instant>>,
}

impl AcceptLimiter {
    /// `max_concurrent` conexiuni simultane; cel putin `min_interval` intre admiteri.
    #[must_use]
    pub fn new(max_concurrent: usize, min_interval: Duration) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(max_concurrent.max(1))),
            min_interval,
            last: Mutex::new(None),
        }
    }

    /// Asteapta un slot liber si respectarea intervalului minim.
    pub async fn admit(&self) -> OwnedSemaphorePermit {
        let permit = Arc::clone(&self.slots)
            .acquire_owned()
            .await
            .unwrap_or_else(|_| unreachable!("the semaphore is never closed"));
        let mut last = self.last.lock().await;
        if let Some(prev) = *last {
            tokio::time::sleep_until(prev + self.min_interval).await;
        }
        *last = Some(Instant::now());
        permit
    }
}
