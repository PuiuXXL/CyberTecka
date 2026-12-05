//! Conexiunile vii ale acestui nod, pentru inchidere imediata la revocare sau
//! la preluarea dispozitivului de catre o conexiune noua pe acelasi nod.
//! Pe celalalt nod, aceeasi situatie se observa la urmatoarea reinnoire a
//! lease-ului (cel mult 5 s).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;
use uuid::Uuid;

/// Registrul local.
#[derive(Debug, Default)]
pub struct Registry {
    inner: Mutex<HashMap<Uuid, (Uuid, Arc<Notify>)>>,
}

impl Registry {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, (Uuid, Arc<Notify>)>> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Inregistreaza conexiunea si o inchide pe cea anterioara a dispozitivului.
    pub fn register(&self, device: Uuid, connection: Uuid) -> Arc<Notify> {
        let notify = Arc::new(Notify::new());
        if let Some((_, previous)) = self.map().insert(device, (connection, Arc::clone(&notify))) {
            previous.notify_one();
        }
        notify
    }

    /// Cere inchiderea conexiunii locale a dispozitivului, daca exista.
    pub fn kick(&self, device: Uuid) {
        if let Some((_, n)) = self.map().get(&device) {
            n.notify_one();
        }
    }

    /// Scoate conexiunea, numai daca este inca cea inregistrata.
    pub fn unregister(&self, device: Uuid, connection: Uuid) {
        let mut map = self.map();
        if map.get(&device).is_some_and(|(c, _)| *c == connection) {
            map.remove(&device);
        }
    }
}
