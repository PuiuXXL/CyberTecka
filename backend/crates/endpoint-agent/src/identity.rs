//! Identitatea stabila a dispozitivului (etapa 2).
//!
//! `device_id` este un UUID aleator creat o singura data la enrollment si
//! persistat impreuna cu cheia si certificatul in directorul privat. Nu se
//! deriva din IP, hostname sau MAC. Lipsa fisierelor este o eroare: nu exista
//! reinrolare automata.

use std::path::Path;

use ahpq_transport::pki::Credentials;
use security_common::identity::{self, CertRole};
use uuid::Uuid;

use crate::error::{AgentError, Result};

/// Fisierele din directorul privat.
pub const DEVICE_ID_FILE: &str = "device_id";
/// Certificatul dispozitivului.
pub const CERT_FILE: &str = "device.pem";
/// Cheia privata a dispozitivului (0600).
pub const KEY_FILE: &str = "device.key";

/// Identitatea incarcata.
pub struct DeviceIdentity {
    /// UUID-ul stabil.
    pub device_id: Uuid,
    /// Certificatul si cheia.
    pub credentials: Credentials,
}

impl std::fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("device_id", &self.device_id)
            .finish_non_exhaustive()
    }
}

impl DeviceIdentity {
    /// Incarca si verifica identitatea (UUID-ul din fisier = cel din certificat).
    pub fn load(dir: &Path) -> Result<Self> {
        let missing = |what: &str| {
            AgentError::Protocol(format!(
                "{what} missing in {}: device not enrolled (run `securityctl enroll`); no automatic re-enrollment",
                dir.display()
            ))
        };
        let id_text = std::fs::read_to_string(dir.join(DEVICE_ID_FILE)).map_err(|_| missing(DEVICE_ID_FILE))?;
        let device_id =
            Uuid::parse_str(id_text.trim()).map_err(|_| AgentError::Protocol("device_id is not a UUID".into()))?;
        if !dir.join(CERT_FILE).exists() || !dir.join(KEY_FILE).exists() {
            return Err(missing("certificate or key"));
        }
        let credentials = Credentials::from_pem_files(&dir.join(CERT_FILE), &dir.join(KEY_FILE))?;
        match identity::cert_role(credentials.leaf()?)? {
            CertRole::Agent(id) if id == device_id => Ok(Self { device_id, credentials }),
            _ => Err(AgentError::Protocol(
                "certificate does not certify this device_id as an agent".into(),
            )),
        }
    }
}
