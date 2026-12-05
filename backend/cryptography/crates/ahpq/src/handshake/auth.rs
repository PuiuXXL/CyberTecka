//! Etapa 1 si D4: identitati TLS, exporteri dedicati, chei MAC de control
//! (README §4, §8.2).
//!
//! ```text
//! id_X       = SHA-256(certificat leaf DER)
//! export_ctx = BE16(2) || BE16(2) || id_A || id_B                 (68 octeti)
//! B_conn     = TLS-Exporter("EXPORTER-AHPQ2-LAB-2-binding", export_ctx, 32)
//! E_control  = TLS-Exporter("EXPORTER-AHPQ2-LAB-2-control", export_ctx, 48)
//! binding_hash = SHA-384(B_conn)
//! auth_prk   = HKDF-Extract-SHA384(salt = 0^48, IKM = E_control)
//! auth_A/B   = HKDF-Expand-SHA384(auth_prk, "AHPQ2 auth A"/"AHPQ2 auth B", 48)
//! ```
//!
//! B_conn si binding_hash sunt valori publice de legare. E_control, auth_prk,
//! auth_A si auth_B sunt secrete. Eticheta rezervata `EXPORTER-Channel-Binding`
//! nu se foloseste niciodata pentru derivarea cheilor (RFC 9266 §4).

use crate::codec::be16;
use crate::error::{Error, Result};
use crate::params::{
    BINDING_LEN, CONTROL_SECRET_LEN, EXPORTER_BINDING_LABEL, EXPORTER_CONTEXT_LEN, EXPORTER_CONTROL_LABEL, HASH_LEN,
    IDENTITY_LEN, SUITE, VERSION,
};
use crate::primitives::{hkdf_expand_sha384, hkdf_extract_sha384, sha256, sha384};
use crate::secret::Secret;
use crate::types::Role;

/// Identitatea unui nod: SHA-256 al certificatului leaf DER.
pub type Identity = [u8; IDENTITY_LEN];

/// `id = SHA-256(leaf DER)`.
#[must_use]
pub fn identity_from_cert_der(der: &[u8]) -> Identity {
    sha256(&[der])
}

/// `export_ctx = BE16(2) || BE16(2) || id_A || id_B`.
#[must_use]
pub fn exporter_context(id_a: &Identity, id_b: &Identity) -> [u8; EXPORTER_CONTEXT_LEN] {
    let mut out = [0u8; EXPORTER_CONTEXT_LEN];
    out[0..2].copy_from_slice(&be16(VERSION));
    out[2..4].copy_from_slice(&be16(SUITE));
    out[4..36].copy_from_slice(id_a);
    out[36..68].copy_from_slice(id_b);
    out
}

/// Operatia standard TLS 1.3 `TLS-Exporter(label, context, L)` (RFC 9846 §7.5),
/// furnizata de biblioteca TLS dupa terminarea handshake-ului. Niciodata
/// early exporter-ul.
pub trait KeyingMaterialExporter {
    /// Umple `out` cu `TLS-Exporter(label, context, out.len())`.
    fn export_keying_material(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<()>;
}

/// Contextul unei conexiuni autentificate: identitati, legare publica si
/// cheile MAC de control. Se calculeaza o singura data pe conexiune si se
/// pastreaza peste rekey-uri, pana la inchidere.
pub struct ConnectionContext {
    id_a: Identity,
    id_b: Identity,
    binding_hash: [u8; HASH_LEN],
    auth_a: Secret<HASH_LEN>,
    auth_b: Secret<HASH_LEN>,
}

impl ConnectionContext {
    /// Deriva contextul din exporterul TLS. Eroarea oricarui exporter inchide
    /// conexiunea; nu se substituie zero, certificat sau alt hash public.
    pub fn from_exporter(id_a: Identity, id_b: Identity, exporter: &dyn KeyingMaterialExporter) -> Result<Self> {
        let ctx = exporter_context(&id_a, &id_b);
        let mut b_conn = [0u8; BINDING_LEN];
        exporter
            .export_keying_material(EXPORTER_BINDING_LABEL, &ctx, &mut b_conn)
            .map_err(|_| Error::Transport("TLS exporter (binding) failed".into()))?;
        let mut e_control = Secret::<CONTROL_SECRET_LEN>::zero();
        exporter
            .export_keying_material(EXPORTER_CONTROL_LABEL, &ctx, e_control.expose_mut())
            .map_err(|_| Error::Transport("TLS exporter (control) failed".into()))?;
        Self::from_exported(id_a, id_b, &b_conn, e_control)
    }

    /// Deriva contextul din valorile exportate deja (vectori sintetici, teste).
    ///
    /// E_control si auth_prk se sterg imediat dupa derivarea auth_A/auth_B.
    pub fn from_exported(
        id_a: Identity,
        id_b: Identity,
        b_conn: &[u8; BINDING_LEN],
        e_control: Secret<CONTROL_SECRET_LEN>,
    ) -> Result<Self> {
        let binding_hash = sha384(&[b_conn]);
        let auth_prk = hkdf_extract_sha384(&[0u8; HASH_LEN], e_control.expose());
        drop(e_control);
        let mut auth_a = Secret::<HASH_LEN>::zero();
        let mut auth_b = Secret::<HASH_LEN>::zero();
        hkdf_expand_sha384(auth_prk.expose(), b"AHPQ2 auth A", auth_a.expose_mut())?;
        hkdf_expand_sha384(auth_prk.expose(), b"AHPQ2 auth B", auth_b.expose_mut())?;
        drop(auth_prk);
        Ok(Self {
            id_a,
            id_b,
            binding_hash,
            auth_a,
            auth_b,
        })
    }

    /// `id_A`.
    #[must_use]
    pub fn id_a(&self) -> &Identity {
        &self.id_a
    }

    /// `id_B`.
    #[must_use]
    pub fn id_b(&self) -> &Identity {
        &self.id_b
    }

    /// `binding_hash = SHA-384(B_conn)` (public).
    #[must_use]
    pub fn binding_hash(&self) -> &[u8; HASH_LEN] {
        &self.binding_hash
    }

    /// Cheia MAC de control a expeditorului dat.
    #[must_use]
    pub fn control_key(&self, sender: Role) -> &Secret<HASH_LEN> {
        match sender {
            Role::Alice => &self.auth_a,
            Role::Bob => &self.auth_b,
        }
    }
}

impl std::fmt::Debug for ConnectionContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionContext")
            .field("id_a", &self.id_a)
            .field("id_b", &self.id_b)
            .field("auth", &"REDACTED")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeExporter;
    impl KeyingMaterialExporter for FakeExporter {
        fn export_keying_material(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<()> {
            assert_ne!(label, b"EXPORTER-Channel-Binding");
            let seed = sha384(&[label, context]);
            for (i, o) in out.iter_mut().enumerate() {
                *o = seed[i % 48];
            }
            Ok(())
        }
    }

    #[test]
    fn context_layout_and_role_keys_differ() {
        let ctx = exporter_context(&[0x55; 32], &[0x66; 32]);
        assert_eq!(&ctx[..4], &[0, 2, 0, 2]);
        assert_eq!(ctx[4], 0x55);
        assert_eq!(ctx[67], 0x66);
        let c = ConnectionContext::from_exporter([1; 32], [2; 32], &FakeExporter).unwrap();
        assert!(!c.control_key(Role::Alice).ct_eq(c.control_key(Role::Bob).expose()));
    }
}
