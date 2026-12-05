//! Erorile nodului.

use std::fmt;

/// Eroare a nodului.
#[derive(Debug)]
pub enum NodeError {
    /// PostgreSQL indisponibil sau eroare SQL.
    Db(sqlx::Error),
    /// Eroare comuna (validare, transport).
    Common(security_common::Error),
    /// Lease-ul nu mai apartine acestei conexiuni (alt proprietar, alta generatie, expirat).
    LeaseLost,
    /// Dispozitiv revocat sau certificat dezactivat.
    Revoked,
    /// Operatie refuzata, cu motiv explicit.
    Refused(String),
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeError::Db(e) => write!(f, "database: {e}"),
            NodeError::Common(e) => write!(f, "{e}"),
            NodeError::LeaseLost => write!(f, "lease lost: not the active owner/generation"),
            NodeError::Revoked => write!(f, "device revoked or certificate not authorized"),
            NodeError::Refused(m) => write!(f, "refused: {m}"),
        }
    }
}

impl std::error::Error for NodeError {}

impl From<sqlx::Error> for NodeError {
    fn from(e: sqlx::Error) -> Self {
        NodeError::Db(e)
    }
}

impl From<security_common::Error> for NodeError {
    fn from(e: security_common::Error) -> Self {
        NodeError::Common(e)
    }
}

impl From<ahpq_transport::TransportError> for NodeError {
    fn from(e: ahpq_transport::TransportError) -> Self {
        NodeError::Common(e.into())
    }
}

impl From<sqlx::migrate::MigrateError> for NodeError {
    fn from(e: sqlx::migrate::MigrateError) -> Self {
        NodeError::Refused(format!("migration: {e}"))
    }
}

/// Rezultat al nodului.
pub type Result<T> = std::result::Result<T, NodeError>;
