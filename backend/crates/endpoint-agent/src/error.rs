//! Erorile agentului.

use std::fmt;

/// Eroare a agentului.
#[derive(Debug)]
pub enum AgentError {
    /// Starea locala SQLite.
    Store(sqlx::Error),
    /// Eroare comuna (validare, fisiere, transport).
    Common(security_common::Error),
    /// Mesaj neasteptat sau inconsistent.
    Protocol(String),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AgentError::Store(e) => write!(f, "local store: {e}"),
            AgentError::Common(e) => write!(f, "{e}"),
            AgentError::Protocol(m) => write!(f, "protocol: {m}"),
        }
    }
}

impl std::error::Error for AgentError {}

impl From<sqlx::Error> for AgentError {
    fn from(e: sqlx::Error) -> Self {
        AgentError::Store(e)
    }
}

impl From<security_common::Error> for AgentError {
    fn from(e: security_common::Error) -> Self {
        AgentError::Common(e)
    }
}

impl From<ahpq_transport::TransportError> for AgentError {
    fn from(e: ahpq_transport::TransportError) -> Self {
        AgentError::Common(e.into())
    }
}

impl From<serde_json::Error> for AgentError {
    fn from(e: serde_json::Error) -> Self {
        AgentError::Common(e.into())
    }
}

impl From<std::io::Error> for AgentError {
    fn from(e: std::io::Error) -> Self {
        AgentError::Common(e.into())
    }
}

/// Rezultat al agentului.
pub type Result<T> = std::result::Result<T, AgentError>;
