//! Topologia laboratorului: `config/demo/lab.json` si configuratiile
//! referite (noduri, agenti, resursa). Nicio cale nu se duplica aici.

use std::path::{Path, PathBuf};

use security_common::config::{self, AgentConfig, NodeConfig, Pins, ResourceConfig};
use serde::Deserialize;

use crate::Result;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LabFile {
    pki_dir: PathBuf,
    ca_dir: PathBuf,
    run_dir: PathBuf,
    fixtures_dir: PathBuf,
    tls_domain: String,
    nodes: Vec<PathBuf>,
    agents: Vec<PathBuf>,
    resource: PathBuf,
}

/// Laboratorul incarcat.
pub struct Lab {
    /// Certificatele serviciilor si pin-urile (fara cheia CA).
    pub pki_dir: PathBuf,
    /// CA-ul offline (cheia CA, 0700/0600).
    pub ca_dir: PathBuf,
    /// Fisierele PID ale proceselor demo.
    pub run_dir: PathBuf,
    /// Fixture-urile curate cunoscute.
    pub fixtures_dir: PathBuf,
    /// Domeniul numelor TLS (`<nume>.<domeniu>`).
    pub tls_domain: String,
    /// Configuratiile nodurilor.
    pub nodes: Vec<(PathBuf, NodeConfig)>,
    /// Configuratiile agentilor.
    pub agents: Vec<AgentConfig>,
    /// Configuratia resursei.
    pub resource: ResourceConfig,
}

impl Lab {
    /// Incarca `lab.json`.
    pub fn load(path: &Path) -> Result<Self> {
        let f: LabFile = config::load(path)?;
        let nodes = f
            .nodes
            .iter()
            .map(|p| Ok((p.clone(), config::load(p)?)))
            .collect::<Result<Vec<_>>>()?;
        let agents = f
            .agents
            .iter()
            .map(|p| Ok(config::load(p)?))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            pki_dir: f.pki_dir,
            ca_dir: f.ca_dir,
            run_dir: f.run_dir,
            fixtures_dir: f.fixtures_dir,
            tls_domain: f.tls_domain,
            nodes,
            agents,
            resource: config::load(&f.resource)?,
        })
    }

    /// Agentul cu eticheta data.
    pub fn agent(&self, name: &str) -> Result<&AgentConfig> {
        self.agents
            .iter()
            .find(|a| a.name == name)
            .ok_or_else(|| crate::Error::Usage(format!("unknown agent {name}")))
    }

    /// Nodul cu numele dat.
    pub fn node(&self, name: &str) -> Result<&(PathBuf, NodeConfig)> {
        self.nodes
            .iter()
            .find(|(_, n)| n.name == name)
            .ok_or_else(|| crate::Error::Usage(format!("unknown node {name}")))
    }

    /// Numele TLS al unui serviciu.
    #[must_use]
    pub fn tls_name(&self, service: &str) -> String {
        format!("{service}.{}", self.tls_domain)
    }

    /// Fisierul de pin-uri (generat de `pki init`).
    #[must_use]
    pub fn pins_path(&self) -> PathBuf {
        self.pki_dir.join("pins.json")
    }

    /// Pin-urile curente.
    pub fn pins(&self) -> Result<Pins> {
        Ok(config::load(&self.pins_path())?)
    }
}
