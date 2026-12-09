//! Signed two-hop metadata only. Direct consumers must reject it until they
//! can preserve end-to-end TLS to the referenced exit. No forwarding I/O.
use super::{Error, Fleet, Manifest};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServerRole {
    /// The historical single-hop relay; canonical Server JSON omits its role.
    #[default]
    Direct,
    /// Forward encrypted bytes to exactly one direct server in this manifest.
    FirstHop { next_server_id: String },
}

impl ServerRole {
    pub fn is_direct(&self) -> bool {
        matches!(self, Self::Direct)
    }
}

impl Manifest {
    pub(super) fn validate_topology(&self) -> Result<(), Error> {
        // Server count is bounded and ids are already validated and unique.
        // Requiring a direct target also excludes self-links, all cycles and
        // longer acyclic paths. Multiple first hops may share the same exit.
        for server in &self.servers {
            if let ServerRole::FirstHop { next_server_id } = &server.role {
                let target = self
                    .servers
                    .iter()
                    .find(|candidate| candidate.id == *next_server_id)
                    .ok_or(Error::Format)?;
                if target.id == server.id || !target.role.is_direct() {
                    return Err(Error::Format);
                }
            }
        }
        Ok(())
    }
}

impl Fleet {
    /// Admission shared by direct runtimes and their persistent update paths.
    /// A signed chain must not silently become a direct connection to its exit.
    pub fn require_direct_topology(&self) -> Result<(), Error> {
        if self.servers.iter().any(|server| !server.role.is_direct()) {
            return Err(Error::UnsupportedTopology);
        }
        Ok(())
    }
}
