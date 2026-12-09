//! Owner-signed residential exit metadata. No agent or rendezvous transport.
use super::{digest, Error, Server, MAX_SERVERS};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// A separate role cannot be interpreted as a directly reachable fleet server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HomeExitRole {
    HomeExit,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeExit {
    pub id: String,
    pub role: HomeExitRole,
    /// SHA-256 of the agent's DER identity public key, lowercase hex.
    pub identity_sha256: String,
    /// An existing direct server id in this same signed manifest.
    pub rendezvous_server_id: String,
    /// Must be true in this slice. No automatic port mapping or direct fallback.
    pub rendezvous_only: bool,
    pub limits: HomeExitLimits,
    /// Operator-declared exit country; omission preserves old signing bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_country: Option<String>,
}

/// Aggregate ceilings for all devices and connections of this exit.
/// Enforcement and durable counters belong to a future local agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeExitLimits {
    /// Bytes/second sent from the friend's connection toward the Internet.
    pub upload_bytes_per_sec: u32,
    /// Bytes/second received from the Internet by the friend's connection.
    pub download_bytes_per_sec: u32,
    /// Combined upload + download payload bytes per UTC epoch-aligned period.
    pub quota_bytes: u64,
    /// Fixed-length period, 1 hour through 31 days; not a calendar month.
    pub quota_period_secs: u32,
    /// Simultaneous TCP streams + UDP associations, 1 through 1024.
    pub max_connections: u16,
}

impl HomeExitLimits {
    fn validate(&self) -> Result<(), Error> {
        if self.upload_bytes_per_sec == 0
            || self.download_bytes_per_sec == 0
            || self.quota_bytes == 0
            || !(3_600..=31 * 86_400).contains(&self.quota_period_secs)
            || !(1..=1_024).contains(&self.max_connections)
        {
            return Err(Error::Format);
        }
        Ok(())
    }
}

pub(super) fn validate(exits: &[HomeExit], servers: &[Server]) -> Result<(), Error> {
    // Called after the direct-server count has been validated.
    if exits.len() > MAX_SERVERS - servers.len() {
        return Err(Error::Format);
    }
    let mut ids: HashSet<_> = servers.iter().map(|server| server.id.as_str()).collect();
    let mut identities = HashSet::new();
    for exit in exits {
        if exit.id.is_empty()
            || exit.id.len() > 64
            || !exit
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            || !ids.insert(exit.id.as_str())
            || !digest(&exit.identity_sha256)
            || !identities.insert(&exit.identity_sha256)
            || !exit.rendezvous_only
            || !servers
                .iter()
                .any(|server| server.id == exit.rendezvous_server_id && server.role.is_direct())
        {
            return Err(Error::Format);
        }
        exit.limits.validate()?;
    }
    Ok(())
}
