//! Explicit client opt-in and signed server permission are independent.
use crate::RelaySettings;
use serde::{Deserialize, Serialize};

fn default_timeouts() -> u8 {
    2
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_timeouts")]
    pub initial_timeouts: u8,
}
impl Default for ClientPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            initial_timeouts: default_timeouts(),
        }
    }
}
impl ClientPolicy {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(1..=8).contains(&self.initial_timeouts) {
            return Err("QUIC v2 timeout threshold must be 1 to 8");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportPermission {
    #[serde(default)]
    pub quic_v2_fallback: bool,
}

/// Process-only capability constructed after public-profile and identity admission.
/// Parsing TOML cannot create it. Endpoint projections retain the same capability.
#[derive(Clone, Debug)]
pub struct Admission {
    endpoints: Vec<(String, String)>,
    policy: ClientPolicy,
}
impl Admission {
    pub fn from_authenticated_profile(relay: &RelaySettings) -> Self {
        let mut endpoints: Vec<_> = relay
            .endpoints
            .iter()
            .map(|e| (e.server.clone(), e.server_name.clone()))
            .collect();
        endpoints.push((relay.server.clone(), relay.server_name.clone()));
        Self {
            endpoints,
            policy: relay.quic_v2.clone(),
        }
    }
    pub fn permits(&self, relay: &RelaySettings) -> bool {
        self.policy == relay.quic_v2
            && self
                .endpoints
                .iter()
                .any(|(server, name)| *server == relay.server && *name == relay.server_name)
    }
}
