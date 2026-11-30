//! Opt-in owned Poisson control. This is not the tunnel, not frame pacing,
//! and not `authenticated_shaping`. A missing policy leaves that path alone.
//!
//! The signature of a topology snapshot is unrelated. Here the operator admits
//! one insertion or timing exchange, an original deadline, and the only
//! sockets that exchange may bind or connect. Verification of the exchange
//! itself stays in the existing SDK.
use crate::secure_channel::poisson_control::Profile as TimingProfile;
use crate::traffic_privacy::poisson_insertion::InsertionProfile;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ControlFailure {
    #[error("owned poisson malformed")]
    Malformed,
    #[error("owned poisson policy mismatch")]
    PolicyMismatch,
    #[error("owned poisson deadline expired")]
    Expired,
    #[error("owned poisson revoked")]
    Revoked,
    #[error("owned poisson unowned egress")]
    UnownedEgress,
    /// Certificate, identity, profile, or carrier failure. There is no next pin.
    #[error("owned poisson stopped")]
    Stop,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoissonVariant {
    Insertion,
    Timing,
}

/// Public admission record. The application bytes and the control message are
/// not fields of this policy and are not read from a captured flow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedPoissonPolicy {
    pub body: PoissonBody,
    pub carrier: SocketAddr,
    pub deadline_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoissonBody {
    Insertion(InsertionProfile),
    Timing(Box<TimingProfile>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedPoissonPolicy {
    policy: OwnedPoissonPolicy,
}

/// The only remote and local addresses an admitted exchange may use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressCustody {
    permitted: BTreeSet<SocketAddr>,
}

/// Explicit revocation. A revoked lease is a stop, not another carrier.
#[derive(Debug)]
pub struct ControlRevocation {
    revoked: AtomicBool,
}

impl OwnedPoissonPolicy {
    pub fn variant(&self) -> PoissonVariant {
        match self.body {
            PoissonBody::Insertion(_) => PoissonVariant::Insertion,
            PoissonBody::Timing(_) => PoissonVariant::Timing,
        }
    }

    pub fn validate(&self) -> Result<(), ControlFailure> {
        if !(1..=60_000).contains(&self.deadline_ms) || !usable(self.carrier) {
            return Err(ControlFailure::Malformed);
        }
        let mut seen = BTreeSet::new();
        if !seen.insert(self.carrier) {
            return Err(ControlFailure::Malformed);
        }
        match &self.body {
            PoissonBody::Insertion(profile) => {
                profile.validate().map_err(|_| ControlFailure::Malformed)?;
            }
            PoissonBody::Timing(profile) => {
                profile.validate().map_err(|_| ControlFailure::Malformed)?;
                for address in timing_addresses(profile) {
                    if !usable(address) || !seen.insert(address) {
                        return Err(ControlFailure::Malformed);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn admit(self) -> Result<AdmittedPoissonPolicy, ControlFailure> {
        self.validate()?;
        Ok(AdmittedPoissonPolicy { policy: self })
    }
}

impl AdmittedPoissonPolicy {
    pub fn variant(&self) -> PoissonVariant {
        self.policy.variant()
    }

    pub fn deadline_ms(&self) -> u64 {
        self.policy.deadline_ms
    }

    pub fn carrier(&self) -> SocketAddr {
        self.policy.carrier
    }

    pub fn insertion(&self) -> Option<&InsertionProfile> {
        match &self.policy.body {
            PoissonBody::Insertion(profile) => Some(profile),
            PoissonBody::Timing(_) => None,
        }
    }

    pub fn timing(&self) -> Option<&TimingProfile> {
        match &self.policy.body {
            PoissonBody::Timing(profile) => Some(profile.as_ref()),
            PoissonBody::Insertion(_) => None,
        }
    }

    /// Sockets the client SDK binds or connects. Nothing else is authorized.
    pub fn client_sockets(&self) -> Vec<SocketAddr> {
        let mut sockets = vec![self.policy.carrier];
        if let Some(profile) = self.timing() {
            sockets.extend([
                profile.sender_application_bind,
                profile.sender_application_peer,
                profile.sender_packet_bind,
                profile.receiver_packet_bind,
            ]);
        }
        sockets
    }

    /// Sockets the server SDK binds or connects.
    pub fn server_sockets(&self) -> Vec<SocketAddr> {
        let mut sockets = vec![self.policy.carrier];
        if let Some(profile) = self.timing() {
            sockets.extend([
                profile.receiver_packet_bind,
                profile.sender_packet_bind,
                profile.receiver_application_bind,
                profile.receiver_application_peer,
            ]);
        }
        sockets
    }
}

impl EgressCustody {
    pub fn from_admitted(policy: &AdmittedPoissonPolicy, role: CustodyRole) -> Self {
        let sockets = match role {
            CustodyRole::Client => policy.client_sockets(),
            CustodyRole::Server => policy.server_sockets(),
        };
        Self {
            permitted: sockets.into_iter().collect(),
        }
    }

    /// A narrower allow-list than the admitted profile. Used to prove that a
    /// missing address is refused before the SDK binds it.
    pub fn allowing(
        addresses: impl IntoIterator<Item = SocketAddr>,
    ) -> Result<Self, ControlFailure> {
        let permitted: BTreeSet<_> = addresses.into_iter().collect();
        if permitted.is_empty() || permitted.iter().any(|address| !usable(*address)) {
            return Err(ControlFailure::Malformed);
        }
        Ok(Self { permitted })
    }

    pub fn authorize(&self, address: SocketAddr) -> Result<(), ControlFailure> {
        if self.permitted.contains(&address) {
            Ok(())
        } else {
            Err(ControlFailure::UnownedEgress)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodyRole {
    Client,
    Server,
}

impl ControlRevocation {
    pub fn new() -> Self {
        Self {
            revoked: AtomicBool::new(false),
        }
    }

    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::SeqCst);
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
    }
}

impl Default for ControlRevocation {
    fn default() -> Self {
        Self::new()
    }
}

/// Both sides must present the same admitted policy before either opens a socket.
pub fn agree(
    local: &OwnedPoissonPolicy,
    remote: &OwnedPoissonPolicy,
) -> Result<AdmittedPoissonPolicy, ControlFailure> {
    local.validate()?;
    remote.validate()?;
    if local != remote {
        return Err(ControlFailure::PolicyMismatch);
    }
    local.clone().admit()
}

pub fn authorize_sockets(
    egress: &EgressCustody,
    addresses: &[SocketAddr],
) -> Result<(), ControlFailure> {
    for address in addresses {
        egress.authorize(*address)?;
    }
    Ok(())
}

fn usable(address: SocketAddr) -> bool {
    address.port() != 0 && !address.ip().is_unspecified() && !address.ip().is_multicast()
}

fn timing_addresses(profile: &TimingProfile) -> [SocketAddr; 6] {
    [
        profile.sender_application_bind,
        profile.sender_application_peer,
        profile.sender_packet_bind,
        profile.receiver_packet_bind,
        profile.receiver_application_bind,
        profile.receiver_application_peer,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insertion() -> OwnedPoissonPolicy {
        OwnedPoissonPolicy {
            body: PoissonBody::Insertion(InsertionProfile {
                capacity: 64,
                horizon_ms: 150,
                insertion_rate_milli: 200_000,
                overt_rate_milli: 100_000,
                max_records: 128,
                max_wire_bytes: 128 * 83,
                io_timeout_ms: 500,
                max_lateness_ms: 100,
            }),
            carrier: "127.0.0.1:443".parse().unwrap(),
            deadline_ms: 3_000,
        }
    }

    #[test]
    fn agreement_rejects_a_different_policy_and_unknown_fields() {
        let local = insertion();
        let mut remote = insertion();
        remote.deadline_ms = 4_000;
        assert_eq!(agree(&local, &remote), Err(ControlFailure::PolicyMismatch));
        assert!(agree(&local, &local).is_ok());
        let mut value = serde_json::to_value(&local).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("key_path".into(), serde_json::json!("/tmp/key.pem"));
        assert!(serde_json::from_value::<OwnedPoissonPolicy>(value).is_err());
        let mut wide = insertion();
        wide.carrier = "0.0.0.0:443".parse().unwrap();
        assert_eq!(wide.validate(), Err(ControlFailure::Malformed));
    }
}
