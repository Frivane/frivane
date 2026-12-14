//! Offline fleet discovery admission. No clock, storage, network or TLS overrides.
//! Trust is supplied from an already admitted device profile, never the envelope.
mod connection;
mod exit_country;
mod home_exit;
mod selection;
mod signed;
pub use home_exit::{HomeExit, HomeExitLimits, HomeExitRole};
pub use selection::{AttemptCycle, Failure};
pub use signed::{
    mldsa65_key_from_hex, Document, SignedManifestV2, ED25519_DOMAIN, MAX_V2_MANIFEST_BYTES,
    MLDSA65_DOMAIN, SCHEMA_V2,
};
mod topology;
pub use topology::ServerRole;
pub mod envelope;
pub mod network;
pub mod opener;
pub mod preference;

#[cfg(test)]
mod chain_tests;
#[cfg(test)]
mod exit_country_tests;
#[cfg(test)]
mod integration_tests;
#[cfg(test)]
mod network_tests;
#[cfg(test)]
mod opener_tests;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
};

pub const SCHEMA: &str = "aegis_fleet_servers_v1";
pub const MAX_DOCUMENT_BYTES: usize = 64 * 1024;
pub const MAX_SERVERS: usize = 32;
pub const MAX_LIFETIME_SECS: u64 = 7 * 24 * 60 * 60;
const DOMAIN: &[u8] = b"AEGIS-OWN-FLEET-SERVERS-V1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("fleet document is malformed or exceeds bounds")]
    Format,
    #[error("fleet trust binding rejected")]
    Trust,
    #[error("fleet signature rejected")]
    Signature,
    #[error("fleet document is not current or the clock moved backwards")]
    Time,
    #[error("fleet revision rollback or equivocation rejected")]
    Rollback,
    #[error("two-hop fleet topology requires a chain-aware runtime")]
    UnsupportedTopology,
}

/// Pins are SHA-256 of each exact DER CA certificate, lowercase hex.
/// Each id identifies one server incarnation; ordering is owner preference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub id: String,
    pub relay: SocketAddr,
    pub enrollment: SocketAddr,
    pub outer_server_name: String,
    pub inner_server_name: String,
    pub enrollment_server_name: String,
    pub outer_ca_sha256: String,
    pub inner_ca_sha256: String,
    pub device_ca_sha256: String,
    /// Omitted for direct servers, preserving the original signed transcript.
    #[serde(default, skip_serializing_if = "ServerRole::is_direct")]
    pub role: ServerRole,
    /// Operator-declared country of a direct exit, never ingress geography.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_country: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: String,
    pub fleet_id: String,
    pub revision: u64,
    pub issued_at_unix_secs: u64,
    pub expires_at_unix_secs: u64,
    pub servers: Vec<Server>,
    /// Signed exit metadata, never direct relay/enrollment candidates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub home_exits: Vec<HomeExit>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedManifest {
    pub manifest: Manifest,
    /// Ed25519 over Manifest::signing_bytes(), 64 bytes as lowercase hex.
    pub signature: String,
}

/// Provisioned separately through authenticated owner/device admission.
pub struct Trust {
    pub fleet_id: String,
    pub signing_key: [u8; 32],
    /// Закрепляется только аутентифицированной локальной передачей владельца.
    /// Some запрещает v1; ключ никогда не берётся из списка или конверта.
    pub mldsa65_key: Option<[u8; crate::mldsa65::PUBLIC_KEY_LEN]>,
    pub device_ca_sha256: String,
}

/// Persist atomically with the accepted manifest in private device state.
/// This record must come from that state, never from a discovery response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub fleet_id: String,
    pub revision: u64,
    pub manifest_sha256: String,
    pub last_seen_unix_secs: u64,
}

/// Only signature verification or explicit legacy admission can create a fleet.
/// It is not a TLS configuration or permission to replace a pinned profile.
#[derive(Debug)]
pub struct Fleet {
    servers: Vec<Server>,
    home_exits: Vec<HomeExit>,
    validity: Option<(u64, u64)>,
    checkpoint: Option<Checkpoint>,
}

impl Manifest {
    /// Exact transcript: domain prefix followed by compact JSON in struct order.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        let json = self.canonical_bytes()?;
        if json.len() > MAX_DOCUMENT_BYTES {
            return Err(Error::Format);
        }
        let mut bytes = DOMAIN.to_vec();
        bytes.extend_from_slice(&json);
        Ok(bytes)
    }

    /// Общие канонические факты без домена и полей подписей.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| Error::Format)?;
        let cap = if self.schema == SCHEMA_V2 {
            MAX_V2_MANIFEST_BYTES
        } else {
            MAX_DOCUMENT_BYTES
        };
        if bytes.len() > cap {
            return Err(Error::Format);
        }
        Ok(bytes)
    }

    fn validate(&self) -> Result<(), Error> {
        if !matches!(self.schema.as_str(), SCHEMA | SCHEMA_V2)
            || !digest(&self.fleet_id)
            || self.revision == 0
            || self.issued_at_unix_secs == 0
            || self.expires_at_unix_secs <= self.issued_at_unix_secs
            || self.expires_at_unix_secs - self.issued_at_unix_secs > MAX_LIFETIME_SECS
            || self.servers.is_empty()
            || self.servers.len() > MAX_SERVERS
        {
            return Err(Error::Format);
        }
        let mut ids = HashSet::new();
        let mut relays = HashSet::new();
        for server in &self.servers {
            server.validate()?;
            if !ids.insert(&server.id) || !relays.insert(server.relay) {
                return Err(Error::Format);
            }
        }
        home_exit::validate(&self.home_exits, &self.servers)?;
        self.validate_topology()?;
        self.validate_exit_countries()
    }
}

impl Trust {
    /// Canonical envelope only: no padding, unknown/duplicate fields or newline.
    /// Rejection leaves the caller's accepted manifest/checkpoint unchanged.
    pub fn verify(
        &self,
        bytes: &[u8],
        now: u64,
        previous: Option<&Checkpoint>,
    ) -> Result<Fleet, Error> {
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(Error::Format);
        }
        let signed = Document::parse(bytes)?;
        let manifest = signed.manifest();
        let transcript = manifest.signing_bytes()?;
        if manifest.fleet_id != self.fleet_id
            || !digest(&self.device_ca_sha256)
            || manifest
                .servers
                .iter()
                .any(|server| server.device_ca_sha256 != self.device_ca_sha256)
        {
            return Err(Error::Trust);
        }
        signed.verify(self, &transcript)?;
        valid_time(
            manifest.issued_at_unix_secs,
            manifest.expires_at_unix_secs,
            now,
        )?;
        let hash = hex::encode(Sha256::digest(&transcript));
        if let Some(old) = previous {
            if old.fleet_id != self.fleet_id
                || manifest.revision < old.revision
                || (manifest.revision == old.revision && hash != old.manifest_sha256)
            {
                return Err(Error::Rollback);
            }
            if now < old.last_seen_unix_secs {
                return Err(Error::Time);
            }
        }
        let manifest = signed.into_manifest();
        Ok(Fleet {
            checkpoint: Some(Checkpoint {
                fleet_id: manifest.fleet_id.clone(),
                revision: manifest.revision,
                manifest_sha256: hash,
                last_seen_unix_secs: now,
            }),
            validity: Some((manifest.issued_at_unix_secs, manifest.expires_at_unix_secs)),
            servers: manifest.servers,
            home_exits: manifest.home_exits,
        })
    }
}

impl Fleet {
    /// A single server from an ALREADY validated old invitation/profile.
    /// No discovery key is invented; this fleet cannot authorize list updates.
    /// Never call as fallback after signed fleet admission, including on expiry.
    pub fn from_legacy(server: Server) -> Result<Self, Error> {
        server.validate()?;
        if !server.role.is_direct() {
            return Err(Error::UnsupportedTopology);
        }
        Ok(Self {
            servers: vec![server],
            home_exits: Vec::new(),
            validity: None,
            checkpoint: None,
        })
    }

    pub fn servers(&self) -> &[Server] {
        &self.servers
    }

    /// Inspection only. The existing opener does not implement these exits.
    pub fn home_exits(&self) -> &[HomeExit] {
        &self.home_exits
    }

    pub fn checkpoint(&self) -> Option<&Checkpoint> {
        self.checkpoint.as_ref()
    }

    fn check_time(&self, now: u64) -> Result<(), Error> {
        if let Some((issued, expires)) = self.validity {
            valid_time(issued, expires, now)?;
        }
        if now == 0
            || self
                .checkpoint
                .as_ref()
                .is_some_and(|c| now < c.last_seen_unix_secs)
        {
            return Err(Error::Time);
        }
        Ok(())
    }
}

impl Server {
    fn validate(&self) -> Result<(), Error> {
        let address_ok = |address: SocketAddr| {
            let ip = match address.ip() {
                IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6)),
                v4 => v4,
            };
            address.port() != 0
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
                && !matches!(address, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0)
        };
        if self.id.is_empty()
            || self.id.len() > 64
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            || !address_ok(self.relay)
            || !address_ok(self.enrollment)
            || !dns_name(&self.outer_server_name)
            || !dns_name(&self.inner_server_name)
            || !dns_name(&self.enrollment_server_name)
            || !digest(&self.outer_ca_sha256)
            || !digest(&self.inner_ca_sha256)
            || !digest(&self.device_ca_sha256)
        {
            return Err(Error::Format);
        }
        Ok(())
    }
}

fn digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && text.bytes().any(|b| b != b'0')
}

fn dns_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 253
        && text.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn valid_time(issued: u64, expires: u64, now: u64) -> Result<(), Error> {
    if now < issued || now >= expires {
        return Err(Error::Time);
    }
    Ok(())
}

fn verify_signature(public: &[u8; 32], message: &[u8], signature: &str) -> Result<(), Error> {
    if signature.len() != 128
        || !signature
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::Signature);
    }
    let signature = hex::decode(signature).map_err(|_| Error::Signature)?;
    let provider = crate::tls_provider::inner();
    let algorithm = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == rustls::SignatureScheme::ED25519)
        .and_then(|(_, algorithms)| {
            algorithms.iter().find(|algorithm| {
                algorithm.public_key_alg_id() == rustls::pki_types::alg_id::ED25519
                    && algorithm.signature_alg_id() == rustls::pki_types::alg_id::ED25519
            })
        })
        .ok_or(Error::Signature)?;
    algorithm
        .verify_signature(public, message, &signature)
        .map_err(|_| Error::Signature)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod home_exit_tests;

pub mod wire;

#[cfg(test)]
mod envelope_tests;

#[cfg(test)]
mod v2_tests;
