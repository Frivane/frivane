//! CA-signed internal key-exchange floor. JSON is only the public envelope.
//! The gate commits revision memory separately from the replaceable document.

use super::ca_signature::{ca_public_key, ca_valid_at, fingerprint, MAX_PEM, SIGNATURE_HEX};
use super::enrollment::{self, protocol};
use rustls::pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use std::io;

pub use super::kx_floor_gate::Gate as KxFloorGate;

const DOMAIN: &[u8] = b"AEGIS-INNER-KX-FLOOR-V1\0";
pub const MAX_DOCUMENT_BYTES: usize = 4096;

pub(super) fn rejected() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "inner key exchange floor rejected",
    )
}

/// The signature covers domain, version, revision, floor, time bounds and CA hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KxFloor {
    pub schema: String,
    pub version: u8,
    pub revision: u64,
    pub minimum: u8,
    pub not_before_unix_secs: u64,
    pub not_after_unix_secs: u64,
    pub ca_sha256: String,
    pub signature: String,
}

impl KxFloor {
    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(rejected());
        }
        let statement: Self = serde_json::from_slice(bytes).map_err(|_| rejected())?;
        statement.fields()?;
        Ok(statement)
    }

    /// Sign with the pinned device CA key, using its existing signature scheme.
    #[allow(clippy::too_many_arguments)] // The signed facts are independent.
    pub fn sign(
        ca_pem: &[u8],
        key_pem: &[u8],
        revision: u64,
        minimum: u8,
        not_before_unix_secs: u64,
        not_after_unix_secs: u64,
        now: u64,
    ) -> io::Result<Self> {
        if key_pem.len() > MAX_PEM {
            return Err(rejected());
        }
        let mut statement = Self {
            schema: "aegis_inner_kx_floor_v1".into(),
            version: 1,
            revision,
            minimum,
            not_before_unix_secs,
            not_after_unix_secs,
            ca_sha256: fingerprint(ca_pem)?,
            signature: String::new(),
        };
        statement.unsigned_fields()?;
        enrollment::validate_issuer_key(ca_pem, key_pem, now)?;
        let key =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem).map_err(|_| rejected())?;
        let signer = super::provider()
            .key_provider
            .load_private_key(key)
            .map_err(|_| rejected())?;
        let scheme = ca_public_key(ca_pem)?.scheme();
        let signature = signer
            .choose_scheme(&[scheme])
            .ok_or_else(rejected)?
            .sign(&statement.transcript()?)
            .map_err(|_| rejected())?;
        statement.signature = hex::encode(signature);
        statement.verify(ca_pem, now)?;
        Ok(statement)
    }

    pub fn verify(&self, ca_pem: &[u8], now: u64) -> io::Result<()> {
        self.verify_pending(ca_pem, now)?;
        if now < self.not_before_unix_secs {
            return Err(rejected());
        }
        Ok(())
    }

    pub fn verify_pending(&self, ca_pem: &[u8], now: u64) -> io::Result<()> {
        self.verify_signature(ca_pem)?;
        if now >= self.not_after_unix_secs {
            return Err(rejected());
        }
        ca_valid_at(ca_pem, now)
    }

    fn verify_signature(&self, ca_pem: &[u8]) -> io::Result<()> {
        self.fields()?;
        if fingerprint(ca_pem)? != self.ca_sha256 {
            return Err(rejected());
        }
        ca_public_key(ca_pem)?.verify(
            &self.transcript()?,
            &hex::decode(&self.signature).map_err(|_| rejected())?,
        )
    }

    fn unsigned_fields(&self) -> io::Result<()> {
        if self.schema != "aegis_inner_kx_floor_v1"
            || self.version != 1
            || self.revision == 0
            || self.minimum > 1
            || self.not_after_unix_secs <= self.not_before_unix_secs
        {
            return Err(rejected());
        }
        protocol::digest(&self.ca_sha256).map_err(|_| rejected())?;
        Ok(())
    }

    fn fields(&self) -> io::Result<()> {
        self.unsigned_fields()?;
        if !self.signature.len().is_multiple_of(2)
            || !SIGNATURE_HEX.contains(&self.signature.len())
            || !self
                .signature
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(rejected());
        }
        Ok(())
    }

    fn transcript(&self) -> io::Result<Vec<u8>> {
        let mut bytes = DOMAIN.to_vec();
        bytes.push(self.version);
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        bytes.push(self.minimum);
        bytes.extend_from_slice(&self.not_before_unix_secs.to_be_bytes());
        bytes.extend_from_slice(&self.not_after_unix_secs.to_be_bytes());
        bytes.extend_from_slice(&protocol::digest(&self.ca_sha256).map_err(|_| rejected())?);
        Ok(bytes)
    }
}

#[path = "kx_floor_custody.rs"]
pub(super) mod custody;

#[path = "kx_floor_memory.rs"]
mod memory;
pub use memory::RevisionMemory;
#[path = "kx_floor_store.rs"]
pub(super) mod store;

#[cfg(test)]
#[path = "kx_floor_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "kx_floor_state_tests.rs"]
mod state_tests;

#[cfg(test)]
#[path = "kx_floor_custody_tests.rs"]
mod custody_tests;

#[cfg(test)]
#[path = "kx_floor_delivery_tests.rs"]
mod delivery_tests;
