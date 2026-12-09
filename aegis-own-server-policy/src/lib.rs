//! Trust must come from reviewed application code, never a neighboring key file.
#![deny(unsafe_code)]
pub mod build_floor;
pub mod certificate_time;
pub mod manifest;
// Один исходник помощника шага 1, без обратной зависимости policy -> core.
#[path = "../../aegis-core/src/mldsa65.rs"]
pub mod mldsa65;
mod release_authority;
mod release_keys;
pub mod route_grace;
pub mod version;
pub use release_authority::ReleaseKey;
pub use release_keys::RELEASE_KEYS;

/// Canonical identity of the unchanged four-member, same-CA own-server bundle.
pub fn profile_digest(profile: &[u8], ca: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    for (name, bytes) in [
        ("bundle.json", profile),
        ("outer-ca.pem", ca),
        ("inner-ca.pem", ca),
        ("device-ca.pem", ca),
    ] {
        digest.update(name.as_bytes());
        digest.update((bytes.len() as u64).to_le_bytes());
        digest.update(bytes);
    }
    hex::encode(digest.finalize())
}

#[cfg(all(feature = "lab-keys", not(debug_assertions)))]
compile_error!("own-server laboratory trust is forbidden in release artifacts");

pub fn require_release_key(public: &[u8; 32]) -> Result<(), &'static str> {
    release_authority::require_key(RELEASE_KEYS, public)
}

pub fn key_id(public: &[u8; 32]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(public))
}

pub const fn laboratory_keys_enabled() -> bool {
    cfg!(feature = "lab-keys")
}

/// Only an explicitly compiled debug laboratory can accept external trust.
pub fn require_product_key(public: &[u8; 32]) -> Result<(), &'static str> {
    if cfg!(all(feature = "lab-keys", debug_assertions)) && *public != [0; 32] {
        return Ok(());
    }
    require_release_key(public)
}

/// Separate from product admission: a lab binary cannot certify a release.
pub fn require_release_gate(public: &[u8; 32]) -> Result<(), &'static str> {
    release_authority::gate(RELEASE_KEYS, public, laboratory_keys_enabled())
}

pub fn default_release_key() -> Result<[u8; 32], &'static str> {
    release_authority::default_key(RELEASE_KEYS)
}

#[cfg(test)]
mod tests;
