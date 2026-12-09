//! Domain-separated signed build identity, verified before parsing JSON.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SCHEMA: &str = "aegis_provision_package_v2";
pub const GUARDED_FORMAT: &str = "aegis-device-registry-v2-package-floor-v1";
const DOMAIN: &[u8] = b"AEGISOWN2-SIGNED-MANIFEST\0";
mod dual;
pub use dual::{dual_message, SignedManifestV2, SignedReleaseManifest, DUAL_SCHEMA, MLDSA_DOMAIN};
type DecodedStamp = ([u8; 32], Vec<u8>, Vec<u8>);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedManifest {
    pub manifest_hex: String,
    pub signature_hex: String,
    pub public_key_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    pub arch: String,
    pub installer_sha256: String,
    pub schema: String,
    pub server_sha256: String,
    pub version: String,
    pub registry_format: String,
    pub build_number: u64,
    pub signing_key_id: String,
}

pub fn message(bytes: &[u8]) -> Vec<u8> {
    [DOMAIN, bytes].concat()
}

impl SignedManifest {
    pub fn verify(&self) -> Result<ReleaseManifest, &'static str> {
        self.verify_authorized(crate::require_product_key)
    }
    fn verify_authorized(
        &self,
        authorize: impl FnOnce(&[u8; 32]) -> Result<(), &'static str>,
    ) -> Result<ReleaseManifest, &'static str> {
        let (public, bytes, signature) = self.decode()?;
        authorize(&public)?;
        require_legacy_allowed(crate::RELEASE_KEYS)?;
        verify_signature(&public, &bytes, &signature)
    }
    #[cfg(test)]
    pub(crate) fn verify_release_for_test(
        &self,
        keys: &[crate::ReleaseKey<'_>],
        laboratory: bool,
    ) -> Result<ReleaseManifest, &'static str> {
        let (public, bytes, signature) = self.decode()?;
        crate::release_authority::gate(keys, &public, laboratory)?;
        require_legacy_allowed(keys)?;
        verify_signature(&public, &bytes, &signature)
    }
    pub fn manifest_sha256(&self) -> Result<String, &'static str> {
        let (_, bytes, _) = self.decode()?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }
    fn decode(&self) -> Result<DecodedStamp, &'static str> {
        if self.manifest_hex.len() > 8192
            || self.signature_hex.len() != 128
            || self.public_key_hex.len() != 64
        {
            return Err("signed package stamp bounds");
        }
        let public = hex::decode(&self.public_key_hex)
            .map_err(|_| "package key encoding")?
            .try_into()
            .map_err(|_| "package key length")?;
        Ok((
            public,
            hex::decode(&self.manifest_hex).map_err(|_| "manifest encoding")?,
            hex::decode(&self.signature_hex).map_err(|_| "signature encoding")?,
        ))
    }
}

fn verify_signature(
    public: &[u8; 32],
    bytes: &[u8],
    signature: &[u8],
) -> Result<ReleaseManifest, &'static str> {
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public)
        .verify(&message(bytes), signature)
        .map_err(|_| "package signature rejected")?;
    parse_manifest(public, bytes)
}

fn require_legacy_allowed(keys: &[crate::ReleaseKey<'_>]) -> Result<(), &'static str> {
    if keys.iter().any(|key| key.mldsa65.is_some()) {
        return Err("dual package stamp required by pinned release key");
    }
    Ok(())
}

fn parse_manifest(public: &[u8; 32], bytes: &[u8]) -> Result<ReleaseManifest, &'static str> {
    let manifest: ReleaseManifest =
        serde_json::from_slice(bytes).map_err(|_| "package manifest rejected")?;
    if manifest.schema != SCHEMA
        || manifest.registry_format != GUARDED_FORMAT
        || !matches!(manifest.arch.as_str(), "x86_64" | "aarch64")
        || manifest.signing_key_id != crate::key_id(public)
        || manifest.version.is_empty()
        || manifest.version.len() > 64
        || manifest.version.chars().any(char::is_control)
    {
        return Err("package build metadata refused");
    }
    crate::build_floor::admit_build(manifest.build_number, &manifest.server_sha256, None)?;
    crate::build_floor::admit_build(manifest.build_number, &manifest.installer_sha256, None)?;
    Ok(manifest)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod dual_tests;
