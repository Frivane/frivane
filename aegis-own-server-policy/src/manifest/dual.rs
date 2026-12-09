//! Соседняя схема штампа: оба алгоритма обязательны для одной пары доверия.
use super::{parse_manifest, ReleaseManifest, SignedManifest};
use crate::mldsa65::{Domain, SignaturePair, SIGNATURE_LEN};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const DUAL_SCHEMA: &str = "aegis_own_server_release_stamp_v2";
const ED25519_DOMAIN: &[u8] = b"AEGISOWN3-SIGNED-MANIFEST\0";
pub const MLDSA_DOMAIN: &[u8] = b"AEGIS-RELEASE-MLDSA65-V1\0";

pub fn dual_message(bytes: &[u8]) -> Vec<u8> {
    [ED25519_DOMAIN, bytes].concat()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedManifestV2 {
    pub schema: String,
    pub manifest_hex: String,
    pub signature_hex: String,
    pub public_key_hex: String,
    pub mldsa65_signature_hex: String,
}

/// v2 не может провалиться в v1: обе структуры отвергают неизвестные поля.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SignedReleaseManifest {
    V2(SignedManifestV2),
    V1(SignedManifest),
}

impl SignedManifestV2 {
    fn decode_manifest(&self) -> Result<Vec<u8>, &'static str> {
        if self.schema != DUAL_SCHEMA
            || self.manifest_hex.len() > 8192
            || self.signature_hex.len() != 128
            || self.public_key_hex.len() != 64
            || self.mldsa65_signature_hex.len() != SIGNATURE_LEN * 2
        {
            return Err("dual package stamp bounds or schema");
        }
        hex::decode(&self.manifest_hex).map_err(|_| "manifest encoding")
    }

    pub fn verify(&self) -> Result<ReleaseManifest, &'static str> {
        // Пара v2 всегда берётся из закреплённого списка, включая лабораторию.
        self.verify_with_keys(crate::RELEASE_KEYS)
    }

    pub(crate) fn verify_with_keys(
        &self,
        keys: &[crate::ReleaseKey<'_>],
    ) -> Result<ReleaseManifest, &'static str> {
        let bytes = self.decode_manifest()?;
        let public: [u8; 32] = hex::decode(&self.public_key_hex)
            .map_err(|_| "package key encoding")?
            .try_into()
            .map_err(|_| "package key length")?;
        crate::release_authority::require_key(keys, &public)?;
        let pq_public = keys
            .iter()
            .find(|key| key.public == public)
            .and_then(|key| key.mldsa65)
            .ok_or("ML-DSA-65 release key is not pinned")?;
        let ed = hex::decode(&self.signature_hex).map_err(|_| "signature encoding")?;
        let pq = hex::decode(&self.mldsa65_signature_hex).map_err(|_| "signature encoding")?;
        SignaturePair::new(Some(&ed), Some(&pq))
            .and_then(|pair| {
                pair.verify(
                    &public,
                    pq_public,
                    Domain::new(ED25519_DOMAIN)?,
                    Domain::new(MLDSA_DOMAIN)?,
                    &bytes,
                )
            })
            .map_err(|_| "dual package signature rejected")?;
        parse_manifest(&public, &bytes)
    }

    pub fn manifest_sha256(&self) -> Result<String, &'static str> {
        Ok(hex::encode(Sha256::digest(self.decode_manifest()?)))
    }
}

impl SignedReleaseManifest {
    pub fn verify(&self) -> Result<ReleaseManifest, &'static str> {
        match self {
            Self::V1(value) => value.verify(),
            Self::V2(value) => value.verify(),
        }
    }

    pub fn manifest_sha256(&self) -> Result<String, &'static str> {
        match self {
            Self::V1(value) => value.manifest_sha256(),
            Self::V2(value) => value.manifest_sha256(),
        }
    }
}
