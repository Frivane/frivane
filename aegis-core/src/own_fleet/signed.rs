//! Раздельные схемы подписанного документа. v2 всегда требует обе подписи.
use super::{Error, Manifest, SignedManifest, Trust, DOMAIN, MAX_DOCUMENT_BYTES, SCHEMA};
use crate::mldsa65::{self, Domain, SignaturePair};
use serde::{Deserialize, Serialize};

pub const SCHEMA_V2: &str = "aegis_fleet_servers_v2";
/// Домен подписи Ed25519 списка серверов (v1 и v2).
pub const ED25519_DOMAIN: &[u8] = DOMAIN;
pub const MLDSA65_DOMAIN: &[u8] = b"AEGIS-FLEET-MLDSA65-V1\0";
/// JSON-обёртка, Ed25519 (128 hex) и ML-DSA-65 (6618 hex) входят в 64 КиБ.
pub const MAX_V2_MANIFEST_BYTES: usize = MAX_DOCUMENT_BYTES
    - b"{\"manifest\":".len()
    - b",\"signature\":\"\",\"mldsa65_signature\":\"\"}".len()
    - 128
    - 2 * mldsa65::SIGNATURE_LEN;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedManifestV2 {
    pub manifest: Manifest,
    pub signature: String,
    pub mldsa65_signature: String,
}

/// Диспетчеризация по схеме, без попытки v1 после отказа v2.
pub enum Document {
    V1(SignedManifest),
    V2(SignedManifestV2),
}

impl Document {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(Error::Format);
        }
        let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| Error::Format)?;
        let (document, canonical) = match value["manifest"]["schema"].as_str() {
            Some(SCHEMA) => {
                let signed: SignedManifest =
                    serde_json::from_slice(bytes).map_err(|_| Error::Format)?;
                let canonical = serde_json::to_vec(&signed).map_err(|_| Error::Format)?;
                (Self::V1(signed), canonical)
            }
            Some(SCHEMA_V2) => {
                let signed: SignedManifestV2 =
                    serde_json::from_slice(bytes).map_err(|_| Error::Format)?;
                let canonical = serde_json::to_vec(&signed).map_err(|_| Error::Format)?;
                (Self::V2(signed), canonical)
            }
            _ => return Err(Error::Format),
        };
        if canonical != bytes {
            return Err(Error::Format);
        }
        Ok(document)
    }

    pub fn manifest(&self) -> &Manifest {
        match self {
            Self::V1(signed) => &signed.manifest,
            Self::V2(signed) => &signed.manifest,
        }
    }

    pub fn into_manifest(self) -> Manifest {
        match self {
            Self::V1(signed) => signed.manifest,
            Self::V2(signed) => signed.manifest,
        }
    }

    pub fn version(&self) -> u8 {
        match self {
            Self::V1(_) => 1,
            Self::V2(_) => 2,
        }
    }

    pub(super) fn verify(&self, trust: &Trust, transcript: &[u8]) -> Result<(), Error> {
        match self {
            Self::V1(signed) => {
                // Закрепление второго ключа — явный переход. Версия входа
                // не может отменить уже установленное требование AND.
                if trust.mldsa65_key.is_some() {
                    return Err(Error::Signature);
                }
                super::verify_signature(&trust.signing_key, transcript, &signed.signature)
            }
            Self::V2(signed) => {
                let public = trust.mldsa65_key.as_ref().ok_or(Error::Trust)?;
                let ed = decode_hex(&signed.signature, 64)?;
                let pq = decode_hex(&signed.mldsa65_signature, mldsa65::SIGNATURE_LEN)?;
                SignaturePair::new(Some(&ed), Some(&pq))
                    .and_then(|pair| {
                        pair.verify(
                            &trust.signing_key,
                            public,
                            Domain::new(DOMAIN)?,
                            Domain::new(MLDSA65_DOMAIN)?,
                            &transcript[DOMAIN.len()..],
                        )
                    })
                    .map_err(|_| Error::Signature)
            }
        }
    }
}

/// Строгий lowercase hex и точная длина до декодирования.
pub fn decode_hex(text: &str, length: usize) -> Result<Vec<u8>, Error> {
    if text.len() != 2 * length
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::Format);
    }
    hex::decode(text).map_err(|_| Error::Format)
}

/// Ключ доверия из строгого lowercase hex, всегда ровно 1952 байта.
pub fn mldsa65_key_from_hex(text: &str) -> Result<[u8; mldsa65::PUBLIC_KEY_LEN], Error> {
    decode_hex(text, mldsa65::PUBLIC_KEY_LEN)?
        .try_into()
        .map_err(|_| Error::Format)
}
