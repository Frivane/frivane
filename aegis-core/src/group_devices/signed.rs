//! Подпись списка ключом владельца и её проверка. Обе подписи обязательны.
use super::list::DeviceList;
use super::{strict_hex, Error, Result};
use crate::mldsa65::{self, Domain};
use crate::owner_center::{OwnerCenter, OwnerPublic, OwnerSignature, ED25519_SIGNATURE_LEN};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub const MAX_DOCUMENT_BYTES: usize = 64 * 1024;
const ED25519_DOMAIN: &[u8] = b"AEGIS-GROUP-DEVICES-ED25519-V1\0";
const MLDSA65_DOMAIN: &[u8] = b"AEGIS-GROUP-DEVICES-MLDSA65-V1\0";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    list: DeviceList,
    ed25519: String,
    mldsa65: String,
}

/// Проверенный подписью список и его точные байты (их пересылают соседям).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedList {
    list: DeviceList,
    bytes: Arc<[u8]>,
    sha256: [u8; 32],
}

impl VerifiedList {
    pub fn list(&self) -> &DeviceList {
        &self.list
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }
}

fn domains() -> Result<(Domain<'static>, Domain<'static>)> {
    Ok((
        Domain::new(ED25519_DOMAIN).map_err(|_| Error::Signing)?,
        Domain::new(MLDSA65_DOMAIN).map_err(|_| Error::Signing)?,
    ))
}

/// Подписать ревизию на компьютере владельца. Список должен быть своей группы.
pub fn sign(center: &OwnerCenter, list: &DeviceList) -> Result<Vec<u8>> {
    list.validate()?;
    if list.group_id != center.group_id().as_str() {
        return Err(Error::Group);
    }
    let message = serde_json::to_vec(list).map_err(|_| Error::Format)?;
    let (ed, pq) = domains()?;
    let signature = center.sign(ed, pq, &message).map_err(|_| Error::Signing)?;
    let bytes = serde_json::to_vec(&Envelope {
        list: list.clone(),
        ed25519: hex::encode(signature.ed25519),
        mldsa65: hex::encode(signature.mldsa65.as_slice()),
    })
    .map_err(|_| Error::Format)?;
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(Error::Limit);
    }
    Ok(bytes)
}

/// Канонические байты, своя группа, обе подписи. Время проверяет состояние.
pub fn verify(bytes: &[u8], owner: &OwnerPublic) -> Result<VerifiedList> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(Error::Limit);
    }
    let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| Error::Format)?;
    if serde_json::to_vec(&envelope).map_err(|_| Error::Format)? != bytes {
        return Err(Error::Format);
    }
    envelope.list.validate()?;
    if envelope.list.group_id != owner.group_id().as_str() {
        return Err(Error::Group);
    }
    let signature = OwnerSignature {
        ed25519: strict_hex(&envelope.ed25519, ED25519_SIGNATURE_LEN)?
            .try_into()
            .map_err(|_| Error::Format)?,
        mldsa65: Box::new(
            strict_hex(&envelope.mldsa65, mldsa65::SIGNATURE_LEN)?
                .try_into()
                .map_err(|_| Error::Format)?,
        ),
    };
    let message = serde_json::to_vec(&envelope.list).map_err(|_| Error::Format)?;
    let (ed, pq) = domains()?;
    signature
        .verify(owner, ed, pq, &message)
        .map_err(|_| Error::Signature)?;
    Ok(VerifiedList {
        list: envelope.list,
        sha256: Sha256::digest(bytes).into(),
        bytes: Arc::from(bytes),
    })
}
