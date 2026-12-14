//! Единое закрытое представление центра: и для связки ключей, и внутри копии.
//!
//! `MAGIC | срок списка u64 BE | длина PKCS#8 u16 BE | PKCS#8 v2 | ML-DSA-65 4032`.
use super::{Error, GroupPolicy, OwnerKey, Result};
use crate::mldsa65::PRIVATE_KEY_LEN;
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"AEGIS-OWNER-SECRET-V1\0";
const MAX_PKCS8_LEN: usize = 256;
pub(super) const MAX_SECRET_LEN: usize = MAGIC.len() + 8 + 2 + MAX_PKCS8_LEN + PRIVATE_KEY_LEN;

pub(super) fn encode(key: &OwnerKey, policy: GroupPolicy) -> Result<Zeroizing<Vec<u8>>> {
    let pkcs8 = key.ed25519_pkcs8();
    let pq = key.mldsa65_private()?;
    if pkcs8.is_empty() || pkcs8.len() > MAX_PKCS8_LEN {
        return Err(Error::Crypto);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(MAX_SECRET_LEN));
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&policy.device_list_lifetime_secs().to_be_bytes());
    out.extend_from_slice(&(pkcs8.len() as u16).to_be_bytes());
    out.extend_from_slice(pkcs8);
    out.extend_from_slice(&pq);
    Ok(out)
}

pub(super) fn decode(bytes: &[u8]) -> Result<(OwnerKey, GroupPolicy)> {
    let rest = bytes.strip_prefix(MAGIC).ok_or(Error::Format)?;
    let (lifetime, rest) = split::<8>(rest)?;
    let (length, rest) = split::<2>(rest)?;
    let length = usize::from(u16::from_be_bytes(length));
    if length == 0 || length > MAX_PKCS8_LEN || rest.len() != length + PRIVATE_KEY_LEN {
        return Err(Error::Format);
    }
    let (pkcs8, pq) = rest.split_at(length);
    let policy = GroupPolicy::new(u64::from_be_bytes(lifetime)).map_err(|_| Error::Format)?;
    let key = OwnerKey::from_parts(pkcs8, pq)?;
    // Хранится только каноническая форма: иначе одна пара имела бы два вида.
    if key.ed25519_pkcs8() != pkcs8 {
        return Err(Error::Format);
    }
    Ok((key, policy))
}

fn split<const N: usize>(bytes: &[u8]) -> Result<([u8; N], &[u8])> {
    if bytes.len() < N {
        return Err(Error::Format);
    }
    let (head, rest) = bytes.split_at(N);
    Ok((head.try_into().map_err(|_| Error::Format)?, rest))
}
