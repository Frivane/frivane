//! Offline owner operations. Only the owner store has the signing key.
use aegis_core::{
    mldsa65::{Domain, Mldsa65KeyPair},
    own_fleet::{
        Document, Manifest, Server, SignedManifest, SignedManifestV2, Trust, MLDSA65_DOMAIN,
        SCHEMA, SCHEMA_V2,
    },
};
use ring::signature::{Ed25519KeyPair, KeyPair};

#[derive(Debug, thiserror::Error)]
#[error("операция со списком флота отклонена")]
pub struct Refused;
type Result<T> = std::result::Result<T, Refused>;

pub enum Edit {
    Add(Box<Server>),
    Remove(String),
    Refresh,
}

fn trust_for(manifest: &Manifest, signing_key: [u8; 32]) -> Result<Trust> {
    Ok(Trust {
        fleet_id: manifest.fleet_id.clone(),
        signing_key,
        mldsa65_key: None,
        device_ca_sha256: manifest
            .servers
            .first()
            .ok_or(Refused)?
            .device_ca_sha256
            .clone(),
    })
}

pub fn sign(manifest: Manifest, pkcs8: &[u8], now: u64) -> Result<Vec<u8>> {
    if manifest.schema != SCHEMA {
        return Err(Refused);
    }
    let key = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| Refused)?;
    let message = manifest.signing_bytes().map_err(|_| Refused)?;
    let trust = trust_for(
        &manifest,
        key.public_key().as_ref().try_into().map_err(|_| Refused)?,
    )?;
    let signed = SignedManifest {
        manifest,
        signature: hex::encode(key.sign(&message).as_ref()),
    };
    let bytes = serde_json::to_vec(&signed).map_err(|_| Refused)?;
    trust.verify(&bytes, now, None).map_err(|_| Refused)?;
    Ok(bytes)
}

pub fn envelope(bytes: &[u8], public: [u8; 32], now: u64) -> Result<String> {
    let signed: SignedManifest = serde_json::from_slice(bytes).map_err(|_| Refused)?;
    let trust = trust_for(&signed.manifest, public)?;
    aegis_core::own_fleet::envelope::issue(bytes, &trust, now).map_err(|_| Refused)
}

pub fn edit(bytes: &[u8], pkcs8: &[u8], change: Edit, expires: u64, now: u64) -> Result<Vec<u8>> {
    let key = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| Refused)?;
    let current: SignedManifest = serde_json::from_slice(bytes).map_err(|_| Refused)?;
    let trust = trust_for(
        &current.manifest,
        key.public_key().as_ref().try_into().map_err(|_| Refused)?,
    )?;
    // Validate the old signature even when its lifetime ended. This operation
    // is offline and produces a higher revision; clients never use this rule.
    let verification_time = now.min(current.manifest.expires_at_unix_secs.saturating_sub(1));
    trust
        .verify(bytes, verification_time, None)
        .map_err(|_| Refused)?;
    let next = revise(current.manifest, change, expires, now)?;
    sign(next, pkcs8, now)
}

fn revise(mut next: Manifest, change: Edit, expires: u64, now: u64) -> Result<Manifest> {
    if now < next.issued_at_unix_secs {
        return Err(Refused);
    }
    match change {
        Edit::Add(server) => next.servers.push(*server),
        Edit::Remove(id) => {
            let index = next
                .servers
                .iter()
                .position(|server| server.id == id)
                .ok_or(Refused)?;
            next.servers.remove(index);
        }
        Edit::Refresh => {}
    }
    next.revision = next.revision.checked_add(1).ok_or(Refused)?;
    next.issued_at_unix_secs = now;
    next.expires_at_unix_secs = expires;
    Ok(next)
}

#[cfg(test)]
#[path = "fleet_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "fleet_v2_tests.rs"]
mod v2_tests;

/// Два независимо созданных ключа подписывают одни канонические факты.
pub fn sign_v2(manifest: Manifest, pkcs8: &[u8], pq: &Mldsa65KeyPair, now: u64) -> Result<Vec<u8>> {
    if manifest.schema != SCHEMA_V2 {
        return Err(Refused);
    }
    let ed = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| Refused)?;
    let mut trust = trust_for(
        &manifest,
        ed.public_key().as_ref().try_into().map_err(|_| Refused)?,
    )?;
    trust.mldsa65_key = Some(pq.public_key().map_err(|_| Refused)?);
    let signed = SignedManifestV2 {
        signature: hex::encode(
            ed.sign(&manifest.signing_bytes().map_err(|_| Refused)?)
                .as_ref(),
        ),
        mldsa65_signature: hex::encode(
            pq.sign(
                Domain::new(MLDSA65_DOMAIN).map_err(|_| Refused)?,
                &manifest.canonical_bytes().map_err(|_| Refused)?,
            )
            .map_err(|_| Refused)?,
        ),
        manifest,
    };
    let bytes = serde_json::to_vec(&signed).map_err(|_| Refused)?;
    trust.verify(&bytes, now, None).map_err(|_| Refused)?;
    Ok(bytes)
}

pub fn edit_v2(
    bytes: &[u8],
    pkcs8: &[u8],
    pq: &Mldsa65KeyPair,
    change: Edit,
    expires: u64,
    now: u64,
) -> Result<Vec<u8>> {
    let ed = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| Refused)?;
    let current = Document::parse(bytes).map_err(|_| Refused)?;
    let mut trust = trust_for(
        current.manifest(),
        ed.public_key().as_ref().try_into().map_err(|_| Refused)?,
    )?;
    trust.mldsa65_key = Some(pq.public_key().map_err(|_| Refused)?);
    let time = now.min(current.manifest().expires_at_unix_secs.saturating_sub(1));
    trust.verify(bytes, time, None).map_err(|_| Refused)?;
    sign_v2(
        revise(current.into_manifest(), change, expires, now)?,
        pkcs8,
        pq,
        now,
    )
}

/// Явный офлайн-переход владельца; действительность v1 проверяется до смены схемы.
pub fn upgrade_v2(
    bytes: &[u8],
    pkcs8: &[u8],
    pq: &Mldsa65KeyPair,
    expires: u64,
    now: u64,
) -> Result<Vec<u8>> {
    let renewed = edit(bytes, pkcs8, Edit::Refresh, expires, now)?;
    let signed: SignedManifest = serde_json::from_slice(&renewed).map_err(|_| Refused)?;
    let mut manifest = signed.manifest;
    manifest.schema = SCHEMA_V2.into();
    sign_v2(manifest, pkcs8, pq, now)
}
