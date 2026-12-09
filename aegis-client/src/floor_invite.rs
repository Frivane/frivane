//! Explicit invitation v2 for first redeem only. The floor remains a separate
//! file; canonical v1 invitations and bundle v3/v4/v5 bytes are unchanged.
use crate::{
    device_bundle_profile,
    public_profile_file::{self, MAX_PUBLIC_BYTES, MEMBERS},
};
use aegis_core::secure_channel::{
    enrollment::{self, protocol},
    kx_floor::KxFloor,
    kx_floor_delivery, registry,
};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path};
use zeroize::{Zeroize, Zeroizing};

pub const SCHEMA: &str = "aegis_device_invite_v2";
pub const MAX_BYTES: usize = 384 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    bundle: BTreeMap<String, String>,
    device_id: String,
    floor_sha256: String,
    invitation: String,
    profile_sha256: String,
    schema: String,
}
impl Drop for Wire {
    fn drop(&mut self) {
        self.invitation.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Legacy {
    bundle: BTreeMap<String, String>,
    device_id: String,
    invitation: String,
    schema: String,
}
impl Drop for Legacy {
    fn drop(&mut self) {
        self.invitation.zeroize();
    }
}

fn bounded(bytes: &[u8]) -> Result<&[u8]> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_BYTES,
        "floor invitation rejected"
    );
    Ok(bytes.strip_suffix(b"\n").unwrap_or(bytes))
}

fn facts(wire: &Wire, floor_bytes: &[u8], now: u64) -> Result<KxFloor> {
    ensure!(wire.schema == SCHEMA, "floor invitation rejected");
    registry::validate_device_id(&wire.device_id)?;
    protocol::digest(&wire.invitation)?;
    ensure!(wire.bundle.len() == 4, "floor invitation rejected");
    let mut public: [Vec<u8>; 4] = Default::default();
    for (bytes, name) in public.iter_mut().zip(MEMBERS) {
        let value = wire
            .bundle
            .get(name)
            .ok_or_else(|| anyhow::anyhow!("floor invitation rejected"))?;
        ensure!(
            !value.is_empty()
                && value.len() as u64 <= MAX_PUBLIC_BYTES
                && !value.contains("PRIVATE KEY"),
            "floor invitation rejected"
        );
        *bytes = value.as_bytes().to_vec();
    }
    device_bundle_profile::validate_profile(&public[0])?;
    for ca in &public[1..] {
        device_bundle_profile::validate_ca(ca)?;
    }
    enrollment::validate_device_ca(&public[3])?;
    let floor = KxFloor::parse(floor_bytes)?;
    floor.verify_pending(&public[3], now)?;
    let canonical = serde_json::to_vec(&floor)?;
    ensure!(
        wire.floor_sha256 == hex::encode(Sha256::digest(&canonical)),
        "floor invitation rejected"
    );
    let base = public_profile_file::profile_digest_bytes(&public);
    ensure!(
        wire.profile_sha256 == kx_floor_delivery::profile_digest(&base, &floor)?,
        "floor invitation rejected"
    );
    Ok(floor)
}

/// The caller explicitly creates a new-device package from an unchanged v1
/// input. There is no implicit upgrade in the existing provisioning writer.
pub fn create(legacy: &[u8], floor_bytes: &[u8], now: u64) -> Result<Zeroizing<Vec<u8>>> {
    let body = bounded(legacy)?;
    let mut old: Legacy =
        serde_json::from_slice(body).map_err(|_| anyhow::anyhow!("floor invitation rejected"))?;
    ensure!(
        old.schema == "aegis_device_invite_v1"
            && Zeroizing::new(serde_json::to_vec(&old)?).as_slice() == body,
        "floor invitation rejected"
    );
    let floor = KxFloor::parse(floor_bytes)?;
    let mut public: [Vec<u8>; 4] = Default::default();
    for (slot, name) in public.iter_mut().zip(MEMBERS) {
        *slot = old
            .bundle
            .get(name)
            .ok_or_else(|| anyhow::anyhow!("floor invitation rejected"))?
            .as_bytes()
            .to_vec();
    }
    let wire = Wire {
        bundle: std::mem::take(&mut old.bundle),
        device_id: old.device_id.clone(),
        floor_sha256: hex::encode(Sha256::digest(serde_json::to_vec(&floor)?)),
        invitation: std::mem::take(&mut old.invitation),
        profile_sha256: kx_floor_delivery::profile_digest(
            &public_profile_file::profile_digest_bytes(&public),
            &floor,
        )?,
        schema: SCHEMA.into(),
    };
    facts(&wire, floor_bytes, now)?;
    let encoded = Zeroizing::new(serde_json::to_vec(&wire)?);
    ensure!(encoded.len() <= MAX_BYTES, "floor invitation rejected");
    Ok(encoded)
}

/// Dispatch is only at the existing first-redeem package boundary. Renewal
/// still requires its current-device proof and cannot consume an invitation.
pub fn token_if_v2(
    bytes: &[u8],
    invitation_path: &Path,
    device: &str,
    profile: &str,
) -> Result<Option<Zeroizing<String>>> {
    #[derive(Deserialize)]
    struct Schema<'a> {
        #[serde(borrow)]
        schema: &'a str,
    }
    let body = bounded(bytes)?;
    if !serde_json::from_slice::<Schema<'_>>(body).is_ok_and(|view| view.schema == SCHEMA) {
        return Ok(None);
    }
    let mut wire: Wire =
        serde_json::from_slice(body).map_err(|_| anyhow::anyhow!("floor invitation rejected"))?;
    ensure!(
        Zeroizing::new(serde_json::to_vec(&wire)?).as_slice() == body,
        "floor invitation rejected"
    );
    let floor_path = invitation_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("floor invitation rejected"))?
        .join(crate::floor_profile::FLOOR_FILE);
    let floor = facts(
        &wire,
        &public_profile_file::read_public(&floor_path)?,
        registry::unix_now()?,
    )?;
    floor.verify(
        wire.bundle["device-ca.pem"].as_bytes(),
        registry::unix_now()?,
    )?;
    ensure!(
        wire.device_id == device && wire.profile_sha256 == profile,
        "floor invitation rejected"
    );
    Ok(Some(Zeroizing::new(std::mem::take(&mut wire.invitation))))
}
