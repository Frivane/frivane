//! A successor adds a separate floor file, leaving every bundle JSON schema intact.
use crate::public_profile_file::{profile_digest_bytes, read_public};
use aegis_core::secure_channel::{
    kx_floor::KxFloor,
    kx_floor_delivery::{self, Delivery},
    registry,
};
use anyhow::{ensure, Result};
use std::path::Path;

pub const FLOOR_FILE: &str = "inner-kx-floor.json";
pub const DELIVERY_FILE: &str = "inner-kx-floor.json.delivery";

/// Absence preserves the exact old four-member digest. Present means signed
/// floor, pinned device CA and a distinct successor digest, including staging.
pub fn digest(directory: &Path, public: &[Vec<u8>; 4]) -> Result<String> {
    let base = profile_digest_bytes(public);
    let path = directory.join(FLOOR_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(base),
        Err(error) => return Err(error.into()),
        Ok(_) => (),
    }
    let floor = KxFloor::parse(&read_public(&path)?)?;
    floor.verify_pending(&public[3], registry::unix_now()?)?;
    let successor = kx_floor_delivery::profile_digest(&base, &floor)?;
    let delivery_path = directory.join(DELIVERY_FILE);
    match std::fs::symlink_metadata(&delivery_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
        Ok(_) => {
            let delivery = Delivery::parse(&read_public(&delivery_path)?)?;
            ensure!(delivery.floor == floor, "floor publication mismatch");
            ensure!(
                delivery.verify(
                    &public[3],
                    &base,
                    &delivery.transition.predecessor_profile_sha256,
                    registry::unix_now()?
                )? == successor,
                "floor successor mismatch"
            );
        }
    }
    Ok(successor)
}
