//! Rebind a held traffic carrier to the independently pinned enrollment mount.
use aegis_core::RelaySettings;

pub(super) fn apply(
    carrier: &mut RelaySettings,
    metadata: &serde_json::Value,
) -> Result<(), &'static str> {
    let route = match metadata.get("grpc_path") {
        None => None,
        Some(value) => Some(value.as_str().ok_or("enrollment_mount_invalid")?),
    };
    aegis_core::enrollment_route::carrier_path(route).map_err(|_| "enrollment_mount_invalid")?;
    carrier.secure_grpc_path = route.map(str::to_owned);
    Ok(())
}

#[cfg(test)]
#[path = "enrollment_mount_tests.rs"]
mod tests;
