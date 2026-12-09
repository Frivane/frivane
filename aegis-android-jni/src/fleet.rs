//! Bounded offline recovery. Kotlin transports input; the client owns admission.
use std::path::Path;

pub fn import(root: &Path, bytes: &[u8]) -> String {
    let code = match aegis_client::own_fleet::android_import::import_envelope(
        &root.join("identity"),
        bytes,
        unix_now(),
    ) {
        "fleet_imported" => "fleet_imported",
        "fleet_unavailable" => "fleet_unavailable",
        _ => "fleet_rejected",
    };
    serde_json::json!({"code": code}).to_string()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|time| time.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "fleet_tests.rs"]
mod tests;
