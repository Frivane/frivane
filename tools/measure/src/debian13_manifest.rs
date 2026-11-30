//! Record the named Debian 13 helper in a release bundle manifest.
use std::path::Path;

use serde_json::{json, Value};

use super::sha256_of;

pub(super) fn record_bundle(
    manifest: &mut Value,
    bundle_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let path = bundle_dir.join("bin/aegis-debian13");
    if !path.is_file() {
        return Ok(());
    }
    manifest["binaries"]["aegis-debian13"] = json!({
        "path": "bin/aegis-debian13",
        "sha256": sha256_of(&path)?,
        "features": [],
    });
    manifest["runtime_abi"]["binary_required_glibc"]["aegis-debian13"] =
        json!(std::env::var("AEGIS_DEBIAN13_REQUIRED_GLIBC")
            .unwrap_or_else(|_| "unknown".to_string()));
    manifest["contains_prebuilt_binaries"]
        .as_array_mut()
        .ok_or("invalid binaries array")?
        .push(json!("bin/aegis-debian13"));
    Ok(())
}
