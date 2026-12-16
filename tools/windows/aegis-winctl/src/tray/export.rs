//! Explicit invitation export. No clipboard or process arguments contain it.
use std::collections::BTreeMap;
use std::path::Path;

use aegis_core::secret_file;
use serde::Serialize;
use zeroize::Zeroizing;

use super::invite;
use crate::own_server::store;

/// Encode the same canonical package accepted by Mac, Linux and Windows.
pub(crate) fn encode(
    device_id: &str,
    members: &[String; 4],
    token: &str,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    #[derive(Serialize)]
    struct Package<'a> {
        bundle: BTreeMap<&'a str, &'a str>,
        device_id: &'a str,
        invitation: &'a str,
        schema: &'a str,
    }
    let package = Package {
        bundle: invite::MEMBERS
            .into_iter()
            .zip(members.iter().map(String::as_str))
            .collect(),
        device_id,
        invitation: token,
        schema: invite::SCHEMA,
    };
    let bytes = Zeroizing::new(serde_json::to_vec(&package).map_err(|_| "invite_not_canonical")?);
    invite::parse(&bytes)?;
    Ok(bytes)
}

/// Private source is retained on every refusal. An existing destination is
/// never overwritten, even if it appeared after the save dialog returned.
pub(crate) fn save(dir: &Path, destination: &Path) -> Result<(), &'static str> {
    if !invite::has_extension(destination) {
        return Err("invite_extension_required");
    }
    let read = |path: &Path, cap| secret_file::read(path, cap).map_err(|_| "invite_unreadable");
    let raw = read(&dir.join("result.json"), 64 * 1024)?;
    let result: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|_| "invite_not_canonical")?;
    let device_id = result["device_id"]
        .as_str()
        .ok_or("invite_device_id_invalid")?;
    let mut members = std::array::from_fn(|_| String::new());
    for (slot, name) in members.iter_mut().zip(invite::MEMBERS) {
        let bytes = read(&dir.join("bundle").join(name), 64 * 1024)?;
        *slot = std::str::from_utf8(&bytes)
            .map_err(|_| "invite_bundle_member_invalid")?
            .into();
    }
    let token = read(&dir.join("invitation"), 64)?;
    let token = std::str::from_utf8(&token).map_err(|_| "invite_token_invalid")?;
    let bytes = encode(device_id, &members, token)?;
    store::write_new(destination, &bytes, false).map_err(|_| "invite_export_failed")?;
    // The exported private file is now the sole invitation to share.
    invite::shred_staged(dir);
    Ok(())
}
