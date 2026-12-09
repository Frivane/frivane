//! Offline import for the Android JNI bridge. Only installed fleet trust applies.
use std::path::Path;

pub fn import_envelope(identity: &Path, bytes: &[u8], now: u64) -> &'static str {
    if bytes.is_empty()
        || bytes.len() > aegis_core::own_fleet::envelope::MAX_ENVELOPE_BYTES
        || !bytes.is_ascii()
    {
        return "fleet_rejected";
    }
    match super::read(identity) {
        Ok(None) => return "fleet_unavailable",
        Err(_) => return "fleet_rejected",
        Ok(Some(_)) => {}
    }
    // Admission and publication share the Store's mutation lock. A refusal
    // returns no raw parser error, server address or document to the shell.
    match super::import_envelope(identity, bytes, now) {
        Ok(_) => "fleet_imported",
        Err(_) => "fleet_rejected",
    }
}

#[cfg(test)]
#[path = "android_import_tests.rs"]
mod tests;
