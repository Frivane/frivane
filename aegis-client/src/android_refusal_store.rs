//! Durable server refusal, scoped to the exact certificate used by the attempt.
use crate::device_certificate_status::DeviceRefusal;
use crate::protected_identity_file::read_private;
use aegis_core::secret_file;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::{fs, io::Write, path::Path};

/// Version 1 was written by clients that took a forged alert, a ban or a relay
/// restart for a refusal, so such a record proves nothing. It is left unread
/// and the server is asked again; a refusal it names replaces the record.
const UNPROVEN_VERSION: u8 = 1;
const VERSION: u8 = 2;

fn record_path(root: &Path, fingerprint: &str) -> Result<std::path::PathBuf> {
    aegis_core::secure_channel::enrollment::protocol::digest(fingerprint)?;
    // Separate issuances cannot overwrite each other's refusal if a late
    // flow reports an error while renewal has installed a successor.
    Ok(root.join(format!("device-refusal-{fingerprint}.json")))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    certificate_sha256: String,
    code: String,
}

pub fn load(root: &Path, certificate_sha256: &str) -> Result<Option<DeviceRefusal>> {
    let path = record_path(root, certificate_sha256)?;
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        metadata => {
            metadata?;
        }
    }
    let record: Record = serde_json::from_slice(&read_private(&path)?)?;
    ensure!(
        matches!(record.version, UNPROVEN_VERSION | VERSION),
        "unsupported saved refusal"
    );
    aegis_core::secure_channel::enrollment::protocol::digest(&record.certificate_sha256)?;
    let reason = DeviceRefusal::from_code(&record.code)
        .ok_or_else(|| anyhow::anyhow!("invalid saved refusal"))?;
    ensure!(
        record.certificate_sha256 == certificate_sha256,
        "saved refusal certificate mismatch"
    );
    Ok((record.version == VERSION).then_some(reason))
}

pub fn save(root: &Path, certificate_sha256: &str, reason: DeviceRefusal) -> Result<()> {
    let path = record_path(root, certificate_sha256)?;
    let parent = secret_file::trusted_parent(&path)?;
    let bytes = serde_json::to_vec(&Record {
        version: VERSION,
        certificate_sha256: certificate_sha256.to_owned(),
        code: reason.code().to_owned(),
    })?;
    let mut pending = tempfile::NamedTempFile::new_in(&parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        pending
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    pending.write_all(&bytes)?;
    pending.as_file().sync_all()?;
    pending.persist(&path)?;
    secret_file::sync_directory(&parent)?;
    Ok(())
}
