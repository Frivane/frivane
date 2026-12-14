//! Canonical, private invitation envelope shared by the desktop applications.
use crate::{ErrorCode, Lang, Outcome, ProvisionError};
use serde::Serialize;
use std::{fs::OpenOptions, io::Write, path::Path};
use zeroize::Zeroizing;

#[derive(Serialize)]
struct Bundle<'a> {
    #[serde(rename = "bundle.json")]
    profile: &'a str,
    #[serde(rename = "device-ca.pem")]
    device_ca: &'a str,
    #[serde(rename = "inner-ca.pem")]
    inner_ca: &'a str,
    #[serde(rename = "outer-ca.pem")]
    outer_ca: &'a str,
}

#[derive(Serialize)]
struct Invitation<'a> {
    bundle: Bundle<'a>,
    device_id: &'a str,
    invitation: &'a str,
    schema: &'static str,
}

pub(crate) fn write(directory: &Path, outcome: &Outcome) -> Result<(), ProvisionError> {
    let refused = || ProvisionError::new(ErrorCode::Internal, "invitation file", Lang::En);
    let profile = std::str::from_utf8(&outcome.profile).map_err(|_| refused())?;
    let ca = std::str::from_utf8(&outcome.ca_pem).map_err(|_| refused())?;
    // Field order is part of the canonical cross-platform file contract.
    let invitation = Invitation {
        bundle: Bundle {
            profile,
            device_ca: ca,
            inner_ca: ca,
            outer_ca: ca,
        },
        device_id: &outcome.device_id,
        invitation: outcome.invitation.expose(),
        schema: "aegis_device_invite_v1",
    };
    let bytes = Zeroizing::new(serde_json::to_vec(&invitation).map_err(|_| refused())?);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(directory.join("device.aegis-invite"))
        .map_err(|_| refused())?;
    file.write_all(&bytes).map_err(|_| refused())?;
    file.sync_all().map_err(|_| refused())?;
    crate::durable_file::sync_directory(directory).map_err(|_| refused())
}

#[cfg(test)]
#[path = "invitation_file_tests.rs"]
mod tests;
