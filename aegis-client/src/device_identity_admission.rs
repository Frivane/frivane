//! Read the same verified certificate window Android uses before VPN setup.
use super::*;

#[cfg(all(test, unix))]
pub(crate) fn certificate_window(directory: &Path, now: u64) -> Result<(u64, u64)> {
    let status = online_status(directory, now)?;
    match (status.not_before_unix_secs, status.not_after_unix_secs) {
        (Some(before), Some(after)) if before < after => Ok((before, after)),
        _ => bail!("valid device certificate unavailable"),
    }
}

/// Keep the verified fingerprint and bounds in one protected Store read.
pub(crate) fn certificate_admission(directory: &Path, now: u64) -> Result<(String, u64, u64)> {
    // Retain pending-response and renewal validation from ordinary admission.
    online_status(directory, now)?;
    let store = Store::open(directory, false)?;
    let record = store.record()?;
    validate_prepared(&store, &record)?;
    ensure!(record.phase == "ready", "device preparation incomplete");
    let facts = online::facts(&store, &record, &store.read("device.pem")?)?;
    ensure!(
        record.certificate_sha256.as_ref() == Some(&facts.fingerprint),
        "installed certificate record changed"
    );
    Ok((
        facts.fingerprint,
        facts.not_before_unix_secs,
        facts.not_after_unix_secs,
    ))
}

#[cfg(all(test, unix))]
#[path = "device_identity_admission_tests.rs"]
mod tests;
