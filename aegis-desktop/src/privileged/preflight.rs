//! Structured cloud-init check, before disabling it on either Ubuntu edition.
//! The documented path is: cloud-init finished its first boot, the owner
//! creates the marker, one normal reboot, then prepare-cloud proves the
//! disabled profile. This check admits exactly those two states and says
//! which step is missing; prepare-cloud still makes the strict proof.
use super::process;
use crate::Result;
use serde_json::Value;

const MARKER: &str = "/etc/cloud/cloud-init.disabled";

pub(super) const DISABLE_FIRST: &str = "cloud-init is still enabled on this computer. Full-device protection needs it disabled by its marker file first:\n  sudo install -m 0644 -o root -g root /dev/null /etc/cloud/cloud-init.disabled\n  sudo reboot\nAfter the restart run: aegis-desktop --no-gui resume (or open Frivane again). Do not edit, mask or remove cloud-init units.";

pub(super) const REBOOT_AFTER_MARKER: &str = "The cloud-init marker exists, but cloud-init still ran in this boot. Restart the computer once (sudo reboot), then run: aegis-desktop --no-gui resume.";

const UNFINISHED: &str = "cloud-init has unfinished work or diagnostics other than DEPRECATED; review status before continuing";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Admitted,
    Refused(&'static str),
}

/// `marker`: /etc/cloud/cloud-init.disabled exists (any type; prepare-cloud
/// checks it is one regular root-owned file on the root filesystem).
pub(super) fn verdict(v: &Value, code: i32, marker: bool) -> Verdict {
    match (marker, disabled_by_marker(v, code), admitted(v, code)) {
        (true, true, _) => Verdict::Admitted,
        (true, false, true) => Verdict::Refused(REBOOT_AFTER_MARKER),
        (false, _, true) => Verdict::Refused(DISABLE_FIRST),
        _ => Verdict::Refused(UNFINISHED),
    }
}

/// The status cloud-init reports after the documented marker and reboot.
pub(super) fn disabled_by_marker(v: &Value, code: i32) -> bool {
    code == 0
        && v["status"] == "disabled"
        && v["extended_status"] == "disabled"
        && v["boot_status_code"] == "disabled-by-marker-file"
        && v["errors"].as_array().is_some_and(Vec::is_empty)
        && v["recoverable_errors"]
            .as_object()
            .is_some_and(serde_json::Map::is_empty)
}

pub fn run(distro: &str) -> Result<()> {
    if !matches!(distro, "ubuntu2404" | "ubuntu2604") {
        return Ok(());
    }
    match std::fs::symlink_metadata("/usr/bin/cloud-init") {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
        Ok(_) => (),
    }
    let wait = process::output_bounded("/usr/bin/cloud-init", &["status", "--wait"], 900)?;
    let detail = process::output_bounded(
        "/usr/bin/cloud-init",
        &["status", "--long", "--format", "json"],
        30,
    )?;
    let code = wait.status.code();
    if !matches!(code, Some(0 | 2)) || detail.status.code() != code {
        return Err("cloud-init status did not complete consistently (expected 0 or 2)".into());
    }
    let value: Value =
        serde_json::from_slice(&detail.stdout).map_err(|_| "invalid cloud-init status JSON")?;
    let marker = match std::fs::symlink_metadata(MARKER) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };
    match verdict(&value, code.unwrap_or(1), marker) {
        Verdict::Admitted => Ok(()),
        Verdict::Refused(text) => Err(text.into()),
    }
}

pub(super) fn admitted(v: &Value, code: i32) -> bool {
    let recoverable = |value: &Value| {
        value
            .as_object()
            .is_some_and(|o| o.keys().all(|k| k == "DEPRECATED"))
    };
    let empty = |value: &Value| value.as_array().is_some_and(Vec::is_empty);
    if v["status"] != "done" || v.get("stage") != Some(&Value::Null) || !empty(&v["errors"]) {
        return false;
    }
    for stage in ["init-local", "init", "modules-config", "modules-final"] {
        if !v[stage]["finished"]
            .as_f64()
            .is_some_and(|n| n.is_finite() && n > 0.0)
            || !empty(&v[stage]["errors"])
            || !recoverable(&v[stage]["recoverable_errors"])
        {
            return false;
        }
    }
    match code {
        0 => {
            v["extended_status"] == "done"
                && v["recoverable_errors"]
                    .as_object()
                    .is_some_and(|o| o.is_empty())
        }
        2 => {
            v["extended_status"] == "degraded done"
                && v["recoverable_errors"]
                    .as_object()
                    .is_some_and(|o| o.len() == 1 && o.contains_key("DEPRECATED"))
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "preflight_tests.rs"]
mod tests;
