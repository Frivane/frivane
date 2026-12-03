//! Structured cloud-init check, before disabling it on either Ubuntu edition.
use super::process;
use crate::Result;
use serde_json::Value;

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
    if !admitted(&value, code.unwrap_or(1)) {
        return Err("cloud-init has unfinished work or diagnostics other than DEPRECATED; review status before continuing".into());
    }
    Ok(())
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
