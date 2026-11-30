//! F32: separate root identity writer; never changes nft leases or the data view.
use super::store;
use crate::device_enrollment::{self, RenewArgs};
use aegis_client::device_bundle_profile::{load, profile_digest};
use aegis_core::{secure_channel::registry, wide_product::WideProductMode};
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};

#[path = "gateway_writer_backoff.rs"]
mod backoff;
#[path = "gateway_writer_custody.rs"]
mod custody;
#[path = "gateway_writer_flow.rs"]
mod flow;
#[path = "gateway_writer_system.rs"]
mod system;

const UNIT: &str = "/etc/systemd/system/aegis-auto-gateway-identity.service";
const DROPIN: &str = "/etc/systemd/system/aegis-auto-gateway-identity.service.d/40-writepath.conf";
const STATE: &str = "/var/lib/aegis-install/client/gateway-b14.json";
const SIGNED: &str = "/etc/aegis/gateway-capability.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sidecar {
    schema: String,
    bundle_dir: PathBuf,
    identity_dir: PathBuf,
    device_id: String,
    profile_sha256: String,
}

fn scope(state: &Value, boot: &str) -> Result<String> {
    ensure!(
        matches!(
            state.get("status").and_then(Value::as_str),
            Some("active" | "closed")
        ) && state.get("owner_boot_id").and_then(Value::as_str) == Some(boot),
        "gateway writer requires this boot's settled owner"
    );
    let raw = serde_json::to_vec(&json!({
        "ip_families": state.get("ip_families").context("gateway families absent")?,
        "lan": state.get("lan").context("gateway LAN absent")?,
        "listen_port": state.get("listen_port").context("gateway listener absent")?,
    }))?;
    ensure!(raw.is_ascii(), "gateway scope encoding refused");
    Ok(hex::encode(Sha256::digest(raw)))
}

fn identity_path(path: &Path) -> Result<()> {
    let text = path.to_str().context("gateway identity encoding refused")?;
    ensure!(
        text.starts_with("/var/lib/")
            && !text.contains("//")
            && !text.chars().any(char::is_control)
            && text
                .split('/')
                .skip(1)
                .all(|s| !s.is_empty() && s != "." && s != ".."),
        "gateway identity path refused"
    );
    for blocked in [
        "aegis",
        "aegis-install",
        "aegis-auto",
        "aegis-client",
        "aegis-server",
    ] {
        ensure!(
            !path.starts_with(Path::new("/var/lib").join(blocked)),
            "gateway identity overlaps service state"
        );
    }
    Ok(())
}

fn dropin(path: &Path) -> Result<String> {
    identity_path(path)?;
    let quoted = path
        .to_str()
        .unwrap()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    Ok(format!("[Service]\nReadWritePaths=\"{quoted}\"\n"))
}

async fn pid1() -> Result<()> {
    let invocation = std::env::var("INVOCATION_ID")?;
    ensure!(
        invocation.len() == 32
            && invocation
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "gateway writer requires PID1 invocation"
    );
    let properties = [
        "ActiveState",
        "MainPID",
        "ControlPID",
        "ControlGroup",
        "FragmentPath",
        "InvocationID",
        "DropInPaths",
        "NeedDaemonReload",
    ];
    let mut command = tokio::process::Command::new("/usr/bin/systemctl");
    command
        .args(["show", "aegis-auto-gateway-identity.service"])
        .kill_on_drop(true);
    for property in properties {
        command.args(["-p", property]);
    }
    let output = tokio::time::timeout(Duration::from_secs(2), command.output()).await??;
    ensure!(
        output.status.success() && output.stdout.len() <= 65536,
        "gateway PID1 inspection failed"
    );
    let mut observed = BTreeMap::new();
    for line in std::str::from_utf8(&output.stdout)?.lines() {
        let (key, value) = line
            .split_once('=')
            .context("gateway PID1 projection malformed")?;
        ensure!(
            observed.insert(key, value.to_owned()).is_none(),
            "gateway PID1 duplicate field"
        );
    }
    verify_pid1(
        &observed,
        &invocation,
        std::process::id(),
        &std::fs::read_to_string("/proc/self/cgroup")?,
    )?;
    custody::read(Path::new(UNIT), 65536)?;
    Ok(())
}

fn verify_pid1(
    observed: &BTreeMap<&str, String>,
    invocation: &str,
    pid: u32,
    groups: &str,
) -> Result<()> {
    let cgroup = "/aegisgateway.slice/aegis-auto-gateway-identity.service";
    let expected = BTreeMap::from([
        ("ActiveState", "activating".into()),
        ("MainPID", pid.to_string()),
        ("ControlPID", "0".into()),
        ("ControlGroup", cgroup.into()),
        ("FragmentPath", UNIT.into()),
        ("InvocationID", invocation.into()),
        ("DropInPaths", DROPIN.into()),
        ("NeedDaemonReload", "no".into()),
    ]);
    ensure!(
        *observed == expected
            && groups
                .lines()
                .any(|line| line.splitn(3, ':').last() == Some(cgroup)),
        "gateway writer PID1 owner changed"
    );
    Ok(())
}

pub(super) async fn run() -> Result<()> {
    flow::run_with(&mut system::System).await
}

#[cfg(test)]
#[path = "gateway_identity_writer_tests.rs"]
mod tests;
