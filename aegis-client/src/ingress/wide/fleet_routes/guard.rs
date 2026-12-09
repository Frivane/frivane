//! Read-only precondition, not a replacement for the installed guard monitor.
//! Existing custody, cgroup invocation and foreign-policy checks remain owned
//! by that monitor. Fleet code never creates or removes network permissions.
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::MetadataExt,
    process::{Command, Stdio},
};

pub(super) fn verify() -> Result<()> {
    let cgroup = fs::read_to_string("/proc/self/cgroup")?;
    let path = cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .filter(|path| !path.is_empty())
        .context("fleet requires service cgroup v2")?;
    let inode = fs::metadata(format!("/sys/fs/cgroup/{path}"))?.ino();
    let json = nft(&[
        "--json",
        "--handle",
        "list",
        "table",
        "inet",
        "aegis_device_guard",
    ])?;
    let text = nft(&["--handle", "list", "table", "inet", "aegis_device_guard"])?;
    validate(
        &serde_json::from_slice(&json)?,
        std::str::from_utf8(&text)?,
        path,
        inode,
    )
}

fn nft(args: &[&str]) -> Result<Vec<u8>> {
    // Never use a worker-supplied executable or print nft stderr: it can carry
    // addresses and cgroup paths. Installed launches have their pinned PATH.
    let output = Command::new("nft")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    ensure!(
        output.status.success() && output.stdout.len() <= 1024 * 1024,
        "fleet device guard readback refused"
    );
    Ok(output.stdout)
}

fn owned(value: &Value) -> bool {
    value["family"] == "inet" && value["table"] == "aegis_device_guard"
}

pub(super) fn validate(json: &Value, text: &str, path: &str, inode: u64) -> Result<()> {
    let rows = json["nftables"]
        .as_array()
        .context("fleet guard document refused")?;
    for (name, hook, priority) in [
        ("output", "output", i32::MAX),
        ("postroute", "postrouting", i32::MAX),
        ("forward", "forward", 10),
    ] {
        ensure!(
            rows.iter()
                .filter(|row| {
                    let chain = &row["chain"];
                    owned(chain)
                        && chain["name"] == name
                        && chain["type"] == "filter"
                        && chain["hook"] == hook
                        && chain["prio"] == priority
                        && chain["policy"] == "drop"
                })
                .count()
                == 1,
            "fleet requires persistent dual-stack device guard"
        );
    }
    let level = path.split('/').count();
    let mut matched = false;
    for rule in rows.iter().filter_map(|row| row.get("rule")) {
        if !owned(rule) || rule["chain"] != "output" {
            continue;
        }
        let expr = rule["expr"]
            .as_array()
            .context("fleet guard rule refused")?;
        if expr.last() != Some(&serde_json::json!({"accept": null})) {
            continue;
        }
        ensure!(
            expr.iter().any(|e| e.get("match").is_some()),
            "fleet guard has unconditional output permission"
        );
        let socket = expr.iter().filter_map(|e| e.get("match")).find(|m| {
            m["op"] == "=="
                && m["left"]["socket"]["key"] == "cgroupv2"
                && (m["right"] == path || m["right"] == inode)
        });
        if socket.is_none() {
            continue;
        }
        let handle = rule["handle"]
            .as_u64()
            .context("fleet guard handle missing")?;
        let binding = format!("socket cgroupv2 level {level} \"{path}\"");
        let numeric = format!("socket cgroupv2 level {level} {inode}");
        let suffix = format!("# handle {handle}");
        // nft 1.0.9 omits level in JSON. Prove it in the same handle's text.
        ensure!(
            text.lines().any(|line| {
                (line.contains(&binding) || line.contains(&numeric))
                    && line.trim_end().ends_with(&suffix)
            }),
            "fleet guard cgroup level refused"
        );
        matched = true;
    }
    ensure!(matched, "fleet service cgroup is not bound to guard");
    Ok(())
}
