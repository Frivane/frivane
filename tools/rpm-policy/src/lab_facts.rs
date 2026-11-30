//! Только обезличенные значения с закрытой грамматикой, без конфигураций и адресов.
use crate::{command, sha256, Error, Result};
use serde_json::{json, Value};
use std::process::Command;
use std::time::Duration;

pub fn known_value(program: &str, args: &[&str], allowed: &[&str]) -> Value {
    let result = command::run(
        Command::new(program).args(args),
        4096,
        Duration::from_secs(10),
    );
    match result.and_then(|bytes| {
        let value = std::str::from_utf8(&bytes)
            .map_err(|_| Error::Format)?
            .trim();
        if !allowed.contains(&value) {
            return Err(Error::Format);
        }
        Ok(json!({"status":"observed","value":value}))
    }) {
        Ok(value) => value,
        Err(error) => json!({"status":"unavailable","refusal":error.to_string()}),
    }
}

pub fn versions() -> Result<Value> {
    let bytes = command::run(
        Command::new("/usr/bin/rpm").args([
            "--noplugins",
            "-q",
            "--queryformat",
            "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n",
            "rpm",
            "dnf",
            "dracut",
            "firewalld",
            "selinux-policy-targeted",
            "systemd",
            "nftables",
        ]),
        16384,
        Duration::from_secs(10),
    )?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::Format)?;
    let mut rows = Vec::new();
    for row in text.lines() {
        let columns: Vec<_> = row.split('\t').collect();
        if columns.len() != 5
            || columns.iter().any(|value| {
                value.is_empty()
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._+-~".contains(&b))
            })
        {
            return Err(Error::Format);
        }
        rows.push(columns);
    }
    if rows.len() != 7 {
        return Err(Error::Format);
    }
    Ok(json!({"status":"observed","nevra":rows}))
}

pub fn nft_summary() -> Result<Value> {
    let bytes = command::run(
        Command::new("/usr/sbin/nft").args(["-j", "list", "ruleset"]),
        8 << 20,
        Duration::from_secs(10),
    )?;
    let tree: Value = serde_json::from_slice(&bytes).map_err(|_| Error::Format)?;
    let mut chains = Vec::new();
    let mut rules = 0;
    for item in tree["nftables"].as_array().ok_or(Error::Format)? {
        if let Some(chain) = item.get("chain") {
            let hook = chain["hook"].as_str().unwrap_or("");
            let kind = chain["type"].as_str().unwrap_or("");
            let policy = chain["policy"].as_str().unwrap_or("");
            if ![
                "",
                "input",
                "output",
                "forward",
                "prerouting",
                "postrouting",
                "ingress",
                "egress",
            ]
            .contains(&hook)
                || !["", "filter", "nat", "route"].contains(&kind)
                || !["", "accept", "drop"].contains(&policy)
            {
                return Err(Error::Firewall);
            }
            chains.push(json!({"identity_sha256":sha256(&serde_json::to_vec(&json!([
                chain["family"], chain["table"], chain["name"]])).map_err(|_| Error::Format)?),
                "hook":hook,"kind":kind,"priority":chain["prio"].as_i64(),"policy":policy}));
        }
        if item.get("rule").is_some() {
            rules += 1;
        }
    }
    Ok(json!({"status":"observed","sha256":sha256(&bytes),"chains":chains,"rules":rules}))
}
