//! A closed subset of passive installer network YAML, independent of file name.
//! This is data for a cloud-init executable which must separately be absent.
//! Seeds, datasource directives, hooks, YAML tags/aliases and other grammar refuse.
use super::{need, Result};
use std::collections::BTreeSet;

pub(super) fn passive_network(raw: &[u8]) -> Result<()> {
    need(
        !raw.is_empty() && raw.len() <= 65536 && raw.is_ascii() && raw.ends_with(b"\n"),
        "cloud_config_encoding",
    )?;
    let text = std::str::from_utf8(raw).map_err(|_| "cloud_config_encoding")?;
    let mut network = false;
    let mut version = false;
    let mut ethernets = false;
    let mut interfaces = BTreeSet::new();
    let mut properties = BTreeSet::new();
    for line in text.lines() {
        need(
            line.bytes().all(|b| b == b' ' || b.is_ascii_graphic()),
            "cloud_config_encoding",
        )?;
        let body = line.trim_start_matches(' ');
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        let depth = line.len() - body.len();
        match (depth, body) {
            (0, "network:") if !network => network = true,
            (2, "version: 2") if network && !version && !ethernets => version = true,
            (2, "ethernets:") if network && !ethernets => ethernets = true,
            (4, _) if ethernets => {
                need(
                    interfaces.is_empty() || !properties.is_empty(),
                    "cloud_config_interface",
                )?;
                let name = body.strip_suffix(':').ok_or("cloud_config_interface")?;
                need(
                    !name.is_empty()
                        && name.len() <= 64
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                        && interfaces.len() < 64
                        && interfaces.insert(name),
                    "cloud_config_interface",
                )?;
                properties.clear();
            }
            (6, _) if !interfaces.is_empty() => {
                let (key, value) = body.split_once(": ").ok_or("cloud_config_property")?;
                need(
                    matches!(key, "dhcp4" | "dhcp6")
                        && matches!(value, "true" | "false")
                        && properties.insert(key),
                    "cloud_config_property",
                )?;
            }
            _ => return Err("cloud_config_grammar"),
        }
    }
    need(
        network && ethernets && !interfaces.is_empty() && !properties.is_empty(),
        "cloud_config_incomplete",
    )
}
