use crate::{lexical::uuid, need, refused};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;

fn private_prefix(value: &str) -> io::Result<(u8, u128, u8)> {
    let (address, bits) = value.split_once('/').ok_or_else(refused)?;
    let address = address.parse::<IpAddr>().map_err(|_| refused())?;
    let bits = bits.parse::<u8>().map_err(|_| refused())?;
    need(format!("{address}/{bits}") == value)?;
    let (version, number, width, ranges) = match address {
        IpAddr::V4(v4) => (
            4,
            u32::from(v4) as u128,
            32,
            &[
                (0x0a000000, 8),
                (0xac100000, 12),
                (0xc0a80000, 16),
                (0xa9fe0000, 16),
            ][..],
        ),
        IpAddr::V6(v6) => (
            6,
            u128::from(v6),
            128,
            &[(0xfe80u128 << 112, 10), (0xfcu128 << 120, 7)][..],
        ),
    };
    need(bits > 0 && bits <= width)?;
    let mask = u128::MAX << (width - bits);
    need(
        number & mask == number
            && ranges.iter().any(|(base, prefix)| {
                bits >= *prefix && number >> (width - prefix) == base >> (width - prefix)
            }),
    )?;
    Ok((version, number, bits))
}

fn lan(fields: &BTreeMap<&str, &str>) -> io::Result<()> {
    let access = fields.get("lan_access").ok_or_else(refused)?;
    let text = fields.get("lan_prefixes").ok_or_else(refused)?;
    need(matches!(*access, "allow" | "block") && text.len() <= 512)?;
    need(*access == "allow" || text.is_empty())?;
    let mut previous = None;
    for (index, value) in text.split(',').filter(|_| !text.is_empty()).enumerate() {
        need(index < 8)?;
        let prefix = private_prefix(value)?;
        need(previous.is_none_or(|previous| previous < prefix))?;
        previous = Some(prefix);
    }
    Ok(())
}

/// Return armed only after validating the entire v1/v2 data contract.
pub fn parse(raw: &[u8]) -> io::Result<bool> {
    need(!raw.is_empty() && raw.len() <= 16384 && raw.is_ascii())?;
    let text = std::str::from_utf8(raw).map_err(|_| refused())?;
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let (key, value) = line.split_once('=').ok_or_else(refused)?;
        need(fields.insert(key, value).is_none())?;
    }
    let mut required = BTreeSet::from([
        "schema",
        "armed",
        "service",
        "uplink",
        "manager",
        "capture_interface",
        "management_ports",
        "dhcp4",
        "dhcp6",
        "initramfs_network",
    ]);
    need(required.iter().all(|key| fields.contains_key(key)))?;
    need(
        matches!(fields["armed"], "0" | "1")
            && fields["service"] == "aegis-client.service"
            && fields["capture_interface"] == "aegis-tun0"
            && matches!(fields["dhcp4"], "0" | "1")
            && matches!(fields["dhcp6"], "0" | "1")
            && fields["initramfs_network"] == "absent_verified",
    )?;
    let uplink = fields["uplink"];
    need(
        !uplink.is_empty()
            && uplink.len() <= 15
            && uplink.as_bytes()[0].is_ascii_alphanumeric()
            && uplink
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
            && !matches!(uplink, "lo" | "aegis-tun0"),
    )?;
    let ports = fields["management_ports"];
    let mut seen = BTreeSet::new();
    for value in ports.split(',').filter(|_| !ports.is_empty()) {
        let port = value.parse::<u16>().map_err(|_| refused())?;
        need(port > 0 && port.to_string() == value && seen.insert(port) && seen.len() <= 8)?;
    }
    match fields["schema"] {
        "aegis_device_guard_v1" => legacy(&fields, &mut required)?,
        "aegis_device_guard_v2" => current(&fields, &mut required)?,
        _ => return Err(refused()),
    }
    need(fields.keys().copied().collect::<BTreeSet<_>>() == required)?;
    Ok(fields["armed"] == "1")
}

fn legacy<'a>(
    fields: &BTreeMap<&'a str, &'a str>,
    required: &mut BTreeSet<&'a str>,
) -> io::Result<()> {
    required.extend(["management_ipv4", "management_ipv6"]);
    need(matches!(
        fields["manager"],
        "networking.service" | "systemd-networkd.service" | "NetworkManager.service"
    ))?;
    let mut addressed = false;
    for (key, v4) in [("management_ipv4", true), ("management_ipv6", false)] {
        let value = fields.get(key).ok_or_else(refused)?;
        if !value.is_empty() {
            let ip = value.parse::<IpAddr>().map_err(|_| refused())?;
            need(
                ip.is_ipv4() == v4
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_loopback(),
            )?;
            addressed = true;
        }
    }
    need(fields["management_ports"].is_empty() || addressed)
}

fn current<'a>(
    fields: &BTreeMap<&'a str, &'a str>,
    required: &mut BTreeSet<&'a str>,
) -> io::Result<()> {
    required.insert("management_address_policy");
    need(
        fields.get("management_address_policy") == Some(&"current_local")
            && matches!(
                fields["manager"],
                "systemd-networkd.service" | "NetworkManager.service"
            ),
    )?;
    if let Some(value) = fields.get("capture_profile") {
        required.insert("capture_profile");
        need(matches!(*value, "full-wide-tun" | "wide-redirect-safe"))?;
    }
    if fields.contains_key("foreign_policy") || fields.contains_key("ufw_integrity_sha256") {
        required.extend(["foreign_policy", "ufw_integrity_sha256"]);
        let digest = fields.get("ufw_integrity_sha256").ok_or_else(refused)?;
        need(
            fields.get("foreign_policy") == Some(&"filter_only")
                && digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        )?;
    }
    if fields.contains_key("lan_access") || fields.contains_key("lan_prefixes") {
        required.extend(["lan_access", "lan_prefixes"]);
        lan(fields)?;
    }
    if fields["manager"] == "NetworkManager.service" {
        required.extend([
            "manager_connection_uuid",
            "manager_ipv4_method",
            "manager_ipv6_method",
        ]);
        let id = fields.get("manager_connection_uuid").ok_or_else(refused)?;
        let v4 = fields.get("manager_ipv4_method").ok_or_else(refused)?;
        let v6 = fields.get("manager_ipv6_method").ok_or_else(refused)?;
        need(
            uuid(id)
                && matches!(*v4, "auto" | "manual")
                && matches!(
                    *v6,
                    "auto" | "dhcp" | "manual" | "disabled" | "ignore" | "link-local"
                )
                && (*v4 == "auto") == (fields["dhcp4"] == "1")
                && matches!(*v6, "auto" | "dhcp") == (fields["dhcp6"] == "1"),
        )?;
    }
    Ok(())
}
