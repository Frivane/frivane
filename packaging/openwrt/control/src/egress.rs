//! Только явные числовые адреса приглашения; DNS не расширяет разрешения.
use crate::Result;
use std::collections::BTreeSet;
use std::net::SocketAddr;

fn endpoint(
    value: &toml::Value,
    field: &str,
    protocol: &str,
    entries: &mut BTreeSet<(String, u16, String)>,
) -> Result<()> {
    let Some(value) = value.get(field) else {
        return Ok(());
    };
    let address: SocketAddr = value
        .as_str()
        .ok_or("Invalid server address.\nНекорректный адрес сервера.")?
        .parse()
        .map_err(|_| {
            "On OpenWrt the invitation needs numeric server addresses; the SNI name stays separate.\nДля OpenWrt в приглашении нужны числовые адреса серверов; имя SNI остаётся отдельным."
        })?;
    if address.port() == 0
        || address.port() == 53
        || address.ip().is_loopback()
        || address.ip().is_multicast()
        || address.ip().is_unspecified()
    {
        return Err("The server address is not allowed for the gateway.\nАдрес сервера не допускается для шлюза.".into());
    }
    entries.insert((address.ip().to_string(), address.port(), protocol.into()));
    Ok(())
}

pub(crate) fn pins(config: &toml::Value) -> Result<serde_json::Value> {
    let relay = config
        .get("relay")
        .ok_or("The relay section is missing.\nНет раздела relay.")?;
    if relay.get("server").is_none() {
        return Err("The relay address is missing.\nНет адреса relay.".into());
    }
    let mut entries = BTreeSet::new();
    endpoint(relay, "server", "tcp", &mut entries)?;
    endpoint(relay, "masque_server", "udp", &mut entries)?;
    if let Some(endpoints) = relay.get("endpoints") {
        for value in endpoints
            .as_array()
            .ok_or("Invalid server list.\nНекорректный список серверов.")?
        {
            endpoint(value, "server", "tcp", &mut entries)?;
            endpoint(value, "masque_server", "udp", &mut entries)?;
        }
    }
    if entries.is_empty() || entries.len() > 16 {
        return Err("One to 16 exact egress permissions are allowed.\nДопускается от одного до 16 точных разрешений выхода.".into());
    }
    Ok(entries.into_iter().map(|(address, port, protocol)| {
        serde_json::json!({"address": address, "port": port, "protocol": protocol})
    }).collect())
}
