//! Закрытый список совпадает с заданными адресами relay, включая резервные.
use crate::config::Pin;
use crate::{need, Error, Result};
use std::net::SocketAddr;

fn endpoint(value: &toml::Value, field: &str, protocol: &str, pins: &mut Vec<Pin>) -> Result<()> {
    let Some(value) = value.get(field) else {
        return Ok(());
    };
    let address: SocketAddr = value
        .as_str()
        .ok_or(Error("Invalid server address\nНекорректный адрес сервера"))?
        .parse()
        .map_err(|_| Error("Server must be a numeric address with a port\nСервер должен быть числовым адресом с портом"))?;
    let pin = Pin {
        address: address.ip(),
        port: address.port(),
        protocol: protocol.into(),
    };
    if !pins.contains(&pin) {
        pins.push(pin);
    }
    Ok(())
}

pub fn validate(config: &toml::Value, allowed: &[Pin]) -> Result<()> {
    let relay = config
        .get("relay")
        .ok_or(Error("No relay section\nНет раздела relay"))?;
    need(
        relay.get("server").is_some(),
        "No relay address\nНет адреса relay",
    )?;
    let mut configured = Vec::new();
    let mut rows = vec![relay];
    if let Some(endpoints) = relay.get("endpoints") {
        rows.extend(
            endpoints
                .as_array()
                .ok_or(Error("Invalid server list\nНекорректный список серверов"))?,
        );
    }
    for row in rows {
        need(
            row.is_table(),
            "Invalid server list item\nНекорректный элемент списка серверов",
        )?;
        endpoint(row, "server", "tcp", &mut configured)?;
        endpoint(row, "masque_server", "udp", &mut configured)?;
    }
    // Та же проверка допустимых адресов и предела, что у файла пакета.
    crate::config::pins(
        &serde_json::to_string(&configured).map_err(|_| {
            Error("Server list was not serialized\nНе сериализован список серверов")
        })?,
    )?;
    need(
        configured.len() == allowed.len() && configured.iter().all(|pin| allowed.contains(pin)),
        "Closed list does not match the client configuration addresses\nЗакрытый список не совпадает с адресами конфигурации клиента",
    )
}
