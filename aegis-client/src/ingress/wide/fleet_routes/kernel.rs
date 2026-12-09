//! Проверка фактического WAN-пина до допуска соединения флота.
use super::{Command, Ipv6Addr, Result, Stdio};
use anyhow::{ensure, Context};

pub(super) fn wan_default(capture: &str) -> Result<Option<Vec<(String, String)>>> {
    parse_default(&read_routes(&["default"])?, capture)
}

pub(super) fn pin_present(
    address: Ipv6Addr,
    capture: &str,
    default: Option<&[(String, String)]>,
) -> Result<bool> {
    let prefix = format!("{address}/128");
    let protocol = super::super::EXCLUDE_ROUTE_PROTO.to_string();
    parse_pin(
        &read_routes(&["exact", &prefix, "proto", &protocol])?,
        capture,
        default,
    )
}

fn read_routes(selector: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new("ip")
        .args(["-j", "-6", "route", "show", "table", "main"])
        .args(selector)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .context("fleet IPv6 pin readback unavailable")?;
    ensure!(output.status.success(), "fleet IPv6 pin readback refused");
    Ok(output.stdout)
}

/// Удаляется только собственный точный /128: старый шлюз не совпадает с новым
/// маршрутом, поэтому штатное удаление перед add само по себе его не уберёт.
pub(super) fn remove_pin(address: Ipv6Addr) -> Result<()> {
    let status = Command::new("ip")
        .args([
            "-6",
            "route",
            "flush",
            "table",
            "main",
            "exact",
            &format!("{address}/128"),
            "proto",
            &super::super::EXCLUDE_ROUTE_PROTO.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("fleet IPv6 stale pin removal unavailable")?;
    ensure!(status.success(), "fleet IPv6 stale pin removal refused");
    Ok(())
}

fn wan_hop<'a>(row: &'a serde_json::Value, capture: &str) -> Option<(&'a str, &'a str)> {
    let device = row["dev"].as_str()?;
    let gateway = row["gateway"].as_str()?;
    if device.is_empty()
        || device == capture
        || device == "lo"
        || gateway.parse::<Ipv6Addr>().is_err()
        || !usable_route(row)
    {
        return None;
    }
    Some((gateway, device))
}

fn usable_route(row: &serde_json::Value) -> bool {
    if row.get("type").is_some_and(|kind| kind != "unicast") {
        return false;
    }
    row.get("flags").is_none_or(|flags| {
        flags.as_array().is_some_and(|flags| {
            flags.iter().all(|flag| {
                flag.as_str()
                    .is_some_and(|flag| !matches!(flag, "linkdown" | "dead"))
            })
        })
    })
}

fn default_hops<'a>(row: &'a serde_json::Value, capture: &str) -> Vec<(&'a str, &'a str)> {
    if !usable_route(row) {
        return Vec::new();
    }
    match row.get("nexthops") {
        Some(serde_json::Value::Array(hops)) => hops
            .iter()
            .filter_map(|hop| wan_hop(hop, capture))
            .collect(),
        Some(_) => Vec::new(),
        None => wan_hop(row, capture).into_iter().collect(),
    }
}

fn parse_default(raw: &[u8], capture: &str) -> Result<Option<Vec<(String, String)>>> {
    let rows: Vec<serde_json::Value> =
        serde_json::from_slice(raw).context("fleet IPv6 default readback invalid")?;
    // Как и для обычного default, выбирается первая годная строка маршрута.
    // Порядок nexthops сохраняется: переустановка детерминированно берёт первый
    // годный nexthop, а существующий пин может совпасть с любым из них.
    let default = rows.iter().find_map(|row| {
        let hops = default_hops(row, capture);
        (!hops.is_empty()).then(|| {
            hops.into_iter()
                .map(|(gateway, device)| (gateway.into(), device.into()))
                .collect()
        })
    });
    // Д2 допускает отсутствие WAN default, но не ошибку его разбора.
    ensure!(
        default.is_some()
            || rows.iter().all(|row| {
                let captured = |hop: &serde_json::Value| {
                    hop["dev"]
                        .as_str()
                        .is_some_and(|dev| dev == capture || dev == "lo")
                };
                match row.get("nexthops") {
                    Some(serde_json::Value::Array(hops)) => {
                        !hops.is_empty() && hops.iter().all(captured)
                    }
                    Some(_) => false,
                    None => captured(row),
                }
            }),
        "fleet IPv6 default readback unusable"
    );
    Ok(default)
}

fn parse_pin(raw: &[u8], capture: &str, default: Option<&[(String, String)]>) -> Result<bool> {
    let rows: Vec<serde_json::Value> =
        serde_json::from_slice(raw).context("fleet IPv6 pin readback invalid")?;
    Ok(rows.iter().any(|row| {
        wan_hop(row, capture).is_some_and(|(gateway, device)| {
            default.is_none_or(|hops| hops.iter().any(|(gw, dev)| gateway == gw && device == dev))
        })
    }))
}

#[cfg(test)]
#[path = "kernel_tests.rs"]
mod tests;
