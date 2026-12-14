//! Проверка полной цепочки WAN. Индекс из другого namespace не является локальным.
use crate::config::name;
use crate::{need, Error, Result};
use serde_json::Value;
use std::collections::BTreeSet;

fn find<'a>(rows: &'a [Value], device: &str) -> Result<&'a Value> {
    let found: Vec<_> = rows.iter().filter(|r| r["ifname"] == device).collect();
    need(
        found.len() == 1,
        "WAN device is missing or ambiguous\nУстройство WAN отсутствует или неоднозначно",
    )?;
    need(
        found[0]["ifindex"].as_u64().is_some_and(|v| v > 0),
        "No WAN device index\nНет индекса устройства WAN",
    )?;
    Ok(found[0])
}

fn parent(row: &Value) -> Result<Option<String>> {
    if let Some(index) = row.get("link_index") {
        need(
            index.as_u64().is_some_and(|i| i > 0),
            "Invalid link_index\nНекорректный link_index",
        )?;
        return Err(Error(
            "WAN: link_index belongs to another namespace; topology is not supported\nWAN: link_index относится к другому namespace; топология не поддержана",
        ));
    }
    need(
        row.get("link_netnsid").is_none(),
        "WAN in another namespace is not supported\nWAN в другом namespace не поддержан",
    )?;
    row.get("link")
        .map(|v| {
            name(
                v.as_str()
                    .ok_or(Error("Invalid device link\nНекорректный link устройства"))?,
            )
        })
        .transpose()
}

pub fn pppoe_lower(dump: &Value, network: &str) -> Result<Option<String>> {
    let row = dump["interface"]
        .as_array()
        .and_then(|a| a.iter().find(|r| r["interface"] == network))
        .ok_or(Error(
            "No WAN in the netifd snapshot\nНет WAN в снимке netifd",
        ))?;
    if row["proto"] != "pppoe" {
        return Ok(None);
    }
    Ok(Some(name(row["device"].as_str().ok_or(Error(
        "No lower PPPoE device in netifd\nНет нижнего устройства PPPoE в netifd",
    ))?)?))
}

pub fn wan(
    rows: &[Value],
    device: &str,
    pppoe: Option<&str>,
    lan_members: &BTreeSet<String>,
) -> Result<()> {
    let mut current = device.to_owned();
    let mut seen = BTreeSet::new();
    loop {
        need(
            seen.insert(current.clone()) && seen.len() <= 32,
            "WAN chain has a loop or is too long\nЦикл или слишком длинная цепочка WAN",
        )?;
        need(
            !lan_members.contains(&current),
            "WAN chain overlaps with LAN\nЦепочка WAN пересекается с LAN",
        )?;
        let row = find(rows, &current)?;
        need(
            row.get("master").is_none(),
            "Lower WAN device is part of a bridge or master\nНижнее устройство WAN включено в bridge или master",
        )?;
        let kind = row["linkinfo"]["info_kind"].as_str().unwrap_or("");
        need(
            kind != "bridge",
            "WAN bridge is not supported\nWAN bridge не поддержан",
        )?;
        let lower = parent(row)?;
        if current == device && pppoe.is_some() {
            need(
                row["link_type"] == "ppp",
                "PPPoE device is not of type ppp\nУстройство PPPoE не имеет тип ppp",
            )?;
            let transport = pppoe.ok_or(Error("No PPPoE transport\nНет транспорта PPPoE"))?;
            need(
                lower.as_deref().is_none_or(|v| v == transport),
                "Lower PPPoE devices disagree\nНижние устройства PPPoE расходятся",
            )?;
            current = transport.into();
        } else if kind == "vlan" {
            current = lower.ok_or(Error(
                "Unknown parent of WAN VLAN\nНеизвестен родитель WAN VLAN",
            ))?;
        } else {
            need(
                kind.is_empty() && lower.is_none() && row["link_type"] == "ether",
                "Unknown lower WAN device\nНеизвестное нижнее устройство WAN",
            )?;
            return Ok(());
        }
    }
}

pub fn expand_lan(rows: &[Value], members: &mut BTreeSet<String>) -> Result<()> {
    for _ in 0..32 {
        let before = members.len();
        for row in rows {
            let device = row["ifname"]
                .as_str()
                .ok_or(Error("No device name\nНет имени устройства"))?;
            if row["master"].as_str().is_some_and(|m| members.contains(m)) {
                members.insert(name(device)?);
            }
            if members.contains(device) && row["linkinfo"]["info_kind"] == "vlan" {
                members.insert(parent(row)?.ok_or(Error(
                    "Unknown parent of LAN VLAN\nНеизвестен родитель LAN VLAN",
                ))?);
            }
        }
        if members.len() == before {
            return Ok(());
        }
    }
    Err(Error("LAN chain is too long\nСлишком длинная цепочка LAN"))
}
