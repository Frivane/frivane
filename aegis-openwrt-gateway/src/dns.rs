//! Контракт UID резолвера и независимый от готовности WAN снимок LAN.
use crate::config::{Config, Lan};
use crate::system::System;
use crate::{inspect, json, need, Error, Result};
use serde_json::Value;

pub fn account(raw: &str) -> Result<u32> {
    let rows: Vec<_> = raw
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .collect();
    let found: Vec<_> = rows
        .iter()
        .filter(|r| r.first() == Some(&"dnsmasq"))
        .collect();
    need(
        found.len() == 1,
        "A separate dnsmasq user is required\nНужен отдельный пользователь dnsmasq",
    )?;
    let uid = found[0]
        .get(2)
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|v| *v > 0)
        .ok_or(Error(
            "dnsmasq UID must be non-zero\nUID dnsmasq должен быть ненулевым",
        ))?;
    need(
        rows.iter()
            .filter(|r| r.get(2).and_then(|v| v.parse::<u32>().ok()) == Some(uid))
            .count()
            == 1,
        "dnsmasq UID must be separate\nUID dnsmasq должен быть отдельным",
    )?;
    Ok(uid)
}

pub fn scope(sys: &mut impl System) -> Result<(u32, Vec<Lan>)> {
    let uid = account(&sys.read("/etc/passwd")?)?;
    let cfg = Config::parse(&inspect::uci(sys, "aegis")?)?;
    let dump = json(&sys.run("ubus", &["call", "network.interface", "dump"], None)?)?;
    let rows = dump["interface"]
        .as_array()
        .ok_or(Error("No LAN snapshot\nНет снимка LAN"))?;
    let mut lans = Vec::new();
    for name in cfg.lans {
        let found: Vec<_> = rows.iter().filter(|r| r["interface"] == name).collect();
        need(
            found.len() <= 1,
            "Ambiguous home network\nНеоднозначная домашняя сеть",
        )?;
        if let Some(row) = found.first().filter(|r| r["up"] == true) {
            lans.push(inspect::interface(row)?);
        }
    }
    Ok((uid, lans))
}

fn other_resolver(name: &str) -> bool {
    [
        "unbound",
        "https-dns-proxy",
        "stubby",
        "adguardhome",
        "adguard-home",
    ]
    .contains(&name.to_ascii_lowercase().as_str())
}

/// Полный `rc list` спросил бы состояние и у самого aegis. Внутри его `start`
/// эта проверка ждёт замок procd того же `start`, и включение не завершается.
/// Поэтому состояние запрашивается только у найденных других резолверов.
fn resolvers_off(sys: &mut impl System) -> Result<()> {
    let names = json(&sys.run(
        "ubus",
        &["call", "rc", "list", "{\"skip_running_check\":true}"],
        None,
    )?)?;
    let names = names.as_object().ok_or(Error(
        "rc service list was not read\nНе прочитан список служб rc",
    ))?;
    for name in names.keys().filter(|name| other_resolver(name)) {
        let query = serde_json::json!({ "name": name }).to_string();
        let state = json(&sys.run("ubus", &["call", "rc", "list", &query], None)?)?;
        need(
            state.get(name).is_some(),
            "State of the other resolver was not read\nНе прочитано состояние другого резолвера",
        )?;
        other_resolvers(&state)?;
    }
    Ok(())
}

pub fn other_resolvers(value: &Value) -> Result<()> {
    let services = value.as_object().ok_or(Error(
        "rc service list was not read\nНе прочитан список служб rc",
    ))?;
    for (name, state) in services {
        if other_resolver(name) {
            need(
                state["enabled"] == false && state["running"] == false,
                "Another resolver is enabled: unbound, https-dns-proxy, stubby or AdGuard Home\nВключён другой резолвер: unbound, https-dns-proxy, stubby или AdGuard Home",
            )?;
        }
    }
    Ok(())
}

pub fn check(sys: &mut impl System) -> Result<u32> {
    let uid = account(&sys.read("/etc/passwd")?)?;
    resolvers_off(sys)?;
    let services = json(&sys.run(
        "ubus",
        &["call", "service", "list", "{\"name\":\"dnsmasq\"}"],
        None,
    )?)?;
    let first = sys.resolvers()?;
    crate::resolver_runtime::verify(&first, &services, uid)?;
    let second = sys.resolvers()?;
    crate::resolver_runtime::verify(&second, &services, uid)?;
    let same = |value: &Value| crate::resolver_runtime::processes(value);
    need(
        same(&first) == same(&second),
        "dnsmasq set changed during the check\nСостав dnsmasq изменился во время проверки",
    )?;
    Ok(uid)
}
