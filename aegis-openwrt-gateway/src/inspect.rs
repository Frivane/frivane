use crate::config::{name, Config, Lan, Network, Plan};
use crate::system::System;
use crate::{json, need, Error, Result};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub fn uci(sys: &mut impl System, config: &str) -> Result<Value> {
    json(&sys.run(
        "ubus",
        &["call", "uci", "get", &json!({"config":config}).to_string()],
        None,
    )?)
}

/// Возвращает ветку ядра этого выпуска: другое ядро на нём не испытывалось.
pub fn version(raw: &str) -> Result<&'static str> {
    let mut id = None;
    let mut release = None;
    for line in raw.lines() {
        if let Some((key, value)) = line.split_once('=') {
            match key {
                "ID" => id = Some(value.trim_matches('"')),
                "VERSION_ID" => release = Some(value.trim_matches('"')),
                _ => {}
            }
        }
    }
    need(
        id == Some("openwrt"),
        "OpenWrt is required\nТребуется OpenWrt",
    )?;
    let mut numbers = release
        .ok_or(Error("No OpenWrt version\nНет версии OpenWrt"))?
        .split('.');
    let major = numbers.next().and_then(|v| v.parse::<u32>().ok());
    let minor = numbers.next().and_then(|v| v.parse::<u32>().ok());
    match (major, minor) {
        (Some(24), Some(10)) => Ok("6.6."),
        (Some(a), Some(b)) if (a, b) >= (25, 12) => Ok("6.12."),
        _ => Err(Error("OpenWrt 24.10 or 25.12 and newer is required\nТребуется OpenWrt 24.10 или не ниже 25.12")),
    }
}

pub fn firewall(value: &Value, rules: &Value) -> Result<()> {
    let sections = value["values"]
        .as_object()
        .ok_or(Error("Firewall UCI was not read\nНе прочитан firewall UCI"))?;
    let defaults: Vec<_> = sections
        .values()
        .filter(|v| v[".type"] == "defaults")
        .collect();
    need(
        defaults.len() == 1,
        "Ambiguous firewall settings\nНеоднозначные настройки firewall",
    )?;
    crate::fastpath::configuration(value, rules)?;
    need(
        defaults[0]["auto_includes"].is_null() || defaults[0]["auto_includes"] == "1",
        "fw4 auto_includes must be enabled by the owner\nfw4 auto_includes должен быть включён владельцем",
    )?;
    let objects = rules["nftables"]
        .as_array()
        .ok_or(Error("Ruleset was not read\nНе прочитан ruleset"))?;
    // Неизвестная политика не может подменять марку, NAT или обработку capture.
    for object in objects {
        if let Some(table) = object.get("table") {
            need(
                table["family"] == "inet"
                    && ["fw4", "aegis_gateway"].iter().any(|n| table["name"] == *n),
                "Foreign nftables table found\nНайдена чужая таблица nftables",
            )?;
        }
    }
    need(
        objects.iter().any(|v| v["table"]["name"] == "fw4"),
        "No active fw4 table\nНет активной таблицы fw4",
    )
}

pub fn policy_rules(value: &Value, v6: bool) -> Result<()> {
    let rows = value.as_array().ok_or(Error(
        "Policy rules were not read\nНе прочитаны policy rules",
    ))?;
    let mut seen = BTreeSet::new();
    for row in rows {
        let priority = row["priority"]
            .as_u64()
            .ok_or(Error("No policy rule priority\nНет приоритета policy rule"))?;
        need(
            seen.insert(priority),
            "Duplicate policy rule priority\nПовторный приоритет policy rule",
        )?;
        if crate::routing::owns(priority) {
            crate::routing::recognize(row, v6)?;
            continue;
        }
        let table = row["table"]
            .as_str()
            .map(str::to_owned)
            .or_else(|| row["table"].as_u64().map(|n| n.to_string()))
            .unwrap_or_default();
        let expected = match priority {
            0 => "local",
            32766 => "main",
            32767 if !v6 => "default",
            14515 if !v6 => "45015",
            _ => return Err(Error("Unknown policy routing: disable mwan3/pbr/VPN\nНеизвестный policy routing: отключите mwan3/pbr/VPN")),
        };
        need(
            table == expected && row["src"].as_str().is_none_or(|s| s == "all"),
            "Unknown policy rule\nНеизвестный policy rule",
        )?;
        let keys = row
            .as_object()
            .ok_or(Error("Invalid policy rule\nНекорректный policy rule"))?;
        let allowed = ["priority", "src", "table", "protocol", "fwmark", "fwmask"];
        need(
            keys.keys().all(|k| allowed.contains(&k.as_str())),
            "Unknown policy routing selector\nНеизвестный селектор policy routing",
        )?;
        if priority == 14515 {
            need(
                row["fwmark"] == "0xa315"
                    && (row["fwmask"].is_null() || row["fwmask"] == "0xffffffff"),
                "Foreign mark in the gateway table\nЧужая марка в таблице шлюза",
            )?;
        } else {
            need(
                row["fwmark"].is_null() && row["fwmask"].is_null(),
                "Foreign policy routing mark\nЧужая марка policy routing",
            )?;
        }
    }
    need(
        seen.contains(&0) && seen.contains(&32766),
        "No standard policy rules\nНет стандартных policy rules",
    )
}

pub(crate) fn interface(row: &Value) -> Result<Lan> {
    need(
        row["up"] == true,
        "Network is not up yet\nСеть ещё не поднята",
    )?;
    let device = name(
        row["l3_device"]
            .as_str()
            .ok_or(Error("No network device\nНет устройства сети"))?,
    )?;
    need(
        device != "lo",
        "Loopback cannot be chosen as the home or external network\nLoopback нельзя выбрать домашней или внешней сетью",
    )?;
    let mut networks = Vec::new();
    for key in ["ipv4-address", "ipv6-address"] {
        for item in row[key]
            .as_array()
            .ok_or(Error("No network address list\nНет списка адресов сети"))?
        {
            networks.push(Network::new(
                item["address"]
                    .as_str()
                    .ok_or(Error("No network address\nНет адреса сети"))?,
                item["mask"]
                    .as_u64()
                    .ok_or(Error("No network mask\nНет маски сети"))?,
            )?);
        }
    }
    let mut addresses: Vec<_> = networks.iter().map(|n| n.address).collect();
    // Префикс делегации, назначенный LAN, важен для проверки пересечения IPv6.
    if let Some(value) = row.get("ipv6-prefix-assignment") {
        let assignments = value.as_array().ok_or(Error(
            "No delegated prefix list\nНет списка делегированных префиксов",
        ))?;
        for item in assignments {
            networks.push(Network::new(
                item["address"]
                    .as_str()
                    .ok_or(Error("No network prefix\nНет префикса сети"))?,
                item["mask"]
                    .as_u64()
                    .ok_or(Error("No prefix mask\nНет маски префикса"))?,
            )?);
            if let Some(local) = item.get("local-address") {
                let local = Network::new(
                    local["address"]
                        .as_str()
                        .ok_or(Error("No local IPv6 address\nНет локального IPv6 адреса"))?,
                    local["mask"].as_u64().ok_or(Error(
                        "No local IPv6 address mask\nНет маски локального IPv6 адреса",
                    ))?,
                )?;
                need(
                    local.address.is_ipv6()
                        && networks.last().is_some_and(|n| n.contains(local.address)),
                    "Local IPv6 address is outside the delegated prefix\nЛокальный IPv6 адрес вне делегированного префикса",
                )?;
                addresses.push(local.address);
            }
        }
    }
    Ok(Lan {
        device,
        ifindex: 0,
        networks,
        addresses,
    })
}

pub fn topology(cfg: &Config, dump: &Value) -> Result<(Vec<Lan>, Lan)> {
    let rows = dump["interface"]
        .as_array()
        .ok_or(Error("Network list was not read\nНе прочитан список сетей"))?;
    let find = |network: &str| -> Result<Lan> {
        let matches: Vec<_> = rows.iter().filter(|v| v["interface"] == network).collect();
        need(
            matches.len() == 1,
            "Network is missing or ambiguous\nСеть отсутствует или неоднозначна",
        )?;
        interface(matches[0])
    };
    for row in rows {
        if row["up"] == true {
            need(
                ["static", "dhcp", "dhcpv6", "pppoe", "none"]
                    .iter()
                    .any(|p| row["proto"] == *p),
                "A foreign VPN or unknown network protocol is enabled\nВключён чужой VPN или неизвестный протокол сети",
            )?;
        }
    }
    let mut wan = find(&cfg.wan)?;
    for row in rows
        .iter()
        .filter(|r| r["up"] == true && r["l3_device"] == wan.device && r["interface"] != cfg.wan)
    {
        wan.networks.extend(interface(row)?.networks);
    }
    let lans: Vec<_> = cfg.lans.iter().map(|n| find(n)).collect::<Result<_>>()?;
    for (index, lan) in lans.iter().enumerate() {
        need(
            lan.device != wan.device && !lans[..index].iter().any(|l| l.device == lan.device),
            "LAN and WAN are the same or LAN is repeated\nLAN и WAN совпадают или LAN повторяется",
        )?;
        need(
            lan.networks.iter().any(|n| n.address.is_ipv4()),
            "The home network has no IPv4\nВ домашней сети нет IPv4",
        )?;
        need(
            !lan.networks.iter().any(|a| {
                wan.networks
                    .iter()
                    .any(|b| a.overlaps(b) && !link_local(a.address))
            }),
            "LAN and WAN subnets overlap\nПодсети LAN и WAN пересекаются",
        )?;
        need(
            !lans[..index].iter().any(|l| {
                l.networks.iter().any(|a| {
                    lan.networks
                        .iter()
                        .any(|b| a.overlaps(b) && !link_local(a.address))
                })
            }),
            "Home subnets overlap\nДомашние подсети пересекаются",
        )?;
    }
    Ok((lans, wan))
}

pub fn dnsmasq(value: &Value) -> Result<()> {
    let sections = value["values"]
        .as_object()
        .ok_or(Error("dnsmasq UCI was not read\nНе прочитан dnsmasq UCI"))?;
    for row in sections.values() {
        need(
            row.is_object() && row[".type"].is_string(),
            "Unknown DHCP UCI section type\nНеизвестный тип раздела DHCP UCI",
        )?;
        if row[".type"] != "dnsmasq" {
            continue;
        }
        for (key, value) in row
            .as_object()
            .ok_or(Error("No dnsmasq section\nНет раздела dnsmasq"))?
        {
            if !key.starts_with('.') {
                need(
                    value.is_string()
                        || value
                            .as_array()
                            .is_some_and(|a| a.iter().all(Value::is_string)),
                    "Unexpected dnsmasq setting type\nНеожиданный тип настройки dnsmasq",
                )?;
            }
        }
        need(
            row["confdir"].is_null() && row["conf_file"].is_null(),
            "Custom dnsmasq additions are not supported\nПроизвольные дополнения dnsmasq не поддержаны",
        )?;
        if let Some(value) = row.get("server") {
            let servers = value.as_array().ok_or(Error(
                "dnsmasq server must be a list\nserver dnsmasq должен быть списком",
            ))?;
            for server in servers {
                let server = server.as_str().ok_or(Error(
                    "Unknown dnsmasq upstream\nНеизвестный upstream dnsmasq",
                ))?;
                need(
                    !server.contains('#')
                        && !server.contains('@')
                        && !server.contains("127.")
                        && !server.contains("::1"),
                    "A non-standard port or local DNS upstream is not supported\nНестандартный порт или локальный DNS upstream не поддержан",
                )?;
            }
        }
    }
    Ok(())
}

pub fn inspect(sys: &mut impl System) -> Result<Plan> {
    inspect_with(sys, None).map(|(plan, _)| plan)
}

/// `checked` — конфигурация firewall из UCI, для которой `fw4 check` уже прошёл в этом
/// процессе под тем же замком шлюза. Повтор пропускается только при той же конфигурации.
/// Возвращает план и конфигурацию firewall, с которой прошёл `fw4 check`.
pub fn inspect_with(sys: &mut impl System, checked: Option<&Value>) -> Result<(Plan, Value)> {
    let branch = version(&sys.read("/etc/os-release")?)?;
    let kernel = sys.read("/proc/sys/kernel/osrelease")?;
    need(
        kernel.trim().starts_with(branch),
        "Kernel branch does not match the release: 6.6 for OpenWrt 24.10, 6.12 for 25.12\nЯдро не той ветки, что у выпуска: 6.6 для OpenWrt 24.10, 6.12 для 25.12",
    )?;
    sys.run("nft", &["--version"], None)?;
    let firewall_config = uci(sys, "firewall")?;
    if checked != Some(&firewall_config) {
        sys.run("fw4", &["check"], None)?;
    }
    let rules = json(&sys.run("nft", &["-j", "list", "ruleset"], None)?)?;
    firewall(&firewall_config, &rules)?;
    crate::fastpath::check(sys, &rules)?;
    for module in ["nft_tproxy", "nft_socket", "tun"] {
        need(
            sys.exists(&format!("/sys/module/{module}")),
            "kmod-nft-tproxy, kmod-nft-socket or kmod-tun is not loaded\nНе загружены kmod-nft-tproxy, kmod-nft-socket или kmod-tun",
        )?;
    }
    for path in [
        "/etc/config/mwan3",
        "/etc/config/pbr",
        "/sys/module/wireguard",
        "/sys/module/ppp_mppe",
        "/sys/module/mtkhnat",
        "/sys/module/shortcut_fe",
        "/sys/module/fast_classifier",
    ] {
        need(
            !sys.exists(path),
            "mwan3, pbr or a foreign VPN found; compatibility is not proven\nНайден mwan3, pbr или чужой VPN; совместимость не доказана",
        )?;
    }
    for (family, v6) in [("-4", false), ("-6", true)] {
        policy_rules(
            &json(&sys.run("ip", &["-j", family, "rule", "show"], None)?)?,
            v6,
        )?;
    }
    let cfg = Config::parse(&uci(sys, "aegis")?)?;
    lan_input(&firewall_config, &cfg)?;
    let dump = json(&sys.run("ubus", &["call", "network.interface", "dump"], None)?)?;
    let (mut lans, wan) = topology(&cfg, &dump)?;
    let lower = crate::devices::pppoe_lower(&dump, &cfg.wan)?;
    check_devices(sys, &mut lans, &wan, lower.as_deref())?;
    for device in ["all", "lo"]
        .into_iter()
        .chain(lans.iter().map(|l| l.device.as_str()))
    {
        need(
            sys.read(&format!("/proc/sys/net/ipv4/conf/{device}/rp_filter"))?
                .trim()
                == "0",
            "TPROXY needs rp_filter=0; change it explicitly\nДля TPROXY нужен rp_filter=0; измените его явно",
        )?;
    }
    dnsmasq(&uci(sys, "dhcp")?)?;
    let dns_uid = crate::dns::check(sys)?;
    let pins = crate::config::pins(&sys.private_read("/etc/aegis/gateway-egress.json")?)?;
    for pin in &pins {
        need(
            !lans
                .iter()
                .any(|l| l.networks.iter().any(|n| n.contains(pin.address))),
            "The server overlaps the home network\nСервер пересекается с домашней сетью",
        )?;
    }
    let port = crate::config::client_port(&sys.private_read(&cfg.config_path)?, &pins)?;
    let uid = crate::readiness::account(&sys.read("/etc/passwd")?)?;
    let mem = sys.read("/proc/meminfo")?;
    need(
        memory(&mem)? >= 32768,
        "Less than 32 MiB of memory is available\nДоступно меньше 32 МиБ памяти",
    )?;
    let plan = Plan {
        lans,
        uid,
        dns_uid,
        port,
        pins,
    };
    Ok((plan, firewall_config))
}

pub fn memory(raw: &str) -> Result<u64> {
    raw.lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
        .ok_or(Error(
            "Available memory was not read\nНе прочитана доступная память",
        ))
}

fn check_devices(
    sys: &mut impl System,
    lans: &mut [Lan],
    wan: &Lan,
    lower: Option<&str>,
) -> Result<()> {
    let links = json(&sys.run("ip", &["-j", "-d", "link", "show"], None)?)?;
    let rows = links
        .as_array()
        .ok_or(Error("Devices were not read\nНе прочитаны устройства"))?;
    let mut lan_members = BTreeSet::new();
    for lan in lans.iter_mut() {
        let matches: Vec<_> = rows.iter().filter(|r| r["ifname"] == lan.device).collect();
        need(
            matches.len() == 1,
            "The home device is missing or ambiguous\nДомашнее устройство отсутствует или неоднозначно",
        )?;
        lan.ifindex = matches[0]["ifindex"]
            .as_u64()
            .and_then(|i| u32::try_from(i).ok())
            .filter(|i| *i > 0)
            .ok_or(Error(
                "No ifindex for the home device\nНет ifindex домашнего устройства",
            ))?;
        lan_members.insert(lan.device.clone());
        for member in rows.iter().filter(|r| r["master"] == lan.device) {
            lan_members.insert(name(
                member["ifname"]
                    .as_str()
                    .ok_or(Error("Unknown bridge port\nНеизвестный порт bridge"))?,
            )?);
        }
    }
    crate::devices::expand_lan(rows, &mut lan_members)?;
    crate::devices::wan(rows, &wan.device, lower, &lan_members)?;
    for row in rows {
        let kind = row["linkinfo"]["info_kind"].as_str().unwrap_or("");
        need(
            ["", "bridge", "vlan"].contains(&kind)
                || kind == "ppp" && row["ifname"] == wan.device && lower.is_some(),
            "VPN, tunnel, VRF or unknown device type found\nНайден VPN, туннель, VRF или неизвестный тип устройства",
        )?;
        need(
            row["xdp"].is_null() || row["xdp"] == json!({}),
            "XDP program found\nНайдена программа XDP",
        )?;
    }
    Ok(())
}

fn link_local(address: std::net::IpAddr) -> bool {
    matches!(address, std::net::IpAddr::V6(v) if v.is_unicast_link_local())
}

pub fn lan_input(firewall: &Value, cfg: &Config) -> Result<()> {
    let sections = firewall["values"]
        .as_object()
        .ok_or(Error("No fw4 zones\nНет зон fw4"))?;
    for lan in &cfg.lans {
        let zones: Vec<_> = sections
            .values()
            .filter(|v| {
                v[".type"] == "zone"
                    && v["network"]
                        .as_array()
                        .is_some_and(|networks| networks.iter().any(|n| n == lan))
            })
            .collect();
        need(
            zones.len() == 1 && zones[0]["input"] == "ACCEPT",
            "The home zone must explicitly allow INPUT; otherwise fw4 blocks TPROXY and control\nДомашняя зона должна явно разрешать INPUT; fw4 иначе блокирует TPROXY и управление",
        )?;
    }
    Ok(())
}
