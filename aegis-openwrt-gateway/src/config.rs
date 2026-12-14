use crate::{need, Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    pub address: IpAddr,
    pub prefix: u8,
}

impl Network {
    pub fn new(address: &str, prefix: u64) -> Result<Self> {
        let address: IpAddr = address
            .parse()
            .map_err(|_| Error("Invalid subnet\nНекорректная подсеть"))?;
        need(
            prefix <= if address.is_ipv4() { 32 } else { 128 },
            "Invalid mask\nНекорректная маска",
        )?;
        Ok(Self {
            address,
            prefix: prefix as u8,
        })
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.address, address) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(a) & mask == u32::from(b) & mask
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(a) & mask == u128::from(b) & mask
            }
            _ => false,
        }
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.contains(other.address) || other.contains(self.address)
    }

    pub fn canonical(&self) -> String {
        let address = match self.address {
            IpAddr::V4(a) => IpAddr::V4(
                (u32::from(a)
                    & u32::MAX
                        .checked_shl(32 - u32::from(self.prefix))
                        .unwrap_or(0))
                .into(),
            ),
            IpAddr::V6(a) => IpAddr::V6(
                (u128::from(a)
                    & u128::MAX
                        .checked_shl(128 - u32::from(self.prefix))
                        .unwrap_or(0))
                .into(),
            ),
        };
        format!("{address}/{}", self.prefix)
    }
}

pub fn name(value: &str) -> Result<String> {
    need(
        !value.is_empty()
            && value.len() <= 15
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            && !value.starts_with('-')
            && value != "."
            && value != "..",
        "Invalid network or interface name\nНекорректное имя сети или интерфейса",
    )?;
    Ok(value.into())
}

#[derive(Clone, Debug)]
pub struct Config {
    pub lans: Vec<String>,
    pub wan: String,
    pub config_path: String,
}

pub fn strings(value: &Value) -> Result<Vec<String>> {
    value
        .as_array()
        .ok_or(Error(
            "Expected a list of settings\nОжидался список настроек",
        ))?
        .iter()
        .map(|v| {
            v.as_str().map(str::to_owned).ok_or(Error(
                "Invalid settings item\nНекорректный элемент настроек",
            ))
        })
        .collect()
}

impl Config {
    pub fn parse(value: &Value) -> Result<Self> {
        let section = &value["values"]["main"];
        need(
            section[".type"] == "gateway",
            "No gateway main section\nНет раздела gateway main",
        )?;
        need(
            section["enabled"] == "1",
            "Gateway is not enabled by the owner\nШлюз не включён владельцем",
        )?;
        need(
            section["ipv6"].is_null() || section["ipv6"] == "block",
            "ipv6=tunnel requires a joint IPv4/IPv6 UDP/DNS listener and checks for both families\nipv6=tunnel требует совместного IPv4/IPv6 UDP/DNS listener и проверки обеих семей",
        )?;
        let lans = strings(&section["lan_network"])?;
        need(
            !lans.is_empty() && lans.len() <= 16,
            "A non-empty list of home networks is required\nНужен непустой список домашних сетей",
        )?;
        for lan in &lans {
            name(lan)?;
        }
        let wan = name(
            section["wan_network"]
                .as_str()
                .ok_or(Error("No external network set\nНе задана внешняя сеть"))?,
        )?;
        need(
            !lans.contains(&wan),
            "Home and external networks are the same\nДомашняя и внешняя сети совпадают",
        )?;
        let path = section["config_path"]
            .as_str()
            .unwrap_or("/etc/aegis/client.toml");
        need(
            path.starts_with("/etc/aegis/") && !path.contains("..") && !path.contains('\0'),
            "Configuration path is outside the closed directory\nПуть конфигурации вне закрытого каталога",
        )?;
        Ok(Self {
            lans,
            wan,
            config_path: path.into(),
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub address: IpAddr,
    pub port: u16,
    pub protocol: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lan {
    pub device: String,
    pub ifindex: u32,
    pub networks: Vec<Network>,
    pub addresses: Vec<IpAddr>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Plan {
    pub lans: Vec<Lan>,
    pub uid: u32,
    pub dns_uid: u32,
    pub port: u16,
    pub pins: Vec<Pin>,
}

pub fn pins(raw: &str) -> Result<Vec<Pin>> {
    let pins: Vec<Pin> = serde_json::from_str(raw)
        .map_err(|_| Error("Invalid closed server list\nНекорректный закрытый список серверов"))?;
    need(
        !pins.is_empty() && pins.len() <= 16,
        "Server list is empty or too large\nПустой или слишком большой список серверов",
    )?;
    for pin in &pins {
        need(
            pin.port != 0
                && pin.port != 53
                && ["tcp", "udp"].contains(&pin.protocol.as_str())
                && !pin.address.is_unspecified()
                && !pin.address.is_loopback()
                && !pin.address.is_multicast(),
            "Invalid server list item\nНедопустимый элемент списка серверов",
        )?;
    }
    Ok(pins)
}

/// Проверяет только сетевой контракт. Секреты и подписи разбирает сам клиент.
pub fn client_port(raw: &str, pins: &[Pin]) -> Result<u16> {
    let value: toml::Value = toml::from_str(raw)
        .map_err(|_| Error("Invalid client configuration\nНекорректная конфигурация клиента"))?;
    let get = |path: &[&str]| path.iter().try_fold(&value, |v, key| v.get(key));
    let eq =
        |path: &[&str], expected: &str| get(path).and_then(toml::Value::as_str) == Some(expected);
    need(
        eq(&["mode"], "relay")
            && eq(&["ingress", "primary"], "wide")
            && get(&["ingress", "allow_fallback"]).and_then(toml::Value::as_bool) == Some(false),
        "Client must use only relay and wide without fallback\nКлиент должен использовать только relay и wide без fallback",
    )?;
    need(
        eq(&["ingress", "wide", "platform_backend"], "linux_tproxy")
            && eq(
                &["ingress", "wide", "rollout_profile"],
                "transparent_privileged",
            )
            && get(&["ingress", "wide", "default_mark"]).and_then(toml::Value::as_integer)
                == Some(i64::from(crate::policy::MARK))
            && eq(&["ingress", "wide", "dns_capture_policy"], "required")
            && eq(
                &["ingress", "wide", "udp_capture_contract"],
                "generic_capture_unstable",
            )
            && get(&["ingress", "wide", "enabled"]).and_then(toml::Value::as_bool) == Some(true)
            && get(&["ingress", "wide", "capture_dns"]).and_then(toml::Value::as_bool)
                == Some(true),
        "A mandatory TCP/UDP TPROXY listener is required\nНужен обязательный TCP/UDP TPROXY listener",
    )?;
    need(
        get(&["ingress", "wide", "dns_preview_listen"]).is_none()
            && get(&["ingress", "wide", "ipv6_tun_carried"]).and_then(toml::Value::as_bool)
                != Some(true),
        "Incompatible extra listener or TUN\nНесовместимый дополнительный listener или TUN",
    )?;
    let listen: SocketAddr = get(&["ingress", "wide", "listen"])
        .and_then(toml::Value::as_str)
        .ok_or(Error("No listener set\nНе задан listener"))?
        .parse()
        .map_err(|_| Error("Invalid listener\nНекорректный listener"))?;
    need(
        listen.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED) && (1024..65535).contains(&listen.port()),
        "An IPv4 wildcard listener on an unprivileged port is required\nНужен IPv4 wildcard listener на непривилегированном порту",
    )?;
    crate::egress::validate(&value, pins)?;
    Ok(listen.port())
}

impl Plan {
    pub fn validate(&self) -> Result<()> {
        need(
            !self.lans.is_empty()
                && self.lans.len() <= 16
                && self.uid > 0
                && self.dns_uid > 0
                && self.dns_uid != self.uid
                && (1024..65535).contains(&self.port),
            "Invalid saved plan\nНекорректный сохранённый план",
        )?;
        for lan in &self.lans {
            name(&lan.device)?;
            need(
                lan.device != "lo" && lan.ifindex > 0 && !lan.networks.is_empty(),
                "Invalid home network in the plan\nНекорректная домашняя сеть в плане",
            )?;
            for network in &lan.networks {
                Network::new(&network.address.to_string(), u64::from(network.prefix))?;
            }
            need(
                !lan.addresses.is_empty()
                    && lan
                        .addresses
                        .iter()
                        .all(|a| lan.networks.iter().any(|n| n.contains(*a))),
                "Router address is not in its home networks\nАдрес роутера отсутствует в его домашних сетях",
            )?;
        }
        pins(
            &serde_json::to_string(&self.pins)
                .map_err(|_| Error("Invalid server list\nНекорректный список серверов"))?,
        )?;
        Ok(())
    }
}
