//! Access-network identity of the Linux client.
//!
//! The key is a salted hash over the lowest-metric default IPv4 route
//! (interface, gateway) and the gateway's link-layer address. Other platforms
//! and unreadable routing state share `NetworkKey::UNKNOWN`. The macOS
//! provider supplies its own key from the system path monitor.
//!
//! Right after a change of network the neighbour table does not hold the
//! gateway yet. A key without its link-layer address is not this network's:
//! it would read and write another network's memory. Such a session knows no
//! network: it uses the profile order, and its outcomes are kept only once
//! the address is known on the same route, which the session's own first
//! packet brings about. Nothing is sent to resolve it earlier.

use aegis_core::brain::carrier_failover::NetworkKey;
use std::net::Ipv4Addr;
use std::sync::{Arc, OnceLock};
#[cfg(windows)]
mod windows;

/// What the system reports about its routes and neighbours.
pub(super) trait Facts: Send + Sync {
    /// `/proc/net/route`, or `None` when it cannot be read.
    fn routes(&self) -> Option<String>;
    /// `/proc/net/arp`.
    fn neighbours(&self) -> String;
    /// Whether the interface resolves neighbours at all (a point-to-point
    /// link has no link-layer address to wait for).
    fn resolves_neighbours(&self, interface: &str) -> bool;
    /// Крупный локальный тип канала; без имени Wi-Fi и обращения к сети.
    fn link_type(&self, _: &str) -> &'static str {
        "other"
    }
}

struct System;

#[cfg(target_os = "linux")]
impl Facts for System {
    fn routes(&self) -> Option<String> {
        std::fs::read_to_string("/proc/net/route").ok()
    }

    fn neighbours(&self) -> String {
        std::fs::read_to_string("/proc/net/arp").unwrap_or_default()
    }

    fn resolves_neighbours(&self, interface: &str) -> bool {
        const IFF_NOARP: u32 = 0x80;
        // The name came from the kernel's route table.
        let flags = std::fs::read_to_string(format!("/sys/class/net/{interface}/flags"));
        flags
            .ok()
            .and_then(|flags| u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).ok())
            .is_none_or(|flags| flags & IFF_NOARP == 0)
    }

    fn link_type(&self, interface: &str) -> &'static str {
        let base = std::path::Path::new("/sys/class/net").join(interface);
        if base.join("wireless").is_dir() {
            "wifi"
        } else if !self.resolves_neighbours(interface) {
            "point_to_point"
        } else if std::fs::read_to_string(base.join("type")).is_ok_and(|value| value.trim() == "1")
        {
            "wired"
        } else {
            "other"
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
impl Facts for System {
    fn routes(&self) -> Option<String> {
        None
    }

    fn neighbours(&self) -> String {
        String::new()
    }

    fn resolves_neighbours(&self, _: &str) -> bool {
        false
    }
}

/// The network of one session.
pub(super) enum Network {
    Known(NetworkKey),
    /// Наблюдаемый маршрут, включая ещё не разрешённый шлюз.
    Observed(Observation),
}

pub(super) struct Observation {
    salt: [u8; 32],
    route: Route,
    facts: Arc<dyn Facts>,
    key: OnceLock<NetworkKey>,
    planned: Option<NetworkKey>,
    kind: &'static str,
}

impl Network {
    /// The system's current network under `salt`, or under the process salt.
    pub(super) fn current(salt: Option<&[u8; 32]>) -> Self {
        static PROCESS: OnceLock<[u8; 32]> = OnceLock::new();
        let salt = salt.unwrap_or_else(|| PROCESS.get_or_init(rand::random));
        Self::observe(salt, Arc::new(System))
    }

    pub(super) fn observe(salt: &[u8; 32], facts: Arc<dyn Facts>) -> Self {
        let Some(route) = facts.routes().and_then(|routes| default_route(&routes)) else {
            return Self::Known(NetworkKey::UNKNOWN);
        };
        let kind = facts.link_type(&route.interface);
        let hardware = gateway_hardware(&facts.neighbours(), &route)
            .or_else(|| (!facts.resolves_neighbours(&route.interface)).then(String::new));
        let planned = hardware.map(|hardware| route.key(salt, &hardware, kind));
        Self::Observed(Observation {
            salt: *salt,
            route,
            facts,
            key: planned.map(OnceLock::from).unwrap_or_default(),
            planned,
            kind,
        })
    }

    /// The key to record under, or `None` while the gateway is unresolved or
    /// the route is no longer the one the session started on.
    pub(super) fn key(&self) -> Option<NetworkKey> {
        match self {
            Self::Known(key) => Some(*key),
            Self::Observed(observed) => observed.resolve(),
        }
    }

    /// The key to plan with, as of the observation.
    pub(super) fn planned(&self) -> Option<NetworkKey> {
        match self {
            Self::Known(key) => Some(*key),
            Self::Observed(observed) => observed.planned,
        }
    }
}

impl Observation {
    fn resolve(&self) -> Option<NetworkKey> {
        let route = default_route(&self.facts.routes()?)?;
        if route != self.route || self.facts.link_type(&route.interface) != self.kind {
            return None;
        }
        let hardware = gateway_hardware(&self.facts.neighbours(), &route)
            .or_else(|| (!self.facts.resolves_neighbours(&route.interface)).then(String::new));
        let Some(hardware) = hardware else {
            // Исчезнувшая ARP-строка сама по себе не означает другую сеть.
            return self.key.get().copied();
        };
        let current = route.key(&self.salt, &hardware, self.kind);
        let remembered = *self.key.get_or_init(|| current);
        (remembered == current).then_some(remembered)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Route {
    interface: String,
    gateway: Ipv4Addr,
}

impl Route {
    fn key(&self, salt: &[u8; 32], hardware: &str, kind: &str) -> NetworkKey {
        let octets = self.gateway.octets();
        let parts: [&[u8]; 4] = [
            self.interface.as_bytes(),
            &octets,
            hardware.as_bytes(),
            kind.as_bytes(),
        ];
        NetworkKey::derive(salt, &parts)
    }
}

/// Lowest-metric 0.0.0.0/0 route with a gateway from `/proc/net/route`.
fn default_route(table: &str) -> Option<Route> {
    const RTF_UP: u32 = 0x1;
    const RTF_GATEWAY: u32 = 0x2;
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 8 {
                return None;
            }
            let destination = u32::from_str_radix(fields[1], 16).ok()?;
            let gateway = u32::from_str_radix(fields[2], 16).ok()?;
            let flags = u32::from_str_radix(fields[3], 16).ok()?;
            let metric: u32 = fields[6].parse().ok()?;
            let mask = u32::from_str_radix(fields[7], 16).ok()?;
            (destination == 0
                && mask == 0
                && flags & (RTF_UP | RTF_GATEWAY) == RTF_UP | RTF_GATEWAY)
                .then(|| {
                    let route = Route {
                        interface: fields[0].to_owned(),
                        gateway: Ipv4Addr::from(gateway.swap_bytes()),
                    };
                    (metric, route)
                })
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, route)| route)
}

/// The gateway's resolved link-layer address from `/proc/net/arp`. An entry
/// the kernel is still resolving, or failed to, has no ATF_COM flag.
fn gateway_hardware(table: &str, route: &Route) -> Option<String> {
    const ATF_COM: u32 = 0x2;
    let gateway = route.gateway.to_string();
    table.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let complete = fields.len() >= 6
            && fields[0] == gateway
            && fields[5] == route.interface
            && u32::from_str_radix(fields[2].trim_start_matches("0x"), 16)
                .is_ok_and(|flags| flags & ATF_COM != 0);
        complete.then(|| fields[3].to_ascii_lowercase())
    })
}

#[cfg(test)]
pub(super) mod tests;
