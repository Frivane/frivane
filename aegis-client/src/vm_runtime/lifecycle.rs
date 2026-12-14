//! Re-enter ordinary admission after a guest resume or an uplink change.
//! The caller revokes forwarding and closes capture before returning failure;
//! systemd's existing Restart=on-failure recreates pins and MTU beside the guard.
use std::time::{Duration, SystemTime};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    pub ipv4_routes: String,
    pub ipv6_routes: String,
    pub links: Vec<(String, String, String, String)>,
    pub addresses: Vec<(String, std::net::Ipv4Addr)>,
}

impl Network {
    pub fn collect() -> Self {
        fn read(path: impl AsRef<std::path::Path>) -> String {
            std::fs::read_to_string(path).unwrap_or_default()
        }
        // Raw /proc/net/route contains mutable refcounts/use counters: keep
        // only destination, gateway, flags, metric and mask, sorted by device.
        let mut routes: Vec<_> = read("/proc/net/route")
            .lines()
            .skip(1)
            .filter_map(|line| {
                let p: Vec<_> = line.split_whitespace().collect();
                (p.len() >= 8 && p[0] != "aegis-tun0")
                    .then(|| [p[0], p[1], p[2], p[3], p[6], p[7]].join(" "))
            })
            .collect();
        routes.sort();
        // IPv6 route expires/refcounts/use are volatile; keep the native
        // default and connected paths, never the owned capture or relay pins.
        let mut v6: Vec<_> = read("/proc/net/ipv6_route")
            .lines()
            .filter_map(|line| {
                let p: Vec<_> = line.split_whitespace().collect();
                (p.len() == 10 && p[9] != "aegis-tun0" && p[1] != "80")
                    .then(|| [p[0], p[1], p[2], p[3], p[4], p[5], p[9]].join(" "))
            })
            .collect();
        v6.sort();
        let mut links = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for entry in entries.take(128).flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name == "lo" || name.starts_with("aegis-") {
                    continue;
                }
                links.push((
                    name,
                    read(entry.path().join("ifindex")),
                    read(entry.path().join("mtu")),
                    read(entry.path().join("operstate")),
                ));
            }
        }
        links.sort();
        let mut addresses = aegis_vm_detect::live_addresses();
        addresses.retain(|(name, _)| name != "lo" && !name.starts_with("aegis-"));
        addresses.sort();
        Self {
            ipv4_routes: routes.join("\n"),
            ipv6_routes: v6.join("\n"),
            links,
            addresses,
        }
    }
}

pub struct Watch {
    network: Network,
    wall: SystemTime,
    monotonic: std::time::Instant,
}

impl Watch {
    pub fn new(network: Network) -> Self {
        Self {
            network,
            wall: SystemTime::now(),
            monotonic: std::time::Instant::now(),
        }
    }

    pub fn changed(
        &mut self,
        network: Network,
        wall_elapsed: Duration,
        monotonic_elapsed: Duration,
    ) -> Option<&'static str> {
        if network != self.network {
            return Some("guest_uplink_changed");
        }
        // Guest clocks differ by hypervisor. CLOCK_MONOTONIC often excludes
        // sleep; a long scheduling gap also requires fresh sockets/admission.
        if wall_elapsed.abs_diff(monotonic_elapsed) > Duration::from_secs(5)
            || monotonic_elapsed > Duration::from_secs(15)
        {
            return Some("guest_resumed_or_clock_changed");
        }
        self.network = network;
        None
    }
}

/// `any_host`: следить и без гипервизора. Шлюз OpenWrt снимает соединения со старого
/// адреса WAN и на железе, а не ждёт, пока их обнаружит проверка живости.
pub async fn changed(enabled: bool, any_host: bool) -> &'static str {
    if !enabled || (!any_host && super::assessment().hypervisor.is_none()) {
        return std::future::pending().await;
    }
    let mut watch = Watch::new(Network::collect());
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let wall = SystemTime::now();
        let now = std::time::Instant::now();
        // A backwards wall clock step must also re-enter certificate admission.
        let wall_elapsed = wall.duration_since(watch.wall).unwrap_or(Duration::MAX);
        let elapsed = now.duration_since(watch.monotonic);
        if let Some(reason) = watch.changed(Network::collect(), wall_elapsed, elapsed) {
            super::connectivity::reset();
            return reason;
        }
        watch.wall = wall;
        watch.monotonic = now;
    }
}
