//! Text-only owned nft transaction. Kernel application is a separate Unix adapter.
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TABLE: &str = "aegis_own_egress";
#[derive(Default)]
pub struct Policy {
    pub local: bool,
    pub smtp: bool,
    pub blocked: Vec<IpAddr>,
    pub enrollment: Option<std::net::SocketAddr>,
}

pub fn render(uid: u32, policy: &Policy, resolvers: &[IpAddr]) -> io::Result<String> {
    if uid == 0 || resolvers.len() > 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid relay UID or resolver count",
        ));
    }
    let rule = |body: &str| format!("add rule inet {TABLE} guard {body}");
    let mut lines = vec![
        format!("add table inet {TABLE}"),
        format!("flush table inet {TABLE}"),
        format!(
            "add chain inet {TABLE} guard {{ type filter hook output priority 0; policy accept; }}"
        ),
        rule(&format!("meta skuid != {uid} return")),
        rule("ct direction reply accept"),
    ];
    if !policy.smtp {
        lines.push(rule("meta l4proto { tcp, udp } th dport 25 drop"));
    }
    if let Some(address) = policy.enrollment {
        if !address.ip().is_loopback() || address.port() < 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "private enrollment egress rejected",
            ));
        }
        let family = if address.is_ipv4() { "ip" } else { "ip6" };
        lines.push(rule(&format!(
            "{family} daddr {} tcp dport {} accept",
            address.ip(),
            address.port()
        )));
    }
    if !policy.local {
        // libc may need a private/loopback provider resolver. Only DNS is
        // exempted; the Rust device-target gate still rejects that address.
        for ip in resolvers {
            let ip = ip.to_canonical();
            let family = if ip.is_ipv4() { "ip" } else { "ip6" };
            lines.push(rule(&format!(
                "{family} daddr {ip} meta l4proto {{ tcp, udp }} th dport 53 accept"
            )));
        }
        lines.push(rule("fib daddr type local drop"));
        let v4 = crate::egress_addresses::V4_DENY
            .iter()
            .map(|(net, prefix)| format!("{}/{prefix}", Ipv4Addr::from(*net)))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(rule(&format!("ip daddr {{ {v4} }} drop")));
        let (net, prefix) = crate::egress_addresses::V6_GLOBAL;
        lines.push(rule(&format!(
            "ip6 daddr != {}/{prefix} drop",
            Ipv6Addr::from(net)
        )));
        let v6 = crate::egress_addresses::V6_DENY
            .iter()
            .map(|(net, prefix)| format!("{}/{prefix}", Ipv6Addr::from(*net)))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(rule(&format!("ip6 daddr {{ {v6} }} drop")));
        for ip in &policy.blocked {
            let ip = ip.to_canonical();
            let family = if ip.is_ipv4() { "ip" } else { "ip6" };
            lines.push(rule(&format!("{family} daddr {ip} drop")));
        }
    }
    Ok(lines.join("\n") + "\n")
}

#[cfg(test)]
#[path = "egress_nft_tests.rs"]
mod tests;
