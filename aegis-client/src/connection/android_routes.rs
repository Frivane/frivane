//! System LinkProperties. Only the closed verdicts survive the check.
use super::wire::{Check, Refusal, Report};
use aegis_core::tunnel_policy::{ANCHOR_V4, CLIENT_V4, CLIENT_V6};
use serde::Deserialize;
use std::net::IpAddr;

#[derive(Deserialize)]
struct Link {
    vpn: bool,
    addresses: Vec<IpAddr>,
    dns: Vec<IpAddr>,
    routes: Vec<String>,
}

impl Link {
    fn check(&self, check: Check) -> Result<(), Refusal> {
        if !self.vpn {
            return Err(Refusal::OutsideTunnel);
        }
        let (client, target) = match check {
            Check::Ipv4Route => (IpAddr::V4(CLIENT_V4), "192.0.2.1".parse().unwrap()),
            Check::Ipv6Route => (IpAddr::V6(CLIENT_V6), "2001:db8::1".parse().unwrap()),
            Check::DnsRoute => {
                if self.dns.is_empty() {
                    return Err(Refusal::ResolverRead);
                }
                if self.dns.iter().any(|ip| *ip != IpAddr::V4(ANCHOR_V4)) {
                    return Err(Refusal::OutsideTunnel);
                }
                (IpAddr::V4(CLIENT_V4), IpAddr::V4(ANCHOR_V4))
            }
            _ => return Err(Refusal::UnsupportedPlatform),
        };
        if !self.addresses.contains(&client) {
            return Err(Refusal::OutsideTunnel);
        }
        if self.routes.iter().any(|route| contains(route, target)) {
            Ok(())
        } else {
            Err(Refusal::RouteLookup)
        }
    }
}

fn contains(route: &str, target: IpAddr) -> bool {
    let Some((address, prefix)) = route.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u32>() else {
        return false;
    };
    match (address.parse(), target) {
        (Ok(IpAddr::V4(base)), IpAddr::V4(ip)) => {
            (u32::from(base) ^ u32::from(ip)).leading_zeros() >= prefix
        }
        (Ok(IpAddr::V6(base)), IpAddr::V6(ip)) => {
            (u128::from(base) ^ u128::from(ip)).leading_zeros() >= prefix
        }
        _ => false,
    }
}

pub fn apply(report: &mut Report, input: &[u8]) {
    let link = serde_json::from_slice::<Link>(input);
    for row in &mut report.diagnostics_v1 {
        if matches!(
            row.check,
            Check::DnsRoute | Check::Ipv4Route | Check::Ipv6Route
        ) {
            row.refusal_site = match &link {
                Ok(l) => l.check(row.check).err(),
                Err(_) => Some(Refusal::RouteLookup),
            };
        }
    }
}
