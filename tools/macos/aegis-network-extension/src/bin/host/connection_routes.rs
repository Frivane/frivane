//! Ask the host kernel, outside the provider's own bypass context.
//! Neither command output nor an interface identifier enters the report.
use aegis_client::connection::wire::{Check, Refusal, Report};
use aegis_network_extension::{
    gateway_ifaddrs,
    policy::{DNS_ANCHOR_V4, DNS_ANCHOR_V6, INTERFACE_V4},
};
use std::{net::IpAddr, process::Command};

fn tunnel() -> Option<String> {
    let mut names = gateway_ifaddrs::interfaces().ok()?.into_iter().filter(|i| {
        i.up()
            && i.point_to_point()
            && i.name.starts_with("utun")
            && i.ipv4.iter().any(|(ip, _)| *ip == INTERFACE_V4)
    });
    let first = names.next()?;
    names.next().is_none().then_some(first.name)
}

fn output(path: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(path)
        .env_clear()
        .env("LC_ALL", "C")
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

fn route(name: Option<&str>, target: IpAddr) -> Result<(), Refusal> {
    let name = name.ok_or(Refusal::RouteLookup)?;
    let family = if target.is_ipv4() { "-inet" } else { "-inet6" };
    let raw = output("/sbin/route", &["-n", "get", family, &target.to_string()])
        .ok_or(Refusal::RouteLookup)?;
    let actual = raw
        .lines()
        .find_map(|s| s.trim().strip_prefix("interface:"))
        .ok_or(Refusal::RouteLookup)?
        .trim();
    if actual == name {
        Ok(())
    } else {
        Err(Refusal::OutsideTunnel)
    }
}

fn dns(name: Option<&str>) -> Result<(), Refusal> {
    let text = output("/usr/sbin/scutil", &["--dns"]).ok_or(Refusal::ResolverRead)?;
    let mut found = false;
    for line in text
        .lines()
        .take_while(|line| !line.contains("scoped queries"))
    {
        if line.trim_start().starts_with("nameserver[") {
            let addr: IpAddr = line
                .split_once(':')
                .and_then(|(_, s)| s.trim().parse().ok())
                .ok_or(Refusal::ResolverParse)?;
            if addr != IpAddr::V4(DNS_ANCHOR_V4) && addr != IpAddr::V6(DNS_ANCHOR_V6) {
                return Err(Refusal::OutsideTunnel);
            }
            route(name, addr)?;
            found = true;
        }
    }
    found.then_some(()).ok_or(Refusal::ResolverParse)
}

pub(super) fn apply(report: &mut Report) {
    let name = tunnel();
    for row in &mut report.diagnostics_v1 {
        row.refusal_site = match row.check {
            Check::Ipv4Route => route(name.as_deref(), "192.0.2.1".parse().unwrap()).err(),
            Check::Ipv6Route => route(name.as_deref(), "2001:db8::1".parse().unwrap()).err(),
            Check::DnsRoute => dns(name.as_deref()).err(),
            _ => row.refusal_site,
        };
    }
}
