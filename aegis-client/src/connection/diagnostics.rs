//! Route checks never transmit a test packet to an external observer.
use super::wire::{Check, Refusal, Report, ResultRow, Transport};
use aegis_core::{RelaySettings, TunnelTransportFamily as Family};
use std::time::Duration;

// Only probe the first admitted endpoint for each actual carrier. Preserve
// the endpoint policy's authority, credential and ECH scoping.
fn targets(cfg: &RelaySettings) -> Vec<(Family, RelaySettings)> {
    use crate::relay_endpoint_policy::{effective_relay_endpoints, relay_settings_for_endpoint};
    use aegis_core::carrier_program::CarrierChannel as Channel;
    let mut out = Vec::new();
    for endpoint in effective_relay_endpoints(cfg) {
        for &planned in cfg
            .transport_priority
            .iter()
            .chain(cfg.udp_transport_priority.iter().flatten())
        {
            let family = match endpoint.channel {
                Some(Channel::MasqueQuic) => Family::MasqueDerived,
                Some(Channel::HttpsWs) => Family::HttpsWs,
                Some(
                    Channel::DirectH2
                    | Channel::FrontedH2
                    | Channel::OwnHttpsBridge
                    | Channel::WebResponse,
                ) => planned,
                Some(_) => continue,
                None => planned,
            };
            if !out.iter().any(|(f, _)| *f == family) {
                out.push((family, relay_settings_for_endpoint(cfg, &endpoint)));
            }
        }
    }
    out
}

pub async fn diagnose<F, Fut>(settings: Option<&RelaySettings>, mut probe: F) -> Report
where
    F: FnMut(Family, RelaySettings) -> Fut,
    Fut: std::future::Future<Output = Result<(), Refusal>>,
{
    let mut rows = routes().await;
    let probes = settings.map(targets).unwrap_or_default();
    if !probes.is_empty() {
        for (family, selected) in probes {
            let transport = match family {
                Family::LegacyTls => Transport::Tls,
                Family::HttpsWs => Transport::Websocket,
                Family::GrpcStream => Transport::GrpcStream,
                Family::GrpcDatagram => Transport::GrpcDatagram,
                Family::MasqueDerived => Transport::Quic,
            };
            let result = tokio::time::timeout(Duration::from_secs(4), probe(family, selected))
                .await
                .unwrap_or(Err(Refusal::Timeout));
            rows.push(ResultRow {
                check: Check::Relay,
                transport: Some(transport),
                refusal_site: result.err(),
            });
        }
    } else {
        rows.push(ResultRow {
            check: Check::Relay,
            transport: None,
            refusal_site: Some(if settings.is_none() {
                Refusal::ConfigLoad
            } else {
                Refusal::NoTransport
            }),
        });
    }
    Report {
        diagnostics_v1: rows,
        server_ipv6: None,
    }
}

pub fn unavailable_routes() -> Vec<ResultRow> {
    [Check::Ipv4Route, Check::Ipv6Route, Check::DnsRoute]
        .into_iter()
        .map(|check| ResultRow {
            check,
            transport: None,
            refusal_site: Some(Refusal::UnsupportedPlatform),
        })
        .collect()
}

#[cfg(not(target_os = "linux"))]
async fn routes() -> Vec<ResultRow> {
    unavailable_routes()
}

#[cfg(target_os = "linux")]
async fn routes() -> Vec<ResultRow> {
    let mut rows = vec![];
    for check in [Check::Ipv4Route, Check::Ipv6Route, Check::DnsRoute] {
        let result = match check {
            Check::Ipv4Route => route("192.0.2.1".parse().unwrap()).await,
            Check::Ipv6Route => route("2001:db8::1".parse().unwrap()).await,
            _ => dns().await,
        };
        rows.push(ResultRow {
            check,
            transport: None,
            refusal_site: result.err(),
        });
    }
    rows
}

#[cfg(target_os = "linux")]
async fn dns() -> Result<(), Refusal> {
    let text = tokio::fs::read_to_string("/etc/resolv.conf")
        .await
        .map_err(|_| Refusal::ResolverRead)?;
    let mut result = Err(Refusal::ResolverParse);
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        let addr = words
            .next()
            .and_then(|a| a.parse::<std::net::IpAddr>().ok())
            .ok_or(Refusal::ResolverParse)?;
        if addr.is_loopback() {
            result = Err(Refusal::ResolverStub);
            continue;
        }
        route(addr).await?;
        if result != Err(Refusal::ResolverStub) {
            result = Ok(());
        }
    }
    result
}

#[cfg(target_os = "linux")]
async fn route(ip: std::net::IpAddr) -> Result<(), Refusal> {
    let output = tokio::time::timeout(
        Duration::from_secs(1),
        tokio::process::Command::new("/usr/sbin/ip")
            .args(["-j", "route", "get", &ip.to_string()])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| Refusal::Timeout)?
    .map_err(|_| Refusal::RouteLookup)?;
    if !output.status.success() {
        return Err(Refusal::RouteLookup);
    }
    classify_route(&output.stdout)
}

#[cfg(target_os = "linux")]
fn classify_route(bytes: &[u8]) -> Result<(), Refusal> {
    let route: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| Refusal::RouteLookup)?;
    match route[0]["dev"].as_str() {
        Some("aegis-tun0") => Ok(()),
        Some(_) => Err(Refusal::OutsideTunnel),
        None => Err(Refusal::RouteLookup),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn route_requires_evidence() {
    assert_eq!(classify_route(br#"[{"dev":"aegis-tun0"}]"#), Ok(()));
    assert_eq!(
        classify_route(br#"[{"dev":"wlan0"}]"#),
        Err(Refusal::OutsideTunnel)
    );
    assert_eq!(classify_route(b"[]"), Err(Refusal::RouteLookup));
}
