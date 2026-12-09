//! Authenticated relay egress policy and resolve-once target validation.

use crate::config::{TargetPolicyConfig, TargetPolicyProfile};
use crate::egress_addresses::is_public_ip;
use std::io;
use std::net::{IpAddr, SocketAddr};
use tokio::net::TcpStream;

#[cfg(test)]
mod inventory_failure_tests;
mod local_targets;
#[cfg(test)]
mod own_server_dns_tests;
#[cfg(test)]
mod own_server_tests;
#[cfg(test)]
mod review_tests;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetDenyReason {
    PortZero,
    PortNotAllowed,
    NonPublicAddress,
    RelayHostAddress,
    LocalAddressInventoryUnavailable,
}

impl std::fmt::Display for TargetDenyReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PortZero => f.write_str("target port zero is not allowed"),
            Self::PortNotAllowed => f.write_str("target port is outside the configured allowlist"),
            Self::NonPublicAddress => {
                f.write_str("non-public target requires explicit local-network access")
            }
            Self::RelayHostAddress => f.write_str("relay host is not an allowed target"),
            Self::LocalAddressInventoryUnavailable => {
                f.write_str("local address inventory unavailable")
            }
        }
    }
}

pub fn validate_target(
    address: SocketAddr,
    policy: &TargetPolicyConfig,
) -> Result<(), TargetDenyReason> {
    validate_target_with_inventory(address, policy, local_targets::is_local_target)
}

fn validate_target_with_inventory(
    address: SocketAddr,
    policy: &TargetPolicyConfig,
    local: impl FnOnce(IpAddr) -> io::Result<bool>,
) -> Result<(), TargetDenyReason> {
    if address.port() == 0 {
        return Err(TargetDenyReason::PortZero);
    }
    if address.port() == 25 && !policy.allowed_ports.contains(&25) {
        return Err(TargetDenyReason::PortNotAllowed);
    }
    if !policy.allowed_ports.is_empty() && !policy.allowed_ports.contains(&address.port()) {
        return Err(TargetDenyReason::PortNotAllowed);
    }
    let local_access =
        policy.profile == TargetPolicyProfile::FullVpnEgress && policy.allow_local_network;
    if !local_access {
        if !is_public_ip(address.ip()) {
            return Err(TargetDenyReason::NonPublicAddress);
        }
        if policy
            .blocked_addresses
            .iter()
            .any(|ip| ip.to_canonical() == address.ip().to_canonical())
        {
            return Err(TargetDenyReason::RelayHostAddress);
        }
        match local(address.ip()) {
            Ok(false) => {}
            Ok(true) => return Err(TargetDenyReason::RelayHostAddress),
            Err(_) => return Err(TargetDenyReason::LocalAddressInventoryUnavailable),
        }
    }
    Ok(())
}

pub fn check_startup_inventory(policy: &TargetPolicyConfig) -> io::Result<()> {
    check_startup_inventory_with(policy, local_targets::interface_addresses)
}

fn check_startup_inventory_with(
    policy: &TargetPolicyConfig,
    inventory: impl FnOnce() -> io::Result<Vec<IpAddr>>,
) -> io::Result<()> {
    if policy.profile == TargetPolicyProfile::FullVpnEgress && policy.allow_local_network {
        return Ok(());
    }
    let addresses = inventory().map_err(|error| {
        io::Error::new(
            error.kind(),
            "target inventory unavailable; allow AF_NETLINK in the service sandbox",
        )
    })?;
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "target inventory is empty",
        ));
    }
    Ok(())
}

/// Resolve once, validate every result, and return only exact socket addresses.
/// Callers must connect to these addresses directly; reconnecting by hostname
/// would reopen a DNS-rebinding TOCTOU window.
/// Legacy numeric spellings follow the platform resolver's interpretation;
/// policy applies to the resolved addresses, not a guessed numeric spelling.
pub async fn resolve_allowed_targets(
    host: &str,
    port: u16,
    policy: &TargetPolicyConfig,
) -> io::Result<Vec<SocketAddr>> {
    resolve_allowed_targets_with_logging(
        host,
        port,
        policy,
        crate::operational_log::OperationalLogPolicy::default(),
    )
    .await
}

pub(crate) async fn resolve_allowed_targets_with_logging(
    host: &str,
    port: u16,
    policy: &TargetPolicyConfig,
    operational_log: crate::operational_log::OperationalLogPolicy,
) -> io::Result<Vec<SocketAddr>> {
    resolve_allowed_targets_with_resolver(host, port, policy, operational_log, || async {
        Ok(tokio::net::lookup_host((host, port)).await?.collect())
    })
    .await
}

async fn resolve_allowed_targets_with_resolver<F, R>(
    host: &str,
    port: u16,
    policy: &TargetPolicyConfig,
    operational_log: crate::operational_log::OperationalLogPolicy,
    resolve: R,
) -> io::Result<Vec<SocketAddr>>
where
    F: std::future::Future<Output = io::Result<Vec<SocketAddr>>>,
    R: FnOnce() -> F,
{
    if port == 0 {
        return Err(policy_denied(host, port, TargetDenyReason::PortZero));
    }
    if port == 25 && !policy.allowed_ports.contains(&25) {
        return Err(policy_denied(host, port, TargetDenyReason::PortNotAllowed));
    }
    if !policy.allowed_ports.is_empty() && !policy.allowed_ports.contains(&port) {
        return Err(policy_denied(host, port, TargetDenyReason::PortNotAllowed));
    }

    let candidates: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        resolve().await?
    };
    if candidates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("target {host}:{port} resolved to no addresses"),
        ));
    }

    let mut allowed = Vec::new();
    let mut denied = Vec::new();
    for address in candidates {
        match validate_target(address, policy) {
            Ok(()) => {
                if !allowed.contains(&address) {
                    allowed.push(address);
                }
            }
            Err(reason) => denied.push((address, reason)),
        }
    }
    if allowed.is_empty() {
        let reason = denied
            .first()
            .map(|(_, reason)| *reason)
            .unwrap_or(TargetDenyReason::NonPublicAddress);
        crate::operational_log::warn_counted(
            operational_log,
            crate::operational_log::FailureStage::TargetPolicy,
            crate::operational_log::FailureReason::PolicyDenied,
            None,
            denied.len(),
            &format_args!(
                "target={host}:{port} profile={:?} reason={reason}",
                policy.profile
            ),
        );
        return Err(policy_denied(host, port, reason));
    }
    if !denied.is_empty() {
        crate::operational_log::warn_counted(
            operational_log,
            crate::operational_log::FailureStage::TargetPolicy,
            crate::operational_log::FailureReason::PartialDnsDenial,
            None,
            denied.len(),
            &format_args!(
                "target={host}:{port} profile={:?} allowed_addresses={}",
                policy.profile,
                allowed.len()
            ),
        );
    }
    Ok(allowed)
}

pub async fn connect_tcp_target(
    host: &str,
    port: u16,
    policy: &TargetPolicyConfig,
) -> io::Result<TcpStream> {
    connect_tcp_target_with_logging(
        host,
        port,
        policy,
        crate::operational_log::OperationalLogPolicy::default(),
    )
    .await
}

pub(crate) async fn connect_tcp_target_with_logging(
    host: &str,
    port: u16,
    policy: &TargetPolicyConfig,
    operational_log: crate::operational_log::OperationalLogPolicy,
) -> io::Result<TcpStream> {
    connect_tcp_target_from_resolution(
        host,
        port,
        resolve_allowed_targets_with_logging(host, port, policy, operational_log),
        |address| async move { crate::tcp_nodelay::connect(address).await },
    )
    .await
}

async fn connect_tcp_target_from_resolution<R, C, F>(
    host: &str,
    port: u16,
    resolution: R,
    mut connect: C,
) -> io::Result<TcpStream>
where
    R: std::future::Future<Output = io::Result<Vec<SocketAddr>>>,
    C: FnMut(SocketAddr) -> F,
    F: std::future::Future<Output = io::Result<TcpStream>>,
{
    let addresses = resolution.await?;
    let mut last_error = None;
    for address in addresses {
        match connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("target {host}:{port} has no connectable allowed addresses"),
        )
    }))
}

fn policy_denied(host: &str, port: u16, reason: TargetDenyReason) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("target policy denied {host}:{port}: {reason}"),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::path::Path;
    use std::time::Duration;

    fn public_policy() -> TargetPolicyConfig {
        TargetPolicyConfig::default()
    }

    pub(crate) fn full_vpn_policy() -> TargetPolicyConfig {
        TargetPolicyConfig {
            profile: TargetPolicyProfile::FullVpnEgress,
            allow_local_network: true,
            blocked_addresses: Vec::new(),
            allowed_ports: Vec::new(),
        }
    }

    /// First system-resolver answer for the RFC 6761 name `localhost`. It is
    /// resolved locally on every platform; no external DNS is involved.
    pub(crate) async fn localhost_ip() -> IpAddr {
        tokio::net::lookup_host(("localhost", 0))
            .await
            .unwrap()
            .next()
            .expect("localhost resolves")
            .ip()
    }

    /// A completed TCP connect is queued in the listener backlog before the
    /// dialer returns, so an empty backlog after the refusal means no dial.
    pub(crate) async fn assert_no_tcp_dial(listener: &tokio::net::TcpListener) {
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "a policy-denied target reached the listener"
        );
    }

    /// A UDP target on the first `localhost` answer, and its port.
    pub(crate) async fn localhost_udp_target() -> (tokio::net::UdpSocket, u16) {
        let target = tokio::net::UdpSocket::bind((localhost_ip().await, 0))
            .await
            .unwrap();
        let port = target.local_addr().unwrap().port();
        (target, port)
    }

    /// Progress for an admitted name: the connected relay socket reaches the
    /// resolved loopback target and nothing else.
    pub(crate) async fn assert_udp_reaches(
        connected: &tokio::net::UdpSocket,
        target: &tokio::net::UdpSocket,
    ) {
        let expected = target.local_addr().unwrap();
        assert_eq!(connected.peer_addr().unwrap(), expected);
        connected.send(b"finding-90").await.unwrap();
        let mut buffer = [0u8; 32];
        let (size, from) =
            tokio::time::timeout(Duration::from_secs(2), target.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&buffer[..size], b"finding-90");
        assert_eq!(from.port(), connected.local_addr().unwrap().port());
    }

    /// Finding 90: a client-chosen name is resolved once and each resolved
    /// address passes the policy before a socket is dialed. The same name
    /// is dialed when the operator selected full VPN egress.
    #[tokio::test]
    async fn resolved_forbidden_name_is_refused_before_tcp_connect_and_admitted_under_full_vpn() {
        let listener = tokio::net::TcpListener::bind((localhost_ip().await, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let public = public_policy();
        let refused = resolve_allowed_targets("localhost", port, &public)
            .await
            .unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        let refused = connect_tcp_target("localhost", port, &public)
            .await
            .unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        assert_no_tcp_dial(&listener).await;

        let full = full_vpn_policy();
        let resolved = resolve_allowed_targets("localhost", port, &full)
            .await
            .unwrap();
        assert!(!resolved.is_empty());
        assert!(resolved
            .iter()
            .all(|address| address.ip().is_loopback() && address.port() == port));
        let stream = connect_tcp_target("localhost", port, &full).await.unwrap();
        let (_, peer) = listener.accept().await.unwrap();
        assert_eq!(stream.local_addr().unwrap(), peer);
    }

    /// No system DNS or real dial: platform resolvers disagree about legacy
    /// numeric spelling (notably 0177). Inject their answers and inspect the
    /// exact addresses passed to the dialer, including mixed/duplicate answers.
    #[tokio::test]
    async fn resolver_accepted_numeric_spellings_are_policy_checked_before_dial() {
        let port = 443;
        let loopback: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let documentation: SocketAddr = "192.0.2.1:443".parse().unwrap();
        for host in [
            "127.1",
            "0x7f.0.0.1",
            "0177.0.0.1",
            "2130706433",
            "0",
            "0.0.0.0",
            "::ffff:127.0.0.1",
            "::",
        ] {
            for answers in [
                vec![loopback],
                vec![documentation],
                vec![documentation, loopback, documentation],
            ] {
                for policy in [public_policy(), full_vpn_policy()] {
                    let mut resolutions = 0;
                    let mut dials = Vec::new();
                    let resolution = resolve_allowed_targets_with_resolver(
                        host,
                        port,
                        &policy,
                        Default::default(),
                        || {
                            resolutions += 1;
                            std::future::ready(Ok(answers.clone()))
                        },
                    );
                    let error =
                        connect_tcp_target_from_resolution(host, port, resolution, |address| {
                            dials.push(address);
                            std::future::ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                "inert test dialer",
                            )))
                        })
                        .await
                        .unwrap_err();
                    let expected = match host.parse::<IpAddr>() {
                        Ok(ip) => {
                            assert_eq!(resolutions, 0, "literal {host} must bypass DNS");
                            vec![SocketAddr::new(ip, port)]
                        }
                        Err(_) => {
                            assert_eq!(resolutions, 1, "resolve {host} exactly once");
                            let mut unique = Vec::new();
                            for address in &answers {
                                if !unique.contains(address) {
                                    unique.push(*address);
                                }
                            }
                            unique
                        }
                    };
                    if policy.profile == TargetPolicyProfile::PublicInternet {
                        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{host}");
                        assert!(dials.is_empty(), "policy-denied {host} reached the dialer");
                    } else {
                        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused, "{host}");
                        assert_eq!(
                            dials, expected,
                            "{host} must dial only exact allowed answers"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn resolver_and_port_failures_never_reach_the_dialer() {
        let host = "relay.test";
        let policy = TargetPolicyConfig {
            profile: TargetPolicyProfile::FullVpnEgress,
            allow_local_network: true,
            blocked_addresses: Vec::new(),
            allowed_ports: vec![443],
        };
        for (port, answers, expected, expected_resolutions) in [
            (0, Ok(Vec::new()), io::ErrorKind::PermissionDenied, 0),
            (80, Ok(Vec::new()), io::ErrorKind::PermissionDenied, 0),
            (443, Ok(Vec::new()), io::ErrorKind::NotFound, 1),
            (
                443,
                Err(io::Error::new(io::ErrorKind::NotFound, "inert resolver")),
                io::ErrorKind::NotFound,
                1,
            ),
        ] {
            let mut resolutions = 0;
            let resolution = resolve_allowed_targets_with_resolver(
                host,
                port,
                &policy,
                Default::default(),
                || {
                    resolutions += 1;
                    std::future::ready(answers)
                },
            );
            let error = connect_tcp_target_from_resolution(
                host,
                port,
                resolution,
                |_| -> std::future::Ready<io::Result<TcpStream>> {
                    panic!("a failed resolution or port denial must never dial")
                },
            )
            .await
            .unwrap_err();
            assert_eq!(error.kind(), expected);
            assert_eq!(resolutions, expected_resolutions);
        }
    }

    fn production_sources() -> Vec<(String, String)> {
        use crate::tcp_nodelay::tests::{production, sources};
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        sources(&root, &mut files);
        assert!(files.len() > 20, "server sources not found");
        files
            .iter()
            .filter_map(|path| {
                let name = path
                    .strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let file = name.rsplit('/').next().unwrap_or_default();
                if file.ends_with("tests.rs") || file.ends_with("_fuzz.rs") {
                    return None;
                }
                Some((name, production(&std::fs::read_to_string(path).unwrap())))
            })
            .collect()
    }

    /// Finding 90 caller inventory. Every relay dial of a client-chosen target
    /// obtains its addresses from this module, and no other production code
    /// resolves a name. The only other dials are operator-configured: the
    /// legacy decoy fallback parses a socket-address literal, fronted
    /// enrollment forwards to a configured address, and the SFU bootstrap
    /// reaches its configured WSS origin. A new caller must join this
    /// inventory deliberately.
    #[test]
    fn client_target_dials_resolve_only_through_the_policy_owner() {
        let mut resolvers = Vec::new();
        let mut callers = std::collections::BTreeMap::new();
        for (name, text) in production_sources() {
            for pattern in ["lookup_host(", "to_socket_addrs(", "ToSocketAddrs"] {
                if text.contains(pattern) {
                    resolvers.push(format!("{name}: {pattern}"));
                }
            }
            for pattern in [
                "target_policy::connect_tcp_target_with_logging(",
                "target_policy::resolve_allowed_targets_with_logging(",
                "tcp_nodelay::connect(",
                "UdpSocket::bind(",
                ".send_to(",
            ] {
                let count = text.matches(pattern).count();
                if count > 0 {
                    callers.insert(format!("{name} {pattern}"), count);
                }
            }
        }
        // tcp_nodelay::connect accepts ToSocketAddrs; its callers are pinned.
        resolvers.sort();
        assert_eq!(
            resolvers,
            [
                "target_policy.rs: lookup_host(",
                "tcp_nodelay.rs: ToSocketAddrs",
            ]
        );
        let expected: std::collections::BTreeMap<String, usize> = [
            // Fixed first-hop endpoints are signed SocketAddr values.
            ("first_hop.rs tcp_nodelay::connect(", 1),
            ("first_hop.rs UdpSocket::bind(", 2),
            ("first_hop.rs .send_to(", 1),
            (
                "session.rs target_policy::connect_tcp_target_with_logging(",
                1,
            ),
            ("session.rs tcp_nodelay::connect(", 1),
            (
                "session/fresh_legacy.rs target_policy::connect_tcp_target_with_logging(",
                1,
            ),
            ("session/fronted_forward.rs tcp_nodelay::connect(", 1),
            ("session/grpc.rs UdpSocket::bind(", 1),
            (
                "session/grpc.rs target_policy::connect_tcp_target_with_logging(",
                1,
            ),
            (
                "session/grpc.rs target_policy::resolve_allowed_targets_with_logging(",
                1,
            ),
            ("session/quic.rs UdpSocket::bind(", 2),
            (
                "session/quic.rs target_policy::connect_tcp_target_with_logging(",
                1,
            ),
            (
                "session/quic.rs target_policy::resolve_allowed_targets_with_logging(",
                1,
            ),
            (
                "session/secure.rs target_policy::connect_tcp_target_with_logging(",
                1,
            ),
            ("session/secure_udp.rs UdpSocket::bind(", 1),
            (
                "session/secure_udp.rs target_policy::resolve_allowed_targets_with_logging(",
                1,
            ),
            (
                "session/websocket.rs target_policy::connect_tcp_target_with_logging(",
                1,
            ),
            ("sfu_bootstrap.rs tcp_nodelay::connect(", 2),
            ("target_policy.rs tcp_nodelay::connect(", 1),
        ]
        .into_iter()
        .map(|(key, count)| (key.to_owned(), count))
        .collect();
        assert_eq!(callers, expected);
    }

    #[test]
    fn public_profile_denies_ssrf_address_matrix() {
        let denied = [
            "127.0.0.1:80",
            "10.0.0.1:443",
            "172.16.0.1:53",
            "192.168.1.1:22",
            "169.254.169.254:80",
            "100.64.0.1:80",
            "198.18.0.1:443",
            "[::1]:80",
            "[fc00::1]:443",
            "[fe80::1]:53",
            "[::ffff:127.0.0.1]:80",
            "[64:ff9b::c0a8:1]:443",
            "[64:ff9b:1::1]:443",
            "[100::1]:443",
            "[2001::1]:443",
            "[2001:db8::1]:443",
            "[2002:c0a8:1::1]:443",
            "[3fff::1]:443",
            "[5f00::1]:443",
        ];
        for value in denied {
            let address: SocketAddr = value.parse().unwrap();
            assert_eq!(
                validate_target(address, &public_policy()),
                Err(TargetDenyReason::NonPublicAddress),
                "unexpected allow for {value}"
            );
        }
    }

    #[test]
    fn public_and_full_vpn_profiles_are_explicitly_distinct() {
        let public: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let private: SocketAddr = "10.0.0.1:443".parse().unwrap();
        assert_eq!(validate_target(public, &public_policy()), Ok(()));
        assert!(validate_target(private, &public_policy()).is_err());

        let full_vpn = TargetPolicyConfig {
            profile: TargetPolicyProfile::FullVpnEgress,
            allow_local_network: true,
            blocked_addresses: Vec::new(),
            allowed_ports: Vec::new(),
        };
        assert_eq!(validate_target(private, &full_vpn), Ok(()));
    }

    #[test]
    fn configured_port_allowlist_is_enforced() {
        let policy = TargetPolicyConfig {
            profile: TargetPolicyProfile::PublicInternet,
            allow_local_network: false,
            blocked_addresses: Vec::new(),
            allowed_ports: vec![443],
        };
        assert_eq!(
            validate_target("1.1.1.1:80".parse().unwrap(), &policy),
            Err(TargetDenyReason::PortNotAllowed)
        );
        assert_eq!(
            validate_target("1.1.1.1:443".parse().unwrap(), &policy),
            Ok(())
        );
    }

    #[tokio::test]
    async fn egress_socket_disables_nagle() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = tokio::spawn(async move { listener.accept().await.unwrap() });
        let policy = TargetPolicyConfig {
            profile: TargetPolicyProfile::FullVpnEgress,
            allow_local_network: true,
            blocked_addresses: Vec::new(),
            allowed_ports: Vec::new(),
        };
        let stream = connect_tcp_target("127.0.0.1", port, &policy)
            .await
            .unwrap();
        assert!(stream.nodelay().unwrap());
        accepted.await.unwrap();
    }
}
