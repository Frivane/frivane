use std::net::Ipv4Addr;

pub use aegis_own_server_policy::profile_digest;
use ring::rand::SecureRandom;

use crate::error::{ErrorCode, ProvisionError};
use crate::text::Lang;

// Legacy template names only. Install binds every TLS field to the fresh
// certificate identity in certificate_names; update preserves installed bytes.
pub const OUTER_NAME: &str = "relay.own.aegis.invalid";
pub const INNER_NAME: &str = "inner.own.aegis.invalid";
pub const ENROLL_NAME: &str = "enroll.own.aegis.invalid";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProductMode {
    FullWideTun,
    SocksOnly,
}

impl ProductMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "full-wide-tun" => Some(Self::FullWideTun),
            "socks-only" => Some(Self::SocksOnly),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::FullWideTun => "full-wide-tun",
            Self::SocksOnly => "socks-only",
        }
    }

    fn udp(self) -> bool {
        matches!(self, Self::FullWideTun)
    }
}

pub fn usable_address(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    !address.is_unspecified()
        && !address.is_multicast()
        && !address.is_broadcast()
        && octets[..2] != [198, 18]
        && octets[..2] != [198, 19]
}

/// What an own-server profile offers. Both carriers use the one public
/// address and the relay port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carriers {
    /// Direct H2 on TCP only: the profile from before enrolled QUIC, which
    /// every older client admits.
    TcpOnly,
    /// Enrolled QUIC (MASQUE CONNECT over HTTP/3) on UDP first, and direct H2
    /// on TCP as its fallback, in the signed carrier program. Clients older
    /// than this profile refuse it.
    Quic,
}

impl Carriers {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "tcp-only" => Some(Self::TcpOnly),
            "quic" => Some(Self::Quic),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::TcpOnly => "tcp-only",
            Self::Quic => "quic",
        }
    }

    /// What a profile offers: QUIC when its carrier program has the
    /// `masque_quic` route. A profile that is not JSON offers nothing new.
    pub fn of_profile(profile: &[u8]) -> Self {
        let quic = serde_json::from_slice::<serde_json::Value>(profile)
            .ok()
            .and_then(|value| value.get("carrier_program")?.get("routes").cloned())
            .and_then(|routes| routes.as_array().cloned())
            .is_some_and(|routes| {
                routes.iter().any(|route| {
                    route.get("channel").and_then(|c| c.as_str()) == Some("masque_quic")
                })
            });
        if quic {
            Self::Quic
        } else {
            Self::TcpOnly
        }
    }
}

/// The macOS packet engine's in-tunnel DNS anchors (the network extension's
/// `policy::DNS_ANCHOR_V4` and `DNS_ANCHOR_V6`). The saved VPN configuration
/// must name exactly this list; the engine answers there and sends the rest
/// upstream through the relay.
pub const MACOS_DNS_SERVERS: [&str; 2] = ["198.19.255.2", "fd00:ae61::2"];

/// Where the macOS packet engine sends the DNS questions its anchors do not
/// answer: as relay UDP datagrams, so the own server asks this resolver from
/// its own address.
///
/// Chosen as the operator relays choose it. Since the owner's decision of
/// 11 November 2026 their profiles name `9.9.9.9:53` (relay-ops
/// `ca_rotate_driver.py`, `DEFAULT_DNS_UPSTREAM`) instead of the hosting
/// provider's resolver, which sees every name in clear text next to the
/// customer account. For an own server:
/// - reachable: a public anycast resolver any VPS with Internet reaches. The
///   server's own address is no resolver (systemd-resolved answers on
///   127.0.0.53 only), and a loopback or link-local resolver read from the
///   VPS (`127.0.0.53`, AWS `169.254.169.253`) is refused by the client's
///   `MacosPacketPolicy::validate`;
/// - no leak: the Mac never dials it. DNS reaches the engine at the anchors
///   inside the tunnel and leaves it only inside the relay connection; the
///   relay's public target policy then sends it from the VPS;
/// - fixed: the authority pins the profile digest, so an update must write
///   the same bytes. A resolver read from the VPS can change with DHCP or a
///   reboot;
/// - one value for both carrier choices: DNS rides the relay's datagram path
///   over enrolled QUIC and over direct H2 alike.
pub const MACOS_DNS_UPSTREAM: &str = "9.9.9.9:53";

/// The rest of the operator relays' macOS packet section (the B-06 relay
/// profile): the IPv6 minimum MTU, which also leaves room for QUIC on a
/// 1500-byte path, 256 flows and a two-minute idle limit.
pub const MACOS_MTU: u16 = 1280;
pub const MACOS_MAX_FLOWS: u16 = 256;
pub const MACOS_IDLE_MS: u64 = 120_000;

/// What a profile offers besides its relay: the carriers and the signed
/// macOS packet section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileOffer {
    pub carriers: Carriers,
    /// The `macos_packet` section the macOS network extension needs before
    /// it starts a session. Only a full-wide (UDP) profile carries it.
    /// `false` is the shape of a server installed before this section; an
    /// update keeps it byte for byte.
    pub macos_packet: bool,
}

impl ProfileOffer {
    /// What a new server offers with `carriers`.
    pub const fn current(carriers: Carriers) -> Self {
        Self {
            carriers,
            macos_packet: true,
        }
    }

    /// What a profile offers. A profile that is not JSON offers nothing new.
    pub fn of_profile(profile: &[u8]) -> Self {
        let macos_packet = serde_json::from_slice::<serde_json::Value>(profile)
            .ok()
            .is_some_and(|value| value.get("macos_packet").is_some());
        Self {
            carriers: Carriers::of_profile(profile),
            macos_packet,
        }
    }
}

/// The signed `macos_packet` section of an own-server profile.
fn macos_packet() -> serde_json::Value {
    serde_json::json!({
        "dns_servers": MACOS_DNS_SERVERS,
        "dns_upstream": MACOS_DNS_UPSTREAM,
        "idle_ms": MACOS_IDLE_MS,
        "max_flows": MACOS_MAX_FLOWS,
        "mtu": MACOS_MTU
    })
}

pub fn profile_bytes(
    mode: ProductMode,
    advertise: Ipv4Addr,
    relay_port: u16,
    enroll_port: u16,
    ssh_port: u16,
    offer: ProfileOffer,
    lang: Lang,
) -> Result<Vec<u8>, ProvisionError> {
    let carriers = offer.carriers;
    if !usable_address(advertise)
        || relay_port == 0
        || enroll_port == 0
        || ssh_port == 0
        || relay_port == enroll_port
        || relay_port == ssh_port
        || enroll_port == ssh_port
    {
        return Err(ProvisionError::new(ErrorCode::BadPort, "", lang));
    }
    let relay_server = format!("{advertise}:{relay_port}");
    // v4 is the profile current clients admit. One pinned relay is a pool of
    // one, so a client that still accepts v3 keeps working on an old bundle,
    // and a client that requires v4 (iOS, the macOS invite) can enroll this one.
    let value = serde_json::json!({
        "enrollment": {
            "authority_server": format!("{advertise}:{enroll_port}"),
            "automatic_renewal": true,
            "inner_server_name": ENROLL_NAME,
            "outer_server_name": OUTER_NAME,
            "protocol": "aegis-enrollment-v1",
            "renewal_policy": "same-key-v1"
        },
        "inner_server_name": INNER_NAME,
        "outer_server_name": OUTER_NAME,
        "product_mode": mode.as_str(),
        "relay_endpoints": [{
            "server": relay_server.clone(),
            "server_name": OUTER_NAME
        }],
        "relay_server": relay_server,
        "schema": "aegis_device_bundle_v4",
        "udp": mode.udp()
    });
    let mut value = match carriers {
        Carriers::TcpOnly => value,
        Carriers::Quic => quic_profile(value, &relay_server),
    };
    // A full-wide profile is the one a Mac runs its packet tunnel on (v4,
    // full-wide, UDP); the client refuses the section anywhere else.
    if offer.macos_packet && mode == ProductMode::FullWideTun {
        if let serde_json::Value::Object(map) = &mut value {
            map.insert("macos_packet".into(), macos_packet());
        }
    }
    serde_json::to_vec(&value)
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "profile", lang))
}

/// The TCP-only profile with enrolled QUIC in front of its direct H2 route.
///
/// Endpoint 0 stays the primary `relay_server` (TCP, direct H2). Endpoint 1
/// is the same `IP:port` and outer name for UDP: the relay's QUIC listener
/// on the relay port, with the same certificate. The route order is the
/// attempt order, QUIC first; a blocked UDP path falls back to direct H2
/// before device authentication. The four-member bundle digest that the
/// enrollment authority pins covers this program, as on operator relays.
/// Keys keep the alphabetical order of the TCP-only profile.
fn quic_profile(tcp_only: serde_json::Value, relay_server: &str) -> serde_json::Value {
    let mut ordered = serde_json::Map::new();
    ordered.insert(
        "carrier_program".into(),
        serde_json::json!({
            "routes": [
                {"channel": "masque_quic", "endpoint_index": 1},
                {"channel": "direct_h2", "endpoint_index": 0}
            ]
        }),
    );
    if let serde_json::Value::Object(map) = tcp_only {
        for (key, value) in map {
            ordered.insert(key, value);
        }
    }
    let endpoint = serde_json::json!({"server": relay_server, "server_name": OUTER_NAME});
    ordered.insert(
        "relay_endpoints".into(),
        serde_json::Value::Array(vec![endpoint.clone(), endpoint]),
    );
    serde_json::Value::Object(ordered)
}

pub fn generate_device_id() -> Result<String, ProvisionError> {
    let mut bytes = [0u8; 8];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "device-id", Lang::En))?;
    Ok(format!("own-{}", hex::encode(bytes)))
}

pub fn device_id_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn digest_matches_the_client_fixture() {
        let mut digest = Sha256::new();
        for (name, bytes) in [
            ("bundle.json", &b"profile"[..]),
            ("outer-ca.pem", &b"outer"[..]),
            ("inner-ca.pem", &b"inner"[..]),
            ("device-ca.pem", &b"device"[..]),
        ] {
            digest.update(name.as_bytes());
            digest.update((bytes.len() as u64).to_le_bytes());
            digest.update(bytes);
        }
        assert_eq!(
            hex::encode(digest.finalize()),
            "6a2a0e38bc0afd9ab3f7efb40d753bb13266a30054dfc260863b0786565980ec"
        );
        let published = profile_digest(b"profile", b"same-ca");
        assert_eq!(published, profile_digest(b"profile", b"same-ca"));
        assert_ne!(published, profile_digest(b"profile", b"other-ca"));
    }

    /// The literals of aegis-client's `device_bundle_own_server_quic_tests`
    /// and of the network extension's `own_server_session_tests`, which
    /// parse, render and start sessions with them as clients do.
    const OWN_SERVER_QUIC_PROFILE: &str = concat!(
        r#"{"carrier_program":{"routes":[{"channel":"masque_quic","endpoint_index":1},"#,
        r#"{"channel":"direct_h2","endpoint_index":0}]},"#,
        r#""enrollment":{"authority_server":"10.97.0.1:9445","automatic_renewal":true,"#,
        r#""inner_server_name":"enroll.own.aegis.invalid","outer_server_name":"relay.own.aegis.invalid","#,
        r#""protocol":"aegis-enrollment-v1","renewal_policy":"same-key-v1"},"#,
        r#""inner_server_name":"inner.own.aegis.invalid","#,
        r#""macos_packet":{"dns_servers":["198.19.255.2","fd00:ae61::2"],"dns_upstream":"9.9.9.9:53","#,
        r#""idle_ms":120000,"max_flows":256,"mtu":1280},"#,
        r#""outer_server_name":"relay.own.aegis.invalid","#,
        r#""product_mode":"full-wide-tun","relay_endpoints":["#,
        r#"{"server":"10.97.0.1:443","server_name":"relay.own.aegis.invalid"},"#,
        r#"{"server":"10.97.0.1:443","server_name":"relay.own.aegis.invalid"}],"#,
        r#""relay_server":"10.97.0.1:443","schema":"aegis_device_bundle_v4","udp":true}"#
    );
    const OWN_SERVER_TCP_PROFILE: &str = concat!(
        r#"{"enrollment":{"authority_server":"10.97.0.1:9445","automatic_renewal":true,"#,
        r#""inner_server_name":"enroll.own.aegis.invalid","outer_server_name":"relay.own.aegis.invalid","#,
        r#""protocol":"aegis-enrollment-v1","renewal_policy":"same-key-v1"},"#,
        r#""inner_server_name":"inner.own.aegis.invalid","#,
        r#""macos_packet":{"dns_servers":["198.19.255.2","fd00:ae61::2"],"dns_upstream":"9.9.9.9:53","#,
        r#""idle_ms":120000,"max_flows":256,"mtu":1280},"#,
        r#""outer_server_name":"relay.own.aegis.invalid","#,
        r#""product_mode":"full-wide-tun","relay_endpoints":["#,
        r#"{"server":"10.97.0.1:443","server_name":"relay.own.aegis.invalid"}],"#,
        r#""relay_server":"10.97.0.1:443","schema":"aegis_device_bundle_v4","udp":true}"#
    );
    /// The profiles of servers installed before the macOS packet section
    /// (CHG-2026-11-11-24 TCP only, CHG-2026-11-12-07 QUIC). An update
    /// without a choice writes them again byte for byte.
    const LEGACY_QUIC_PROFILE: &str = concat!(
        r#"{"carrier_program":{"routes":[{"channel":"masque_quic","endpoint_index":1},"#,
        r#"{"channel":"direct_h2","endpoint_index":0}]},"#,
        r#""enrollment":{"authority_server":"10.97.0.1:9445","automatic_renewal":true,"#,
        r#""inner_server_name":"enroll.own.aegis.invalid","outer_server_name":"relay.own.aegis.invalid","#,
        r#""protocol":"aegis-enrollment-v1","renewal_policy":"same-key-v1"},"#,
        r#""inner_server_name":"inner.own.aegis.invalid","outer_server_name":"relay.own.aegis.invalid","#,
        r#""product_mode":"full-wide-tun","relay_endpoints":["#,
        r#"{"server":"10.97.0.1:443","server_name":"relay.own.aegis.invalid"},"#,
        r#"{"server":"10.97.0.1:443","server_name":"relay.own.aegis.invalid"}],"#,
        r#""relay_server":"10.97.0.1:443","schema":"aegis_device_bundle_v4","udp":true}"#
    );
    const LEGACY_TCP_PROFILE: &str = concat!(
        r#"{"enrollment":{"authority_server":"10.97.0.1:9445","automatic_renewal":true,"#,
        r#""inner_server_name":"enroll.own.aegis.invalid","outer_server_name":"relay.own.aegis.invalid","#,
        r#""protocol":"aegis-enrollment-v1","renewal_policy":"same-key-v1"},"#,
        r#""inner_server_name":"inner.own.aegis.invalid","outer_server_name":"relay.own.aegis.invalid","#,
        r#""product_mode":"full-wide-tun","relay_endpoints":["#,
        r#"{"server":"10.97.0.1:443","server_name":"relay.own.aegis.invalid"}],"#,
        r#""relay_server":"10.97.0.1:443","schema":"aegis_device_bundle_v4","udp":true}"#
    );

    fn wide(offer: ProfileOffer) -> Vec<u8> {
        profile_bytes(
            ProductMode::FullWideTun,
            "10.97.0.1".parse().unwrap(),
            443,
            9445,
            22,
            offer,
            Lang::En,
        )
        .unwrap()
    }

    const LEGACY_QUIC: ProfileOffer = ProfileOffer {
        carriers: Carriers::Quic,
        macos_packet: false,
    };
    const LEGACY_TCP: ProfileOffer = ProfileOffer {
        carriers: Carriers::TcpOnly,
        macos_packet: false,
    };

    #[test]
    fn quic_profile_leads_with_enrolled_quic_and_tcp_only_keeps_one_endpoint() {
        let quic = wide(ProfileOffer::current(Carriers::Quic));
        assert_eq!(
            String::from_utf8(quic.clone()).unwrap(),
            OWN_SERVER_QUIC_PROFILE
        );
        let tcp = wide(ProfileOffer::current(Carriers::TcpOnly));
        assert_eq!(
            String::from_utf8(tcp.clone()).unwrap(),
            OWN_SERVER_TCP_PROFILE
        );
        assert_eq!(Carriers::of_profile(&quic), Carriers::Quic);
        assert_eq!(Carriers::of_profile(&tcp), Carriers::TcpOnly);
        assert_eq!(Carriers::of_profile(b""), Carriers::TcpOnly);
        assert_ne!(
            profile_digest(&quic, b"same-ca"),
            profile_digest(&tcp, b"same-ca")
        );
        // Another relay port moves both carriers to it.
        let moved = profile_bytes(
            ProductMode::SocksOnly,
            "10.97.0.1".parse().unwrap(),
            8443,
            9445,
            22,
            ProfileOffer::current(Carriers::Quic),
            Lang::En,
        )
        .unwrap();
        let moved: serde_json::Value = serde_json::from_slice(&moved).unwrap();
        for endpoint in moved["relay_endpoints"].as_array().unwrap() {
            assert_eq!(endpoint["server"], "10.97.0.1:8443");
        }
        assert_eq!(moved["udp"], false);
        for name in ["tcp-only", "quic"] {
            assert_eq!(Carriers::parse(name).unwrap().as_str(), name);
        }
        assert!(Carriers::parse("udp").is_none());
    }

    /// The section a Mac needs: the operator relays' values with their DNS
    /// upstream, on both carrier choices; the legacy shapes stay byte for byte.
    #[test]
    fn full_wide_profiles_carry_the_macos_packet_section_and_legacy_bytes_stay() {
        let expected = serde_json::json!({
            "dns_servers": ["198.19.255.2", "fd00:ae61::2"],
            "dns_upstream": "9.9.9.9:53",
            "idle_ms": 120000,
            "max_flows": 256,
            "mtu": 1280
        });
        for carriers in [Carriers::Quic, Carriers::TcpOnly] {
            let bytes = wide(ProfileOffer::current(carriers));
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(value["macos_packet"], expected, "{}", carriers.as_str());
            assert_eq!(
                ProfileOffer::of_profile(&bytes),
                ProfileOffer::current(carriers)
            );
        }
        assert_eq!(expected["dns_upstream"], MACOS_DNS_UPSTREAM);
        assert_eq!(expected["dns_servers"][0], MACOS_DNS_SERVERS[0]);
        assert_eq!(expected["dns_servers"][1], MACOS_DNS_SERVERS[1]);
        let upstream: std::net::SocketAddr = MACOS_DNS_UPSTREAM.parse().unwrap();
        assert!(!upstream.ip().is_loopback() && upstream.port() == 53);
        assert_eq!(
            String::from_utf8(wide(LEGACY_QUIC)).unwrap(),
            LEGACY_QUIC_PROFILE
        );
        assert_eq!(
            String::from_utf8(wide(LEGACY_TCP)).unwrap(),
            LEGACY_TCP_PROFILE
        );
        assert_eq!(
            ProfileOffer::of_profile(LEGACY_QUIC_PROFILE.as_bytes()),
            LEGACY_QUIC
        );
        assert_eq!(
            ProfileOffer::of_profile(LEGACY_TCP_PROFILE.as_bytes()),
            LEGACY_TCP
        );
        assert_eq!(ProfileOffer::of_profile(b"not json"), LEGACY_TCP);
        // A SOCKS-only profile has no UDP and no packet engine: no section.
        for offer in [
            ProfileOffer::current(Carriers::Quic),
            ProfileOffer::current(Carriers::TcpOnly),
        ] {
            let socks = profile_bytes(
                ProductMode::SocksOnly,
                "10.97.0.1".parse().unwrap(),
                443,
                9445,
                22,
                offer,
                Lang::En,
            )
            .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&socks).unwrap();
            assert!(value.get("macos_packet").is_none());
            assert!(!ProfileOffer::of_profile(&socks).macos_packet);
        }
        // The section changes the digest the authority pins.
        assert_ne!(
            profile_digest(&wide(ProfileOffer::current(Carriers::TcpOnly)), b"ca"),
            profile_digest(&wide(LEGACY_TCP), b"ca")
        );
    }

    #[test]
    fn profiles_pin_ipv4_and_keep_dns_names() {
        let address: Ipv4Addr = "10.97.0.1".parse().unwrap();
        let wide = profile_bytes(
            ProductMode::FullWideTun,
            address,
            443,
            9445,
            22,
            ProfileOffer::current(Carriers::TcpOnly),
            Lang::En,
        )
        .unwrap();
        let socks = profile_bytes(
            ProductMode::SocksOnly,
            address,
            443,
            9445,
            22,
            ProfileOffer::current(Carriers::TcpOnly),
            Lang::En,
        )
        .unwrap();
        let wide_json: serde_json::Value = serde_json::from_slice(&wide).unwrap();
        let socks_json: serde_json::Value = serde_json::from_slice(&socks).unwrap();
        assert_eq!(wide_json["schema"], "aegis_device_bundle_v4");
        assert_eq!(wide_json["product_mode"], "full-wide-tun");
        assert_eq!(wide_json["udp"], true);
        assert_eq!(wide_json["relay_endpoints"][0]["server"], "10.97.0.1:443");
        assert_eq!(
            wide_json["relay_endpoints"][0]["server_name"],
            wide_json["outer_server_name"]
        );
        assert_eq!(wide_json["relay_endpoints"].as_array().unwrap().len(), 1);
        assert_eq!(socks_json["schema"], "aegis_device_bundle_v4");
        assert_eq!(socks_json["product_mode"], "socks-only");
        assert_eq!(socks_json["udp"], false);
        assert!(socks_json.get("relay_endpoints").is_some());
        assert_eq!(wide_json["relay_server"], "10.97.0.1:443");
        assert_eq!(wide_json["outer_server_name"], OUTER_NAME);
        assert_eq!(wide_json["enrollment"]["inner_server_name"], ENROLL_NAME);
        assert!(profile_bytes(
            ProductMode::SocksOnly,
            "198.18.0.1".parse().unwrap(),
            443,
            9445,
            22,
            ProfileOffer::current(Carriers::Quic),
            Lang::En
        )
        .is_err());
        assert!(profile_bytes(
            ProductMode::SocksOnly,
            address,
            443,
            443,
            22,
            ProfileOffer::current(Carriers::Quic),
            Lang::En
        )
        .is_err());
        assert!(device_id_ok(&generate_device_id().unwrap()));
        assert!(!device_id_ok("has space"));
    }
}
