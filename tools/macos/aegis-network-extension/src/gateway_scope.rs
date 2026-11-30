//! B-06 macOS LAN gateway, step G1: the administrator's gateway scope, its
//! canonical digest and the issuer-signed capability that binds it.
//!
//! This is the macOS form of the Linux B-14 scope and of B-14's
//! `aegis_lan_gateway_capability_v1` (`aegis-core/src/gateway_capability.rs`
//! on the B-14 port). The shapes are shared on purpose:
//!
//! - The `lan` entries are B-14's: `interface` and `client_cidrs`, and with
//!   schema 2 `port_scopes` of `port`, `client_cidrs` and `source_macs`.
//!   The same parser rules apply (exact keys, RFC 1918 IPv4 only, no
//!   duplicates, port CIDRs covering the ADMIN scope, unicast lowercase
//!   MACs).
//! - The digest is B-14's algorithm: SHA-256 of the scope serialised as
//!   JSON with sorted keys, no whitespace and ASCII only (Python's
//!   `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True)`).
//!   B-14 digests `{ip_families, lan, listen_port}`; macOS has no TPROXY
//!   listener and digests `{capture, ip_families, lan}`, so a digest of one
//!   platform can never equal the other's for the same LAN.
//! - The capability keeps B-14's schema id and transport fields, replaces
//!   `listen_port` with `capture: "macos_utun_route_to"`, and is refused
//!   with any extra or missing field. B-14's parser (`deny_unknown_fields`,
//!   `listen_port` required) refuses this form too, so neither platform can
//!   accept the other's capability.
//!
//! macOS-specific rules (design `docs/design/macos-lan-gateway.md` §2, §5.2,
//! owner decisions D1–D3):
//!
//! - exactly one LAN interface, a sharing bridge (`bridge100` and up: the
//!   Internet Sharing and vmnet bridges; `bridge0` is Thunderbolt Bridge);
//! - port scopes name physical Ethernet members (`en<n>`), the only place
//!   where the leak guard can see member frames (§5.5); `bridge100` and
//!   vmnet members have no MAC or port scope;
//! - IPv4 only; IPv6 and ICMP are denied by construction (D3);
//! - the live interface must carry one private IPv4 subnet that contains
//!   every client CIDR, and must not be the primary (WAN) interface;
//! - the helper admits only on an OS-build allowlist (D1).
//!
//! Nothing here touches the system. The helper (G4) and the provider gate
//! (G2) call these pure checks; an invalid scope is refused before any pf,
//! sysctl or provider change (MA01).
use crate::gateway_json::{canonical_decimal, field, Json, Reader};
use sha2::{Digest, Sha256};
use std::net::Ipv4Addr;

/// The admin scope file's maximum size, as B-14's `read_root_file` bound.
pub const MAX_SCOPE_BYTES: usize = 65_536;
/// The capability file's maximum size.
pub const MAX_CAPABILITY_BYTES: usize = 4_096;
/// Client CIDRs per LAN entry, at most.
pub const MAX_CLIENT_CIDRS: usize = 16;
/// Port scopes per LAN entry, at most (B-14: 16).
pub const MAX_PORT_SCOPES: usize = 16;
/// Source MACs per port scope, at most (B-14: 32).
pub const MAX_SOURCE_MACS: usize = 32;

/// The capture mechanism of the macOS gateway (design M1).
pub const CAPTURE: &str = "macos_utun_route_to";
/// B-14's capability schema id, shared by both platforms.
pub const CAPABILITY_SCHEMA: &str = "aegis_lan_gateway_capability_v1";
/// The relay legs every carried protocol must use (B-14 values; the macOS
/// engine carries TCP and UDP over the same relay streams and datagrams).
pub const TCP_TRANSPORT: &str = "grpc_stream_inner_tls";
pub const UDP_TRANSPORT: &str = "grpc_datagram_inner_tls";

/// RFC 1918 networks; every client CIDR and the bridge subnet lie inside one.
const PRIVATE_V4: [(Ipv4Addr, u8); 3] = [
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
];

/// The first bridge number Internet Sharing and vmnet use. `bridge0` is the
/// Thunderbolt Bridge and is never a sharing bridge.
pub const FIRST_SHARING_BRIDGE: u32 = 100;

// ---------------------------------------------------------------------------
// Values

/// A strict IPv4 network: the address has no host bits set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ipv4Net {
    network: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Net {
    /// `a.b.c.d/p` in canonical decimal form only (no leading zeros, no
    /// whitespace, prefix 0..=32, no host bits): one spelling per network,
    /// so the digest of a scope has one value.
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        let (address, prefix) = text.split_once('/').ok_or("cidr_malformed")?;
        let prefix = canonical_decimal(prefix, 32).ok_or("cidr_malformed")?;
        let network = parse_ipv4(address).ok_or("cidr_malformed")?;
        let net = Self::new(network, prefix as u8).ok_or("cidr_host_bits_set")?;
        Ok(net)
    }

    /// The network `network/prefix`, `None` when host bits are set.
    pub fn new(network: Ipv4Addr, prefix: u8) -> Option<Self> {
        (prefix <= 32 && u32::from(network) & !mask(prefix) == 0)
            .then_some(Self { network, prefix })
    }

    /// The network containing `address` at `prefix`.
    pub fn containing(address: Ipv4Addr, prefix: u8) -> Option<Self> {
        (prefix <= 32).then(|| Self {
            network: Ipv4Addr::from(u32::from(address) & mask(prefix)),
            prefix,
        })
    }

    pub fn network(&self) -> Ipv4Addr {
        self.network
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network) | !mask(self.prefix))
    }

    pub fn contains(&self, address: Ipv4Addr) -> bool {
        u32::from(address) & mask(self.prefix) == u32::from(self.network)
    }

    /// Whether every address of `self` lies in `outer`.
    pub fn subnet_of(&self, outer: &Ipv4Net) -> bool {
        self.prefix >= outer.prefix && outer.contains(self.network)
    }

    fn private(&self) -> bool {
        PRIVATE_V4.iter().any(|(network, prefix)| {
            self.subnet_of(&Ipv4Net {
                network: *network,
                prefix: *prefix,
            })
        })
    }
}

impl std::fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

const fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    }
}

/// Four canonical decimal octets.
fn parse_ipv4(text: &str) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut parts = text.split('.');
    for octet in &mut octets {
        *octet = canonical_decimal(parts.next()?, 255)? as u8;
    }
    parts.next().is_none().then(|| Ipv4Addr::from(octets))
}

/// A unicast Ethernet address in lowercase colon form (B-14's rule).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        let bytes = text.as_bytes();
        if bytes.len() != 17 {
            return Err("mac_malformed");
        }
        let mut mac = [0u8; 6];
        for (index, octet) in mac.iter_mut().enumerate() {
            let at = index * 3;
            if index > 0 && bytes[at - 1] != b':' {
                return Err("mac_malformed");
            }
            let hex = |b: u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                _ => None,
            };
            let (high, low) = (hex(bytes[at]), hex(bytes[at + 1]));
            *octet = (high.ok_or("mac_malformed")? << 4) | low.ok_or("mac_malformed")?;
        }
        if mac[0] & 1 != 0 {
            return Err("mac_not_unicast");
        }
        Ok(Self(mac))
    }
}

impl std::fmt::Display for MacAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let m = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        )
    }
}

/// `prefix` and one to four decimal digits, no leading zero.
fn numbered(name: &str, prefix: &str) -> Option<u32> {
    let rest = name.strip_prefix(prefix)?;
    (rest.len() <= 4)
        .then_some(())
        .and_then(|()| canonical_decimal(rest, 9999))
}

/// The LAN interface rule: a sharing bridge, `bridge100` to `bridge9999`.
pub fn sharing_bridge(name: &str) -> bool {
    numbered(name, "bridge").is_some_and(|n| n >= FIRST_SHARING_BRIDGE)
}

/// The port rule: a physical Ethernet member, `en0` to `en9999`.
pub fn ethernet_port(name: &str) -> bool {
    numbered(name, "en").is_some()
}

/// The tunnel interface rule: `utun0` to `utun9999`.
pub fn utun_name(name: &str) -> bool {
    numbered(name, "utun").is_some()
}

// ---------------------------------------------------------------------------
// The scope

/// One bridge member that carries MAC and port scope (schema 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortScope {
    pub port: String,
    pub client_cidrs: Vec<Ipv4Net>,
    pub source_macs: Vec<MacAddr>,
}

/// The one admitted LAN interface and its clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanScope {
    pub interface: String,
    pub client_cidrs: Vec<Ipv4Net>,
    /// `Some` exactly for schema 2 (possibly empty, as in B-14).
    pub port_scopes: Option<Vec<PortScope>>,
}

/// The administrator's gateway scope, as stored by the helper in
/// `/Library/Application Support/AEGIS/gateway.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayScope {
    pub schema: u8,
    pub lan: LanScope,
}

fn cidr_list(value: &Json, refusal: &'static str) -> Result<Vec<Ipv4Net>, &'static str> {
    let items = value.list().ok_or(refusal)?;
    if items.is_empty() || items.len() > MAX_CLIENT_CIDRS {
        return Err(refusal);
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let net = Ipv4Net::parse(item.str().ok_or(refusal)?)?;
        if !net.private() || net.prefix < 8 {
            return Err("client_scope_not_private_ipv4");
        }
        if out.contains(&net) {
            return Err("client_scope_duplicate");
        }
        out.push(net);
    }
    Ok(out)
}

impl GatewayScope {
    /// The admin scope file, refused before any change unless every rule
    /// holds (MA01: an invalid or empty scope refuses before mutation).
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_SCOPE_BYTES {
            return Err("scope_oversized");
        }
        let value = Reader::parse(bytes)?;
        let fields = value
            .object(&["schema", "opt_in", "ip_families", "capture", "lan"])
            .ok_or("scope_fields")?;
        let schema = match field(fields, "schema") {
            Json::Int(1) => 1,
            Json::Int(2) => 2,
            _ => return Err("scope_schema_unsupported"),
        };
        if field(fields, "opt_in") != &Json::Bool(true) {
            return Err("scope_opt_in_required");
        }
        if field(fields, "ip_families") != &Json::List(vec![Json::Str("ipv4".into())]) {
            return Err("scope_ipv4_only");
        }
        if field(fields, "capture").str() != Some(CAPTURE) {
            return Err("scope_capture_mismatch");
        }
        let entries = field(fields, "lan").list().ok_or("scope_lan_required")?;
        let [entry] = entries else {
            return Err(if entries.is_empty() {
                "scope_lan_required"
            } else {
                "scope_single_lan_only"
            });
        };
        let keys: &[&str] = if schema == 2 {
            &["interface", "client_cidrs", "port_scopes"]
        } else {
            &["interface", "client_cidrs"]
        };
        let entry = entry.object(keys).ok_or("scope_lan_fields")?;
        let interface = field(entry, "interface").str().ok_or("scope_lan_fields")?;
        if !sharing_bridge(interface) {
            return Err("lan_interface_not_sharing_bridge");
        }
        let client_cidrs = cidr_list(field(entry, "client_cidrs"), "client_scope_required")?;
        let port_scopes = if schema == 2 {
            Some(Self::port_scopes(
                field(entry, "port_scopes"),
                interface,
                &client_cidrs,
            )?)
        } else {
            None
        };
        Ok(Self {
            schema,
            lan: LanScope {
                interface: interface.to_owned(),
                client_cidrs,
                port_scopes,
            },
        })
    }

    fn port_scopes(
        value: &Json,
        interface: &str,
        client_cidrs: &[Ipv4Net],
    ) -> Result<Vec<PortScope>, &'static str> {
        let items = value.list().ok_or("port_scope_malformed")?;
        if items.len() > MAX_PORT_SCOPES {
            return Err("port_scope_malformed");
        }
        let mut scopes: Vec<PortScope> = Vec::with_capacity(items.len());
        let mut covered: Vec<Ipv4Net> = Vec::new();
        for item in items {
            let fields = item
                .object(&["port", "client_cidrs", "source_macs"])
                .ok_or("port_scope_fields")?;
            let port = field(fields, "port").str().ok_or("port_scope_fields")?;
            if !ethernet_port(port) || port == interface || scopes.iter().any(|s| s.port == port) {
                return Err("port_name_invalid_or_repeated");
            }
            let cidrs = cidr_list(field(fields, "client_cidrs"), "port_cidr_not_in_scope")?;
            if cidrs.iter().any(|cidr| !client_cidrs.contains(cidr)) {
                return Err("port_cidr_not_in_scope");
            }
            covered.extend(cidrs.iter().copied());
            let macs = field(fields, "source_macs")
                .list()
                .ok_or("source_mac_roster_malformed")?;
            if macs.len() > MAX_SOURCE_MACS {
                return Err("source_mac_roster_malformed");
            }
            let mut source_macs: Vec<MacAddr> = Vec::with_capacity(macs.len());
            for mac in macs {
                let mac = MacAddr::parse(mac.str().ok_or("source_mac_roster_malformed")?)
                    .map_err(|_| "source_mac_roster_malformed")?;
                if source_macs.contains(&mac) {
                    return Err("source_mac_roster_malformed");
                }
                source_macs.push(mac);
            }
            scopes.push(PortScope {
                port: port.to_owned(),
                client_cidrs: cidrs,
                source_macs,
            });
        }
        if !scopes.is_empty() && client_cidrs.iter().any(|cidr| !covered.contains(cidr)) {
            return Err("port_cidrs_do_not_cover_scope");
        }
        Ok(scopes)
    }

    /// The scope as a new config file (canonical, so a re-read digests the
    /// same; `opt_in` and `schema` included).
    pub fn to_file_json(&self) -> String {
        format!(
            "{{\"capture\":\"{CAPTURE}\",\"ip_families\":[\"ipv4\"],\"lan\":[{}],\"opt_in\":true,\"schema\":{}}}",
            self.lan_json(),
            self.schema
        )
    }

    /// The digested scope in B-14's canonical form: sorted keys, `,` and
    /// `:` separators, ASCII only. Every string is validated ASCII without
    /// characters that JSON escapes, so none is escaped.
    pub fn canonical_json(&self) -> String {
        format!(
            "{{\"capture\":\"{CAPTURE}\",\"ip_families\":[\"ipv4\"],\"lan\":[{}]}}",
            self.lan_json()
        )
    }

    fn lan_json(&self) -> String {
        let cidrs = |list: &[Ipv4Net]| {
            list.iter()
                .map(|cidr| format!("\"{cidr}\""))
                .collect::<Vec<_>>()
                .join(",")
        };
        let mut entry = format!(
            "{{\"client_cidrs\":[{}],\"interface\":\"{}\"",
            cidrs(&self.lan.client_cidrs),
            self.lan.interface
        );
        if let Some(scopes) = &self.lan.port_scopes {
            let scopes = scopes
                .iter()
                .map(|scope| {
                    format!(
                        "{{\"client_cidrs\":[{}],\"port\":\"{}\",\"source_macs\":[{}]}}",
                        cidrs(&scope.client_cidrs),
                        scope.port,
                        scope
                            .source_macs
                            .iter()
                            .map(|mac| format!("\"{mac}\""))
                            .collect::<Vec<_>>()
                            .join(",")
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            entry.push_str(&format!(",\"port_scopes\":[{scopes}]"));
        }
        entry.push('}');
        entry
    }

    /// SHA-256 of `canonical_json`, lowercase hex: the value the issuer
    /// signs as the capability's `scope_sha256`.
    pub fn digest(&self) -> String {
        hex(&Sha256::digest(self.canonical_json().as_bytes()))
    }

    /// Whether any port scope restricts source MACs (MAC scope is enforced
    /// only on visible physical members, §5.5).
    pub fn mac_scoped(&self) -> bool {
        self.lan
            .port_scopes
            .as_ref()
            .is_some_and(|scopes| scopes.iter().any(|s| !s.source_macs.is_empty()))
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// ---------------------------------------------------------------------------
// The issuer-signed capability (D2: required for acceptance)

/// The macOS form of `aegis_lan_gateway_capability_v1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayCapability {
    pub scope_sha256: String,
}

impl GatewayCapability {
    /// Every key and value fixed but the digest; any other field (B-14's
    /// `listen_port` included) or a missing one is refused.
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_CAPABILITY_BYTES {
            return Err("capability_oversized");
        }
        let value = Reader::parse(bytes)?;
        let fields = value
            .object(&[
                "schema",
                "capture",
                "scope_sha256",
                "ip_families",
                "tcp_transport",
                "udp_transport",
                "dns_udp_transport",
                "dns_tcp_transport",
                "ipv6_policy",
            ])
            .ok_or("capability_fields")?;
        let text = |key: &str| field(fields, key).str();
        let digest = text("scope_sha256").unwrap_or("");
        if text("schema") != Some(CAPABILITY_SCHEMA)
            || text("capture") != Some(CAPTURE)
            || !is_sha256_hex(digest)
            || field(fields, "ip_families") != &Json::List(vec![Json::Str("ipv4".into())])
            || text("tcp_transport") != Some(TCP_TRANSPORT)
            || text("udp_transport") != Some(UDP_TRANSPORT)
            || text("dns_udp_transport") != Some(UDP_TRANSPORT)
            || text("dns_tcp_transport") != Some(TCP_TRANSPORT)
            || text("ipv6_policy") != Some("deny")
        {
            return Err("capability_incomplete_or_unsafe");
        }
        Ok(Self {
            scope_sha256: digest.to_owned(),
        })
    }

    /// The capability JSON for `scope` (the issuer's side, and tests).
    pub fn render(scope: &GatewayScope) -> String {
        format!(
            "{{\"capture\":\"{CAPTURE}\",\"dns_tcp_transport\":\"{TCP_TRANSPORT}\",\"dns_udp_transport\":\"{UDP_TRANSPORT}\",\"ip_families\":[\"ipv4\"],\"ipv6_policy\":\"deny\",\"schema\":\"{CAPABILITY_SCHEMA}\",\"scope_sha256\":\"{}\",\"tcp_transport\":\"{TCP_TRANSPORT}\",\"udp_transport\":\"{UDP_TRANSPORT}\"}}",
            scope.digest()
        )
    }

    pub fn binds(&self, scope: &GatewayScope) -> bool {
        self.scope_sha256 == scope.digest()
    }
}

/// Who admitted a scope (owner decision D2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authority {
    /// A local administrator's opt-in: prototype and first build only.
    LocalAdministrator,
    /// An issuer-signed capability whose digest equals the scope's.
    IssuerSigned,
}

impl Authority {
    pub const fn token(self) -> &'static str {
        match self {
            Self::LocalAdministrator => "local_administrator",
            Self::IssuerSigned => "issuer_signed",
        }
    }
    /// Only an issuer-signed scope can count toward MA01–MA10 (D2).
    pub const fn acceptance_eligible(self) -> bool {
        matches!(self, Self::IssuerSigned)
    }
}

/// The policy the build enforces (D2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityPolicy {
    /// First build: a local administrator may opt in; a capability, when
    /// present, must still bind (it is never ignored).
    LocalOptInAllowed,
    /// Acceptance: the signed capability is required.
    SignedRequired,
}

/// The authority under `policy` for `scope`. A present capability that
/// does not bind refuses, whatever the policy: a stale or foreign signed
/// scope never degrades to a local opt-in.
pub fn admit_authority(
    scope: &GatewayScope,
    capability: Option<&GatewayCapability>,
    policy: AuthorityPolicy,
) -> Result<Authority, &'static str> {
    match (capability, policy) {
        (Some(capability), _) if capability.binds(scope) => Ok(Authority::IssuerSigned),
        (Some(_), _) => Err("capability_scope_mismatch"),
        (None, AuthorityPolicy::LocalOptInAllowed) => Ok(Authority::LocalAdministrator),
        (None, AuthorityPolicy::SignedRequired) => Err("capability_required"),
    }
}

/// The policy of this build: local opt-in allowed (D2, first build).
pub const BUILD_AUTHORITY_POLICY: AuthorityPolicy = AuthorityPolicy::LocalOptInAllowed;

// ---------------------------------------------------------------------------
// OS builds (D1)

/// How far one kernel build has been exercised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildStatus {
    /// Named for the G0 prototype and the first owner-testable build only.
    /// Shipping needs the P2 and MA receipts of that build first.
    Candidate,
    /// P2 and MA01–MA10 passed on this build (none yet).
    Tested,
}

/// Kernel builds (`kern.osversion`) on which the helper admits a scope.
/// The kernel build, not the product build, is the key: pf, NECP and the
/// forwarding path are kernel code, and a background security update can
/// change the product build alone (mac-builder reports product 25D771280a on
/// kernel 25D2128).
pub const GATEWAY_KERNEL_BUILDS: &[(&str, BuildStatus)] = &[
    // macOS 26.3.1 (a), mac-builder: the G0 prototype host.
    ("25D2128", BuildStatus::Candidate),
    // macOS 26.5.2, the owner's Mac: the first owner-testable build.
    ("25F84", BuildStatus::Candidate),
];

/// The allowlist entry of `build`, or the refusal.
pub fn kernel_build_admitted(build: &str) -> Result<BuildStatus, &'static str> {
    GATEWAY_KERNEL_BUILDS
        .iter()
        .find(|(listed, _)| *listed == build)
        .map(|(_, status)| *status)
        .ok_or("os_build_not_allowlisted")
}

// ---------------------------------------------------------------------------
// Live admission

/// What the helper reads of one interface (getifaddrs and the bridge's
/// member list); pure data for the checks below.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceView {
    pub name: String,
    pub index: u32,
    pub up: bool,
    /// Every IPv4 address with its prefix length.
    pub ipv4: Vec<(Ipv4Addr, u8)>,
    /// Bridge members (`ifconfig bridgeN` "member:" names).
    pub members: Vec<String>,
}

/// One admitted generation of the LAN bridge. Internet Sharing may
/// recreate the bridge with another index or subnet; any change is a new
/// generation, and the helper re-renders CLOSED until it is re-admitted
/// (B-14 A07).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanGeneration {
    pub name: String,
    pub index: u32,
    pub address: Ipv4Addr,
    pub subnet: Ipv4Net,
}

impl LanGeneration {
    /// `name:index:address/prefix`, the journal's generation key.
    pub fn key(&self) -> String {
        format!(
            "{}:{}:{}/{}",
            self.name,
            self.index,
            self.address,
            self.subnet.prefix()
        )
    }
}

/// The live checks before any change (§5.2 item 1): the interface exists
/// and is up, is not the primary interface, carries exactly one private
/// IPv4 subnet (/16 to /30) that contains every client CIDR, and every
/// port scope names one of its members.
pub fn admit_live(
    scope: &GatewayScope,
    view: Option<&InterfaceView>,
    primary: Option<&str>,
) -> Result<LanGeneration, &'static str> {
    let view = view.ok_or("lan_interface_absent")?;
    if view.name != scope.lan.interface {
        return Err("lan_interface_mismatch");
    }
    if primary == Some(view.name.as_str()) {
        return Err("lan_interface_is_primary");
    }
    if !view.up {
        return Err("lan_interface_down");
    }
    let [(address, prefix)] = view.ipv4.as_slice() else {
        return Err("lan_interface_needs_one_ipv4_subnet");
    };
    if !(16..=30).contains(prefix) {
        return Err("lan_subnet_prefix_unsupported");
    }
    let subnet = Ipv4Net::containing(*address, *prefix).ok_or("lan_subnet_prefix_unsupported")?;
    if !subnet.private() {
        return Err("lan_subnet_not_private");
    }
    if *address == subnet.network() || *address == subnet.broadcast() {
        return Err("lan_address_not_host");
    }
    if scope
        .lan
        .client_cidrs
        .iter()
        .any(|cidr| !cidr.subnet_of(&subnet))
    {
        return Err("client_scope_outside_lan_subnet");
    }
    if let Some(scopes) = &scope.lan.port_scopes {
        if scopes
            .iter()
            .any(|scope| !view.members.contains(&scope.port))
        {
            return Err("port_not_a_bridge_member");
        }
    }
    Ok(LanGeneration {
        name: view.name.clone(),
        index: view.index,
        address: *address,
        subnet,
    })
}

/// Whether `source` may be a gateway client: inside a client CIDR and not
/// one of the LAN's own addresses (the bridge address, the subnet's
/// network and broadcast addresses).
pub fn client_source(clients: &[Ipv4Net], lan: &LanGeneration, source: Ipv4Addr) -> bool {
    source != lan.address
        && source != lan.subnet.network()
        && source != lan.subnet.broadcast()
        && clients.iter().any(|cidr| cidr.contains(source))
}

#[cfg(test)]
#[path = "gateway_scope_tests.rs"]
mod tests;
