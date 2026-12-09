//! Preflight of one apple-native dial: every refusal happens here, before
//! `nw_connection_start`, so a refused dial sends nothing.

use aegis_browser_profile::{EchGreasePlan, ExtensionOrder, TlsPlan, Transport};

/// Interface-name prefixes that never carry the relay. The same list as the
/// provider's `relay_socket.rs` (tunnels of any VPN, IPsec, loopback, Apple
/// peer-to-peer); point-to-point interfaces are refused by flag as well.
pub const REFUSED_PREFIXES: [&str; 11] = [
    "utun", "ipsec", "lo", "ppp", "tun", "tap", "gif", "stf", "feth", "awdl", "llw",
];

/// Whether `name` may never be a relay interface.
pub fn refused_name(name: &str) -> bool {
    name.is_empty() || REFUSED_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// One interface of the current physical path, as the path monitor reports it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathInterface {
    pub name: String,
    pub index: u32,
    pub point_to_point: bool,
}

/// Whether the session requires ECH on this dial (owner question 1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EchRequirement {
    /// ECH is not required; the dial goes without it.
    NotRequired,
    /// ECH is required; the native stack cannot offer it.
    Required,
}

/// Which OS versions may use the native stack (owner question 2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OsVersionGate {
    /// Any version; measurements per OS version follow for audit.
    AnyVersion,
    /// Only versions whose ClientHello was measured, e.g. `"26.3.1"`.
    OnlyMeasured(Vec<String>),
}

/// Why a dial is refused before it starts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// No admissible interface (`relay_interface_unresolved`).
    InterfaceUnresolved,
    /// ECH required (`apple_native_ech_unavailable`).
    EchUnavailable,
    /// OS version not measured (`apple_native_os_unmeasured`).
    OsUnmeasured,
    /// The plan is not a TCP plan the OS stack produces as is.
    PlanUnsupported(&'static str),
}

impl Refusal {
    /// Stable code for logs and receipts.
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::InterfaceUnresolved => "relay_interface_unresolved",
            Refusal::EchUnavailable => "apple_native_ech_unavailable",
            Refusal::OsUnmeasured => "apple_native_os_unmeasured",
            Refusal::PlanUnsupported(_) => "apple_native_plan_unsupported",
        }
    }
}

/// Everything one dial needs, checked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Preflight {
    /// The interface to pass to `nw_parameters_require_interface`.
    pub interface: PathInterface,
    /// ALPN to offer, in order; the only TLS option that is set.
    pub alpn: Vec<String>,
}

/// The session's relay interface (`RelayInterface`), found on the current
/// path by name and index, never a tunnel or point-to-point link.
pub fn admit_interface(
    relay: Option<(&str, u32)>,
    path: &[PathInterface],
) -> Result<PathInterface, Refusal> {
    let (name, index) = relay.ok_or(Refusal::InterfaceUnresolved)?;
    if refused_name(name) || index == 0 {
        return Err(Refusal::InterfaceUnresolved);
    }
    let mut found = path.iter().filter(|i| i.name == name && i.index == index);
    match (found.next(), found.next()) {
        (Some(one), None) if !one.point_to_point => Ok(one.clone()),
        _ => Err(Refusal::InterfaceUnresolved),
    }
}

/// The ALPN list of a Safari TCP plan, refusing anything the OS stack would
/// not produce unchanged (a permuted or fixed order, ECH GREASE, QUIC).
pub fn alpn_of(plan: &TlsPlan) -> Result<Vec<String>, Refusal> {
    if plan.transport != Transport::Tcp {
        return Err(Refusal::PlanUnsupported("only TCP is native"));
    }
    if !matches!(plan.hello.extension_order, ExtensionOrder::StackDefault) {
        return Err(Refusal::PlanUnsupported(
            "extension order is not the stack's",
        ));
    }
    if !matches!(plan.hello.ech_grease, EchGreasePlan::Off) {
        return Err(Refusal::PlanUnsupported(
            "ECH GREASE is not available natively",
        ));
    }
    if plan.hello.alpn.is_empty() {
        return Err(Refusal::PlanUnsupported("ALPN is empty"));
    }
    Ok(plan.hello.alpn.clone())
}

/// Whether the running OS version passes the gate.
pub fn admit_os(gate: &OsVersionGate, os_version: &str) -> Result<(), Refusal> {
    match gate {
        OsVersionGate::AnyVersion => Ok(()),
        OsVersionGate::OnlyMeasured(versions) if versions.iter().any(|v| v == os_version) => Ok(()),
        OsVersionGate::OnlyMeasured(_) => Err(Refusal::OsUnmeasured),
    }
}

/// All preflight checks in one place; the first refusal wins.
pub fn preflight(
    plan: &TlsPlan,
    relay: Option<(&str, u32)>,
    path: &[PathInterface],
    ech: EchRequirement,
    gate: &OsVersionGate,
    os_version: &str,
) -> Result<Preflight, Refusal> {
    if ech == EchRequirement::Required {
        return Err(Refusal::EchUnavailable);
    }
    admit_os(gate, os_version)?;
    let alpn = alpn_of(plan)?;
    let interface = admit_interface(relay, path)?;
    Ok(Preflight { interface, alpn })
}

/// After `ready`: the negotiated ALPN is one we offered (an empty answer is
/// refused too: our h2 needs to know the protocol).
pub fn alpn_allowed(offered: &[String], negotiated: Option<&str>) -> bool {
    negotiated.is_some_and(|n| offered.iter().any(|o| o == n))
}

/// After `ready` and on every path change: the connection's path uses
/// exactly the required interface.
pub fn on_required_interface(required: &PathInterface, path_indexes: &[u32]) -> bool {
    !path_indexes.is_empty() && path_indexes.iter().all(|i| *i == required.index)
}
