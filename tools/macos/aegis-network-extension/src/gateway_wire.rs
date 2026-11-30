//! B-06 macOS LAN gateway: the bounded wire formats between the root
//! helper, the provider and the host.
//!
//! Helper -> provider (`gateway-heartbeat`, design §5.2 "Peers", §5.4): the
//! helper dials the provider's existing `NEMachServiceName` listener (the
//! sandboxed provider never dials the helper). One request dictionary holds
//! the usual `frame`, the heartbeat control payload under `gateway` and the
//! admin scope file under `gateway-scope`. The provider re-parses the
//! scope, recomputes its digest, opens its gate only for that scope and
//! answers whether the gate is open and which utun it owns.
//!
//! Host -> helper (`status`, `enable`, `disable`): the host dials the
//! helper's own Mach service `dev.aegis.macos.Gateway`. `enable` carries
//! the scope, an optional issuer capability and the administrator's
//! authorization external form; `disable` carries the form.
//!
//! Every payload is parsed by `gateway_json` (strict, bounded) and every
//! text field is a plain code, so nothing written here needs escaping.
use crate::gateway_json::{field, quoted, Json, Reader};
use crate::gateway_pf::TunnelIdentity;
use crate::gateway_scope::{is_sha256_hex, utun_name, Authority, Ipv4Net, LanGeneration};
use std::net::Ipv4Addr;

/// The heartbeat control payload's maximum size.
pub const MAX_HEARTBEAT_BYTES: usize = 512;
/// The provider's heartbeat lease (B-14's 500 ms kernel lease).
pub const PROVIDER_LEASE_MS: u64 = 500;
/// The helper's heartbeat period.
pub const HEARTBEAT_PERIOD_MS: u64 = 200;
/// The helper's own, slower timeout: no reply this long and it closes.
pub const HELPER_TIMEOUT_MS: u64 = 1_000;

/// A stable code: `[a-z][a-z0-9_:.-]*`, at most 64 bytes.
pub fn stable_code(text: &str) -> bool {
    text.len() <= 64
        && text.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_:.-".contains(&b))
}

impl LanGeneration {
    /// The inverse of `key`: `bridgeN:index:a.b.c.d/p`.
    pub fn parse_key(text: &str) -> Result<Self, &'static str> {
        let mut parts = text.splitn(3, ':');
        let (Some(name), Some(index), Some(address)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err("lan_key_malformed");
        };
        if !crate::gateway_scope::sharing_bridge(name) {
            return Err("lan_key_malformed");
        }
        let index = crate::gateway_json::canonical_decimal(index, u32::MAX)
            .filter(|i| *i != 0)
            .ok_or("lan_key_malformed")?;
        let (host, prefix) = address.split_once('/').ok_or("lan_key_malformed")?;
        let prefix =
            crate::gateway_json::canonical_decimal(prefix, 32).ok_or("lan_key_malformed")?;
        let address: Ipv4Addr = Ipv4Net::parse(&format!("{host}/32"))
            .map_err(|_| "lan_key_malformed")?
            .network();
        let subnet = Ipv4Net::containing(address, prefix as u8).ok_or("lan_key_malformed")?;
        let lan = Self {
            name: name.to_owned(),
            index,
            address,
            subnet,
        };
        (lan.key() == text)
            .then_some(lan)
            .ok_or("lan_key_malformed")
    }
}

impl TunnelIdentity {
    /// The inverse of `key`: `utunN:index:mtu`.
    pub fn parse_key(text: &str) -> Result<Self, &'static str> {
        let mut parts = text.split(':');
        let (Some(name), Some(index), Some(mtu), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("tunnel_key_malformed");
        };
        let tunnel = Self {
            name: name.to_owned(),
            index: crate::gateway_json::canonical_decimal(index, u32::MAX)
                .ok_or("tunnel_key_malformed")?,
            mtu: crate::gateway_json::canonical_decimal(mtu, 65_535)
                .ok_or("tunnel_key_malformed")? as u16,
        };
        tunnel.admitted()?;
        Ok(tunnel)
    }
}

// ---------------------------------------------------------------------------
// Helper -> provider

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeartbeatMode {
    /// Keep (or open) the gate for this scope.
    Admit,
    /// Forget the scope only after a completed, verified opt-out.
    Close,
    /// Keep gateway mode enabled, but revoke all forwarding admission.
    Hold,
}

impl HeartbeatMode {
    pub const fn token(self) -> &'static str {
        match self {
            Self::Admit => "admit",
            Self::Close => "close",
            Self::Hold => "hold",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeartbeatRequest {
    pub mode: HeartbeatMode,
    /// Strictly increasing per helper process; the reply echoes it.
    pub seq: u64,
    /// The scope's digest; the provider recomputes it from `gateway-scope`.
    pub scope_sha256: String,
    /// `LanGeneration::key` of the admitted bridge.
    pub lan: String,
}

impl HeartbeatRequest {
    /// No scope is needed to reconcile a verified-absent journal. Only the
    /// code-signing-pinned root helper may send this sentinel.
    pub fn off() -> Self {
        Self {
            mode: HeartbeatMode::Close,
            seq: 0,
            scope_sha256: "0".repeat(64),
            lan: String::new(),
        }
    }

    /// An unreadable journal cannot supply a scope; closing needs none.
    pub fn hold() -> Self {
        Self {
            mode: HeartbeatMode::Hold,
            ..Self::off()
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        format!(
            "{{\"lan\":\"{}\",\"mode\":\"{}\",\"scope_sha256\":\"{}\",\"seq\":{}}}",
            self.lan,
            self.mode.token(),
            self.scope_sha256,
            self.seq
        )
        .into_bytes()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_HEARTBEAT_BYTES {
            return Err("heartbeat_oversized");
        }
        let value = Reader::parse(bytes).map_err(|_| "heartbeat_malformed")?;
        let fields = value
            .object(&["lan", "mode", "scope_sha256", "seq"])
            .ok_or("heartbeat_malformed")?;
        let mode = match field(fields, "mode").str() {
            Some("admit") => HeartbeatMode::Admit,
            Some("close") => HeartbeatMode::Close,
            Some("hold") => HeartbeatMode::Hold,
            _ => return Err("heartbeat_malformed"),
        };
        let scope_sha256 = field(fields, "scope_sha256")
            .str()
            .filter(|d| is_sha256_hex(d))
            .ok_or("heartbeat_malformed")?
            .to_owned();
        let lan = field(fields, "lan").str().ok_or("heartbeat_malformed")?;
        if !(matches!(mode, HeartbeatMode::Close | HeartbeatMode::Hold)
            && lan.is_empty()
            && scope_sha256 == "0".repeat(64))
        {
            LanGeneration::parse_key(lan)?;
        }
        let request = Self {
            mode,
            seq: field(fields, "seq").int().ok_or("heartbeat_malformed")?,
            scope_sha256,
            lan: lan.to_owned(),
        };
        // Only the canonical spelling: no reader can see another request.
        if request.encode() != bytes {
            return Err("heartbeat_noncanonical");
        }
        Ok(request)
    }
}

/// The provider's answer to one heartbeat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeartbeatReport {
    /// The gate admits LAN sources now: session Ready under a live ACK
    /// lease, scope admitted, heartbeat fresh.
    pub gate_open: bool,
    /// Why the gate is open or closed (a stable code).
    pub reason: String,
    pub seq: u64,
    /// The provider's own utun, when it has one.
    pub tunnel: Option<TunnelIdentity>,
    /// Who admitted the scope, once admitted.
    pub authority: Option<Authority>,
}

impl HeartbeatReport {
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::json!({
            "gate_open": self.gate_open,
            "reason": self.reason,
            "seq": self.seq,
            "tunnel": self.tunnel.as_ref().map(|t| serde_json::json!({
                "name": t.name,
                "index": t.index,
                "mtu": t.mtu,
            })),
            "authority": self.authority.map(Authority::token),
        })
    }

    pub fn from_value(value: &serde_json::Value) -> Option<Self> {
        let object = value.as_object()?;
        let keys = ["gate_open", "reason", "seq", "tunnel", "authority"];
        if object.len() != keys.len() || !keys.iter().all(|k| object.contains_key(*k)) {
            return None;
        }
        let tunnel = match &object["tunnel"] {
            serde_json::Value::Null => None,
            serde_json::Value::Object(t) if t.len() == 3 => {
                let tunnel = TunnelIdentity {
                    name: t.get("name")?.as_str().filter(|n| utun_name(n))?.to_owned(),
                    index: u32::try_from(t.get("index")?.as_u64()?).ok()?,
                    mtu: u16::try_from(t.get("mtu")?.as_u64()?).ok()?,
                };
                tunnel.admitted().ok()?;
                Some(tunnel)
            }
            _ => return None,
        };
        let authority = match &object["authority"] {
            serde_json::Value::Null => None,
            serde_json::Value::String(text) => Some(match text.as_str() {
                "local_administrator" => Authority::LocalAdministrator,
                "issuer_signed" => Authority::IssuerSigned,
                _ => return None,
            }),
            _ => return None,
        };
        let report = Self {
            gate_open: object["gate_open"].as_bool()?,
            reason: object["reason"]
                .as_str()
                .filter(|c| stable_code(c))?
                .to_owned(),
            seq: object["seq"].as_u64()?,
            tunnel,
            authority,
        };
        // An open gate always names its utun and authority.
        if report.gate_open && (report.tunnel.is_none() || report.authority.is_none()) {
            return None;
        }
        Some(report)
    }
}

// ---------------------------------------------------------------------------
// Host -> helper

pub const HELPER_SCHEMA: &str = "aegis-gateway-helper-v1";
/// The helper's Mach service (launchd plist `MachServices`).
pub const HELPER_MACH_SERVICE: &str = "dev.aegis.macos.Gateway";
pub const MAX_HELPER_FRAME_BYTES: usize = 256;
pub const MAX_HELPER_REPLY_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelperVerb {
    Status,
    /// Carries `scope`, optional `capability` and `approval`.
    Enable,
    /// Carries `approval`.
    Disable,
}

impl HelperVerb {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Enable => "enable",
            Self::Disable => "disable",
        }
    }
    pub fn requires_approval(self) -> bool {
        !matches!(self, Self::Status)
    }
}

pub fn encode_helper_request(verb: HelperVerb) -> Vec<u8> {
    format!(
        "{{\"schema\":\"{HELPER_SCHEMA}\",\"verb\":\"{}\"}}",
        verb.name()
    )
    .into_bytes()
}

pub fn decode_helper_request(bytes: &[u8]) -> Result<HelperVerb, &'static str> {
    if bytes.len() > MAX_HELPER_FRAME_BYTES {
        return Err("request_oversized");
    }
    let verb = [HelperVerb::Status, HelperVerb::Enable, HelperVerb::Disable]
        .into_iter()
        .find(|verb| encode_helper_request(*verb) == bytes)
        .ok_or("request_malformed")?;
    Ok(verb)
}

/// The helper's state as `status` reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperStatus {
    /// `off`, `closed`, `admitted`, `locked` or `retiring`.
    pub state: String,
    pub reason: String,
    pub scope_sha256: Option<String>,
    pub authority: Option<Authority>,
    pub lan: Option<String>,
    pub clients: Vec<String>,
    pub tunnel: Option<String>,
    pub kernel_build: String,
    /// `candidate`, `tested` or `not_allowlisted`.
    pub build_status: String,
    pub forwarding_v4: u8,
    pub forwarding_v6: u8,
    pub pf_enabled: bool,
    pub tamper: u64,
    /// MAC scope applies only on visible physical members (§5.5).
    pub mac_scope_enforceable: bool,
}

const STATES: [&str; 5] = ["off", "closed", "admitted", "locked", "retiring"];
const BUILD_STATUSES: [&str; 3] = ["candidate", "tested", "not_allowlisted"];

fn plain(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 128
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_:./-".contains(&b))
}

fn optional_json(value: &Option<String>) -> Option<String> {
    match value {
        None => Some("null".into()),
        Some(text) if plain(text) => quoted(text),
        Some(_) => None,
    }
}

impl HelperStatus {
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        let bad = "status_unencodable";
        if !STATES.contains(&self.state.as_str())
            || !stable_code(&self.reason)
            || !plain(&self.kernel_build)
            || !BUILD_STATUSES.contains(&self.build_status.as_str())
            || self.clients.len() > crate::gateway_scope::MAX_CLIENT_CIDRS
            || self.clients.iter().any(|c| Ipv4Net::parse(c).is_err())
            || self.forwarding_v4 > 1
            || self.forwarding_v6 > 1
        {
            return Err(bad);
        }
        let clients = self
            .clients
            .iter()
            .map(|c| format!("\"{c}\""))
            .collect::<Vec<_>>()
            .join(",");
        let text = format!(
            "{{\"schema\":\"{HELPER_SCHEMA}\",\"verb\":\"status\",\"report\":{{\"authority\":{},\"build_status\":\"{}\",\"clients\":[{clients}],\"forwarding\":{{\"v4\":{},\"v6\":{}}},\"kernel_build\":\"{}\",\"lan\":{},\"mac_scope_enforceable\":{},\"pf_enabled\":{},\"reason\":\"{}\",\"scope_sha256\":{},\"state\":\"{}\",\"tamper\":{},\"tunnel\":{}}}}}",
            self.authority.map_or("null".into(), |a| format!("\"{}\"", a.token())),
            self.build_status,
            self.forwarding_v4,
            self.forwarding_v6,
            self.kernel_build,
            optional_json(&self.lan).ok_or(bad)?,
            self.mac_scope_enforceable,
            self.pf_enabled,
            self.reason,
            optional_json(&self.scope_sha256).ok_or(bad)?,
            self.state,
            self.tamper,
            optional_json(&self.tunnel).ok_or(bad)?,
        );
        (text.len() <= MAX_HELPER_REPLY_BYTES)
            .then(|| text.into_bytes())
            .ok_or(bad)
    }

    fn decode_report(report: &Json) -> Option<Self> {
        let fields = report.object(&[
            "authority",
            "build_status",
            "clients",
            "forwarding",
            "kernel_build",
            "lan",
            "mac_scope_enforceable",
            "pf_enabled",
            "reason",
            "scope_sha256",
            "state",
            "tamper",
            "tunnel",
        ])?;
        let optional = |key: &str| -> Option<Option<String>> {
            match field(fields, key) {
                Json::Null => Some(None),
                Json::Str(text) if plain(text) => Some(Some(text.clone())),
                _ => None,
            }
        };
        let forwarding = field(fields, "forwarding").object(&["v4", "v6"])?;
        let bit = |key| {
            field(forwarding, key)
                .int()
                .filter(|v| *v <= 1)
                .map(|v| v as u8)
        };
        let authority = match optional("authority")? {
            None => None,
            Some(text) => Some(match text.as_str() {
                "local_administrator" => Authority::LocalAdministrator,
                "issuer_signed" => Authority::IssuerSigned,
                _ => return None,
            }),
        };
        let scope_sha256 = match field(fields, "scope_sha256") {
            Json::Null => None,
            Json::Str(digest) if is_sha256_hex(digest) => Some(digest.clone()),
            _ => return None,
        };
        let status = Self {
            state: field(fields, "state")
                .str()
                .filter(|s| STATES.contains(s))?
                .to_owned(),
            reason: field(fields, "reason")
                .str()
                .filter(|c| stable_code(c))?
                .to_owned(),
            scope_sha256,
            authority,
            lan: optional("lan")?,
            clients: field(fields, "clients")
                .list()?
                .iter()
                .map(|c| {
                    c.str()
                        .filter(|c| Ipv4Net::parse(c).is_ok())
                        .map(str::to_owned)
                })
                .collect::<Option<Vec<_>>>()?,
            tunnel: optional("tunnel")?,
            kernel_build: field(fields, "kernel_build")
                .str()
                .filter(|t| plain(t))?
                .to_owned(),
            build_status: field(fields, "build_status")
                .str()
                .filter(|s| BUILD_STATUSES.contains(s))?
                .to_owned(),
            forwarding_v4: bit("v4")?,
            forwarding_v6: bit("v6")?,
            pf_enabled: field(fields, "pf_enabled").bool()?,
            tamper: field(fields, "tamper").int()?,
            mac_scope_enforceable: field(fields, "mac_scope_enforceable").bool()?,
        };
        Some(status)
    }
}

/// One helper reply: a status report, or a refusal code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelperReply {
    Status(HelperStatus),
    Refused(String),
}

pub fn encode_helper_refusal(code: &str) -> Vec<u8> {
    let code = if stable_code(code) { code } else { "refused" };
    format!("{{\"schema\":\"{HELPER_SCHEMA}\",\"refused\":\"{code}\"}}").into_bytes()
}

/// Every verb answers with the helper's status after it ran (or a
/// refusal), so a host never needs a second round trip.
pub fn decode_helper_reply(bytes: &[u8]) -> Result<HelperReply, &'static str> {
    if bytes.len() > MAX_HELPER_REPLY_BYTES {
        return Err("reply_oversized");
    }
    let value = Reader::parse(bytes).map_err(|_| "reply_malformed")?;
    if let Some(fields) = value.object(&["schema", "refused"]) {
        if field(fields, "schema").str() != Some(HELPER_SCHEMA) {
            return Err("schema_mismatch");
        }
        let code = field(fields, "refused")
            .str()
            .filter(|c| stable_code(c))
            .ok_or("reply_malformed")?;
        return Ok(HelperReply::Refused(code.to_owned()));
    }
    let fields = value
        .object(&["schema", "verb", "report"])
        .ok_or("reply_malformed")?;
    if field(fields, "schema").str() != Some(HELPER_SCHEMA) {
        return Err("schema_mismatch");
    }
    if field(fields, "verb").str() != Some("status") {
        return Err("reply_verb_mismatch");
    }
    HelperStatus::decode_report(field(fields, "report"))
        .map(HelperReply::Status)
        .ok_or("reply_malformed")
}

#[cfg(test)]
#[path = "gateway_wire_tests.rs"]
mod tests;
