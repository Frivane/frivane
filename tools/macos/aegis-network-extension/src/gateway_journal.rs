//! B-06 macOS LAN gateway, step G4: the helper's journal.
//!
//! The journal is the helper's only durable state besides the admin scope.
//! It lives next to the scope in `/Library/Application Support/AEGIS/`
//! (root-owned, 0644, no secret) and records what the helper owns so that
//! any start, after a crash at any point, resumes CLOSED first (design
//! §5.2 items 2 and 7, §5.7):
//!
//! - no journal: OFF. The helper changes nothing (MA01).
//! - `closed` or `admitted`: re-render CLOSED before anything else; a
//!   recorded `admitted` is never trusted after a start, because the utun
//!   it names may be gone or reused.
//! - `retiring`: finish the opt-out (every step is idempotent).
//! - unreadable: LOCKED. The helper flushes its anchor (no `route-to` may
//!   outlive the record of which utun it targets) and holds forwarding at
//!   0 until an administrator opts in again or opts out.
//!
//! The write order makes every crash point safe: the journal is written
//! *before* the first pf or sysctl change of an opt-in (so the forwarding
//! baseline is never lost) and *before* ADMITTED rules load (intent); a
//! close loads CLOSED first and journals after.
use crate::gateway_json::{field, quoted, Json, Reader};
use crate::gateway_scope::{is_sha256_hex, Authority};

pub const JOURNAL_SCHEMA: &str = "aegis_macos_gateway_journal_v2";
// App versions are deliberately not admission authority. The original v1
// fields carry enough ownership/baseline information to re-render and verify
// CLOSED; the first successful write migrates them to v2. Unknown layouts
// stay LOCKED and require administrator re-enablement, never guessed fields.
const LEGACY_SCHEMA: &str = "aegis_macos_gateway_journal_v1";
/// A journal is small; anything larger is refused unread.
pub const MAX_JOURNAL_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalState {
    Closed,
    Admitted,
    Retiring,
}

impl JournalState {
    pub const fn token(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Admitted => "admitted",
            Self::Retiring => "retiring",
        }
    }
    fn parse(text: &str) -> Option<Self> {
        match text {
            "closed" => Some(Self::Closed),
            "admitted" => Some(Self::Admitted),
            "retiring" => Some(Self::Retiring),
            _ => None,
        }
    }
}

/// `net.inet.ip.forwarding` and `net.inet6.ip6.forwarding`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forwarding {
    pub v4: u8,
    pub v6: u8,
}

impl Forwarding {
    pub const OFF: Forwarding = Forwarding { v4: 0, v6: 0 };
    pub const ON: Forwarding = Forwarding { v4: 1, v6: 1 };
    pub fn held(self) -> bool {
        self == Self::OFF
    }
}

/// The value opt-out restores (§5.2 item 7): the recorded baseline, or on
/// for a family Internet Sharing or vmnet still needs (a sharing bridge is
/// still up; InternetSharing set it to 1 when it started).
pub fn restored_forwarding(baseline: Forwarding, sharing_active: bool) -> Forwarding {
    if sharing_active {
        Forwarding {
            v4: 1,
            v6: baseline.v6,
        }
    } else {
        baseline
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Journal {
    pub state: JournalState,
    pub scope_sha256: String,
    pub authority: Authority,
    /// `kern.osversion` when the scope was admitted.
    pub kernel_build: String,
    /// Forwarding before the helper's first change.
    pub baseline: Forwarding,
    /// The `pfctl -E` reference this helper holds, once taken.
    pub pf_token: Option<u64>,
    /// `LanGeneration::key` of the admitted bridge.
    pub lan: Option<String>,
    /// `TunnelIdentity::key` while ADMITTED (intent, written before load).
    pub tunnel: Option<String>,
    /// SHA-256 of the last anchor text loaded.
    pub rules_sha256: Option<String>,
    /// The last close or lock reason (a stable code).
    pub reason: String,
    /// Incremented on every write.
    pub sequence: u64,
    /// Tamper events re-asserted so far.
    pub tamper: u64,
}

fn code_ok(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 128
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_:./-".contains(&b))
}

fn authority_token(authority: Authority) -> &'static str {
    authority.token()
}

fn parse_authority(text: &str) -> Option<Authority> {
    match text {
        "local_administrator" => Some(Authority::LocalAdministrator),
        "issuer_signed" => Some(Authority::IssuerSigned),
        _ => None,
    }
}

const KEYS: [&str; 13] = [
    "schema",
    "state",
    "scope_sha256",
    "authority",
    "kernel_build",
    "baseline",
    "pf_token",
    "lan",
    "tunnel",
    "rules_sha256",
    "reason",
    "sequence",
    "tamper",
];

impl Journal {
    /// Canonical JSON (sorted keys, no whitespace). Refused when a text
    /// field is not a plain code, so nothing written needs escaping.
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        let optional = |value: &Option<String>| -> Result<String, &'static str> {
            match value {
                None => Ok("null".into()),
                Some(text) if code_ok(text) => quoted(text).ok_or("journal_field_invalid"),
                Some(_) => Err("journal_field_invalid"),
            }
        };
        for text in [&self.kernel_build, &self.reason] {
            if !code_ok(text) {
                return Err("journal_field_invalid");
            }
        }
        if !is_sha256_hex(&self.scope_sha256)
            || self
                .rules_sha256
                .as_deref()
                .is_some_and(|d| !is_sha256_hex(d))
            || self.baseline.v4 > 1
            || self.baseline.v6 > 1
        {
            return Err("journal_field_invalid");
        }
        let text = format!(
            "{{\"authority\":\"{}\",\"baseline\":{{\"v4\":{},\"v6\":{}}},\"kernel_build\":\"{}\",\"lan\":{},\"pf_token\":{},\"reason\":\"{}\",\"rules_sha256\":{},\"schema\":\"{JOURNAL_SCHEMA}\",\"scope_sha256\":\"{}\",\"sequence\":{},\"state\":\"{}\",\"tamper\":{},\"tunnel\":{}}}",
            authority_token(self.authority),
            self.baseline.v4,
            self.baseline.v6,
            self.kernel_build,
            optional(&self.lan)?,
            self.pf_token.map_or("null".into(), |t| t.to_string()),
            self.reason,
            optional(&self.rules_sha256)?,
            self.scope_sha256,
            self.sequence,
            self.state.token(),
            self.tamper,
            optional(&self.tunnel)?,
        );
        if text.len() > MAX_JOURNAL_BYTES {
            return Err("journal_oversized");
        }
        Ok(text.into_bytes())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_JOURNAL_BYTES {
            return Err("journal_oversized");
        }
        let value = Reader::parse(bytes).map_err(|_| "journal_malformed")?;
        let fields = value.object(&KEYS).ok_or("journal_fields")?;
        let text = |key: &str| field(fields, key).str();
        let optional = |key: &str| -> Result<Option<String>, &'static str> {
            match field(fields, key) {
                Json::Null => Ok(None),
                Json::Str(text) if code_ok(text) => Ok(Some(text.clone())),
                _ => Err("journal_field_invalid"),
            }
        };
        if !matches!(text("schema"), Some(JOURNAL_SCHEMA | LEGACY_SCHEMA)) {
            return Err("journal_schema_unsupported");
        }
        let state = text("state")
            .and_then(JournalState::parse)
            .ok_or("journal_field_invalid")?;
        let scope_sha256 = text("scope_sha256")
            .filter(|d| is_sha256_hex(d))
            .ok_or("journal_field_invalid")?
            .to_owned();
        let authority = text("authority")
            .and_then(parse_authority)
            .ok_or("journal_field_invalid")?;
        let kernel_build = text("kernel_build")
            .filter(|t| code_ok(t))
            .ok_or("journal_field_invalid")?
            .to_owned();
        let baseline = field(fields, "baseline")
            .object(&["v4", "v6"])
            .and_then(|b| {
                let bit = |key| field(b, key).int().filter(|v| *v <= 1).map(|v| v as u8);
                Some(Forwarding {
                    v4: bit("v4")?,
                    v6: bit("v6")?,
                })
            })
            .ok_or("journal_field_invalid")?;
        let pf_token = match field(fields, "pf_token") {
            Json::Null => None,
            Json::Int(token) if *token != 0 => Some(*token),
            _ => return Err("journal_field_invalid"),
        };
        let rules_sha256 = optional("rules_sha256")?;
        if rules_sha256.as_deref().is_some_and(|d| !is_sha256_hex(d)) {
            return Err("journal_field_invalid");
        }
        let journal = Self {
            state,
            scope_sha256,
            authority,
            kernel_build,
            baseline,
            pf_token,
            lan: optional("lan")?,
            tunnel: optional("tunnel")?,
            rules_sha256,
            reason: text("reason")
                .filter(|t| code_ok(t))
                .ok_or("journal_field_invalid")?
                .to_owned(),
            sequence: field(fields, "sequence")
                .int()
                .ok_or("journal_field_invalid")?,
            tamper: field(fields, "tamper")
                .int()
                .ok_or("journal_field_invalid")?,
        };
        // A tunnel is recorded only with ADMITTED intent.
        if journal.tunnel.is_some() && journal.state != JournalState::Admitted {
            return Err("journal_tunnel_without_admission");
        }
        Ok(journal)
    }
}

/// What a helper start does with the journal it finds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resume {
    /// No journal: OFF, no change at all.
    Off,
    /// CLOSED or ADMITTED: CLOSED first, whatever was recorded.
    Close(Journal),
    /// RETIRING: finish the opt-out.
    Retire(Journal),
    /// Unreadable: flush the anchor, hold forwarding at 0, wait for an
    /// administrator.
    Lock(&'static str),
}

pub fn resume(bytes: Option<&[u8]>) -> Resume {
    let Some(bytes) = bytes else {
        return Resume::Off;
    };
    match Journal::decode(bytes) {
        Ok(journal) if journal.state == JournalState::Retiring => Resume::Retire(journal),
        Ok(journal) => Resume::Close(journal),
        Err(code) => Resume::Lock(code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn sample() -> Journal {
        Journal {
            state: JournalState::Admitted,
            scope_sha256: "500f39ead5bec5ff4587a98ef9e307b7698cd789885e79ada3b16aa39bee0d98".into(),
            authority: Authority::LocalAdministrator,
            kernel_build: "25D2128".into(),
            baseline: Forwarding { v4: 1, v6: 0 },
            pf_token: Some(12_345_678_901_234_567_890),
            lan: Some("bridge100:23:192.168.64.1/24".into()),
            tunnel: Some("utun6:31:1280".into()),
            rules_sha256: Some("a".repeat(64)),
            reason: "provider_gate_open".into(),
            sequence: 7,
            tamper: 2,
        }
    }

    #[test]
    fn gateway_journal_round_trips_canonically() {
        let journal = sample();
        let bytes = journal.encode().unwrap();
        assert_eq!(Journal::decode(&bytes), Ok(journal.clone()));
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            "{\"authority\":\"local_administrator\",\"baseline\":{\"v4\":1,\"v6\":0},\"kernel_build\":\"25D2128\",\"lan\":\"bridge100:23:192.168.64.1/24\",\"pf_token\":12345678901234567890,\"reason\":\"provider_gate_open\",\"rules_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"schema\":\"aegis_macos_gateway_journal_v2\",\"scope_sha256\":\"500f39ead5bec5ff4587a98ef9e307b7698cd789885e79ada3b16aa39bee0d98\",\"sequence\":7,\"state\":\"admitted\",\"tamper\":2,\"tunnel\":\"utun6:31:1280\"}"
        );
        let mut closed = journal;
        closed.state = JournalState::Closed;
        closed.tunnel = None;
        closed.pf_token = None;
        closed.lan = None;
        closed.rules_sha256 = None;
        closed.authority = Authority::IssuerSigned;
        assert_eq!(Journal::decode(&closed.encode().unwrap()), Ok(closed));
    }

    #[test]
    fn gateway_journal_refuses_malformed_records() {
        let good = String::from_utf8(sample().encode().unwrap()).unwrap();
        let cases = [
            (
                good.replace(
                    "aegis_macos_gateway_journal_v2",
                    "aegis_macos_gateway_journal_v99",
                ),
                "journal_schema_unsupported",
            ),
            (
                good.replace("\"admitted\"", "\"open\""),
                "journal_field_invalid",
            ),
            (
                good.replace("local_administrator", "root"),
                "journal_field_invalid",
            ),
            (
                good.replace("\"v4\":1", "\"v4\":2"),
                "journal_field_invalid",
            ),
            (
                good.replace("12345678901234567890", "0"),
                "journal_field_invalid",
            ),
            (
                good.replace("12345678901234567890", "\"7\""),
                "journal_field_invalid",
            ),
            (
                good.replace("500f39ea", "500F39EA"),
                "journal_field_invalid",
            ),
            (good.replace("\"tamper\":2,", ""), "journal_fields"),
            (
                good.replace("\"tamper\":2,", "\"tamper\":2,\"extra\":1,"),
                "journal_fields",
            ),
            (
                good.replace("\"provider_gate_open\"", "\"bad reason\""),
                "journal_field_invalid",
            ),
            (
                good.replace("\"provider_gate_open\"", "\"\""),
                "journal_field_invalid",
            ),
            (
                good.replace("\"state\":\"admitted\"", "\"state\":\"closed\""),
                "journal_tunnel_without_admission",
            ),
            (good[..good.len() - 1].to_owned(), "journal_malformed"),
            (String::new(), "journal_malformed"),
        ];
        for (text, code) in cases {
            assert_eq!(Journal::decode(text.as_bytes()), Err(code), "{text}");
        }
        assert_eq!(
            Journal::decode(&vec![b' '; MAX_JOURNAL_BYTES + 1]),
            Err("journal_oversized")
        );
        let mut bad = sample();
        bad.reason = "a\"b".into();
        assert_eq!(bad.encode(), Err("journal_field_invalid"));
        let mut bad = sample();
        bad.lan = Some("bridge100 x".into());
        assert_eq!(bad.encode(), Err("journal_field_invalid"));
    }

    #[test]
    fn gateway_journal_resume_is_closed_first() {
        assert_eq!(resume(None), Resume::Off);
        let admitted = sample();
        let bytes = admitted.encode().unwrap();
        assert_eq!(resume(Some(&bytes)), Resume::Close(admitted.clone()));
        let mut closed = admitted.clone();
        closed.state = JournalState::Closed;
        closed.tunnel = None;
        assert_eq!(
            resume(Some(&closed.encode().unwrap())),
            Resume::Close(closed.clone())
        );
        let mut retiring = closed;
        retiring.state = JournalState::Retiring;
        assert_eq!(
            resume(Some(&retiring.encode().unwrap())),
            Resume::Retire(retiring)
        );
        assert_eq!(resume(Some(b"{")), Resume::Lock("journal_malformed"));
        assert_eq!(resume(Some(b"")), Resume::Lock("journal_malformed"));
    }

    #[test]
    fn gateway_forwarding_restore_follows_sharing() {
        let baseline = Forwarding { v4: 0, v6: 0 };
        assert_eq!(restored_forwarding(baseline, false), Forwarding::OFF);
        assert_eq!(
            restored_forwarding(baseline, true),
            Forwarding { v4: 1, v6: 0 }
        );
        assert_eq!(restored_forwarding(Forwarding::ON, false), Forwarding::ON);
        assert!(Forwarding::OFF.held());
        assert!(!Forwarding { v4: 0, v6: 1 }.held());
    }
}
