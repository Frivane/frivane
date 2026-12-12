//! v39 (B-06 menu-bar app, source only): the masked "Copy Diagnostics"
//! report and the menu app's bounded event log.
//!
//! The report is built from allow-listed fields of the menu's observation
//! (codes, counts, states, times), never from a key, certificate, invitation,
//! bundle file, path or provider JSON. The whole text then passes `mask`
//! anyway, so a code or event line that ever carried one is still masked:
//! IP addresses keep only their first label, user names in paths, UUIDs,
//! long hex and base64-like runs, e-mail addresses, PEM blocks and the
//! values of secret-looking keys are replaced.
//!
//! The Desktop file ("Save Diagnostics…") is a smaller allow-list: app
//! version and build, macOS version, architecture, the extension, `--status`,
//! `--filter-status`, the certificate's `state`, `not_after` and `renew_at`,
//! and the last 50 tunnel and carrier events the menu ran (connect, refusal,
//! carrier refusal, disconnect, emergency stop, status failure, and the
//! reason). The file does not mask arbitrary text. Each value is a state
//! or an error code from a closed list, or a number or a date in a known
//! field. Anything else is replaced entirely by `<скрыто>`. A device id is
//! only the first four characters of its SHA-256. The file is created with
//! `O_CREAT|O_EXCL|O_NOFOLLOW` and an existing name, including a symlink, is
//! left untouched.

use crate::menu_model::{friendly_utc, ExtensionState, FilterView, MenuView, Observation, Probe};
use crate::provider_xpc::{utc_text, CertStatusReport, StatusReport};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Keys whose values are always replaced (`key=value` and `"key": "value"`).
const SECRET_KEYS: [&str; 10] = [
    "token",
    "secret",
    "password",
    "passwd",
    "invitation",
    "credential",
    "key",
    "private_key",
    "authorization",
    "cookie",
];

fn secret_key(name: &str) -> bool {
    let name = name.trim_matches('"').to_ascii_lowercase();
    SECRET_KEYS.contains(&name.as_str())
        || [
            "_token",
            "_secret",
            "_password",
            "_key",
            "_invitation",
            "_credential",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

/// Mask everything in `text` that could identify a key, a token, an
/// invitation, a person or a full IP address. Idempotent.
pub fn mask(text: &str) -> String {
    let text = mask_pem(text);
    let mut out = String::with_capacity(text.len());
    for (index, line) in text.split('\n').enumerate() {
        if index > 0 {
            out.push('\n');
        }
        let line = mask_secret_values(line);
        let line = mask_json_secrets(&line);
        let line = mask_emails(&line);
        let line = mask_paths(&line);
        let line = mask_uuids(&line);
        let line = mask_ipv4(&line);
        let line = mask_ipv6(&line);
        let line = mask_hex(&line);
        let line = mask_base64(&line);
        out.push_str(&line);
    }
    out
}

fn mask_pem(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN") {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        // The block ends after the dashes that close its END line.
        let end = after.find("-----END").and_then(|end| {
            let tail = &after[end + 8..];
            tail.find("-----").map(|close| end + 8 + close + 5)
        });
        out.push_str("<pem redacted>");
        match end {
            Some(end) => rest = &after[end..],
            None => {
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// `key=value` words whose key looks secret: the value is replaced.
fn mask_secret_values(line: &str) -> String {
    line.split(' ')
        .map(|word| match word.split_once('=') {
            Some((key, value)) if !value.is_empty() && secret_key(key) => {
                format!("{key}=<redacted>")
            }
            _ => word.to_owned(),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// `"key": "value"` with a secret-looking key: the string is replaced.
fn mask_json_secrets(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    loop {
        // A quoted name followed by a colon and a quoted value.
        let Some(open) = rest.find('"') else {
            out.push_str(rest);
            return out;
        };
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('"') else {
            out.push_str(rest);
            return out;
        };
        let name = &after_open[..close];
        let tail = &after_open[close + 1..];
        let trimmed = tail.trim_start();
        let is_member = trimmed.starts_with(':');
        out.push_str(&rest[..open + 1 + close + 1]);
        if is_member && secret_key(name) {
            let value = trimmed[1..].trim_start();
            if let Some(value_body) = value.strip_prefix('"') {
                if let Some(value_end) = value_body.find('"') {
                    let skipped = tail.len() - value.len();
                    out.push_str(&tail[..skipped]);
                    out.push_str("\"<redacted>\"");
                    rest = &value_body[value_end + 1..];
                    continue;
                }
            }
        }
        rest = tail;
    }
}

/// Replace every maximal run of chars accepted by `accept` for which
/// `replace` returns a replacement.
fn map_runs(
    line: &str,
    accept: impl Fn(char) -> bool,
    replace: impl Fn(&str) -> Option<String>,
) -> String {
    let mut out = String::with_capacity(line.len());
    let mut run_start: Option<usize> = None;
    let flush = |out: &mut String, run: &str| match replace(run) {
        Some(replacement) => out.push_str(&replacement),
        None => out.push_str(run),
    };
    for (index, ch) in line.char_indices() {
        if accept(ch) {
            run_start.get_or_insert(index);
        } else {
            if let Some(start) = run_start.take() {
                flush(&mut out, &line[start..index]);
            }
            out.push(ch);
        }
    }
    if let Some(start) = run_start {
        flush(&mut out, &line[start..]);
    }
    out
}

fn mask_emails(line: &str) -> String {
    map_runs(
        line,
        |c| c.is_ascii_alphanumeric() || "._%+-@".contains(c),
        |run| {
            let (local, domain) = run.split_once('@')?;
            (!local.is_empty() && domain.contains('.') && !domain.starts_with('.'))
                .then(|| "<email>".to_owned())
        },
    )
}

/// The user name after `/Users/` and the per-user part of
/// `/var/folders/` are replaced.
fn mask_paths(line: &str) -> String {
    let line = mask_path_segments(line, "/Users/", 1, "<user>");
    mask_path_segments(&line, "/var/folders/", 2, "<tmp>")
}

/// Replace the `count` path segments after each `marker` with `label`.
/// `/Users/Shared` names nobody and is kept.
fn mask_path_segments(line: &str, marker: &str, count: usize, label: &str) -> String {
    let stop = |c: char| c == '/' || c.is_whitespace() || c == '"' || c == '\'';
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(at) = rest.find(marker) {
        let (before, after) = rest.split_at(at + marker.len());
        out.push_str(before);
        if let Some(masked) = after.strip_prefix(label) {
            out.push_str(label);
            rest = masked;
            continue;
        }
        let mut end = 0;
        for segment in 0..count {
            end += after[end..].find(stop).unwrap_or(after.len() - end);
            if segment + 1 < count && after[end..].starts_with('/') {
                end += 1;
            } else {
                break;
            }
        }
        let taken = after[..end].trim_end_matches('/');
        if taken.is_empty() || taken == "Shared" {
            rest = after;
        } else {
            out.push_str(label);
            rest = &after[taken.len()..];
        }
    }
    out.push_str(rest);
    out
}

fn is_hex(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn mask_uuids(line: &str) -> String {
    map_runs(
        line,
        |c| c.is_ascii_hexdigit() || c == '-',
        |run| {
            let groups: Vec<&str> = run.split('-').collect();
            (groups.len() == 5
                && groups.iter().map(|g| g.len()).eq([8, 4, 4, 4, 12])
                && groups.iter().all(|g| is_hex(g)))
            .then(|| format!("<uuid {}…>", &run[..4]))
        },
    )
}

fn mask_ipv4(line: &str) -> String {
    map_runs(
        line,
        |c| c.is_ascii_digit() || c == '.',
        |run| {
            // A dotted quad possibly followed by more dots (end of a
            // sentence): mask the quad, keep the rest.
            let quad_end = run
                .char_indices()
                .filter(|(_, c)| *c == '.')
                .nth(3)
                .map_or(run.len(), |(index, _)| index);
            let quad = &run[..quad_end];
            let address: Ipv4Addr = quad.parse().ok()?;
            let first = address.octets()[0];
            Some(format!("{first}.x.x.x{}", &run[quad_end..]))
        },
    )
}

fn mask_ipv6(line: &str) -> String {
    map_runs(
        line,
        |c| c.is_ascii_hexdigit() || c == ':' || c == '.' || c == '%',
        |run| {
            if run.matches(':').count() < 2 {
                return None;
            }
            // A sentence's closing dot is kept; a zone (`%en0`) is masked
            // with the address.
            let without_dots = run.trim_end_matches('.');
            let trailing = &run[without_dots.len()..];
            let bare = without_dots.split('%').next().unwrap_or(without_dots);
            let address: Ipv6Addr = bare.parse().ok()?;
            Some(format!("{:x}:<masked>{trailing}", address.segments()[0]))
        },
    )
}

fn mask_hex(line: &str) -> String {
    map_runs(
        line,
        |c| c.is_ascii_hexdigit(),
        |run| (run.len() >= 16).then(|| format!("<hex {}>", run.len())),
    )
}

/// Base64-like runs of 24 or more characters that mix upper case, lower
/// case and digits (keys, tokens, invitations); stable lowercase codes and
/// words never qualify.
fn mask_base64(line: &str) -> String {
    map_runs(
        line,
        |c| c.is_ascii_alphanumeric() || "+/=_-".contains(c),
        |run| {
            let core = run.trim_end_matches('=');
            let mixed = core.bytes().any(|b| b.is_ascii_uppercase())
                && core.bytes().any(|b| b.is_ascii_lowercase())
                && core.bytes().any(|b| b.is_ascii_digit());
            (core.len() >= 24 && mixed).then(|| "<redacted>".to_owned())
        },
    )
}

/// The menu app's recent actions and failures, masked when recorded.
#[derive(Clone, Debug)]
pub struct EventLog {
    entries: VecDeque<String>,
    cap: usize,
}

impl EventLog {
    pub fn new(cap: usize) -> Self {
        Self {
            entries: VecDeque::with_capacity(cap),
            cap: cap.max(1),
        }
    }

    /// Record `text` at `now`; a line equal to the previous one only counts.
    pub fn push(&mut self, now: u64, text: &str) {
        let masked = mask(text);
        let stamp = crate::provider_xpc::utc_text(now);
        let line = format!("{} {masked}", &stamp[11..19]);
        if let Some(last) = self.entries.back() {
            if last.get(9..) == line.get(9..) {
                return;
            }
        }
        if self.entries.len() == self.cap {
            self.entries.pop_front();
        }
        self.entries.push_back(line);
    }

    pub fn entries(&self) -> Vec<String> {
        self.entries.iter().cloned().collect()
    }
}

/// What the report needs besides the observation.
pub struct ReportInput<'a> {
    pub now: u64,
    /// `CFBundleShortVersionString (CFBundleVersion)`.
    pub app_version: &'a str,
    pub macos_version: &'a str,
    pub observation: &'a Observation,
    pub view: &'a MenuView,
    pub events: &'a [String],
}

fn probe_text<T>(probe: &Probe<T>, ok: impl Fn(&T) -> String) -> String {
    match probe {
        Probe::Unknown => "not asked".into(),
        Probe::Ok(value) => ok(value),
        Probe::Failed { exit, code } => format!(
            "failed exit={} code={}",
            exit.map_or_else(|| "none".to_owned(), |e| e.to_string()),
            code.as_deref().unwrap_or("none")
        ),
    }
}

fn opt_time(value: Option<u64>) -> String {
    value.map_or_else(|| "none".to_owned(), friendly_utc)
}

/// The masked report for "Copy Diagnostics".
pub fn report(input: &ReportInput) -> String {
    let obs = input.observation;
    let mut lines = vec![
        "Frivane diagnostics (masked: no keys, tokens, invitations, user names or full IP addresses)"
            .to_owned(),
        format!("generated: {}", friendly_utc(input.now)),
        format!("app: {}", input.app_version),
        format!("runs from /Applications: {}", obs.in_applications),
        format!("macOS: {}", input.macos_version),
        format!("state: {}", input.view.title),
    ];
    lines.extend(input.view.details.iter().map(|d| format!("detail: {d}")));
    lines.push(format!("extension: {:?}", obs.extension));
    lines.push(format!("approval_requested: {}", obs.approval_requested));
    lines.push(format!(
        "profiles: {}",
        probe_text(&obs.profiles, |profiles| {
            let mut text = format!("{}", profiles.len());
            for p in profiles {
                text.push_str(&format!(
                    "; intent_valid={} enabled={} on_demand={} native_vpn_status={}",
                    p.intent_valid, p.enabled, p.on_demand_enabled, p.native_vpn_status
                ));
            }
            text
        })
    ));
    lines.push(format!(
        "provider: {}",
        probe_text(&obs.provider, |status| format!(
            "session_phase={} session_refusal={}",
            status.session_phase,
            status.session_refusal.as_deref().unwrap_or("none")
        ))
    ));
    lines.push(format!(
        "identity_present: {}",
        obs.identity_present
            .map_or_else(|| "unknown".to_owned(), |present| present.to_string())
    ));
    lines.push(match &obs.cert {
        Some(cert) => format!(
            "certificate: state={} not_before={} not_after={} renew_at={} attempts={} last_failure={} check={} next_attempt_at={}",
            cert.state,
            opt_time(cert.not_before),
            opt_time(cert.not_after),
            opt_time(cert.renew_at),
            cert.attempts,
            cert.last_failure.as_deref().unwrap_or("none"),
            cert.check.as_deref().unwrap_or("none"),
            opt_time(cert.next_attempt_at),
        ),
        None => "certificate: unknown".to_owned(),
    });
    lines.push(format!(
        "leak guard: {}",
        probe_text(&obs.filter, |filter| format!(
            "filter_result={} mode={}",
            filter.outcome,
            filter.mode.as_deref().unwrap_or("unknown")
        ))
    ));
    lines.push(format!(
        "activity: {}",
        obs.activity.map_or("none", |activity| activity.label())
    ));
    lines.push(format!(
        "status_since: {}",
        obs.status_since.map_or_else(
            || "none".to_owned(),
            |(status, since)| format!("{status} at {}", friendly_utc(since))
        )
    ));
    lines.push("recent events:".to_owned());
    if input.events.is_empty() {
        lines.push("  none".to_owned());
    }
    lines.extend(input.events.iter().map(|event| format!("  {event}")));
    mask(&lines.join("\n")) + "\n"
}

/// How many tunnel and carrier events the Desktop file keeps.
pub const FRIEND_EVENT_CAP: usize = 50;

/// One tunnel or carrier event. `reason` may still hold addresses or paths;
/// `friend_report` masks it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelEvent {
    pub at: u64,
    pub kind: TunnelKind,
    pub code: String,
    pub reason: String,
}

/// What the menu ran and how it ended. The menu does not see the provider's
/// carrier switches: `Carrier` is a connect or status that failed with a
/// carrier code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelKind {
    Connect,
    Refuse,
    Carrier,
    Disconnect,
    EmergencyStop,
    Status,
}

impl TunnelKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Refuse => "refuse",
            Self::Carrier => "carrier",
            Self::Disconnect => "disconnect",
            Self::EmergencyStop => "emergency_stop",
            Self::Status => "status",
        }
    }
}

/// The last [`FRIEND_EVENT_CAP`] tunnel and carrier events, oldest first.
#[derive(Clone, Debug, Default)]
pub struct TunnelLog {
    entries: VecDeque<TunnelEvent>,
}

impl TunnelLog {
    pub fn new() -> Self {
        Self {
            entries: VecDeque::new(),
        }
    }

    pub fn push(&mut self, event: TunnelEvent) {
        if self.entries.len() == FRIEND_EVENT_CAP {
            self.entries.pop_front();
        }
        self.entries.push_back(event);
    }

    pub fn entries(&self) -> Vec<TunnelEvent> {
        self.entries.iter().cloned().collect()
    }
}

/// A menu-flow summary (`connect exit=0 code=none`) as a tunnel event.
/// Other verbs are not tunnel or carrier events.
pub fn tunnel_event_from_summary(at: u64, summary: &str) -> Option<TunnelEvent> {
    let verb = summary.split_whitespace().next()?;
    if !matches!(verb, "connect" | "disconnect" | "status" | "emergency-stop") {
        return None;
    }
    let field = |name: &str| {
        summary
            .split_whitespace()
            .find_map(|word| word.strip_prefix(name))
            .unwrap_or("none")
    };
    let code = field("code=");
    let exit = field("exit=");
    let kind = match verb {
        "disconnect" => TunnelKind::Disconnect,
        "emergency-stop" => TunnelKind::EmergencyStop,
        _ if code.contains("carrier") => TunnelKind::Carrier,
        "status" => TunnelKind::Status,
        _ if exit == "0" => TunnelKind::Connect,
        _ => TunnelKind::Refuse,
    };
    Some(TunnelEvent {
        at,
        kind,
        code: code.to_owned(),
        reason: summary.to_owned(),
    })
}

/// What the Desktop file is built from. Fields of `observation` that are not
/// the extension, `--status`, `--filter-status` or the three certificate
/// times are not printed.
pub struct FriendReport<'a> {
    pub now: u64,
    pub app_version: &'a str,
    pub app_build: &'a str,
    pub macos_version: &'a str,
    pub arch: &'a str,
    pub observation: &'a Observation,
    /// Printed only as the first four hex characters of SHA-256.
    pub device_id: Option<&'a str>,
    pub events: &'a [TunnelEvent],
}

/// First four hex characters of SHA-256(`id`).
pub fn device_hash_prefix(id: &str) -> String {
    let digest = Sha256::digest(id.as_bytes());
    format!("{:02x}{:02x}", digest[0], digest[1])
}

fn extension_label(state: &ExtensionState) -> String {
    match state {
        ExtensionState::Unknown => "unknown".to_owned(),
        ExtensionState::NotFound => "not_found".to_owned(),
        ExtensionState::Enabled { build } => {
            format!(
                "enabled build={}",
                closed_build(build.as_deref().unwrap_or("unknown"))
            )
        }
        ExtensionState::AwaitingApproval => "awaiting_approval".to_owned(),
        ExtensionState::Disabled => "disabled".to_owned(),
        ExtensionState::Validating => "validating".to_owned(),
        ExtensionState::Inactive => "inactive".to_owned(),
    }
}

fn status_label(probe: &Probe<StatusReport>) -> String {
    match probe {
        Probe::Unknown => "not_asked".to_owned(),
        Probe::Ok(status) => format!(
            "session_phase={} session_refusal={}",
            closed_phase(&status.session_phase),
            closed_code(status.session_refusal.as_deref().unwrap_or("none"))
        ),
        Probe::Failed { exit, code } => format!(
            "failed exit={} code={}",
            closed_exit(*exit),
            closed_code(code.as_deref().unwrap_or("none"))
        ),
    }
}

fn filter_label(probe: &Probe<FilterView>) -> String {
    match probe {
        Probe::Unknown => "not_asked".to_owned(),
        Probe::Ok(filter) => format!(
            "filter_result={} mode={}",
            closed_filter_outcome(&filter.outcome),
            closed_filter_mode(filter.mode.as_deref().unwrap_or("unknown"))
        ),
        Probe::Failed { exit, code } => format!(
            "failed exit={} code={}",
            closed_exit(*exit),
            closed_code(code.as_deref().unwrap_or("none"))
        ),
    }
}

fn cert_label(cert: Option<&CertStatusReport>) -> String {
    match cert {
        Some(cert) => format!(
            "state={} not_after={} renew_at={}",
            closed_cert_state(&cert.state),
            opt_time(cert.not_after),
            opt_time(cert.renew_at)
        ),
        None => "state=unknown not_after=none renew_at=none".to_owned(),
    }
}

fn one_line(text: &str) -> String {
    text.replace(['\n', '\r'], " ")
}

/// The Desktop file. The newest [`FRIEND_EVENT_CAP`] events are kept.
/// Every value is closed before it is written. `friend_mask` runs again so a
/// line that is not one of these fields cannot carry a leftover string.
pub fn friend_report(input: &FriendReport) -> String {
    let mut lines = vec![
        FILE_HEADER.to_owned(),
        format!("generated: {}", friendly_utc(input.now)),
        format!(
            "app_version: {}",
            closed_version(&one_line(input.app_version))
        ),
        format!("app_build: {}", closed_build(&one_line(input.app_build))),
        format!("macos: {}", closed_version(&one_line(input.macos_version))),
        format!("arch: {}", closed_arch(&one_line(input.arch))),
        format!(
            "extension: {}",
            extension_label(&input.observation.extension)
        ),
        format!("status: {}", status_label(&input.observation.provider)),
        format!("filter_status: {}", filter_label(&input.observation.filter)),
        format!(
            "certificate: {}",
            cert_label(input.observation.cert.as_ref())
        ),
    ];
    if let Some(id) = input.device_id.filter(|id| !id.is_empty()) {
        lines.push(format!("device: {}", device_hash_prefix(id)));
    }
    let start = input.events.len().saturating_sub(FRIEND_EVENT_CAP);
    let shown = input.events.len() - start;
    // The menu buffer is not the tunnel's complete history.
    lines.push(format!("последние {shown} событий из буфера:"));
    if input.events.is_empty() {
        lines.push("  none".to_owned());
    }
    for event in &input.events[start..] {
        lines.push(format!(
            "  {} {} code={} reason={}",
            friendly_utc(event.at),
            event.kind.as_str(),
            closed_code(&one_line(&event.code)),
            closed_code(&one_line(&event.reason))
        ));
    }
    friend_mask(&lines.join("\n"), input.device_id) + "\n"
}

/// Closed-list pass for the Desktop file. Idempotent. A line that is not a
/// known field is replaced entirely. A known field keeps only a listed
/// state, an error code, a number or a date; any other value becomes
/// [`HIDDEN`] and none of the original text remains.
pub fn friend_mask(text: &str, device_id: Option<&str>) -> String {
    let mut out = String::with_capacity(text.len());
    for (index, line) in text.split('\n').enumerate() {
        if index > 0 {
            out.push('\n');
        }
        out.push_str(&rewrite_file_line(line, device_id));
    }
    out
}

/// Whole value used when a desktop-file field is not on the closed list.
const HIDDEN: &str = "<скрыто>";

const FILE_HEADER: &str = "Frivane diagnostics file (states, error codes, numbers and dates only; any other value is <скрыто>; a device id is the first 4 characters of its SHA-256)";

const SESSION_PHASES: [&str; 5] = ["none", "constructing", "ready", "sealed", "joined"];

const ARCHES: [&str; 2] = ["aarch64", "x86_64"];

const FILTER_OUTCOMES: [&str; 11] = [
    "ok",
    "not_configured",
    "disabled",
    "field_mismatch",
    "not_attached",
    "provider_unavailable",
    "permission_denied",
    "failed",
    "timeout",
    "removal_incomplete",
    "authorization_refused",
];

const FILTER_ERROR_CODES: [&str; 8] = [
    "filter_error_foreign_domain",
    "filter_configuration_invalid",
    "filter_configuration_disabled",
    "filter_configuration_stale",
    "filter_configuration_cannot_be_removed",
    "filter_permission_denied",
    "filter_internal_error",
    "filter_error_unknown",
];

fn buffer_heading(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("последние ") else {
        return false;
    };
    let Some((count, tail)) = rest.split_once(' ') else {
        return false;
    };
    tail == "событий из буфера:"
        && !count.is_empty()
        && count.bytes().all(|byte| byte.is_ascii_digit())
        && count
            .parse::<usize>()
            .ok()
            .is_some_and(|count| count <= FRIEND_EVENT_CAP)
}

fn rewrite_file_line(line: &str, device_id: Option<&str>) -> String {
    if line.is_empty()
        || line == HIDDEN
        || line == FILE_HEADER
        || buffer_heading(line)
        || line == "  none"
    {
        return line.to_owned();
    }
    if let Some(id) = device_id {
        if id.len() >= 8 && !id.chars().any(char::is_whitespace) && line.contains(id) {
            return HIDDEN.to_owned();
        }
    }
    if let Some(value) = line.strip_prefix("generated: ") {
        return format!("generated: {}", closed_date(value));
    }
    if let Some(value) = line.strip_prefix("app_version: ") {
        return format!("app_version: {}", closed_version(value));
    }
    if let Some(value) = line.strip_prefix("app_build: ") {
        return format!("app_build: {}", closed_build(value));
    }
    if let Some(value) = line.strip_prefix("macos: ") {
        return format!("macos: {}", closed_version(value));
    }
    if let Some(value) = line.strip_prefix("arch: ") {
        return format!("arch: {}", closed_arch(value));
    }
    if let Some(value) = line.strip_prefix("extension: ") {
        return format!("extension: {}", closed_extension(value));
    }
    if let Some(value) = line.strip_prefix("status: ") {
        return format!("status: {}", closed_status(value));
    }
    if let Some(value) = line.strip_prefix("filter_status: ") {
        return format!("filter_status: {}", closed_filter_status(value));
    }
    if let Some(value) = line.strip_prefix("certificate: ") {
        return format!("certificate: {}", closed_certificate(value));
    }
    if let Some(value) = line.strip_prefix("device: ") {
        return format!("device: {}", closed_device_prefix(value));
    }
    if let Some(value) = line.strip_prefix("  ") {
        return rewrite_event(value);
    }
    if is_allowed_code(line) {
        return line.to_owned();
    }
    HIDDEN.to_owned()
}

fn rewrite_event(rest: &str) -> String {
    if rest.len() < 20 || !is_friendly_utc(&rest[..20]) || !rest[20..].starts_with(' ') {
        return format!("  {HIDDEN}");
    }
    let date = &rest[..20];
    let Some((kind, after_kind)) = rest[21..].split_once(' ') else {
        return format!("  {date} {HIDDEN} code={HIDDEN} reason={HIDDEN}");
    };
    let kind = closed_kind(kind);
    let Some(after_code) = after_kind.strip_prefix("code=") else {
        return format!("  {date} {kind} code={HIDDEN} reason={HIDDEN}");
    };
    let Some((code, reason)) = after_code.split_once(" reason=") else {
        return format!("  {date} {kind} code={HIDDEN} reason={HIDDEN}");
    };
    format!(
        "  {date} {kind} code={} reason={}",
        closed_code(code),
        closed_code(reason)
    )
}

fn closed_extension(value: &str) -> String {
    if matches!(
        value,
        "unknown" | "not_found" | "awaiting_approval" | "disabled" | "validating" | "inactive"
    ) {
        return value.to_owned();
    }
    if let Some(build) = value.strip_prefix("enabled build=") {
        return format!("enabled build={}", closed_build(build));
    }
    format!("enabled build={HIDDEN}")
}

fn closed_status(value: &str) -> String {
    if value == "not_asked" {
        return value.to_owned();
    }
    if let Some(rest) = value.strip_prefix("session_phase=") {
        if let Some((phase, refusal)) = rest.split_once(" session_refusal=") {
            return format!(
                "session_phase={} session_refusal={}",
                closed_phase(phase),
                closed_code(refusal)
            );
        }
    }
    if let Some(rest) = value.strip_prefix("failed exit=") {
        if let Some((exit, code)) = rest.split_once(" code=") {
            return format!(
                "failed exit={} code={}",
                closed_exit_text(exit),
                closed_code(code)
            );
        }
    }
    format!("session_phase={HIDDEN} session_refusal={HIDDEN}")
}

fn closed_filter_status(value: &str) -> String {
    if value == "not_asked" {
        return value.to_owned();
    }
    if let Some(rest) = value.strip_prefix("filter_result=") {
        if let Some((outcome, mode)) = rest.split_once(" mode=") {
            return format!(
                "filter_result={} mode={}",
                closed_filter_outcome(outcome),
                closed_filter_mode(mode)
            );
        }
    }
    if let Some(rest) = value.strip_prefix("failed exit=") {
        if let Some((exit, code)) = rest.split_once(" code=") {
            return format!(
                "failed exit={} code={}",
                closed_exit_text(exit),
                closed_code(code)
            );
        }
    }
    format!("filter_result={HIDDEN} mode={HIDDEN}")
}

fn closed_certificate(value: &str) -> String {
    let Some(rest) = value.strip_prefix("state=") else {
        return hidden_certificate();
    };
    let Some((state, rest)) = split_field(rest, " not_after=") else {
        return hidden_certificate();
    };
    let Some((not_after, renew_at)) = split_field(rest, " renew_at=") else {
        return hidden_certificate();
    };
    if renew_at.contains(' ')
        && !is_friendly_utc(renew_at)
        && renew_at != "none"
        && renew_at != HIDDEN
    {
        return hidden_certificate();
    }
    format!(
        "state={} not_after={} renew_at={}",
        closed_cert_state(state),
        closed_date(not_after),
        closed_date(renew_at)
    )
}

fn hidden_certificate() -> String {
    format!("state={HIDDEN} not_after={HIDDEN} renew_at={HIDDEN}")
}

/// Split `text` into the value before `marker` and the remainder after it.
/// A date value contains spaces, so the marker is the next field name.
fn split_field<'a>(text: &'a str, marker: &str) -> Option<(&'a str, &'a str)> {
    let at = text.find(marker)?;
    Some((&text[..at], &text[at + marker.len()..]))
}

fn closed_code(value: &str) -> &str {
    if value == HIDDEN || is_allowed_code(value) {
        value
    } else {
        HIDDEN
    }
}

fn is_allowed_code(value: &str) -> bool {
    if matches!(value, "none" | "unknown" | "not_asked" | "ok") {
        return true;
    }
    if SESSION_PHASES.contains(&value) || FILTER_OUTCOMES.contains(&value) {
        return true;
    }
    if FILTER_ERROR_CODES.contains(&value) {
        return true;
    }
    if crate::session_rebuild::REFUSALS
        .iter()
        .any(|(code, _)| *code == value)
    {
        return true;
    }
    if crate::flow_log::Refusal::ALL
        .into_iter()
        .any(|item| item.code() == value)
    {
        return true;
    }
    if matches!(value, "closed" | "dropped") {
        return true;
    }
    if crate::provider_xpc::CERT_STATES.contains(&value)
        || crate::provider_xpc::FAILURE_CLASSES.contains(&value)
        || crate::provider_xpc::RENEWAL_CHECKS.contains(&value)
    {
        return true;
    }
    if let Some(code) = crate::epoch_hold::held_code(value) {
        return is_allowed_code(code);
    }
    value
        .strip_prefix("failed:")
        .is_some_and(|class| crate::provider_xpc::FAILURE_CLASSES.contains(&class))
}

fn closed_phase(value: &str) -> &str {
    if SESSION_PHASES.contains(&value) {
        value
    } else {
        HIDDEN
    }
}

fn closed_kind(value: &str) -> &str {
    if matches!(
        value,
        "connect" | "refuse" | "carrier" | "disconnect" | "emergency_stop" | "status"
    ) {
        value
    } else {
        HIDDEN
    }
}

fn closed_filter_outcome(value: &str) -> &str {
    if FILTER_OUTCOMES.contains(&value) {
        value
    } else {
        HIDDEN
    }
}

fn closed_filter_mode(value: &str) -> &str {
    if matches!(value, "open" | "guarding" | "unknown" | HIDDEN) {
        value
    } else {
        HIDDEN
    }
}

fn closed_cert_state(value: &str) -> &str {
    if value == HIDDEN || crate::provider_xpc::CERT_STATES.contains(&value) {
        return value;
    }
    if let Some(class) = value.strip_prefix("failed:") {
        if crate::provider_xpc::FAILURE_CLASSES.contains(&class) {
            return value;
        }
    }
    HIDDEN
}

fn closed_exit(exit: Option<i32>) -> String {
    match exit {
        None => "none".to_owned(),
        Some(code) if (0..1_000_000).contains(&code) => code.to_string(),
        Some(_) => HIDDEN.to_owned(),
    }
}

fn closed_exit_text(value: &str) -> &str {
    if value == "none" || value == HIDDEN || is_number(value) {
        value
    } else {
        HIDDEN
    }
}

fn closed_version(value: &str) -> &str {
    if is_version_token(value) {
        value
    } else {
        HIDDEN
    }
}

fn is_version_token(value: &str) -> bool {
    if value == "unknown" || is_dotted_number(value) {
        return true;
    }
    let Some((head, tail)) = value.rsplit_once(' ') else {
        return false;
    };
    let Some(inner) = tail
        .strip_prefix('(')
        .and_then(|text| text.strip_suffix(')'))
    else {
        return false;
    };
    (head == "unknown" || is_dotted_number(head)) && (inner == "unknown" || is_number(inner))
}

fn closed_build(value: &str) -> &str {
    if value == "unknown" || value == HIDDEN || is_number(value) || is_dotted_number(value) {
        value
    } else {
        HIDDEN
    }
}

fn closed_arch(value: &str) -> &str {
    if ARCHES.contains(&value) {
        value
    } else {
        HIDDEN
    }
}

fn closed_device_prefix(value: &str) -> &str {
    if value.len() == 4
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        value
    } else {
        HIDDEN
    }
}

fn closed_date(value: &str) -> &str {
    if value == "none" || value == HIDDEN || is_friendly_utc(value) {
        value
    } else {
        HIDDEN
    }
}

fn is_friendly_utc(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 20
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b' '
        && bytes[13] == b':'
        && &bytes[16..] == b" UTC"
        && bytes[..4]
            .iter()
            .chain(bytes[5..7].iter())
            .chain(bytes[8..10].iter())
            .chain(bytes[11..13].iter())
            .chain(bytes[14..16].iter())
            .all(u8::is_ascii_digit)
}

fn is_number(text: &str) -> bool {
    !text.is_empty() && text.len() <= 10 && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_dotted_number(text: &str) -> bool {
    let mut dots = 0;
    let mut digits = 0;
    let mut prev_dot = true;
    if text.is_empty() || text.len() > 32 {
        return false;
    }
    for byte in text.bytes() {
        if byte.is_ascii_digit() {
            digits += 1;
            prev_dot = false;
        } else if byte == b'.' && !prev_dot {
            dots += 1;
            prev_dot = true;
        } else {
            return false;
        }
    }
    !prev_dot && dots >= 1 && digits >= 2
}

/// `Frivane-диагностика-YYYY-MM-DD.txt` for `now` (UTC).
pub fn diagnostic_file_name(now: u64) -> String {
    let text = utc_text(now);
    format!("Frivane-диагностика-{}.txt", &text[..10])
}

fn valid_diagnostic_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("Frivane-диагностика-") else {
        return false;
    };
    let Some(date) = rest.strip_suffix(".txt") else {
        return false;
    };
    let bytes = date.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
}

/// Why the Desktop file was not written. Nothing was overwritten.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveError {
    BadName,
    DesktopUnavailable,
    AlreadyExists,
    Symlink,
    WriteFailed,
}

enum Leaf {
    Absent,
    Present,
    Symlink,
}

/// Write `body` as a new `0600` file `name` inside `desktop`.
///
/// `desktop` must be a real directory (a symlink is not followed). `name`
/// must be [`diagnostic_file_name`]. An existing file, directory or symlink
/// is left as it is (`O_EXCL|O_NOFOLLOW`).
pub fn save_diagnostic_file(desktop: &Path, name: &str, body: &str) -> Result<(), SaveError> {
    if !valid_diagnostic_name(name) {
        return Err(SaveError::BadName);
    }
    let leaf = CString::new(name).map_err(|_| SaveError::BadName)?;
    let dir = open_directory(desktop)?;
    match classify_leaf(&dir, &leaf)? {
        Leaf::Symlink => return Err(SaveError::Symlink),
        Leaf::Present => return Err(SaveError::AlreadyExists),
        Leaf::Absent => {}
    }
    // SAFETY: `leaf` is one path component. O_CREAT|O_EXCL|O_NOFOLLOW creates
    // a new regular file and does not follow or replace a name that appeared
    // since the check above.
    let raw = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if raw < 0 {
        return Err(match classify_leaf(&dir, &leaf) {
            Ok(Leaf::Symlink) => SaveError::Symlink,
            Ok(Leaf::Present) => SaveError::AlreadyExists,
            _ => SaveError::WriteFailed,
        });
    }
    let wrote = write_exclusive(raw, body);
    if wrote.is_err() {
        // SAFETY: `leaf` is the name created just above in `dir`.
        unsafe { libc::unlinkat(dir.as_raw_fd(), leaf.as_ptr(), 0) };
        return wrote;
    }
    // SAFETY: `dir` is the directory that now contains the file.
    let _ = unsafe { libc::fsync(dir.as_raw_fd()) };
    Ok(())
}

fn open_directory(path: &Path) -> Result<File, SaveError> {
    if !path.is_absolute() {
        return Err(SaveError::DesktopUnavailable);
    }
    let c_path =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| SaveError::DesktopUnavailable)?;
    // SAFETY: `c_path` is NUL-terminated. O_DIRECTORY|O_NOFOLLOW opens a real
    // directory and refuses a symlink in the last component.
    let raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(SaveError::DesktopUnavailable);
    }
    // SAFETY: `open` just returned this descriptor; this File owns it.
    Ok(unsafe { File::from_raw_fd(raw) })
}

fn classify_leaf(dir: &File, name: &CStr) -> Result<Leaf, SaveError> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `name` is NUL-terminated. The stat is read only after success.
    let rc = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return if io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
            Ok(Leaf::Absent)
        } else {
            Err(SaveError::DesktopUnavailable)
        };
    }
    let mode = unsafe { stat.assume_init() }.st_mode;
    if mode & libc::S_IFMT == libc::S_IFLNK {
        Ok(Leaf::Symlink)
    } else {
        Ok(Leaf::Present)
    }
}

fn write_exclusive(raw: libc::c_int, body: &str) -> Result<(), SaveError> {
    // SAFETY: `raw` is a new O_EXCL descriptor; this File owns it.
    let mut file = unsafe { File::from_raw_fd(raw) };
    // SAFETY: `file` is that descriptor. Mode 0600 does not remove an
    // inherited ACL, so the ACL is cleared before any diagnostic bytes are
    // written. A file we do not own, or one that still grants extra access,
    // is not written.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 || !private_file(&file) {
        return Err(SaveError::WriteFailed);
    }
    file.write_all(body.as_bytes())
        .map_err(|_| SaveError::WriteFailed)?;
    file.sync_all().map_err(|_| SaveError::WriteFailed)?;
    Ok(())
}

/// Owner is this process, mode is exactly `0600`, and the extended ACL has
/// no entries. `fchmod` alone leaves an inherited Desktop ACL in place.
/// The stat is the open descriptor, after the ACL has been cleared.
fn private_file(file: &File) -> bool {
    // SAFETY: `file` is the descriptor just opened. An empty ACL replaces
    // an inherited one before any diagnostic bytes are written.
    if unsafe { !acl_is_clear(file.as_raw_fd()) } {
        return false;
    }
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `file` is still that descriptor. The stat is read only after
    // success.
    let rc = unsafe { libc::fstat(file.as_raw_fd(), stat.as_mut_ptr()) };
    if rc != 0 {
        return false;
    }
    let stat = unsafe { stat.assume_init() };
    // SAFETY: `geteuid` reads the process credential and does not touch `file`.
    stat.st_uid == unsafe { libc::geteuid() } && stat.st_mode & 0o777 == 0o600
}

/// Replace the extended ACL with an empty one and require that nothing
/// remains. `acl_get_fd` returns null with `ENOENT` when the file has no ACL.
///
/// SAFETY: `fd` is an open file descriptor owned by the caller.
unsafe fn acl_is_clear(fd: libc::c_int) -> bool {
    // SAFETY: the empty ACL is freed on every path, and `fd` is the caller's.
    unsafe {
        let empty = acl_init(0);
        if empty.is_null() {
            return false;
        }
        let set = acl_set_fd(fd, empty);
        acl_free(empty);
        if set != 0 {
            return false;
        }
        let got = acl_get_fd(fd);
        if got.is_null() {
            return std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT);
        }
        let mut entry = std::ptr::null_mut();
        let present = acl_get_entry(got, ACL_FIRST_ENTRY, &mut entry) == 0;
        acl_free(got);
        !present
    }
}

const ACL_FIRST_ENTRY: i32 = 0;

unsafe extern "C" {
    fn acl_init(count: i32) -> *mut libc::c_void;
    fn acl_free(obj: *mut libc::c_void) -> i32;
    fn acl_set_fd(fd: i32, acl: *mut libc::c_void) -> i32;
    fn acl_get_fd(fd: i32) -> *mut libc::c_void;
    fn acl_get_entry(acl: *mut libc::c_void, entry_id: i32, entry: *mut *mut libc::c_void) -> i32;
}

#[cfg(test)]
#[path = "menu_diagnostics_tests.rs"]
mod tests;
