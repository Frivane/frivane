//! Private-namespace AEGIS capture stand and held-out comparison.
//!
//! The product path is not modified here. Thresholds, the feature alphabet
//! and the likelihood tie rule are constants in this file. They were fixed
//! before any capture from this stand and are not revised to fit a result.
//! A veth of MTU 1500 inside `aegis-cap-cursor2` is not a real network, not
//! a population, and not Chrome parity.

use crate::client_hello_family::{unique_extension_body, ClientHelloFamily, Transport};
use crate::privacy_detector_eval::{self, FrozenDetector, TrialRecord, Unit};
use crate::privacy_features::{Axis, FrozenFeatureSpec, Metric};
use crate::privacy_release_gate::{
    self, ChromeReference, ChromeReferenceKind, DeclaredLimits, HandshakeObservation,
    PostHandshakeObservation, PrivacyReleaseEvidence, WireObservation,
};
use crate::privacy_study::{self, PACKET_ROWS_V2_HEADER};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::ffi::CString;
use std::fs;
#[cfg(unix)]
use std::io::Read;
#[cfg(any(target_os = "linux", all(test, unix)))]
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
#[cfg(any(target_os = "linux", all(test, unix)))]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
#[cfg(unix)]
use std::os::unix::{
    ffi::OsStrExt,
    io::{AsRawFd, FromRawFd},
};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;
#[cfg(any(test, target_os = "linux"))]
use std::time::{Duration, Instant};
#[cfg(target_os = "linux")]
use std::time::{SystemTime, UNIX_EPOCH};

pub const SERVER_NS: &str = "aegis-cap-cursor2";
pub const CLIENT_NS: &str = "aegis-cap-cursor2c";
pub const SERVER_IFACE: &str = "cap-a";
pub const CLIENT_IFACE: &str = "cap-b";
pub const MTU: &str = "1500";
pub const SERVER_CIDR: &str = "10.0.0.1/30";
pub const CLIENT_CIDR: &str = "10.0.0.2/30";
/// DNS name the stand's Chrome opens. An IP URL omits SNI, so JA4 stays
/// `t13i` while AEGIS sends the profile name and JA4 is `t13d`. The name is
/// not a public host: the client namespace maps it onto the lab veth.
/// Keep this equal to the trial role's `CHROME_REFERENCE_HOST`.
// The stand runs on Linux only; other targets compile the module but not its users.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const CHROME_REFERENCE_HOST: &str = "relay.lab.invalid";
#[cfg(target_os = "linux")]
const CHROME_SANDBOX_LAUNCHER: &str = "runuser_aa_exec_chrome";
/// Wall time before this stand's captures. Do not edit it to match a result.
pub const LIMITS_DECLARED_UNIX_MS: u64 = 1_794_093_296_682;
pub const MAX_EMPIRICAL_FPR: f64 = 0.05;
pub const MAX_EMPIRICAL_FNR: f64 = 0.05;
pub const MIN_OBSERVATIONS: u64 = 15;
/// Trials per Chrome workload. Headless Chrome does not exit, so each trial
/// is stopped after the lab response rather than after a fixed 12s.
#[cfg(any(test, target_os = "linux"))]
const CHROME_TRIALS: usize = 16;
const BURST_GAP_US: u64 = 1_000;
const CANON_CLIENT_PORT: u16 = 40_000;
const WEBRTC_REFERENCE_REFUSAL: &str =
    "webrtc-sfu refused: no Chrome WebRTC reference (broker, ICE/DTLS/SRTP media path) is implemented; a Chrome H2/H3 fetch is not a WebRTC reference";
/// Outcome is a detector axis. A profile arm that never completes a transfer
/// must not be admitted: all outcome 2 against all outcome 1 scores FPR = FNR = 0.
const PROFILE_OUTCOME_REFUSAL: &str = "no profile attempt reached outcome 1";
const H3_RESUMPTION_REFUSAL: &str =
    "Chrome H3 reference ClientHello is a resumption (extension 41 pre_shared_key); the stand compares a full handshake";
const MAX_H3_STRICT_PCAP_BYTES: usize = 64 * 1024 * 1024;
#[cfg(any(target_os = "linux", all(test, unix)))]
const MAX_H3_FAILURE_PCAP_BYTES: u64 = 64 * 1024 * 1024;
const EXT_PRE_SHARED_KEY: u16 = 41;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct StandPaths {
    pub output_dir: PathBuf,
    pub trial_bin: Option<PathBuf>,
    pub chrome_bin: Option<PathBuf>,
    pub chrome_exact_version: Option<String>,
    pub lock_dir: Option<PathBuf>,
    pub repo_root: Option<PathBuf>,
    pub run_uid: Option<u32>,
    pub run_gid: Option<u32>,
}

pub fn feature_spec() -> FrozenFeatureSpec {
    FrozenFeatureSpec {
        version: 1,
        burst_gap_us: BURST_GAP_US,
        axes: vec![
            Axis {
                metric: Metric::DurationUs,
                upper_exclusive_edges: vec![100_000, 1_000_000],
            },
            Axis {
                metric: Metric::MaxIatUs,
                upper_exclusive_edges: vec![5_000, 100_000],
            },
            Axis {
                metric: Metric::Bursts,
                upper_exclusive_edges: vec![8, 32],
            },
            Axis {
                metric: Metric::DirectionPrefix,
                upper_exclusive_edges: vec![16],
            },
            Axis {
                metric: Metric::Termination,
                upper_exclusive_edges: vec![2],
            },
            Axis {
                metric: Metric::Outcome,
                upper_exclusive_edges: vec![2],
            },
        ],
    }
}

pub fn declared_limits() -> DeclaredLimits {
    DeclaredLimits {
        declared_unix_ms: LIMITS_DECLARED_UNIX_MS,
        max_empirical_fpr: MAX_EMPIRICAL_FPR,
        max_empirical_fnr: MAX_EMPIRICAL_FNR,
        min_observations_per_hypothesis: MIN_OBSERVATIONS,
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct Step {
    argv: Vec<String>,
    ignore_missing: bool,
}

fn namespace_plan() -> (Vec<Step>, Vec<Step>) {
    let server = |rest: &[&str]| {
        let mut argv = vec!["ip".into(), "netns".into(), "exec".into(), SERVER_NS.into()];
        argv.extend(rest.iter().map(|part| (*part).to_string()));
        Step {
            argv,
            ignore_missing: false,
        }
    };
    let client = |rest: &[&str]| {
        let mut argv = vec!["ip".into(), "netns".into(), "exec".into(), CLIENT_NS.into()];
        argv.extend(rest.iter().map(|part| (*part).to_string()));
        Step {
            argv,
            ignore_missing: false,
        }
    };
    let up = vec![
        Step {
            argv: vec!["ip".into(), "netns".into(), "del".into(), SERVER_NS.into()],
            ignore_missing: true,
        },
        Step {
            argv: vec!["ip".into(), "netns".into(), "del".into(), CLIENT_NS.into()],
            ignore_missing: true,
        },
        Step {
            argv: vec!["ip".into(), "netns".into(), "add".into(), SERVER_NS.into()],
            ignore_missing: false,
        },
        Step {
            argv: vec!["ip".into(), "netns".into(), "add".into(), CLIENT_NS.into()],
            ignore_missing: false,
        },
        server(&["ip", "link", "set", "lo", "up"]),
        client(&["ip", "link", "set", "lo", "up"]),
        server(&[
            "ip",
            "link",
            "add",
            SERVER_IFACE,
            "type",
            "veth",
            "peer",
            "name",
            CLIENT_IFACE,
        ]),
        server(&["ip", "link", "set", SERVER_IFACE, "mtu", MTU]),
        server(&["ip", "link", "set", CLIENT_IFACE, "mtu", MTU]),
        server(&["ip", "link", "set", CLIENT_IFACE, "netns", CLIENT_NS]),
        server(&["ip", "addr", "add", SERVER_CIDR, "dev", SERVER_IFACE]),
        server(&["ip", "link", "set", SERVER_IFACE, "up"]),
        client(&["ip", "addr", "add", CLIENT_CIDR, "dev", CLIENT_IFACE]),
        client(&["ip", "link", "set", CLIENT_IFACE, "up"]),
    ];
    let down = vec![
        Step {
            argv: vec!["ip".into(), "netns".into(), "del".into(), SERVER_NS.into()],
            ignore_missing: true,
        },
        Step {
            argv: vec!["ip".into(), "netns".into(), "del".into(), CLIENT_NS.into()],
            ignore_missing: true,
        },
    ];
    (up, down)
}

fn plan_is_namespace_only(steps: &[Step]) -> Result<(), String> {
    for step in steps {
        let joined = step.argv.join(" ");
        for banned in ["iptables", "nft", "eth0", "tcpdump -i any", " dev lo"] {
            if joined.contains(banned) {
                return Err(format!("plan touches a host path: {joined}"));
            }
        }
        if step.argv.first().map(String::as_str) != Some("ip") {
            return Err("plan command is not ip".into());
        }
        if step.argv.len() >= 4 && step.argv[1] == "netns" && step.argv[2] == "exec" {
            if step.argv[3] != SERVER_NS && step.argv[3] != CLIENT_NS {
                return Err("plan exec leaves the stand namespaces".into());
            }
        } else if step.argv.len() == 4 && step.argv[1] == "netns" {
            if step.argv[3] != SERVER_NS && step.argv[3] != CLIENT_NS {
                return Err("plan names a namespace that is not the stand".into());
            }
        } else {
            return Err(format!(
                "plan command is not a stand netns operation: {joined}"
            ));
        }
    }
    Ok(())
}

pub fn run(action: &str, paths: StandPaths) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        "plan" => {
            let (up, down) = namespace_plan();
            plan_is_namespace_only(&up)?;
            plan_is_namespace_only(&down)?;
            println!(
                "{}",
                json!({
                    "server_namespace": SERVER_NS,
                    "client_namespace": CLIENT_NS,
                    "mtu": MTU,
                    "netem": false,
                    "host_interfaces_touched": false,
                    "real_network_claim": false,
                    "limits_declared_unix_ms": LIMITS_DECLARED_UNIX_MS,
                    "max_empirical_fpr": MAX_EMPIRICAL_FPR,
                    "max_empirical_fnr": MAX_EMPIRICAL_FNR,
                    "up": up.into_iter().map(|step| step.argv).collect::<Vec<_>>(),
                    "down": down.into_iter().map(|step| step.argv).collect::<Vec<_>>(),
                })
            );
            Ok(())
        }
        "chrome-plan" => {
            println!(
                "{}",
                chrome_plan_text(
                    paths.chrome_bin.as_deref(),
                    paths.chrome_exact_version.as_deref()
                )
            );
            Ok(())
        }
        "capture" | "chrome" => {
            if action == "capture" && paths.chrome_exact_version.is_some() {
                return Err("--chrome-exact-version requires --action chrome and a fresh candidate output directory".into());
            }
            #[cfg(target_os = "linux")]
            {
                if action == "chrome" {
                    capture_chrome_only(&paths)?;
                } else {
                    capture(&paths)?;
                }
                Ok(())
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (action, paths);
                Err("privacy stand captures run only on Linux, inside the stand namespaces".into())
            }
        }
        "assemble" => {
            if paths.chrome_exact_version.is_some() {
                return Err("assemble reads candidate custody from the output directory; omit --chrome-exact-version".into());
            }
            assemble(&paths.output_dir, paths.repo_root.as_deref())
        }
        other => Err(format!("unknown privacy stand action {other}").into()),
    }
}

#[cfg(any(test, target_os = "linux"))]
fn chrome_response_count(dir: &Path) -> u64 {
    fs::read_to_string(dir.join("responses.count"))
        .map(|text| text.lines().filter(|line| !line.is_empty()).count() as u64)
        .unwrap_or(0)
}

#[cfg(any(test, target_os = "linux"))]
fn wait_for_chrome_response(dir: &Path, before: u64, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if chrome_response_count(dir) > before {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    chrome_response_count(dir) > before
}

/// 1 is a finished lab response. 3 is the wait expiring. Process exit is not an outcome.
#[cfg(any(test, target_os = "linux"))]
fn chrome_trial_outcome(response_finished: bool) -> u64 {
    if response_finished {
        1
    } else {
        3
    }
}

#[cfg(any(test, target_os = "linux"))]
mod stand_receipt {
    use super::{LIMITS_DECLARED_UNIX_MS, MTU};
    use serde_json::{json, Value};
    use std::path::Path;

    /// A comma list restricts one axis. Absent or empty keeps every value.
    pub(super) fn scope_allows(selected: Option<&[String]>, value: &str) -> bool {
        selected
            .map(|items| items.iter().any(|item| item == value))
            .unwrap_or(true)
    }

    pub(super) fn parse_scope_list(raw: Option<&str>) -> Result<Option<Vec<String>>, String> {
        let Some(raw) = raw.map(str::trim).filter(|raw| !raw.is_empty()) else {
            return Ok(None);
        };
        let mut items = Vec::new();
        for item in raw.split(',') {
            let item = item.trim();
            if item.is_empty()
                || item.len() > 32
                || !item
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            {
                return Err(format!("capture scope token refused: {item}"));
            }
            if items.iter().any(|seen: &String| seen == item) {
                return Err(format!("capture scope token repeated: {item}"));
            }
            items.push(item.to_string());
        }
        Ok(Some(items))
    }

    pub(super) struct CaptureScope {
        pub(super) carriers: Option<Vec<String>>,
        pub(super) workloads: Option<Vec<String>>,
        pub(super) profiles: Option<Vec<String>>,
        pub(super) splits: Option<Vec<String>>,
    }

    impl CaptureScope {
        #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
        pub(super) fn from_env() -> Result<Self, String> {
            Ok(Self {
                carriers: parse_scope_list(
                    std::env::var("AEGIS_PRIVACY_STAND_CARRIERS")
                        .ok()
                        .as_deref(),
                )?,
                workloads: parse_scope_list(
                    std::env::var("AEGIS_PRIVACY_STAND_WORKLOADS")
                        .ok()
                        .as_deref(),
                )?,
                profiles: parse_scope_list(
                    std::env::var("AEGIS_PRIVACY_STAND_PROFILES")
                        .ok()
                        .as_deref(),
                )?,
                splits: parse_scope_list(
                    std::env::var("AEGIS_PRIVACY_STAND_SPLITS").ok().as_deref(),
                )?,
            })
        }

        pub(super) fn allows_carrier(&self, value: &str) -> bool {
            scope_allows(self.carriers.as_deref(), value)
        }

        pub(super) fn allows_workload(&self, value: &str) -> bool {
            scope_allows(self.workloads.as_deref(), value)
        }

        pub(super) fn allows_profile(&self, value: &str) -> bool {
            scope_allows(self.profiles.as_deref(), value)
        }

        pub(super) fn allows_split(&self, value: &str) -> bool {
            scope_allows(self.splits.as_deref(), value)
        }

        pub(super) fn restricted(&self) -> bool {
            self.carriers.is_some()
                || self.workloads.is_some()
                || self.profiles.is_some()
                || self.splits.is_some()
        }

        pub(super) fn json(&self) -> Value {
            fn axis(items: &Option<Vec<String>>) -> Value {
                match items {
                    Some(items) => json!(items),
                    None => json!("all"),
                }
            }
            json!({
                "carriers": axis(&self.carriers),
                "workloads": axis(&self.workloads),
                "profiles": axis(&self.profiles),
                "splits": axis(&self.splits),
            })
        }
    }

    /// Features the trial binary itself printed. Unknown names are refused so a
    /// receipt cannot claim a stack the probe schema does not know.
    fn compiled_features_from_probe(probe: &Value) -> Result<Value, String> {
        let Some(value) = probe.get("compiled_features") else {
            return Ok(Value::Null);
        };
        let list = value.as_array().ok_or("compiled_features is not a list")?;
        let mut names = Vec::new();
        for item in list {
            let name = item
                .as_str()
                .ok_or("compiled feature name is not a string")?;
            if name != "chrome-like-quic" && name != "chrome-like-tls" {
                return Err(format!("unknown compiled feature {name}"));
            }
            if names.iter().any(|seen: &String| seen == name) {
                return Err(format!("compiled feature repeated: {name}"));
            }
            names.push(name.to_string());
        }
        let mut sorted = names.clone();
        sorted.sort();
        if names != sorted {
            return Err("compiled features are not sorted".into());
        }
        Ok(json!(names))
    }

    pub(super) fn trial_receipt(
        probe: &Value,
        binary_sha: &str,
        trial_bin: &Path,
        scope: &CaptureScope,
    ) -> Result<Value, String> {
        let features = compiled_features_from_probe(probe)?;
        let tls_backend = probe["tls_backend"].as_str().unwrap_or("undeclared");
        let outer_hello_stack = probe["outer_hello_stack"].as_str().unwrap_or("undeclared");
        // Known stacks only, and the backend must name the same stack: rustls
        // (no chrome-like-tls; older probes may leave either field undeclared)
        // or the Chrome-class AWS-LC stack that release builds use for
        // enrolled carriers, which must declare both fields.
        match (tls_backend, outer_hello_stack) {
            ("rustls" | "undeclared", "explicit_outer_tls_rustls" | "undeclared")
            | ("chrome-like-aws-lc", "chrome_outer_tls_aws_lc") => {}
            ("rustls" | "chrome-like-aws-lc" | "undeclared", _) => {
                return Err(format!(
                    "trial receipt outer stack refused: {outer_hello_stack} with tls_backend {tls_backend}"
                ));
            }
            _ => return Err(format!("trial receipt tls_backend refused: {tls_backend}")),
        }
        Ok(json!({
            "binary_sha256": binary_sha,
            "trial_bin": trial_bin,
            "probe": probe,
            "compiled_features": features,
            "feature_provenance": "trial binary probe cfg, not an operator flag",
            "tls_backend": tls_backend,
            "outer_hello_stack": outer_hello_stack,
            "capture_scope": scope.json(),
            "build_source_commit": env!("AEGIS_RESEARCH_SOURCE_COMMIT"),
            "build_source_dirty": env!("AEGIS_RESEARCH_SOURCE_DIRTY"),
            "limits_declared_unix_ms": LIMITS_DECLARED_UNIX_MS,
            "netem": false,
            "mtu": MTU,
            "real_network_claim": false,
        }))
    }
}

#[cfg(test)]
use stand_receipt::{parse_scope_list, scope_allows};
#[cfg(any(test, target_os = "linux"))]
use stand_receipt::{trial_receipt, CaptureScope};

#[cfg(any(test, target_os = "linux"))]
fn chrome_host_resolver_rules() -> String {
    format!("MAP {CHROME_REFERENCE_HOST} 10.0.0.1")
}

#[cfg(any(test, target_os = "linux"))]
fn chrome_reference_url(port: u64, workload: &str) -> String {
    format!("https://{CHROME_REFERENCE_HOST}:{port}/page?workload={workload}")
}

#[cfg(any(test, target_os = "linux"))]
fn chrome_launch_args(profile: &Path, url: &str) -> Vec<String> {
    vec![
        "--headless=new".into(),
        "--disable-gpu".into(),
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        "--disable-extensions".into(),
        "--disable-sync".into(),
        "--disable-background-networking".into(),
        "--disable-component-update".into(),
        "--ignore-certificate-errors".into(),
        "--disable-crash-reporter".into(),
        "--disable-breakpad".into(),
        "--no-proxy-server".into(),
        format!("--host-resolver-rules={}", chrome_host_resolver_rules()),
        format!("--user-data-dir={}", profile.display()),
        url.to_string(),
    ]
}

#[cfg(any(test, target_os = "linux"))]
fn b64_digit(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Standard base64 of a 32-byte SHA-256, with padding. Chrome's
/// `--ignore-certificate-errors-spki-list` compares this form.
#[cfg(any(test, target_os = "linux"))]
fn chrome_spki_pin(value: &str) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.len() != 44 || bytes[43] != b'=' || bytes[..43].contains(&b'=') {
        return Err(
            "Chrome H3 certificate SPKI pin must be the standard base64 of 32 bytes".into(),
        );
    }
    let mut decoded = [0u8; 32];
    let mut written = 0;
    for (index, chunk) in bytes.chunks(4).enumerate() {
        let pad = chunk.iter().filter(|byte| **byte == b'=').count();
        if pad > 0 && index != 10 {
            return Err("Chrome H3 certificate SPKI pin padding is in the wrong place".into());
        }
        let mut vals = [0u8; 4];
        for (slot, byte) in chunk.iter().enumerate() {
            if *byte == b'=' {
                if slot < 2 {
                    return Err("Chrome H3 certificate SPKI pin padding is invalid".into());
                }
            } else {
                vals[slot] = b64_digit(*byte).ok_or_else(|| {
                    "Chrome H3 certificate SPKI pin is not standard base64".to_string()
                })?;
            }
        }
        decoded[written] = (vals[0] << 2) | (vals[1] >> 4);
        written += 1;
        if pad < 2 {
            decoded[written] = (vals[1] << 4) | (vals[2] >> 2);
            written += 1;
        }
        if pad == 0 {
            decoded[written] = (vals[2] << 6) | vals[3];
            written += 1;
        }
    }
    if written != 32 {
        return Err("Chrome H3 certificate SPKI pin did not decode to 32 bytes".into());
    }
    if b64_encode(&decoded) != value {
        return Err("Chrome H3 certificate SPKI pin is not canonical base64".into());
    }
    Ok(())
}

#[cfg(any(test, target_os = "linux"))]
fn b64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut index = 0;
    while index + 3 <= bytes.len() {
        let word = (u32::from(bytes[index]) << 16)
            | (u32::from(bytes[index + 1]) << 8)
            | u32::from(bytes[index + 2]);
        for shift in [18, 12, 6, 0] {
            out.push(ALPHABET[((word >> shift) & 63) as usize] as char);
        }
        index += 3;
    }
    let remain = bytes.len() - index;
    if remain > 0 {
        let mut word = u32::from(bytes[index]) << 16;
        if remain == 2 {
            word |= u32::from(bytes[index + 1]) << 8;
        }
        out.push(ALPHABET[((word >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((word >> 12) & 63) as usize] as char);
        if remain == 2 {
            out.push(ALPHABET[((word >> 6) & 63) as usize] as char);
            out.push('=');
        } else {
            out.push('=');
            out.push('=');
        }
    }
    out
}

#[cfg(any(test, target_os = "linux"))]
fn chrome_h3_launch_args(
    profile: &Path,
    url: &str,
    port: u64,
    spki_sha256_b64: &str,
) -> Result<Vec<String>, String> {
    chrome_spki_pin(spki_sha256_b64)?;
    let mut args = chrome_launch_args(profile, url);
    args.pop();
    args.push("--enable-quic".into());
    args.push(format!(
        "--origin-to-force-quic-on={CHROME_REFERENCE_HOST}:{port}"
    ));
    args.push(format!(
        "--ignore-certificate-errors-spki-list={spki_sha256_b64}"
    ));
    args.push(url.into());
    Ok(args)
}

#[cfg(test)]
fn chrome_version_157(version: &str) -> Result<(), String> {
    chrome_version_matches(version, None)
}

fn exact_chrome_build(version: &str) -> bool {
    let parts: Vec<_> = version.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn chrome_version_matches(version: &str, expected: Option<&str>) -> Result<(), String> {
    if expected.is_some_and(|value| !exact_chrome_build(value)) {
        return Err("--chrome-exact-version must be four numeric components".into());
    }
    let actual = version.trim().strip_prefix("Google Chrome for Testing ");
    let matched = actual.is_some_and(|value| {
        exact_chrome_build(value)
            && expected.map_or_else(
                || value.split('.').next() == Some("157"),
                |pin| value == pin,
            )
    });
    if matched {
        Ok(())
    } else {
        Err(format!(
            "Chrome for Testing build does not match {}: found {version:?}",
            expected.unwrap_or("major 157")
        ))
    }
}

/// A fresh directory makes a second build incapable of overwriting the 157
/// capture. The marker remains when a capture fails; retries need a new path.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn begin_chrome_candidate(
    output: &Path,
    exact_version: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if !exact_chrome_build(exact_version) {
        return Err("candidate Chrome version must be four numeric components".into());
    }
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700).create(output)?;
    let marker = output.join("chrome-reference-candidate.json");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(marker)?;
    file.write_all(&serde_json::to_vec_pretty(&json!({
        "schema": "aegis_chrome_reference_candidate_v1",
        "chrome_exact_version": exact_version,
        "qualified": false,
        "installed_acceptance": false,
        "real_network_claim": false,
        "population_claim": false,
    }))?)?;
    file.sync_all()?;
    Ok(())
}

fn chrome_plan_text(chrome: Option<&Path>, expected: Option<&str>) -> String {
    let path = chrome
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "(chrome binary path required; nothing is downloaded)".into());
    format!(
        "Chrome reference uses the already unpacked binary `{path}` headless inside {CLIENT_NS}. \
         No package is installed and no further download is performed. \
          Chrome for Testing {} is required (--version is checked). \
          An explicit exact build requires a fresh output directory and remains unqualified. \
          Sixteen trials per short, bulk, and idle for each of chrome-h2 and chrome-h3. \
          chrome-h3 uses a UDP HTTP/3 lab server, --enable-quic, \
          --origin-to-force-quic-on=relay.lab.invalid:PORT (never a wildcard), and \
          --ignore-certificate-errors-spki-list set to the standard base64 SHA-256 of that \
          process's lab certificate SubjectPublicKeyInfo. TCP --ignore-certificate-errors \
          alone does not finish this Chrome's QUIC handshake. \
          Its RFC 9001 Initial CRYPTO ClientHello is parsed as QUIC, not TCP. \
          A completed h3 fetch POST is required; an unanswered Initial or TCP fallback is refused. \
          The H3 lab server sends no TLS 1.3 session ticket, so the fetch cannot resume \
          an earlier connection from the same fresh profile. A ClientHello with extension 41 \
          (pre_shared_key) is refused: the reference is a full handshake, compared with a full handshake. \
          The fetch log is named by that connection's destination connection ID, not only its peer port. \
          enrolled-quic binds only to chrome-h3, never the TCP fixture. \
          webrtc-sfu is refused: no Chrome WebRTC reference is implemented. \
         Chrome opens https://relay.lab.invalid/page?workload= with \
         --host-resolver-rules=MAP relay.lab.invalid 10.0.0.1, so the ClientHello \
         carries that DNS SNI (JA4 t13d) instead of an IP literal (JA4 t13i). \
         The lab certificate includes that name as a SAN. \
         The page's fetch() POST is the request the carrier imitates. \
         The compared HEADERS priority is that POST. The navigation HEADERS is recorded separately. \
         SETTINGS and WINDOW_UPDATE stay connection-scoped. \
         Headless Chrome does not exit after navigation, \
         so the process is stopped only after the lab server finishes the fetch response or 30s pass. \
         The outcome is the finished response (1) or that timeout (3), not the stop. \
         The browser runs as the invoking account via runuser. Dropping the capability bounding set \
         makes this Chrome build raise SIGTRAP before it opens a socket. \
         The lab certificate is not a public site. A matching ClientHello is not full Chrome parity. \
         real_network_claim=false population_claim=false",
        expected.unwrap_or("major 157")
    )
}

#[cfg(target_os = "linux")]
fn capture(paths: &StandPaths) -> Result<(), Box<dyn std::error::Error>> {
    let trial_bin = paths
        .trial_bin
        .as_ref()
        .ok_or("capture needs --trial-bin")?
        .canonicalize()?;
    let uid = paths
        .run_uid
        .or_else(sudo_id)
        .ok_or("capture needs the invoking uid (sudo)")?;
    let gid = paths.run_gid.or_else(sudo_gid).unwrap_or(uid);
    if unsafe { libc::geteuid() } != 0 {
        return Err(
            "capture runs as root only to create the namespaces; the trial drops privileges".into(),
        );
    }
    let lock_dir = paths.lock_dir.as_ref().ok_or("capture needs --lock-dir")?;
    ensure_lock(lock_dir)?;
    fs::create_dir_all(&paths.output_dir)?;
    chown(&paths.output_dir, uid, gid)?;
    let (up, down) = namespace_plan();
    plan_is_namespace_only(&up)?;
    plan_is_namespace_only(&down)?;
    if host_has_iface(SERVER_IFACE) || host_has_iface(CLIENT_IFACE) {
        return Err("stand interface name already exists on the host".into());
    }
    let host_net = namespace_inode("/proc/self/ns/net")?;
    let scope = CaptureScope::from_env()?;
    let run = (|| {
        run_steps(&up)?;
        let server_net = namespace_inode(&format!("/run/netns/{SERVER_NS}"))
            .or_else(|_| namespace_inode(&format!("/var/run/netns/{SERVER_NS}")))?;
        if server_net == host_net {
            return Err("stand namespace is the host network namespace".into());
        }
        if host_has_iface(SERVER_IFACE) {
            return Err("stand veth became visible on the host".into());
        }
        let probe = paths.output_dir.join("probe");
        fs::create_dir_all(&probe)?;
        chown(&probe, uid, gid)?;
        run_role(
            &trial_bin,
            SERVER_NS,
            uid,
            gid,
            &probe,
            &[
                ("AEGIS_PRIVACY_STAND_ROLE", "probe"),
                ("AEGIS_PRIVACY_STAND_DIR", probe.to_str().ok_or("dir")?),
            ],
        )?;
        let probe_json: Value = serde_json::from_slice(&fs::read(probe.join("probe.json"))?)?;
        let repeats = probe_json["trials_per_split"].as_u64().unwrap_or(0);
        if repeats < 15 {
            return Err("trial binary does not meet 30 trials per class".into());
        }
        let binary_sha = sha256_file(&trial_bin)?;
        let receipt = trial_receipt(&probe_json, &binary_sha, &trial_bin, &scope)?;
        fs::write(
            paths.output_dir.join("binary.json"),
            serde_json::to_vec_pretty(&receipt)?,
        )?;
        let carriers = probe_json["carriers"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let workloads = ["short", "bulk", "idle"];
        let mut ran_cell = false;
        for split in ["train", "eval"] {
            if !scope.allows_split(split) {
                continue;
            }
            if split == "eval" {
                let freeze = unix_ms();
                fs::write(
                    paths.output_dir.join("freeze.json"),
                    serde_json::to_vec_pretty(&json!({
                        "bins_frozen_unix_ms": freeze,
                        "limits_declared_unix_ms": LIMITS_DECLARED_UNIX_MS,
                    }))?,
                )?;
                std::thread::sleep(Duration::from_millis(1100));
            }
            for carrier in &carriers {
                let id = carrier["id"].as_str().unwrap_or("");
                if id.is_empty() || !scope.allows_carrier(id) {
                    continue;
                }
                let profiles = carrier["profiles"].as_array().cloned().unwrap_or_default();
                if id == "webrtc-sfu" || profiles.is_empty() {
                    write_capture_refusal(
                        &paths.output_dir,
                        id,
                        carrier["reason"]
                            .as_str()
                            .unwrap_or("carrier has no admitted profile on this stand"),
                    )?;
                    continue;
                }
                for profile in &profiles {
                    let profile = profile.as_str().unwrap_or("");
                    if profile.is_empty() || !scope.allows_profile(profile) {
                        continue;
                    }
                    for workload in workloads {
                        if !scope.allows_workload(workload) {
                            continue;
                        }
                        for arm in ["none", "profile"] {
                            ran_cell = true;
                            ensure_lock(lock_dir)?;
                            let profile_name = if arm == "none" { "none" } else { profile };
                            if let Err(error) = run_cell(
                                paths,
                                &trial_bin,
                                uid,
                                gid,
                                &binary_sha,
                                id,
                                profile,
                                profile_name,
                                workload,
                                arm,
                                split,
                                repeats as usize,
                            ) {
                                let note = paths.output_dir.join(format!(
                                    "cell-error-{id}-{workload}-{profile}-{arm}-{split}.json"
                                ));
                                fs::write(
                                    note,
                                    serde_json::to_vec_pretty(&json!({
                                        "carrier": id,
                                        "workload": workload,
                                        "comparison_profile": profile,
                                        "arm": arm,
                                        "split": split,
                                        "error": error.to_string(),
                                        "real_network_claim": false,
                                        "population_claim": false,
                                        "full_chrome_parity": false,
                                    }))?,
                                )?;
                            }
                        }
                    }
                }
            }
        }
        if scope.restricted() && !ran_cell {
            return Err("capture scope matched no cell".into());
        }
        if let Some(chrome) = &paths.chrome_bin {
            if let Err(error) = capture_chrome(paths, chrome, uid, gid, &account_name(uid)?, &scope)
            {
                fs::write(
                    paths.output_dir.join("chrome-error.json"),
                    serde_json::to_vec_pretty(&json!({
                        "error": error.to_string(),
                        "live_namespace_capture": false,
                        "real_network_claim": false,
                        "population_claim": false,
                        "full_chrome_parity": false,
                    }))?,
                )?;
            }
        }
        if scope.allows_carrier("webrtc-sfu") {
            return Err(WEBRTC_REFERENCE_REFUSAL.into());
        }
        Ok(())
    })();
    let _ = run_steps(&down);
    run
}

#[cfg(target_os = "linux")]
fn write_capture_refusal(
    output: &Path,
    carrier: &str,
    reason: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let path = output.join(format!("refusal-{carrier}.json"));
    fs::write(
        path,
        serde_json::to_vec_pretty(&json!({
            "carrier": carrier,
            "status": "refused",
            "admitted": false,
            "captured": false,
            "reason": reason,
            "real_network_claim": false,
        }))?,
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn run_cell(
    paths: &StandPaths,
    trial_bin: &Path,
    uid: u32,
    gid: u32,
    binary_sha: &str,
    carrier: &str,
    comparison_profile: &str,
    profile_name: &str,
    workload: &str,
    arm: &str,
    split: &str,
    repeats: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    if carrier == "enrolled-quic"
        && std::env::var_os("AEGIS_PRIVACY_STAND_CANDIDATE_H3_PRIVATE_KEYLOG").is_some()
    {
        return Err("candidate H3 keylog refused before cell output: process/endpoint/pcap custody is not implemented".into());
    }
    let dir = paths
        .output_dir
        .join(carrier)
        .join(workload)
        .join(comparison_profile)
        .join(arm)
        .join(split);
    fs::create_dir_all(&dir)?;
    chown(&dir, uid, gid)?;
    let dir_s = dir.to_str().ok_or("cell dir")?;
    let mut server = spawn_role(
        trial_bin,
        SERVER_NS,
        uid,
        gid,
        &[
            ("AEGIS_PRIVACY_STAND_ROLE", "server"),
            ("AEGIS_PRIVACY_STAND_DIR", dir_s),
            ("AEGIS_PRIVACY_STAND_CARRIER", carrier),
            ("AEGIS_PRIVACY_STAND_PROFILE", profile_name),
        ],
    )?;
    let server_json = dir.join("server.json");
    if !wait_exists(&server_json, Duration::from_secs(30)) {
        kill_group(&server);
        return Err(format!("server did not become ready for {carrier} {profile_name}").into());
    }
    let mut client = spawn_role(
        trial_bin,
        CLIENT_NS,
        uid,
        gid,
        &[
            ("AEGIS_PRIVACY_STAND_ROLE", "client"),
            ("AEGIS_PRIVACY_STAND_DIR", dir_s),
            ("AEGIS_PRIVACY_STAND_CARRIER", carrier),
            ("AEGIS_PRIVACY_STAND_PROFILE", profile_name),
            ("AEGIS_PRIVACY_STAND_WORKLOAD", workload),
            ("AEGIS_PRIVACY_STAND_REPEAT", &repeats.to_string()),
        ],
    )?;
    let primed = dir.join("primed");
    if !wait_exists(&primed, Duration::from_secs(90)) {
        kill_group(&server);
        kill_group(&client);
        return Err(format!("client did not prime {carrier} {profile_name} {workload}").into());
    }
    let pcap = dir.join("capture.pcap");
    let dump = spawn_tcpdump(SERVER_NS, &pcap)?;
    std::thread::sleep(Duration::from_millis(300));
    fs::write(dir.join("capture-go"), b"go")?;
    let trials_path = dir.join("trials.json");
    let ready = wait_exists(&trials_path, Duration::from_secs(15 * 60));
    stop_tcpdump(dump);
    fs::write(dir.join("stop"), b"stop")?;
    let _ = wait_child(&mut client, Duration::from_secs(20));
    let _ = wait_child(&mut server, Duration::from_secs(20));
    if !ready {
        return Err(
            format!("trials timed out for {carrier} {profile_name} {workload} {split}").into(),
        );
    }
    chown(&pcap, uid, gid)?;
    let server: Value = serde_json::from_slice(&fs::read(&server_json)?)?;
    let trials: Value = serde_json::from_slice(&fs::read(&trials_path)?)?;
    let cell = json!({
        "schema": "aegis_privacy_stand_cell_v1",
        "kind": "aegis",
        "carrier": carrier,
        "workload": workload,
        "comparison_profile": comparison_profile,
        "arm": arm,
        "split": split,
        "label": if arm == "none" { 0 } else { 1 },
        "binary_sha256": binary_sha,
        "profile_name": profile_name,
        "profile_canon": server["profile_canon"],
        "profile_sha256": sha256_bytes(server["profile_canon"].as_str().unwrap_or("none").as_bytes()),
        "relay_ip": server["relay_ip"],
        "relay_port": server["relay_port"],
        "protocol": server["protocol"],
        "pcap": pcap,
        "pcap_sha256": sha256_file(&pcap)?,
        "namespace": SERVER_NS,
        "interface": SERVER_IFACE,
        "mtu": 1500,
        "netem": false,
        "real_network_claim": false,
        "population_claim": false,
        "full_chrome_parity": false,
        "trials": trials["trials"],
    });
    fs::write(dir.join("cell.json"), serde_json::to_vec_pretty(&cell)?)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn capture_chrome_only(paths: &StandPaths) -> Result<(), Box<dyn std::error::Error>> {
    let uid = paths
        .run_uid
        .or_else(sudo_id)
        .ok_or("chrome capture needs the invoking uid")?;
    let gid = paths.run_gid.or_else(sudo_gid).unwrap_or(uid);
    if unsafe { libc::geteuid() } != 0 {
        return Err(
            "capture runs as root only to create the namespaces; Chrome runs as the invoking account"
                .into(),
        );
    }
    let lock_dir = paths
        .lock_dir
        .as_ref()
        .ok_or("chrome capture needs --lock-dir")?;
    ensure_lock(lock_dir)?;
    let chrome = paths
        .chrome_bin
        .as_ref()
        .ok_or("chrome capture needs --chrome-bin")?;
    if let Some(exact) = paths.chrome_exact_version.as_deref() {
        begin_chrome_candidate(&paths.output_dir, exact)?;
    } else {
        fs::create_dir_all(&paths.output_dir)?;
    }
    chown(&paths.output_dir, uid, gid)?;
    if paths.chrome_exact_version.is_some() {
        chown(
            &paths.output_dir.join("chrome-reference-candidate.json"),
            uid,
            gid,
        )?;
    }
    let (up, down) = namespace_plan();
    plan_is_namespace_only(&up)?;
    plan_is_namespace_only(&down)?;
    if host_has_iface(SERVER_IFACE) || host_has_iface(CLIENT_IFACE) {
        return Err("stand interface name already exists on the host".into());
    }
    let host_net = namespace_inode("/proc/self/ns/net")?;
    let run = (|| {
        run_steps(&up)?;
        let server_net = namespace_inode(&format!("/run/netns/{SERVER_NS}"))
            .or_else(|_| namespace_inode(&format!("/var/run/netns/{SERVER_NS}")))?;
        if server_net == host_net {
            return Err("stand namespace is the host network namespace".into());
        }
        if host_has_iface(SERVER_IFACE) {
            return Err("stand veth became visible on the host".into());
        }
        capture_chrome(
            paths,
            chrome,
            uid,
            gid,
            &account_name(uid)?,
            &CaptureScope::from_env()?,
        )
    })();
    let _ = run_steps(&down);
    run
}

#[cfg(target_os = "linux")]
fn capture_chrome(
    paths: &StandPaths,
    chrome: &Path,
    uid: u32,
    gid: u32,
    account: &str,
    scope: &CaptureScope,
) -> Result<(), Box<dyn std::error::Error>> {
    let chrome = chrome.canonicalize()?;
    require_chrome_aa_exec()?;
    let version = Command::new("/usr/sbin/ip")
        .args(["netns", "exec", CLIENT_NS])
        .args(chrome_exec_chain(account, &chrome, &["--version"]))
        .output()?;
    if !version.status.success() {
        return Err("Chrome --version failed".into());
    }
    let version = String::from_utf8(version.stdout)?;
    chrome_version_matches(&version, paths.chrome_exact_version.as_deref())?;
    let trial_bin = paths
        .trial_bin
        .as_ref()
        .ok_or("chrome capture needs the trial bin")?;
    let mut saw_packets = false;
    for reference_carrier in ["chrome-h2", "chrome-h3"] {
        let h3 = reference_carrier == "chrome-h3";
        let selected = if h3 {
            scope.allows_carrier("enrolled-quic")
        } else {
            scope.allows_carrier("secure-h2") || scope.allows_carrier("web-response")
        };
        if !selected {
            continue;
        }
        saw_packets |= capture_chrome_transport(
            paths,
            (&chrome, trial_bin),
            (uid, gid),
            account,
            scope,
            (reference_carrier, &version),
        )?;
    }
    if scope.allows_carrier("webrtc-sfu") {
        write_capture_refusal(&paths.output_dir, "webrtc-sfu", WEBRTC_REFERENCE_REFUSAL)?;
        return Err(WEBRTC_REFERENCE_REFUSAL.into());
    }
    if !saw_packets {
        return Err("chrome capture has no packets".into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn remove_h3_logs(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("h3-") && name.ends_with(".json") {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[cfg(target_os = "linux")]
fn capture_chrome_transport(
    paths: &StandPaths,
    (chrome, trial_bin): (&Path, &Path),
    (uid, gid): (u32, u32),
    account: &str,
    scope: &CaptureScope,
    (reference_carrier, version): (&str, &str),
) -> Result<bool, Box<dyn std::error::Error>> {
    let h3 = reference_carrier == "chrome-h3";
    let mut saw_packets = false;
    let mut ran_workload = false;
    for workload in ["short", "bulk", "idle"] {
        if !scope.allows_workload(workload) {
            continue;
        }
        ran_workload = true;
        let dir = paths
            .output_dir
            .join(if h3 { "chrome-h3" } else { "chrome" })
            .join(workload);
        fs::create_dir_all(&dir)?;
        chown(&dir, uid, gid)?;
        if h3 {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        let _ = fs::remove_file(dir.join("stop"));
        let _ = fs::remove_file(dir.join("server.json"));
        let _ = fs::remove_file(dir.join("plaintext.json"));
        let _ = fs::remove_file(dir.join("responses.count"));
        let _ = fs::remove_file(dir.join("cell.json"));
        remove_h3_logs(&dir);
        let dir_s = dir.to_str().ok_or("chrome dir")?;
        let mut server = spawn_role(
            trial_bin,
            SERVER_NS,
            uid,
            gid,
            &[
                ("AEGIS_PRIVACY_STAND_ROLE", "server"),
                ("AEGIS_PRIVACY_STAND_DIR", dir_s),
                ("AEGIS_PRIVACY_STAND_CARRIER", reference_carrier),
                ("AEGIS_PRIVACY_STAND_PROFILE", "none"),
                ("AEGIS_PRIVACY_STAND_CHROME_HOST", CHROME_REFERENCE_HOST),
            ],
        )?;
        if !wait_exists(&dir.join("server.json"), Duration::from_secs(20)) {
            kill_group(&server);
            let _ = server.kill();
            let _ = server.wait();
            return Err(format!("{reference_carrier} server did not bind").into());
        }
        let server_json: Value = serde_json::from_slice(&fs::read(dir.join("server.json"))?)?;
        let port = server_json["relay_port"].as_u64().unwrap_or(0);
        let pcap = dir.join("capture.pcap");
        let dump = spawn_tcpdump(SERVER_NS, &pcap)?;
        std::thread::sleep(Duration::from_millis(300));
        let mut trials = Vec::new();
        for index in 0..CHROME_TRIALS {
            let profile = dir.join(format!("profile-{index}"));
            let _ = fs::remove_dir_all(&profile);
            fs::create_dir_all(&profile)?;
            chown(&profile, uid, gid)?;
            let started = unix_us();
            let url = chrome_reference_url(port, workload);
            let before = chrome_response_count(&dir);
            let launch = if h3 {
                let spki = server_json["certificate_spki_sha256"]
                    .as_str()
                    .ok_or("Chrome H3 server did not publish certificate_spki_sha256")?;
                chrome_h3_launch_args(&profile, &url, port, spki)?
            } else {
                chrome_launch_args(&profile, &url)
            };
            let launch_refs: Vec<&str> = launch.iter().map(String::as_str).collect();
            let mut child = spawn_chrome(account, chrome, &launch_refs)?;
            // Headless Chrome for Testing stays up after navigation. Task 25
            // stopped it at 12s, so every outcome was 3 even when the body
            // had already been sent. The stop happens after the response, or
            // after the wait, and is not itself the outcome.
            let finished = wait_for_chrome_response(&dir, before, Duration::from_secs(30));
            kill_group(&child);
            if !wait_child(&mut child, Duration::from_secs(2)).unwrap_or(false) {
                let _ = child.kill();
                let _ = child.wait();
            }
            trials.push(json!({
                "index": index,
                "outcome": chrome_trial_outcome(finished),
                "started_unix_us": started,
                "finished_unix_us": unix_us(),
            }));
            std::thread::sleep(Duration::from_millis(200));
        }
        stop_tcpdump(dump);
        fs::write(dir.join("stop"), b"stop")?;
        let _ = wait_child(&mut server, Duration::from_secs(10));
        chown(&pcap, uid, gid)?;
        let h3_snapshot = if h3 {
            Some(read_h3_packets_after_capture(
                &pcap,
                &paths.output_dir,
                workload,
                paths.chrome_exact_version.is_some(),
                uid,
                gid,
            )?)
        } else {
            None
        };
        let packets = if let Some(snapshot) = &h3_snapshot {
            snapshot.packets.clone()
        } else {
            read_packets(&pcap).unwrap_or_default()
        };
        let live = !packets.is_empty();
        saw_packets |= live;
        let relay_port = u16::try_from(port).map_err(|_| "chrome relay port does not fit u16")?;
        // H3's ClientHello is the full handshake on the fetch connection, bound
        // below. The first Initial in the pcap is often an earlier connection.
        let hello = if live && !h3 {
            Some(chrome_dns_hello(&packets, relay_port, "tcp", None)?)
        } else {
            None
        };
        let pinned = pinned_chrome_sni_family()?;
        let diff = hello
            .as_ref()
            .filter(|_| !h3)
            .map(|family| pinned.diff(family))
            .unwrap_or_default();
        let family_equal = !h3 && hello.is_some() && diff.is_empty();
        let mut cell = json!({
            "schema": "aegis_privacy_stand_cell_v1",
            "kind": "chrome",
            "carrier": reference_carrier,
            "workload": workload,
            "arm": "chrome",
            "split": "reference",
            "launcher": CHROME_SANDBOX_LAUNCHER,
            "chrome_reference_request": "fetch_post",
            "navigation_recorded_separately": true,
            "chrome_bin_sha256": sha256_file(chrome)?,
            "chrome_version": version.trim(),
            "chrome_expected_version": paths.chrome_exact_version,
            "chrome_reference_qualified": false,
            "reference_host": CHROME_REFERENCE_HOST,
            "host_resolver_rules": chrome_host_resolver_rules(),
            "certificate_san": CHROME_REFERENCE_HOST,
            "relay_ip": "10.0.0.1",
            "relay_port": port,
            "protocol": if h3 { "udp" } else { "tcp" },
            "pcap": pcap,
            "pcap_sha256": if let Some(snapshot) = &h3_snapshot {
                snapshot.sha256.clone()
            } else {
                sha256_file(&pcap)?
            },
            "namespace": SERVER_NS,
            "interface": SERVER_IFACE,
            "live_namespace_capture": live,
            "client_hello_ja4": hello.as_ref().map(|family| family.ja4.clone()),
            "client_hello_sni": hello.as_ref().map(|family| family.sni_present),
            "pinned_sni_ja4": if h3 { None } else { Some(&pinned.ja4) },
            "family_diff_vs_pinned_sni_capture": diff,
            "family_equal_to_pinned_sni_capture": family_equal,
            "real_network_claim": false,
            "population_claim": false,
            "full_chrome_parity": false,
            "trials": trials,
        });
        if h3 {
            let mut phase = H3FailurePhase::FetchPost;
            let mut selected_log: Option<(PathBuf, String)> = None;
            let checked: Result<(), Box<dyn std::error::Error>> = (|| {
                let exchange = h3_exchange_path(&cell, &packets)?;
                let log_sha = sha256_bytes(&exchange.log_bytes);
                selected_log = Some((exchange.path.clone(), log_sha.clone()));
                cell["h3_fetch_peer_ip"] = json!(exchange.peer_ip.to_string());
                cell["h3_fetch_peer_port"] = json!(exchange.peer_port);
                cell["h3_fetch_dcid"] = json!(hex_encode(&exchange.dcid));
                cell["h3_exchange_sha256"] = json!(log_sha);
                phase = H3FailurePhase::TransportParameters;
                cell["h3_transport_parameters_sha256"] =
                    json!(h3_tp_digest(&cell, &packets, &exchange)?);
                cell["h3_handshake"] = json!("full");
                phase = H3FailurePhase::ClientHello;
                let fetch_hello = chrome_dns_hello(&packets, relay_port, "udp", Some(&exchange))?;
                refuse_resumed_h3_hello(&fetch_hello)?;
                cell["client_hello_ja4"] = json!(fetch_hello.ja4);
                cell["client_hello_sni"] = json!(fetch_hello.sni_present);
                phase = H3FailurePhase::CellValidation;
                validate_h3_cell(&cell, &h3_snapshot.as_ref().unwrap().bytes)?;
                phase = H3FailurePhase::ExchangeValidation;
                validate_h3_exchange(&cell, &packets)?;
                cell["live_http3"] = json!(true);
                Ok(())
            })();
            if let Err(error) = checked {
                // Only the isolated exact-build Chrome-only action owns the
                // private output contract required by this receipt.
                if paths.chrome_exact_version.is_none() {
                    return Err(error);
                }
                if let Err(receipt_error) = write_h3_chrome_failure_receipt(
                    &paths.output_dir,
                    workload,
                    phase,
                    selected_log
                        .as_ref()
                        .map(|(path, hash)| (path.as_path(), hash.as_str())),
                    uid,
                    gid,
                ) {
                    return Err(format!("Chrome H3 {workload} failed at {}: {error}; diagnostic receipt refused: {receipt_error}", phase.label()).into());
                }
                return Err(error);
            }
        }
        fs::write(dir.join("cell.json"), serde_json::to_vec_pretty(&cell)?)?;
        if !live {
            return Err(format!("chrome {workload} pcap has no IPv4 TCP/UDP packet").into());
        }
    }
    if !ran_workload {
        return Err("chrome capture scope matched no workload".into());
    }
    if !saw_packets {
        return Err("chrome capture has no packets".into());
    }
    Ok(saw_packets)
}

#[cfg(target_os = "linux")]
fn run_role(
    bin: &Path,
    ns: &str,
    uid: u32,
    gid: u32,
    _dir: &Path,
    env: &[(&str, &str)],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut child = spawn_role(bin, ns, uid, gid, env)?;
    let status = wait_child(&mut child, Duration::from_secs(60))?;
    if !status {
        return Err("trial role failed".into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn spawn_role(
    bin: &Path,
    ns: &str,
    uid: u32,
    gid: u32,
    env: &[(&str, &str)],
) -> Result<std::process::Child, Box<dyn std::error::Error>> {
    let mut command = ns_command(ns, uid, gid, bin);
    command
        .arg("--ignored")
        .arg("--nocapture")
        .arg("--test-threads=1")
        .arg("privacy_stand_trial");
    for (key, value) in env {
        command.env(key, value);
    }
    spawn_checked(command)
}

#[cfg(target_os = "linux")]
fn account_name(uid: u32) -> Result<String, Box<dyn std::error::Error>> {
    let pwd = unsafe { libc::getpwuid(uid) };
    if pwd.is_null() {
        return Err(format!("no account for uid {uid}").into());
    }
    let name = unsafe { std::ffi::CStr::from_ptr((*pwd).pw_name) };
    let name = name.to_str().map_err(|_| "account name is not utf-8")?;
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err("account name refused".into());
    }
    Ok(name.to_string())
}

#[cfg(target_os = "linux")]
fn spawn_chrome(
    account: &str,
    program: &Path,
    args: &[&str],
) -> Result<std::process::Child, Box<dyn std::error::Error>> {
    require_chrome_aa_exec()?;
    let mut command = Command::new("/usr/sbin/ip");
    command
        .arg("netns")
        .arg("exec")
        .arg(CLIENT_NS)
        .args(chrome_exec_chain(account, program, args));
    spawn_checked(command)
}

#[cfg(target_os = "linux")]
fn require_chrome_aa_exec() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::MetadataExt;
    let helper = fs::symlink_metadata("/usr/bin/aa-exec")?;
    if !helper.is_file() || helper.uid() != 0 || helper.mode() & 0o777 != 0o755 {
        return Err("Chrome AppArmor launcher must be the root-owned 0755 /usr/bin/aa-exec".into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn chrome_exec_chain(account: &str, program: &Path, args: &[&str]) -> Vec<std::ffi::OsString> {
    let mut chain = vec![
        "/usr/sbin/runuser".into(),
        "-u".into(),
        account.into(),
        "--".into(),
        "/usr/bin/aa-exec".into(),
        "-p".into(),
        "chrome".into(),
        "--".into(),
        program.as_os_str().to_os_string(),
    ];
    chain.extend(args.iter().map(|arg| std::ffi::OsString::from(*arg)));
    chain
}

#[cfg(target_os = "linux")]
fn ns_command(ns: &str, uid: u32, gid: u32, program: &Path) -> Command {
    if ns != SERVER_NS && ns != CLIENT_NS {
        panic!("refusing namespace {ns}");
    }
    let mut command = Command::new("/usr/sbin/ip");
    command
        .arg("netns")
        .arg("exec")
        .arg(ns)
        .arg("/usr/bin/setpriv")
        .arg("--no-new-privs")
        .arg("--reuid")
        .arg(uid.to_string())
        .arg("--regid")
        .arg(gid.to_string())
        .arg("--init-groups")
        .arg("--inh-caps")
        .arg("-all")
        .arg("--bounding-set")
        .arg("-all")
        .arg("--ambient-caps")
        .arg("-all")
        .arg("--")
        .arg(program);
    command
}

#[cfg(target_os = "linux")]
fn spawn_tcpdump(ns: &str, pcap: &Path) -> Result<std::process::Child, Box<dyn std::error::Error>> {
    if ns != SERVER_NS {
        return Err("tcpdump namespace refused".into());
    }
    let mut command = Command::new("/usr/sbin/ip");
    command
        .arg("netns")
        .arg("exec")
        .arg(ns)
        .arg("/usr/bin/tcpdump")
        .arg("-n")
        .arg("-s")
        .arg("0")
        .arg("-U")
        .arg("-i")
        .arg(SERVER_IFACE)
        .arg("-w")
        .arg(pcap);
    spawn_checked(command)
}

#[cfg(target_os = "linux")]
fn spawn_checked(mut command: Command) -> Result<std::process::Child, Box<dyn std::error::Error>> {
    use std::os::unix::process::CommandExt;
    command.process_group(0);
    command.spawn().map_err(Into::into)
}

#[cfg(target_os = "linux")]
fn stop_tcpdump(mut child: std::process::Child) {
    kill_group(&child);
    let _ = wait_child(&mut child, Duration::from_secs(3));
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(target_os = "linux")]
fn kill_group(child: &std::process::Child) {
    let pid = child.id() as i32;
    unsafe {
        libc::kill(-pid, libc::SIGINT);
        libc::kill(pid, libc::SIGINT);
    }
}

#[cfg(target_os = "linux")]
fn wait_child(
    child: &mut std::process::Child,
    budget: Duration,
) -> Result<bool, Box<dyn std::error::Error>> {
    let deadline = std::time::Instant::now() + budget;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.success());
        }
        if std::time::Instant::now() >= deadline {
            kill_group(child);
            let _ = child.kill();
            let _ = child.wait();
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(target_os = "linux")]
fn wait_exists(path: &Path, budget: Duration) -> bool {
    let deadline = std::time::Instant::now() + budget;
    while std::time::Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    path.exists()
}

#[cfg(target_os = "linux")]
fn run_steps(steps: &[Step]) -> Result<(), Box<dyn std::error::Error>> {
    plan_is_namespace_only(steps)?;
    for step in steps {
        let program = if step.argv[0] == "ip" {
            "/usr/sbin/ip"
        } else {
            return Err("stand command is not ip".into());
        };
        let status = Command::new(program).args(&step.argv[1..]).status()?;
        if !status.success() && !step.ignore_missing {
            return Err(format!("stand command failed: {}", step.argv.join(" ")).into());
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn namespace_inode(path: &str) -> Result<u64, std::io::Error> {
    use std::os::unix::fs::MetadataExt;
    Ok(fs::metadata(path)?.ino())
}

#[cfg(target_os = "linux")]
fn host_has_iface(name: &str) -> bool {
    Command::new("/usr/sbin/ip")
        .args(["link", "show", name])
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn ensure_lock(dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut own = false;
    let mut foreign = Vec::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("linux-builder-timing-") {
            continue;
        }
        if name == "linux-builder-timing-cursor2" {
            own = true;
        } else {
            foreign.push(name.to_string());
        }
    }
    if !foreign.is_empty() {
        return Err(format!("foreign timing lock present: {}", foreign.join(",")).into());
    }
    if !own {
        return Err("linux-builder-timing-cursor2 is not held".into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn sudo_id() -> Option<u32> {
    std::env::var("SUDO_UID")
        .ok()
        .and_then(|value| value.parse().ok())
}
#[cfg(target_os = "linux")]
fn sudo_gid() -> Option<u32> {
    std::env::var("SUDO_GID")
        .ok()
        .and_then(|value| value.parse().ok())
}

#[cfg(target_os = "linux")]
fn chown(path: &Path, uid: u32, gid: u32) -> Result<(), Box<dyn std::error::Error>> {
    std::os::unix::fs::chown(path, Some(uid), Some(gid))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}
#[cfg(target_os = "linux")]
fn unix_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_micros() as u64)
        .unwrap_or(0)
}

#[cfg(target_os = "linux")]
fn sha256_file(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    Ok(sha256_bytes(&fs::read(path)?))
}
fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn pcap_hashes(cells: &[Value]) -> Vec<String> {
    let mut hashes = Vec::new();
    for cell in cells {
        if let Some(hash) = cell["pcap_sha256"].as_str() {
            if hash.len() == 64 && !hashes.iter().any(|seen: &String| seen == hash) {
                hashes.push(hash.to_string());
            }
        }
    }
    hashes.sort();
    hashes
}

fn git_dir(root: &Path) -> Option<PathBuf> {
    let git = root.join(".git");
    if git.is_dir() {
        return Some(git);
    }
    let text = fs::read_to_string(&git).ok()?;
    let rest = text.trim().strip_prefix("gitdir: ")?;
    let path = PathBuf::from(rest);
    if path.is_absolute() {
        Some(path)
    } else {
        Some(root.join(path))
    }
}

fn is_commit_sha(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// A linked worktree keeps its HEAD in `.git/worktrees/<name>` and the branch
/// ref in the common directory named by `commondir`.
fn git_common_dir(git: &Path) -> Option<PathBuf> {
    let text = fs::read_to_string(git.join("commondir")).ok()?;
    let rest = text.trim();
    if rest.is_empty() {
        return None;
    }
    let path = PathBuf::from(rest);
    Some(if path.is_absolute() {
        path
    } else {
        git.join(path)
    })
}

fn ref_in_dir(dir: &Path, name: &str) -> Option<String> {
    if let Ok(text) = fs::read_to_string(dir.join(name)) {
        let sha = text.trim();
        if is_commit_sha(sha) {
            return Some(sha.to_string());
        }
    }
    let packed = fs::read_to_string(dir.join("packed-refs")).ok()?;
    for line in packed.lines() {
        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let sha = parts.next()?;
        if parts.next() == Some(name) && is_commit_sha(sha) {
            return Some(sha.to_string());
        }
    }
    None
}

fn source_commit(repo_root: Option<&Path>) -> Option<String> {
    let git = git_dir(repo_root?)?;
    let head = fs::read_to_string(git.join("HEAD")).ok()?;
    let head = head.trim();
    if let Some(name) = head.strip_prefix("ref: ") {
        if let Some(sha) = ref_in_dir(&git, name) {
            return Some(sha);
        }
        return ref_in_dir(&git_common_dir(&git)?, name);
    }
    is_commit_sha(head).then(|| head.to_string())
}

/// The trial binary records its own commit and dirty flag at compile time.
/// Assemble uses that record. Admission requires a commit SHA and a clean
/// tree: `unknown` is not a commit, and a dirty or unknown dirty flag is
/// not admitted. A linked worktree's HEAD must resolve to the same commit
/// when a checkout is supplied. The checkout HEAD is not substituted for a
/// missing build commit.
fn source_is_admissible(commit: &str, dirty: &str) -> bool {
    is_commit_sha(commit) && dirty == "clean"
}

fn evidence_source(
    binary_meta: &Value,
    repo_root: Option<&Path>,
) -> Result<(Value, Value), String> {
    let commit = binary_meta["build_source_commit"]
        .as_str()
        .ok_or("binary.json build_source_commit is missing")?;
    let dirty = binary_meta["build_source_dirty"]
        .as_str()
        .ok_or("binary.json build_source_dirty is missing")?;
    if !matches!(dirty, "clean" | "dirty" | "unknown") {
        return Err("binary.json build_source_dirty is not clean, dirty, or unknown".into());
    }
    if dirty == "dirty" {
        return Err("trial binary was built from a dirty tree".into());
    }
    if !source_is_admissible(commit, dirty) {
        return Err(
            "trial binary is not a clean commit: admission requires a sha and a clean tree".into(),
        );
    }
    if let Some(resolved) = source_commit(repo_root) {
        if resolved != commit {
            return Err(format!(
                "trial binary commit {commit} does not match worktree HEAD {resolved}"
            ));
        }
    }
    Ok((json!(commit), json!(dirty)))
}

fn candidate_marker_metadata(output: &Path) -> Result<Option<fs::Metadata>, std::io::Error> {
    match fs::symlink_metadata(output.join("chrome-reference-candidate.json")) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn refuse_chrome_candidate_admission(output: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if candidate_marker_metadata(output)?.is_some() {
        return Err(
            "unqualified Chrome version candidate cannot be assembled for admission".into(),
        );
    }
    Ok(())
}

fn assemble(output: &Path, repo_root: Option<&Path>) -> Result<(), Box<dyn std::error::Error>> {
    refuse_chrome_candidate_admission(output)?;
    let sessions = child_session_dirs(output)?;
    if sessions.is_empty() {
        return assemble_one(output, repo_root);
    }
    if root_capture_mixed(output, &sessions)? {
        return Err("catalog mixes a root capture with session directories".into());
    }
    let mut rows = Vec::new();
    let mut failures = Vec::new();
    for session in &sessions {
        let freeze_bytes = fs::read(session.join("freeze.json"))?;
        let freeze: Value = serde_json::from_slice(&freeze_bytes)?;
        let previous_comparison = fs::read(session.join("comparison.json")).ok();
        let error = assemble_one(session, repo_root)
            .err()
            .map(|err| err.to_string());
        if fs::read(session.join("freeze.json"))? != freeze_bytes {
            return Err("assemble rewrote a session freeze".into());
        }
        let current_comparison = fs::read(session.join("comparison.json")).ok();
        // A failed assemble that did not write a new comparison must not keep
        // an older file: it can still say admitted.
        let comparison = if error.is_some() && current_comparison == previous_comparison {
            if previous_comparison.is_some() {
                let _ = fs::remove_file(session.join("comparison.json"));
                let _ = fs::remove_file(session.join("comparison.sha256"));
            }
            None
        } else {
            current_comparison.and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        };
        let name = session
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("")
            .to_string();
        if let Some(message) = &error {
            failures.push(format!("{name}: {message}"));
        }
        rows.push(json!({
            "directory": name,
            "bins_frozen_unix_ms": freeze["bins_frozen_unix_ms"].clone(),
            "freeze_moved": false,
            "assemble_error": error,
            "comparison": comparison,
        }));
    }
    let summary = json!({
        "artifact_schema": "aegis_privacy_stand_comparison_merge_v1",
        "assembly": "per_session",
        "freeze_moved": false,
        "sessions": rows,
    });
    let comparison = serde_json::to_vec_pretty(&summary)?;
    fs::write(output.join("comparison.json"), &comparison)?;
    fs::write(
        output.join("comparison.sha256"),
        format!("{}\n", sha256_bytes(&comparison)),
    )?;
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!("session assemble failed: {}", failures.join("; ")).into())
    }
}

/// Immediate child directories that carry their own `freeze.json` are
/// separate capture sessions. A normal stand directory has the freeze at
/// its root and none below, so it stays one session.
fn child_session_dirs(
    output: &Path,
) -> Result<Vec<std::path::PathBuf>, Box<dyn std::error::Error>> {
    let mut sessions = Vec::new();
    if output.is_dir() {
        for entry in fs::read_dir(output)? {
            let path = entry?.path();
            if path.is_dir() && path.join("freeze.json").is_file() {
                sessions.push(path);
            }
        }
    }
    sessions.sort();
    Ok(sessions)
}

/// A child `freeze.json` is a session. Cells or a freeze beside those
/// sessions are a different capture and are not silently dropped.
fn root_capture_mixed(
    output: &Path,
    sessions: &[std::path::PathBuf],
) -> Result<bool, Box<dyn std::error::Error>> {
    if output.join("freeze.json").is_file() {
        return Ok(true);
    }
    directory_has_cell(output, sessions)
}

fn directory_has_cell(
    dir: &Path,
    sessions: &[std::path::PathBuf],
) -> Result<bool, Box<dyn std::error::Error>> {
    if sessions.iter().any(|session| session == dir) {
        return Ok(false);
    }
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            if directory_has_cell(&path, sessions)? {
                return Ok(true);
            }
        } else if path.file_name().and_then(|name| name.to_str()) == Some("cell.json") {
            return Ok(true);
        }
    }
    Ok(false)
}

fn assemble_one(output: &Path, repo_root: Option<&Path>) -> Result<(), Box<dyn std::error::Error>> {
    refuse_chrome_candidate_admission(output)?;
    let freeze: Value = serde_json::from_slice(&fs::read(output.join("freeze.json"))?)?;
    let frozen_ms = freeze["bins_frozen_unix_ms"]
        .as_u64()
        .ok_or("freeze time missing")?;
    if frozen_ms <= LIMITS_DECLARED_UNIX_MS {
        return Err("feature freeze is not after the predeclared limit time".into());
    }
    let binary_meta: Value = serde_json::from_slice(&fs::read(output.join("binary.json"))?)?;
    let (source_commit_value, source_dirty_value) = evidence_source(&binary_meta, repo_root)?;
    let binary_path = PathBuf::from(
        binary_meta["trial_bin"]
            .as_str()
            .ok_or("trial binary path missing from binary.json")?,
    );
    let mut cells = Vec::new();
    collect_cells(output, &mut cells)?;
    let spec = feature_spec();
    let spec_sha =
        privacy_detector_eval::feature_spec_sha256(&spec).map_err(|error| error.to_string())?;
    if spec.bins().map_err(|error| error.to_string())? > 256 {
        return Err("predeclared feature alphabet exceeds 256".into());
    }
    let mut reports = Vec::new();
    let mut reference_refused = false;
    let probe_names_sfu = binary_meta["probe"]["carriers"]
        .as_array()
        .is_some_and(|carriers| carriers.iter().any(|carrier| carrier["id"] == "webrtc-sfu"));
    let scope_names_sfu = binary_meta["capture_scope"]["carriers"]
        .as_array()
        .is_none_or(|carriers| carriers.iter().any(|carrier| carrier == "webrtc-sfu"));
    if output.join("refusal-webrtc-sfu.json").exists() || (probe_names_sfu && scope_names_sfu) {
        reference_refused = true;
        reports.push(json!({
            "carrier": "webrtc-sfu", "status": "refused", "admitted": false,
            "reason": WEBRTC_REFERENCE_REFUSAL, "real_network_claim": false,
            "full_chrome_parity": false,
        }));
    }
    let groups = group_cells(&cells);
    for (key, group) in groups {
        let (carrier, workload, profile) = key;
        let built = build_pair(&group, frozen_ms, &spec, &spec_sha, &binary_path)?;
        let Some(built) = built else {
            reports.push(json!({
                "carrier": carrier,
                "workload": workload,
                "profile": profile,
                "status": "incomplete_pair",
                "real_network_claim": false,
                "population_claim": false,
                "full_chrome_parity": false,
            }));
            continue;
        };
        if !built.profile_reached_outcome_1 {
            reports.push(json!({
                "carrier": carrier,
                "workload": workload,
                "profile": profile,
                "status": "refused",
                "admitted": false,
                "reason": PROFILE_OUTCOME_REFUSAL,
                "candidate_outcome": built.candidate_outcome,
                "candidate_source": built.candidate_source,
                "diagnostic_ja4": built.candidate.handshake.client_hello.ja4,
                "diagnostic_alpn": built.candidate.handshake.alpn,
                "train_per_arm": built.train_counts,
                "eval_per_arm": built.eval_counts,
                "real_network_claim": false,
                "population_claim": false,
                "full_chrome_parity": false,
            }));
            continue;
        }
        let det_dir = output
            .join("detector")
            .join(&carrier)
            .join(&workload)
            .join(&profile);
        fs::create_dir_all(&det_dir)?;
        let det_in = det_dir.join("input.json");
        let det_out = det_dir.join("report.json");
        let _ = fs::remove_file(&det_out);
        fs::write(&det_in, serde_json::to_vec_pretty(&built.detector_input)?)?;
        let det_run = privacy_detector_eval::run(&det_in, &det_out);
        let det_body = fs::read(&det_out).ok();
        let chrome = match chrome_observation(output, &carrier, &workload, repo_root) {
            Ok(chrome) => chrome,
            Err(error) => {
                reference_refused = true;
                reports.push(json!({
                    "carrier": carrier, "workload": workload, "profile": profile,
                    "status": "chrome_reference_refused", "admitted": false,
                    "reason": error.to_string(), "real_network_claim": false,
                    "full_chrome_parity": false,
                }));
                continue;
            }
        };
        let gate_dir = det_dir.join("gate");
        fs::create_dir_all(&gate_dir)?;
        let evidence = gate_evidence(&built, &chrome)?;
        let gate_in = gate_dir.join("input.json");
        let gate_out = gate_dir.join("result.json");
        let _ = fs::remove_file(&gate_out);
        fs::write(
            &gate_in,
            serde_json::to_vec_pretty(&json!({
                "evidence": evidence,
                "limits": declared_limits(),
            }))?,
        )?;
        let gate_run = privacy_release_gate::run(&gate_in, &built.binary, &gate_out);
        let gate_body = fs::read(&gate_out)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
        let admitted = gate_body
            .as_ref()
            .and_then(|body| body["receipt"]["admitted"].as_bool())
            == Some(true);
        reports.push(json!({
            "carrier": carrier,
            "workload": workload,
            "profile": profile,
            "label_0": "aegis_without_research_profile",
            "label_1": "aegis_with_research_profile",
            "train_per_arm": built.train_counts,
            "eval_per_arm": built.eval_counts,
            "candidate_outcome": built.candidate_outcome,
            "candidate_source": built.candidate_source,
            "admitted": admitted,
            "detector_run_ok": det_run.is_ok(),
            "detector": det_body.as_ref().and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok()),
            "gate_run_ok": gate_run.is_ok(),
            "gate": gate_body,
            "chrome_reference_kind": chrome.kind_name,
            "chrome_reference_alpn": chrome.reference.observation.handshake.alpn,
            "live_chrome_capture": chrome.live,
            "live_http3": carrier == "enrolled-quic" && chrome.live
                && chrome.reference.observation.handshake.alpn == "h3",
            "http3_settings_compared_by_gate": false,
            "quic_transport_parameters_body_compared_by_gate": false,
            "h3_decoded_client_witness_bound": false,
            "h3_evidence_gap": (carrier == "enrolled-quic").then_some(
                "client Initial transport-parameters body is not extracted; encrypted H3 control/SETTINGS/QPACK need pcap plus TLS keylog and a DCID-bound decoder, or equivalently bound decoded netlog/qlog events; terminator POST log does not contain them"
            ),
            "quic_hello": (carrier == "enrolled-quic")
                .then(|| json!({
                    "reference_kind": chrome.kind_name,
                    "live_http3": chrome.live,
                    "reference_ja4": chrome.reference.observation.handshake.client_hello.ja4,
                    "observed_ja4": built.candidate.handshake.client_hello.ja4,
                    "differed": chrome.reference.observation.handshake.client_hello
                        .diff(&built.candidate.handshake.client_hello),
                    "repository_profile_diagnostic": quic_profile_report(&built.candidate.handshake.client_hello),
                })),
            "real_network_claim": false,
            "population_claim": false,
            "population_false_positive_rate": "unknown",
            "population_false_negative_rate": "unknown",
            "population_total_variation": "unknown",
            "population_kl": "unknown",
            "stand_claims_full_chrome_parity": false,
            "thresholds_adjusted_to_result": false,
            "limits_declared_unix_ms": LIMITS_DECLARED_UNIX_MS,
            "max_empirical_fpr": MAX_EMPIRICAL_FPR,
            "max_empirical_fnr": MAX_EMPIRICAL_FNR,
        }));
    }
    let summary = json!({
        "artifact_schema": "aegis_privacy_stand_comparison_v1",
        "scope": "private_namespace_veth_mtu_1500_no_netem",
        "real_network_claim": false,
        "population_claim": false,
        "stand_claims_full_chrome_parity": false,
        "thresholds_adjusted_to_result": false,
        "product_path_changed": false,
        "aegis_outer_h2_plaintext": "lab_tls_splice_records_secure_h2_and_web_response_client_plaintext",
        "limits": {
            "declared_unix_ms": LIMITS_DECLARED_UNIX_MS,
            "max_empirical_fpr": MAX_EMPIRICAL_FPR,
            "max_empirical_fnr": MAX_EMPIRICAL_FNR,
            "min_observations_per_hypothesis": MIN_OBSERVATIONS,
        },
        "evidence_binding": {
            "source_commit": source_commit_value,
            "source_dirty": source_dirty_value,
            "trial_binary_sha256": binary_meta["binary_sha256"].clone(),
            "pcap_sha256": pcap_hashes(&cells),
        },
        "cells": reports,
    });
    let comparison = serde_json::to_vec_pretty(&summary)?;
    fs::write(output.join("comparison.json"), &comparison)?;
    fs::write(
        output.join("comparison.sha256"),
        format!("{}\n", sha256_bytes(&comparison)),
    )?;
    if reference_refused {
        return Err(
            "Chrome reference refused; see comparison.json for explicit carrier reasons".into(),
        );
    }
    Ok(())
}

struct ChromeObs {
    kind_name: &'static str,
    live: bool,
    reference: ChromeReference,
}

fn validate_chrome_cell_version(cell: &Value, output: &Path) -> Result<(), String> {
    let expected = cell["chrome_expected_version"].as_str();
    chrome_version_matches(cell["chrome_version"].as_str().unwrap_or(""), expected)?;
    let marker = output.join("chrome-reference-candidate.json");
    match expected {
        Some(version) => {
            if !candidate_marker_metadata(output)
                .map_err(|error| {
                    format!("Chrome candidate custody marker metadata failed: {error}")
                })?
                .is_some_and(|metadata| metadata.is_file())
            {
                return Err(
                    "Chrome candidate custody marker is missing or not a regular file".into(),
                );
            }
            let bytes = fs::read(marker)
                .map_err(|error| format!("Chrome candidate custody marker missing: {error}"))?;
            let candidate: Value = serde_json::from_slice(&bytes)
                .map_err(|error| format!("Chrome candidate custody marker invalid: {error}"))?;
            if candidate["schema"] != "aegis_chrome_reference_candidate_v1"
                || candidate["chrome_exact_version"] != version
                || candidate["qualified"] != false
                || cell["chrome_reference_qualified"] != false
            {
                return Err(
                    "Chrome candidate version or qualification differs from custody marker".into(),
                );
            }
        }
        None if candidate_marker_metadata(output)
            .map_err(|error| format!("Chrome candidate custody marker metadata failed: {error}"))?
            .is_some() =>
        {
            return Err("Chrome 157 cell is inside a candidate capture directory".into())
        }
        None => (),
    }
    Ok(())
}

fn chrome_observation(
    output: &Path,
    carrier: &str,
    workload: &str,
    repo_root: Option<&Path>,
) -> Result<ChromeObs, Box<dyn std::error::Error>> {
    if carrier == "webrtc-sfu" {
        return Err(WEBRTC_REFERENCE_REFUSAL.into());
    }
    let h3 = carrier == "enrolled-quic";
    let live_cell = output
        .join(if h3 { "chrome-h3" } else { "chrome" })
        .join(workload)
        .join("cell.json");
    if live_cell.exists() {
        let cell: Value = serde_json::from_slice(&fs::read(&live_cell)?)?;
        if cell["live_namespace_capture"] == true {
            validate_chrome_cell_version(&cell, output)?;
            let pcap = PathBuf::from(cell["pcap"].as_str().unwrap_or(""));
            // Parse and hash one opened snapshot. Otherwise a replacement
            // between two path reads could bind a claim to different packets.
            let (pcap_bytes, packets) = if h3 {
                let snapshot = read_h3_capture_snapshot(&pcap)?;
                (snapshot.bytes, snapshot.packets)
            } else {
                let bytes = fs::read(&pcap)?;
                let packets = parse_packets(&bytes)?;
                (bytes, packets)
            };
            if !packets.is_empty() {
                if cell["workload"].as_str() != Some(workload) {
                    return Err("Chrome reference workload does not match the candidate".into());
                }
                if h3 {
                    validate_h3_cell(&cell, &pcap_bytes)?;
                    let exchange = validate_h3_exchange(&cell, &packets)?;
                    match &cell["h3_transport_parameters_sha256"] {
                        Value::Null => (),
                        Value::String(recorded)
                            if recorded == &h3_tp_digest(&cell, &packets, &exchange)? => {}
                        _ => {
                            return Err(
                                "Chrome H3 transport parameters do not match the selected Initial"
                                    .into(),
                            );
                        }
                    }
                    validate_h3_decoded_claim(&cell, &packets, &exchange)?;
                    let family = chrome_dns_hello(
                        &packets,
                        cell["relay_port"]
                            .as_u64()
                            .ok_or("Chrome relay port missing")?
                            .try_into()?,
                        "udp",
                        Some(&exchange),
                    )?;
                    refuse_resumed_h3_hello(&family)?;
                } else if cell["carrier"] != "chrome-h2" || cell["protocol"] != "tcp" {
                    return Err("TCP Chrome reference is not chrome-h2".into());
                }
                let observation = observation_from_packets(&packets, &cell)?;
                if h3 && observation.handshake.alpn != "h3" {
                    return Err("Chrome QUIC reference did not offer h3".into());
                }
                return Ok(ChromeObs {
                    kind_name: "live_namespace_capture",
                    live: true,
                    reference: ChromeReference {
                        kind: ChromeReferenceKind::LiveNamespaceCapture,
                        live_chrome_capture: true,
                        capture_sha256: cell["pcap_sha256"].as_str().unwrap_or("").to_string(),
                        profile_name: "aegis-chrome-profile".into(),
                        observation,
                    },
                });
            }
        }
    }
    if candidate_marker_metadata(output)?.is_some() {
        return Err(
            "unqualified Chrome candidate has no completed live reference for this workload".into(),
        );
    }
    if h3 {
        return Err("enrolled-quic needs a live Chrome QUIC/H3 reference in chrome-h3/WORKLOAD; TCP and repository fallback are refused".into());
    }
    let root = repo_root.unwrap_or(Path::new("."));
    let profile =
        fs::read(root.join("aegis-chrome-profile/chrome-stable.toml")).unwrap_or_default();
    let preface = fs::read(root.join("aegis-chrome-profile/fixtures/h2-connection-preface.hex"))
        .unwrap_or_default();
    let profile_sha = sha256_bytes(&profile);
    let wire = hex_decode(std::str::from_utf8(&preface).unwrap_or("").trim());
    let preface_sha = sha256_bytes(&wire);
    Ok(ChromeObs {
        kind_name: "repository_fixture",
        live: false,
        reference: ChromeReference {
            kind: ChromeReferenceKind::RepositoryFixture,
            live_chrome_capture: false,
            capture_sha256: if profile_sha.len() == 64 {
                profile_sha
            } else {
                sha256_bytes(b"missing-chrome-fixture")
            },
            profile_name: "aegis-chrome-profile".into(),
            observation: WireObservation {
                handshake: HandshakeObservation {
                    client_hello_sha256: sha256_bytes(b"repository-fixture-not-a-client-hello"),
                    client_hello: ClientHelloFamily::unobserved(),
                    alpn: "h2".into(),
                    h2_preface_sha256: if preface_sha.len() == 64 {
                        preface_sha
                    } else {
                        sha256_bytes(b"missing-preface")
                    },
                    h2_settings_sha256: sha256_bytes(b"repository-fixture-settings-not-observed"),
                    h2_window_update_increment: 0,
                    headers_priority_weight: 219,
                    h2_headers_priority_exclusive: false,
                    h2_headers_priority_dependency: 0,
                    h2_client_pings: 0,
                    quic_h3: None,
                },
                post_handshake: PostHandshakeObservation {
                    bursts: 0,
                    direction_prefix: 0,
                    duration_us: 0,
                    max_iat_us: 0,
                    selected_wire_frame_bytes: 0,
                    termination: 0,
                },
            },
        },
    })
}

fn validate_h3_cell(cell: &Value, pcap: &[u8]) -> Result<(), String> {
    if !cell["chrome_reference_qualified"].is_null() && cell["chrome_reference_qualified"] != false
    {
        return Err("Chrome H3 qualification requires authenticated one-RTT decoder proof".into());
    }
    if cell["kind"] != "chrome"
        || cell["carrier"] != "chrome-h3"
        || cell["protocol"] != "udp"
        || cell["reference_host"] != CHROME_REFERENCE_HOST
    {
        return Err("Chrome H3 reference has the wrong carrier, transport or DNS host".into());
    }
    chrome_version_matches(
        cell["chrome_version"].as_str().unwrap_or(""),
        cell["chrome_expected_version"].as_str(),
    )?;
    if cell["pcap_sha256"].as_str() != Some(sha256_bytes(pcap).as_str()) {
        return Err("Chrome H3 capture SHA-256 does not match the cell".into());
    }
    if cell["trials"]
        .as_array()
        .and_then(|trials| trials.first())
        .is_none_or(|trial| trial["outcome"] != 1)
    {
        return Err("Chrome H3 first trial did not finish a fetch POST response".into());
    }
    Ok(())
}

struct H3Exchange {
    path: PathBuf,
    log_bytes: Vec<u8>,
    peer_ip: IpAddr,
    peer_port: u16,
    dcid: Vec<u8>,
    started: u64,
    finished: u64,
}

fn h3_exchange_path(cell: &Value, packets: &[Packet]) -> Result<H3Exchange, String> {
    let trial = cell["trials"]
        .as_array()
        .and_then(|trials| trials.first())
        .ok_or("Chrome H3 first trial missing")?;
    let started = trial["started_unix_us"]
        .as_u64()
        .ok_or("Chrome H3 trial start missing")?;
    let finished = trial["finished_unix_us"]
        .as_u64()
        .ok_or("Chrome H3 trial end missing")?;
    let port = cell["relay_port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .ok_or("Chrome H3 relay port missing")?;
    let relay = "10.0.0.1".parse().map_err(|_| "relay IP")?;
    // Chrome often opens a QUIC connection, aborts it, and only then sends the
    // fetch POST on a later connection. The first Initial is not that POST.
    // The terminator names the POST log with the destination connection ID of
    // the connection that carried it. A later trial can reuse the peer port.
    let flights = quic_client_flights(packets, relay, port, started, finished);
    if flights.is_empty() {
        return Err("Chrome H3 first trial has no complete QUIC Initial ClientHello".into());
    }
    for flight in &flights {
        if flights
            .iter()
            .filter(|other| other.peer_port == flight.peer_port && other.dcid == flight.dcid)
            .count()
            != 1
        {
            return Err("Chrome H3 Initial peer port and DCID identify multiple client IPs".into());
        }
    }
    let pcap = Path::new(cell["pcap"].as_str().ok_or("Chrome H3 pcap path missing")?);
    let dir = pcap.parent().ok_or("Chrome H3 pcap directory missing")?;
    for flight in flights {
        let dcid = hex_encode(&flight.dcid);
        if dcid.is_empty() {
            continue;
        }
        let path = dir.join(format!("h3-{dcid}.json"));
        let Some(log_bytes) = read_h3_log_snapshot(&path)? else {
            continue;
        };
        let log: Value = serde_json::from_slice(&log_bytes)
            .map_err(|_| format!("Chrome H3 exchange log {dcid} is not JSON"))?;
        let logged_port = log["peer_port"]
            .as_u64()
            .and_then(|value| u16::try_from(value).ok());
        if logged_port != Some(flight.peer_port) || log["dcid"].as_str() != Some(dcid.as_str()) {
            return Err(
                "Chrome H3 exchange log does not match that connection's DCID and peer port".into(),
            );
        }
        return Ok(H3Exchange {
            path,
            log_bytes,
            peer_ip: flight.source,
            peer_port: flight.peer_port,
            dcid: flight.dcid,
            started,
            finished,
        });
    }
    Err("Chrome H3 first trial has no completed fetch POST on a QUIC ClientHello flow".into())
}

#[cfg(unix)]
fn read_h3_log_snapshot(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("Chrome H3 exchange log metadata unavailable".into()),
        Ok(_) => (),
    }
    let file = open_h3_input_nofollow(path)?;
    use std::os::unix::fs::MetadataExt;
    let metadata = file
        .metadata()
        .map_err(|_| "Chrome H3 exchange log metadata unavailable")?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > 8192 {
        return Err("Chrome H3 exchange log is not a bounded regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(8193)
        .read_to_end(&mut bytes)
        .map_err(|_| "Chrome H3 exchange log read failed")?;
    if bytes.len() > 8192 {
        return Err("Chrome H3 exchange log is too large".into());
    }
    Ok(Some(bytes))
}

#[cfg(not(unix))]
fn read_h3_log_snapshot(_path: &Path) -> Result<Option<Vec<u8>>, String> {
    Err("Chrome H3 exchange log needs no-follow Unix file custody".into())
}

/// The cell must name the same connection `h3_exchange_path` found. A missing
/// peer port used to fall through to the first Initial.
fn recorded_h3_bind(cell: &Value, packets: &[Packet]) -> Result<H3Exchange, String> {
    let exchange = h3_exchange_path(cell, packets)?;
    let recorded_ip: IpAddr = cell["h3_fetch_peer_ip"]
        .as_str()
        .ok_or("Chrome H3 fetch peer IP is missing")?
        .parse()
        .map_err(|_| "Chrome H3 fetch peer IP is invalid")?;
    if recorded_ip != exchange.peer_ip {
        return Err("Chrome H3 fetch peer IP does not match the completed POST connection".into());
    }
    let recorded_port = cell["h3_fetch_peer_port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .ok_or("Chrome H3 fetch peer port is missing")?;
    if recorded_port != exchange.peer_port {
        return Err(format!(
            "Chrome H3 fetch peer port {recorded_port} does not match the completed POST connection {}",
            exchange.peer_port
        ));
    }
    let recorded_dcid = cell["h3_fetch_dcid"]
        .as_str()
        .ok_or("Chrome H3 fetch DCID is missing")?;
    if recorded_dcid != hex_encode(&exchange.dcid) {
        return Err("Chrome H3 fetch DCID does not match the completed POST connection".into());
    }
    Ok(exchange)
}

/// QUIC Initial is independently decrypted from the pcap. The selected
/// connection is the one carrying the completed POST, not the first Initial.
/// Retry or a changed DCID cannot borrow a different flow's extension body.
fn h3_tp_digest(cell: &Value, packets: &[Packet], exchange: &H3Exchange) -> Result<String, String> {
    let relay: IpAddr = cell["relay_ip"]
        .as_str()
        .ok_or("Chrome H3 relay IP missing")?
        .parse()
        .map_err(|_| "Chrome H3 relay IP invalid")?;
    let port = cell["relay_port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .ok_or("Chrome H3 relay port missing")?;
    let hello = quic_bound_hello(
        packets,
        relay,
        port,
        exchange.started,
        exchange.finished,
        (exchange.peer_ip, exchange.peer_port),
        &exchange.dcid,
    )
    .ok_or("Chrome H3 completed POST has no matching Initial ClientHello")?;
    let tp = unique_extension_body(&hello, 57)
        .ok_or("Chrome H3 ClientHello has no unique transport-parameters body")?;
    Ok(sha256_bytes(&tp))
}

/// An external decoder may attach bounded claims for later independent
/// review. This is an identity/custody check, not 1-RTT decryption: the
/// release gate keeps H3CollectorNotQualified regardless of these fields.
#[cfg(unix)]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct H3DecodedClaim {
    schema: String,
    qualified: bool,
    independently_verified: bool,
    capture_sha256: String,
    exchange_sha256: String,
    client_hello_sha256: String,
    transport_parameters_sha256: String,
    peer_port: u16,
    dcid: String,
    decoder_artifact_sha256: String,
    tls_keylog_sha256: String,
    control_stream_sha256: String,
    settings_frame_sha256: String,
    qpack_encoder_stream_sha256: String,
    qpack_decoder_stream_sha256: String,
}

#[cfg(unix)]
fn h3_claim_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Walk every ancestor through held directory descriptors. `O_NOFOLLOW` on
/// the final file alone does not block a replaced parent directory.
#[cfg(unix)]
fn open_h3_directory_nofollow(path: &Path) -> Result<fs::File, String> {
    use std::path::Component;
    if !path.is_absolute() {
        return Err("Chrome H3 input path is not absolute".into());
    }
    let mut directory = fs::File::open("/").map_err(|_| "Chrome H3 input root unavailable")?;
    for component in path.components() {
        let Component::Normal(name) = component else {
            if matches!(component, Component::RootDir) {
                continue;
            }
            return Err("Chrome H3 input path has unsafe component".into());
        };
        let name = CString::new(name.as_bytes()).map_err(|_| "Chrome H3 input path has NUL")?;
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err("Chrome H3 input ancestor is not a trusted directory".into());
        }
        directory = unsafe { fs::File::from_raw_fd(fd) };
    }
    Ok(directory)
}

#[cfg(unix)]
fn open_h3_input_nofollow(path: &Path) -> Result<fs::File, String> {
    let parent = path.parent().ok_or("Chrome H3 input parent missing")?;
    let directory = open_h3_directory_nofollow(parent)?;
    let basename = path.file_name().ok_or("Chrome H3 input filename missing")?;
    let basename =
        CString::new(basename.as_bytes()).map_err(|_| "Chrome H3 input filename has NUL")?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            basename.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err("Chrome H3 input cannot be opened without links".into());
    }
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

#[cfg(any(target_os = "linux", all(test, unix)))]
#[derive(Clone, Copy)]
enum H3FailurePhase {
    PcapFraming,
    FetchPost,
    TransportParameters,
    ClientHello,
    CellValidation,
    ExchangeValidation,
}

#[cfg(any(target_os = "linux", all(test, unix)))]
impl H3FailurePhase {
    fn label(self) -> &'static str {
        match self {
            Self::PcapFraming => "pcap_framing",
            Self::FetchPost => "fetch_post",
            Self::TransportParameters => "transport_parameters",
            Self::ClientHello => "client_hello",
            Self::CellValidation => "cell_validation",
            Self::ExchangeValidation => "exchange_validation",
        }
    }
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn h3_failure_child_dir(
    parent: &fs::File,
    name: &str,
    owner: Option<u32>,
) -> Result<fs::File, String> {
    use std::os::unix::fs::MetadataExt;
    let name = CString::new(name).map_err(|_| "H3 diagnostic directory name refused")?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err("H3 diagnostic child directory custody refused".into());
    }
    let child = unsafe { fs::File::from_raw_fd(fd) };
    let metadata = child
        .metadata()
        .map_err(|_| "H3 diagnostic child directory metadata refused")?;
    if !metadata.is_dir()
        || metadata.mode() & 0o022 != 0
        || owner.is_some_and(|uid| metadata.uid() != uid)
    {
        return Err("H3 diagnostic child directory custody refused".into());
    }
    Ok(child)
}

/// Hash a regular, single-link file opened relative to the exact held
/// workload directory used for the receipt. This is a snapshot, not origin proof.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn h3_failure_input_sha(
    dir: &fs::File,
    name: &str,
    uid: u32,
    max_bytes: u64,
) -> Result<String, String> {
    use std::os::unix::fs::MetadataExt;
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err("H3 diagnostic input name refused".into());
    }
    let name = CString::new(name).map_err(|_| "H3 diagnostic input name refused")?;
    let open = || -> Result<fs::File, String> {
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err("H3 diagnostic input cannot be opened without links".into());
        }
        Ok(unsafe { fs::File::from_raw_fd(fd) })
    };
    let mut file = open()?;
    let before = file
        .metadata()
        .map_err(|_| "H3 diagnostic input metadata refused")?;
    if !before.is_file()
        || before.uid() != uid
        || before.nlink() != 1
        || before.len() == 0
        || before.len() > max_bytes
    {
        return Err("H3 diagnostic input custody refused".into());
    }
    let mut digest = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 16_384];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|_| "H3 diagnostic input read refused")?;
        if read == 0 {
            break;
        }
        total = total
            .checked_add(read as u64)
            .ok_or("H3 diagnostic input size refused")?;
        if total > max_bytes {
            return Err("H3 diagnostic input size refused".into());
        }
        digest.update(&buffer[..read]);
    }
    let after = file
        .metadata()
        .map_err(|_| "H3 diagnostic input metadata changed")?;
    let named = open()?
        .metadata()
        .map_err(|_| "H3 diagnostic input name changed")?;
    if total != before.len()
        || !named.is_file()
        || named.dev() != before.dev()
        || named.ino() != before.ino()
        || named.len() != before.len()
        || after.len() != before.len()
        || after.mtime() != before.mtime()
        || after.mtime_nsec() != before.mtime_nsec()
        || after.ctime() != before.ctime()
        || after.ctime_nsec() != before.ctime_nsec()
    {
        return Err("H3 diagnostic input changed during snapshot".into());
    }
    Ok(format!("{:x}", digest.finalize()))
}

/// A failed Chrome-only H3 run keeps raw evidence private and writes a
/// machine-readable refusal. No parser error, URL, token or packet is copied.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn write_h3_chrome_failure_receipt(
    output: &Path,
    workload: &str,
    phase: H3FailurePhase,
    selected_log: Option<(&Path, &str)>,
    uid: u32,
    gid: u32,
) -> Result<(), String> {
    write_h3_chrome_failure_receipt_with_hooks(
        output,
        workload,
        phase,
        selected_log,
        uid,
        gid,
        || {},
        || {},
    )
}

#[cfg(any(target_os = "linux", all(test, unix)))]
#[allow(clippy::too_many_arguments)]
fn write_h3_chrome_failure_receipt_with_hooks(
    output: &Path,
    workload: &str,
    phase: H3FailurePhase,
    selected_log: Option<(&Path, &str)>,
    uid: u32,
    gid: u32,
    after_dir_open: impl FnOnce(),
    after_pcap_hash: impl FnOnce(),
) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    if !matches!(workload, "short" | "bulk" | "idle") {
        return Err("H3 diagnostic workload refused".into());
    }
    let root = fs::symlink_metadata(output).map_err(|_| "H3 diagnostic output unavailable")?;
    if !output.is_absolute() || !root.is_dir() || root.uid() != uid || root.mode() & 0o077 != 0 {
        return Err("H3 diagnostic output custody refused".into());
    }
    let held_root = open_h3_directory_nofollow(output)?;
    let held_root_meta = held_root
        .metadata()
        .map_err(|_| "H3 diagnostic output custody refused")?;
    if held_root_meta.dev() != root.dev() || held_root_meta.ino() != root.ino() {
        return Err("H3 diagnostic output changed during custody check".into());
    }
    let held_h3 = h3_failure_child_dir(&held_root, "chrome-h3", None)?;
    let held_dir = h3_failure_child_dir(&held_h3, workload, Some(uid))?;
    let dir = output.join("chrome-h3").join(workload);
    after_dir_open();
    let pcap_sha = h3_failure_input_sha(&held_dir, "capture.pcap", uid, MAX_H3_FAILURE_PCAP_BYTES)?;
    after_pcap_hash();
    let log_sha = if let Some((path, expected)) = selected_log {
        let name = path
            .file_name()
            .and_then(|part| part.to_str())
            .ok_or("H3 diagnostic log name refused")?;
        let id = name
            .strip_prefix("h3-")
            .and_then(|name| name.strip_suffix(".json"));
        if path.parent() != Some(dir.as_path())
            || !id.is_some_and(|id| {
                !id.is_empty() && id.len() <= 40 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        {
            return Err("H3 diagnostic log path refused".into());
        }
        let actual = h3_failure_input_sha(&held_dir, name, uid, 8192)?;
        if actual != expected {
            return Err("H3 diagnostic log changed after selection".into());
        }
        Some(actual)
    } else {
        None
    };
    if h3_failure_input_sha(&held_dir, "capture.pcap", uid, MAX_H3_FAILURE_PCAP_BYTES)? != pcap_sha
    {
        return Err("H3 diagnostic pcap changed between held snapshots".into());
    }
    if let Some((path, _)) = selected_log {
        let name = path
            .file_name()
            .and_then(|part| part.to_str())
            .ok_or("H3 diagnostic log name refused")?;
        if h3_failure_input_sha(&held_dir, name, uid, 8192)? != log_sha.as_deref().unwrap_or("") {
            return Err("H3 diagnostic log changed between held snapshots".into());
        }
    }
    let named_dir = h3_failure_child_dir(&held_h3, workload, Some(uid))?;
    let held_meta = held_dir
        .metadata()
        .map_err(|_| "H3 diagnostic held directory metadata refused")?;
    let named_meta = named_dir
        .metadata()
        .map_err(|_| "H3 diagnostic named directory metadata refused")?;
    if named_meta.dev() != held_meta.dev() || named_meta.ino() != held_meta.ino() {
        return Err("H3 diagnostic workload name changed before receipt".into());
    }
    let receipt = serde_json::to_vec_pretty(&json!({
        "schema": "aegis_chrome_h3_failure_v1",
        "status": "refused",
        "qualified": false,
        "admitted": false,
        "phase": phase.label(),
        "category": "h3_reference_incomplete",
        "pcap_sha256": pcap_sha,
        "h3_log_sha256": log_sha,
        "digest_scope": "held_nofollow_snapshot_not_packet_origin_proof",
        "real_network_claim": false,
    }))
    .map_err(|_| "H3 diagnostic receipt serialization refused")?;
    let name = CString::new("chrome-failure.json").unwrap();
    let fd = unsafe {
        libc::openat(
            held_dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err("H3 diagnostic receipt already exists or cannot be created".into());
    }
    let mut file = unsafe { fs::File::from_raw_fd(fd) };
    let metadata = file
        .metadata()
        .map_err(|_| "H3 diagnostic receipt metadata refused")?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o777 != 0o600 {
        return Err("H3 diagnostic receipt custody refused".into());
    }
    if (metadata.uid() != uid || metadata.gid() != gid)
        && unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0
    {
        return Err("H3 diagnostic receipt owner refused".into());
    }
    file.write_all(&receipt)
        .map_err(|_| "H3 diagnostic receipt write refused")?;
    file.sync_all()
        .map_err(|_| "H3 diagnostic receipt sync refused")?;
    Ok(())
}

#[cfg(unix)]
fn validate_h3_decoded_claim(
    cell: &Value,
    packets: &[Packet],
    exchange: &H3Exchange,
) -> Result<(), String> {
    let dcid = hex_encode(&exchange.dcid);
    let dir = exchange
        .path
        .parent()
        .ok_or("Chrome H3 witness directory missing")?;
    let path = dir.join(format!("decoded-h3-{dcid}.json"));
    if !cell["h3_decoded_claim_sha256"].is_null() && !cell["h3_decoded_claim_sha256"].is_string() {
        return Err("Chrome H3 decoded claim digest has invalid type".into());
    }
    let claimed = cell["h3_decoded_claim_sha256"].as_str();
    match fs::symlink_metadata(&path) {
        Ok(_) => (),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && claimed.is_none() => {
            return Ok(());
        }
        Err(_) => return Err("Chrome H3 decoded claim metadata unavailable".into()),
    }
    let claimed = claimed.ok_or("Chrome H3 decoded claim is not bound by the cell")?;
    let file = open_h3_input_nofollow(&path)?;
    let metadata = file
        .metadata()
        .map_err(|_| "Chrome H3 decoded claim metadata missing")?;
    use std::os::unix::fs::MetadataExt;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.len() > 8192
    {
        return Err("Chrome H3 decoded claim is not a bounded owner-private file".into());
    }
    let mut bytes = Vec::new();
    file.take(8193)
        .read_to_end(&mut bytes)
        .map_err(|_| "Chrome H3 decoded claim read failed")?;
    if bytes.len() > 8192 || claimed != sha256_bytes(&bytes) {
        return Err("Chrome H3 decoded claim digest does not match the cell".into());
    }
    let witness: H3DecodedClaim =
        serde_json::from_slice(&bytes).map_err(|_| "Chrome H3 decoded claim schema invalid")?;
    let digests = [
        &witness.capture_sha256,
        &witness.exchange_sha256,
        &witness.client_hello_sha256,
        &witness.transport_parameters_sha256,
        &witness.decoder_artifact_sha256,
        &witness.tls_keylog_sha256,
        &witness.control_stream_sha256,
        &witness.settings_frame_sha256,
        &witness.qpack_encoder_stream_sha256,
        &witness.qpack_decoder_stream_sha256,
    ];
    if witness.schema != "aegis_h3_decoded_claim_v1"
        || witness.qualified
        || witness.independently_verified
        || !digests.into_iter().all(|digest| h3_claim_digest(digest))
        || witness.peer_port != exchange.peer_port
        || witness.dcid != dcid
        || cell["pcap_sha256"].as_str() != Some(witness.capture_sha256.as_str())
        || cell["h3_exchange_sha256"].as_str() != Some(witness.exchange_sha256.as_str())
        || cell["h3_transport_parameters_sha256"].as_str()
            != Some(witness.transport_parameters_sha256.as_str())
        || witness.transport_parameters_sha256 != h3_tp_digest(cell, packets, exchange)?
    {
        return Err("Chrome H3 decoded claim is not bound to the selected pcap flow".into());
    }
    let relay: IpAddr = cell["relay_ip"]
        .as_str()
        .ok_or("Chrome H3 relay IP missing")?
        .parse()
        .map_err(|_| "Chrome H3 relay IP invalid")?;
    let port = cell["relay_port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .ok_or("Chrome H3 relay port missing")?;
    let hello = quic_bound_hello(
        packets,
        relay,
        port,
        exchange.started,
        exchange.finished,
        (exchange.peer_ip, exchange.peer_port),
        &exchange.dcid,
    )
    .ok_or("Chrome H3 selected ClientHello missing")?;
    if witness.client_hello_sha256 != sha256_bytes(&hello) {
        return Err("Chrome H3 decoded claim ClientHello is from another flow".into());
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_h3_decoded_claim(
    cell: &Value,
    _packets: &[Packet],
    _exchange: &H3Exchange,
) -> Result<(), String> {
    if cell["h3_decoded_claim_sha256"].is_null() {
        Ok(())
    } else {
        Err("Chrome H3 decoded claim requires private Unix file custody".into())
    }
}

fn validate_h3_exchange(
    cell: &Value,
    packets: &[Packet],
) -> Result<H3Exchange, Box<dyn std::error::Error>> {
    let exchange = recorded_h3_bind(cell, packets)?;
    validate_selected_h3_exchange(cell, exchange)
}

fn validate_selected_h3_exchange(
    cell: &Value,
    exchange: H3Exchange,
) -> Result<H3Exchange, Box<dyn std::error::Error>> {
    if cell["h3_exchange_sha256"].as_str() != Some(sha256_bytes(&exchange.log_bytes).as_str()) {
        return Err("Chrome H3 terminator log SHA-256 does not match the cell".into());
    }
    let log: Value = serde_json::from_slice(&exchange.log_bytes)?;
    let workload = cell["workload"].as_str().ok_or("Chrome workload missing")?;
    let expected_bytes = match workload {
        "short" => 32,
        "bulk" => 65_536,
        "idle" => 0,
        _ => return Err("unknown Chrome H3 workload".into()),
    };
    if log["alpn"] != "h3"
        || log["method"] != "POST"
        || log["path"] != format!("/{workload}")
        || log["request_bytes"] != expected_bytes
        || log["response_finished"] != true
        || log["observed_at"] != "lab_h3_terminator"
        || log["peer_port"] != exchange.peer_port
        || log["dcid"] != hex_encode(&exchange.dcid)
    {
        return Err(
            "Chrome H3 terminator did not observe the matching completed fetch POST".into(),
        );
    }
    Ok(exchange)
}

struct BuiltPair {
    detector_input: Value,
    binary: PathBuf,
    train_counts: [usize; 2],
    eval_counts: [usize; 2],
    candidate: WireObservation,
    candidate_outcome: Option<u64>,
    candidate_source: &'static str,
    profile_reached_outcome_1: bool,
    binary_sha: String,
    profile_sha: String,
    backend_id: String,
}

fn build_pair(
    group: &[&Value],
    frozen_ms: u64,
    spec: &FrozenFeatureSpec,
    spec_sha: &str,
    binary: &Path,
) -> Result<Option<BuiltPair>, Box<dyn std::error::Error>> {
    let mut training = Vec::new();
    let mut evaluation = Vec::new();
    let mut train_counts = [0, 0];
    let mut eval_counts = [0, 0];
    let mut binary_sha = None;
    let mut profile_sha = None;
    let mut candidate: Option<(WireObservation, u64)> = None;
    // A failed profile trial can still have sent a ClientHello. That flight is
    // diagnostic only. Outcome is a detector axis, so substituting it as the
    // admission candidate lets "all 2 against all 1" score FPR = FNR = 0.
    let mut fallback: Option<(WireObservation, u64)> = None;
    let mut profile_reached_outcome_1 = false;
    let mut backend = None;
    for cell in group {
        if cell["kind"] != "aegis" {
            continue;
        }
        let split = cell["split"].as_str().unwrap_or("");
        let label = cell["label"].as_u64().unwrap_or(9) as u8;
        if label > 1 {
            continue;
        }
        binary_sha = cell["binary_sha256"]
            .as_str()
            .map(str::to_string)
            .or(binary_sha);
        if cell["arm"] == "profile" {
            profile_sha = cell["profile_sha256"]
                .as_str()
                .map(str::to_string)
                .or(profile_sha);
        }
        backend = cell["carrier"].as_str().map(str::to_string).or(backend);
        let pcap = PathBuf::from(cell["pcap"].as_str().unwrap_or(""));
        let packets = if cell["carrier"] == "enrolled-quic" {
            read_h3_candidate_packets(cell, &pcap)?
        } else {
            read_packets(&pcap).unwrap_or_default()
        };
        let trials = cell["trials"].as_array().cloned().unwrap_or_default();
        let relay_port = cell["relay_port"].as_u64().unwrap_or(0) as u16;
        let protocol = cell["protocol"].as_str().unwrap_or("tcp");
        let relay_ip: IpAddr = cell["relay_ip"].as_str().unwrap_or("10.0.0.1").parse()?;
        let (capture_started, capture_finished) = cell_bounds(&trials);
        let file_sha = cell["pcap_sha256"].as_str().unwrap_or("");
        let capture_sha = sha256_bytes(
            format!(
                "{file_sha}|{}|{}|{}|{}|{}",
                cell["carrier"].as_str().unwrap_or(""),
                cell["workload"].as_str().unwrap_or(""),
                cell["comparison_profile"].as_str().unwrap_or(""),
                cell["arm"].as_str().unwrap_or(""),
                split
            )
            .as_bytes(),
        );
        let capture_started_ms = (capture_started / 1000).max(1);
        let capture_finished_ms = (capture_finished / 1000).max(capture_started_ms);
        for trial in &trials {
            let index = trial["index"].as_u64().unwrap_or(0);
            let started = trial["started_unix_us"].as_u64().unwrap_or(capture_started);
            let finished = trial["finished_unix_us"]
                .as_u64()
                .unwrap_or(started)
                .max(started.saturating_add(1));
            let outcome = trial["outcome"].as_u64().unwrap_or(2).min(3);
            let window_start = started.saturating_sub(20_000).max(capture_started);
            let window_end = finished
                .saturating_add(20_000)
                .min(capture_finished.saturating_sub(1))
                .max(window_start.saturating_add(1));
            let (tsv, _) = tsv_for_trial(
                &packets,
                relay_ip,
                relay_port,
                protocol,
                window_start,
                window_end,
                None,
            );
            let stats = privacy_study::one_flow_stats(
                &tsv,
                protocol,
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                CANON_CLIENT_PORT,
                relay_ip,
                relay_port,
                window_start,
                window_end,
                capture_started,
                capture_finished,
                BURST_GAP_US,
            )
            .unwrap_or_default();
            if cell["arm"] == "profile" {
                if outcome == 1 {
                    profile_reached_outcome_1 = true;
                }
                let want_success = outcome == 1 && candidate.is_none();
                let want_fallback = outcome != 1 && candidate.is_none() && fallback.is_none();
                if want_success || want_fallback {
                    let mut wire = wire_from_packets(
                        &packets,
                        relay_ip,
                        relay_port,
                        protocol,
                        WireSpan {
                            started: window_start,
                            finished: window_end,
                            quic_peer_ip: None,
                            quic_peer_port: None,
                            quic_dcid: None,
                        },
                        &stats,
                    );
                    if let Some(plain) = recorded_h2(cell) {
                        apply_recorded_h2(&mut wire, &plain);
                    }
                    let observed = wire.handshake.client_hello.ja4 != "unobserved";
                    if observed && outcome == 1 {
                        candidate = Some((wire, outcome));
                    } else if observed && outcome != 1 && fallback.is_none() {
                        fallback = Some((wire, outcome));
                    }
                }
            }
            let record = TrialRecord {
                label,
                outcome,
                stats,
                unit: Unit {
                    session_id: id_for(cell, "s", index),
                    trial_id: id_for(cell, "t", index),
                    network_id: if split == "train" {
                        "ns-train"
                    } else {
                        "ns-eval"
                    }
                    .into(),
                    time_holdout_id: if split == "train" {
                        "tm-train"
                    } else {
                        "tm-eval"
                    }
                    .into(),
                    capture_sha256: capture_sha.clone(),
                    capture_started_unix_ms: capture_started_ms,
                    capture_finished_unix_ms: capture_finished_ms,
                    flow_id: id_for(cell, "f", index),
                },
            };
            if split == "train" {
                if record.unit.capture_finished_unix_ms > frozen_ms {
                    return Err("training capture finished after the feature freeze".into());
                }
                train_counts[label as usize] += 1;
                training.push(record);
            } else if split == "eval" {
                if record.unit.capture_started_unix_ms <= frozen_ms {
                    return Err("evaluation capture starts at or before the feature freeze".into());
                }
                eval_counts[label as usize] += 1;
                evaluation.push(record);
            }
        }
    }
    if train_counts.iter().any(|count| *count < 2) || evaluation.is_empty() {
        return Ok(None);
    }
    let (candidate, candidate_outcome, candidate_source) = if let Some((wire, outcome)) = candidate
    {
        (wire, Some(outcome), "outcome_1")
    } else if profile_reached_outcome_1 {
        // An outcome-1 attempt whose hello did not parse still wins over a
        // failed attempt's hello. The gate then refuses the empty wire.
        (empty_wire(), Some(1), "outcome_1_unobserved")
    } else if let Some((wire, outcome)) = fallback {
        (wire, Some(outcome), "diagnostic_fallback")
    } else {
        (empty_wire(), None, "absent")
    };
    let detector = FrozenDetector {
        version: 1,
        feature_spec: spec.clone(),
        feature_spec_sha256: spec_sha.to_string(),
        bins_frozen_unix_ms: frozen_ms,
        tau: 1.0,
        tie_label: 0,
        training,
    };
    let input = json!({ "detector": detector, "trials": evaluation });
    Ok(Some(BuiltPair {
        detector_input: input,
        binary: binary.to_path_buf(),
        train_counts,
        eval_counts,
        candidate,
        candidate_outcome,
        candidate_source,
        profile_reached_outcome_1,
        binary_sha: binary_sha.unwrap_or_default(),
        profile_sha: profile_sha.unwrap_or_else(|| sha256_bytes(b"none")),
        backend_id: backend.unwrap_or_else(|| "unknown".into()),
    }))
}

fn id_for(cell: &Value, prefix: &str, index: u64) -> String {
    let carrier = match cell["carrier"].as_str().unwrap_or("x") {
        "secure-h2" => "h2",
        "web-response" => "web",
        "enrolled-quic" => "quic",
        other => other,
    };
    let profile = cell["comparison_profile"].as_str().unwrap_or("p");
    let workload = cell["workload"].as_str().unwrap_or("w");
    let split = cell["split"].as_str().unwrap_or("s");
    let arm = cell["arm"].as_str().unwrap_or("a");
    let mut id = format!("{prefix}-{carrier}-{workload}-{profile}-{split}-{arm}-{index}");
    id.truncate(64);
    id
}

fn empty_wire() -> WireObservation {
    WireObservation {
        handshake: HandshakeObservation {
            client_hello_sha256: sha256_bytes(b"no-client-hello"),
            client_hello: ClientHelloFamily::unobserved(),
            alpn: "none".into(),
            h2_preface_sha256: sha256_bytes(b"aegis-outer-h2-not-decrypted-in-this-stand"),
            h2_settings_sha256: sha256_bytes(b"aegis-outer-h2-not-decrypted-in-this-stand"),
            h2_window_update_increment: 0,
            headers_priority_weight: 0,
            h2_headers_priority_exclusive: false,
            h2_headers_priority_dependency: 0,
            h2_client_pings: 0,
            quic_h3: None,
        },
        post_handshake: PostHandshakeObservation {
            bursts: 0,
            direction_prefix: 0,
            duration_us: 0,
            max_iat_us: 0,
            selected_wire_frame_bytes: 0,
            termination: 0,
        },
    }
}

fn cell_bounds(trials: &[Value]) -> (u64, u64) {
    let mut start = u64::MAX;
    let mut end = 0_u64;
    for trial in trials {
        let started = trial["started_unix_us"].as_u64().unwrap_or(0).max(1);
        let finished = trial["finished_unix_us"]
            .as_u64()
            .unwrap_or(started)
            .max(started.saturating_add(1));
        start = start.min(started);
        end = end.max(finished);
    }
    if start == u64::MAX {
        start = 1;
    }
    let start = start.saturating_sub(50_000).max(1);
    let end = end.saturating_add(50_000).max(start.saturating_add(2));
    (start, end)
}

fn bound_alpn(value: &str) -> String {
    if (1..=16).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'/' || byte == b'.')
    {
        value.to_string()
    } else {
        "none".into()
    }
}

struct WireSpan {
    started: u64,
    finished: u64,
    quic_peer_ip: Option<IpAddr>,
    quic_peer_port: Option<u16>,
    quic_dcid: Option<Vec<u8>>,
}

fn wire_from_packets(
    packets: &[Packet],
    relay_ip: IpAddr,
    relay_port: u16,
    protocol: &str,
    span: WireSpan,
    stats: &crate::privacy_study::packet_rows::TrialStats,
) -> WireObservation {
    let mut hello = Vec::new();
    let mut alpn = "none".to_string();
    let mut family = ClientHelloFamily::unobserved();
    if protocol == "udp" {
        let message = match (
            span.quic_peer_ip,
            span.quic_peer_port,
            span.quic_dcid.as_deref(),
        ) {
            (Some(peer_ip), Some(peer), Some(dcid)) => quic_bound_hello(
                packets,
                relay_ip,
                relay_port,
                span.started,
                span.finished,
                (peer_ip, peer),
                dcid,
            ),
            (_, Some(peer), None) => quic_client_hello_from_peer(
                packets,
                relay_ip,
                relay_port,
                span.started,
                span.finished,
                peer,
            ),
            _ => quic_client_hello(packets, relay_ip, relay_port, span.started, span.finished),
        };
        if let Some(message) = message {
            if let Some(parsed_family) =
                ClientHelloFamily::from_handshake(&message, Transport::Quic)
            {
                family = parsed_family;
                if let Some(first) = family.alpn.first() {
                    alpn = bound_alpn(first);
                }
            }
            hello = message;
        }
    } else if let Some(flight) = client_flight(
        packets,
        relay_ip,
        relay_port,
        protocol,
        span.started,
        span.finished,
    ) {
        if let Some(parsed) = parse_client_hello(&flight) {
            hello = parsed.hello;
            if let Some(parsed_family) = ClientHelloFamily::from_handshake(&hello, Transport::Tcp) {
                family = parsed_family;
                if let Some(first) = family.alpn.first() {
                    alpn = bound_alpn(first);
                }
            } else {
                alpn = bound_alpn(&parsed.alpn);
            }
        } else if !flight.is_empty() {
            hello = flight;
        }
    }
    let hello_sha = if hello.is_empty() {
        sha256_bytes(b"no-client-hello")
    } else {
        sha256_bytes(&hello)
    };
    WireObservation {
        handshake: HandshakeObservation {
            client_hello_sha256: hello_sha,
            client_hello: family,
            alpn,
            h2_preface_sha256: sha256_bytes(b"aegis-outer-h2-not-decrypted-in-this-stand"),
            h2_settings_sha256: sha256_bytes(b"aegis-outer-h2-not-decrypted-in-this-stand"),
            h2_window_update_increment: 0,
            headers_priority_weight: 0,
            h2_headers_priority_exclusive: false,
            h2_headers_priority_dependency: 0,
            h2_client_pings: 0,
            quic_h3: None,
        },
        post_handshake: PostHandshakeObservation {
            bursts: stats.bursts,
            direction_prefix: stats.direction_prefix,
            duration_us: stats.duration_us,
            max_iat_us: stats.max_iat_us,
            selected_wire_frame_bytes: stats.selected_wire_frame_bytes,
            termination: stats.termination,
        },
    }
}

#[cfg(test)]
fn observation_from_pcap(
    pcap: &Path,
    cell: &Value,
) -> Result<WireObservation, Box<dyn std::error::Error>> {
    let packets = read_packets(pcap).unwrap_or_default();
    observation_from_packets(&packets, cell)
}

fn observation_from_packets(
    packets: &[Packet],
    cell: &Value,
) -> Result<WireObservation, Box<dyn std::error::Error>> {
    let relay_port = cell["relay_port"].as_u64().unwrap_or(0) as u16;
    let relay_ip: IpAddr = cell["relay_ip"].as_str().unwrap_or("10.0.0.1").parse()?;
    let protocol = cell["protocol"].as_str().unwrap_or("tcp");
    let trials = cell["trials"].as_array().cloned().unwrap_or_default();
    let trial = trials.first();
    let started = trial
        .and_then(|trial| trial["started_unix_us"].as_u64())
        .unwrap_or(0);
    let finished = trial
        .and_then(|trial| trial["finished_unix_us"].as_u64())
        .unwrap_or(started.saturating_add(1));
    let (capture_started, capture_finished) = cell_bounds(&trials);
    let window_start = started.saturating_sub(20_000).max(capture_started);
    let window_end = finished
        .saturating_add(20_000)
        .min(capture_finished.saturating_sub(1))
        .max(window_start.saturating_add(1));
    let h3_bind = if protocol == "udp" {
        Some(recorded_h3_bind(cell, packets)?)
    } else {
        None
    };
    let (tsv, _) = tsv_for_trial(
        packets,
        relay_ip,
        relay_port,
        protocol,
        window_start,
        window_end,
        h3_bind.as_ref().map(|exchange| exchange.peer_port),
    );
    let stats = privacy_study::one_flow_stats(
        &tsv,
        protocol,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        CANON_CLIENT_PORT,
        relay_ip,
        relay_port,
        window_start,
        window_end,
        capture_started,
        capture_finished,
        BURST_GAP_US,
    )
    .unwrap_or_default();
    let mut wire = wire_from_packets(
        packets,
        relay_ip,
        relay_port,
        protocol,
        WireSpan {
            started: h3_bind
                .as_ref()
                .map(|exchange| exchange.started)
                .unwrap_or(window_start),
            finished: h3_bind
                .as_ref()
                .map(|exchange| exchange.finished)
                .unwrap_or(window_end),
            quic_peer_ip: h3_bind.as_ref().map(|exchange| exchange.peer_ip),
            quic_peer_port: h3_bind.as_ref().map(|exchange| exchange.peer_port),
            quic_dcid: h3_bind.as_ref().map(|exchange| exchange.dcid.clone()),
        },
        &stats,
    );
    if let Some(plain) = recorded_h2(cell) {
        apply_recorded_h2(&mut wire, &plain);
    }
    if protocol == "udp" {
        refuse_resumed_h3_hello(&wire.handshake.client_hello)?;
    }
    Ok(wire)
}

struct PlainH2 {
    preface: String,
    settings: String,
    window_update_increment: u32,
    weight: u16,
    exclusive: bool,
    dependency: u32,
    pings: u16,
}

fn apply_recorded_h2(wire: &mut WireObservation, plain: &PlainH2) {
    wire.handshake.h2_preface_sha256 = plain.preface.clone();
    wire.handshake.h2_settings_sha256 = plain.settings.clone();
    wire.handshake.h2_window_update_increment = plain.window_update_increment;
    wire.handshake.headers_priority_weight = plain.weight;
    wire.handshake.h2_headers_priority_exclusive = plain.exclusive;
    wire.handshake.h2_headers_priority_dependency = plain.dependency;
    wire.handshake.h2_client_pings = plain.pings;
}

/// Lab terminator log beside the pcap. Absent fields stay zero so an older
/// Chrome log still supplies preface, settings, and weight.
fn recorded_h2(cell: &Value) -> Option<PlainH2> {
    if cell["protocol"] == "udp" {
        return None;
    }
    let pcap = PathBuf::from(cell["pcap"].as_str()?);
    let log = pcap.parent()?.join("plaintext.json");
    let value: Value = serde_json::from_slice(&fs::read(log).ok()?).ok()?;
    Some(PlainH2 {
        preface: value["h2_preface_sha256"].as_str()?.to_string(),
        settings: value["h2_settings_sha256"].as_str()?.to_string(),
        window_update_increment: value["h2_window_update_increment"].as_u64().unwrap_or(0) as u32,
        weight: value["headers_priority_weight"].as_u64()? as u16,
        exclusive: value["h2_headers_priority_exclusive"]
            .as_bool()
            .unwrap_or(false),
        dependency: value["h2_headers_priority_dependency"]
            .as_u64()
            .unwrap_or(0) as u32,
        pings: value["h2_client_pings"].as_u64().unwrap_or(0) as u16,
    })
}

fn gate_evidence(
    built: &BuiltPair,
    chrome: &ChromeObs,
) -> Result<PrivacyReleaseEvidence, Box<dyn std::error::Error>> {
    let input: Value = built.detector_input.clone();
    let detector = serde_json::from_value(input["detector"].clone())?;
    let trials = serde_json::from_value(input["trials"].clone())?;
    Ok(PrivacyReleaseEvidence {
        binary_sha256: built.binary_sha.clone(),
        profile_sha256: built.profile_sha.clone(),
        backend_id: built.backend_id.clone(),
        chrome_reference: chrome.reference.clone(),
        candidate: built.candidate.clone(),
        plugin_minimum_sum_error: None,
        detector: Some(detector),
        trials,
        asserts_population_guarantee: false,
    })
}

#[allow(clippy::type_complexity)]
fn group_cells(cells: &[Value]) -> Vec<((String, String, String), Vec<&Value>)> {
    let mut keys = Vec::new();
    for cell in cells {
        if cell["kind"] != "aegis" {
            continue;
        }
        let key = (
            cell["carrier"].as_str().unwrap_or("").to_string(),
            cell["workload"].as_str().unwrap_or("").to_string(),
            cell["comparison_profile"]
                .as_str()
                .unwrap_or("")
                .to_string(),
        );
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys.into_iter()
        .map(|key| {
            let matching = cells
                .iter()
                .filter(|cell| {
                    cell["carrier"].as_str() == Some(key.0.as_str())
                        && cell["workload"].as_str() == Some(key.1.as_str())
                        && cell["comparison_profile"].as_str() == Some(key.2.as_str())
                })
                .collect();
            (key, matching)
        })
        .collect()
}

fn collect_cells(dir: &Path, out: &mut Vec<Value>) -> Result<(), Box<dyn std::error::Error>> {
    let start = out.len();
    collect_cell_files(dir, out)?;
    // `read_dir` order is not the stand order. Documented order: carrier
    // (secure-h2, web-response, enrolled-quic, webrtc-sfu, chrome-h2,
    // chrome-h3), workload (short, bulk, idle), comparison profile, split
    // (train, eval, reference), arm (none, profile, chrome). A name outside
    // that list follows the known names, then the names sort by text.
    out[start..].sort_by_key(cell_sort_key);
    Ok(())
}

fn collect_cell_files(dir: &Path, out: &mut Vec<Value>) -> Result<(), Box<dyn std::error::Error>> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_cell_files(&path, out)?;
        } else if path.file_name().and_then(|name| name.to_str()) == Some("cell.json") {
            out.push(serde_json::from_slice(&fs::read(&path)?)?);
        }
    }
    Ok(())
}

fn named_rank(value: &str, order: &[&str]) -> usize {
    order
        .iter()
        .position(|item| *item == value)
        .unwrap_or(order.len())
}

fn cell_sort_key(
    cell: &Value,
) -> (
    usize,
    String,
    usize,
    String,
    String,
    usize,
    String,
    usize,
    String,
    String,
) {
    let carrier = cell["carrier"].as_str().unwrap_or("");
    let workload = cell["workload"].as_str().unwrap_or("");
    let profile = cell["comparison_profile"].as_str().unwrap_or("");
    let split = cell["split"].as_str().unwrap_or("");
    let arm = cell["arm"].as_str().unwrap_or("");
    (
        named_rank(
            carrier,
            &[
                "secure-h2",
                "web-response",
                "enrolled-quic",
                "webrtc-sfu",
                "chrome-h2",
                "chrome-h3",
            ],
        ),
        carrier.to_string(),
        named_rank(workload, &["short", "bulk", "idle"]),
        workload.to_string(),
        profile.to_string(),
        named_rank(split, &["train", "eval", "reference"]),
        split.to_string(),
        named_rank(arm, &["none", "profile", "chrome"]),
        arm.to_string(),
        cell["pcap"].as_str().unwrap_or("").to_string(),
    )
}

#[derive(Clone)]
struct Packet {
    timestamp_us: u64,
    frame_len: u64,
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    destination_port: u16,
    protocol: &'static str,
    tcp_flags: u8,
    payload: Vec<u8>,
}

fn read_packets(path: &Path) -> Result<Vec<Packet>, String> {
    let data = fs::read(path).map_err(|error| error.to_string())?;
    parse_packets(&data)
}

/// H3 evidence must not silently discard a truncated classic-pcap record.
/// Keep the permissive historical parser for non-H3 detector cells.
fn parse_h3_packets_strict(data: &[u8]) -> Result<Vec<Packet>, String> {
    if data.len() < 24 || data.len() > MAX_H3_STRICT_PCAP_BYTES {
        return Err("H3 pcap size refused".into());
    }
    let little = match &data[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => true,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => false,
        _ => return Err("H3 pcap magic refused".into()),
    };
    let u16s = |bytes: &[u8]| {
        if little {
            u16::from_le_bytes([bytes[0], bytes[1]])
        } else {
            u16::from_be_bytes([bytes[0], bytes[1]])
        }
    };
    let u32s = |bytes: &[u8]| {
        if little {
            u32::from_le_bytes(bytes.try_into().unwrap())
        } else {
            u32::from_be_bytes(bytes.try_into().unwrap())
        }
    };
    if u16s(&data[4..6]) != 2 || u16s(&data[6..8]) != 4 {
        return Err("H3 pcap version refused".into());
    }
    let snaplen = usize::try_from(u32s(&data[16..20])).map_err(|_| "H3 pcap snaplen refused")?;
    if snaplen == 0 || snaplen > MAX_H3_STRICT_PCAP_BYTES {
        return Err("H3 pcap snaplen refused".into());
    }
    let mut offset = 24usize;
    let mut records = 0usize;
    while offset < data.len() {
        if data.len() - offset < 16 {
            return Err("H3 pcap trailing partial record header refused".into());
        }
        let captured = usize::try_from(u32s(&data[offset + 8..offset + 12]))
            .map_err(|_| "H3 pcap record length refused")?;
        let original = usize::try_from(u32s(&data[offset + 12..offset + 16]))
            .map_err(|_| "H3 pcap record length refused")?;
        if captured == 0 || captured > snaplen || captured != original {
            return Err("H3 pcap truncated packet record refused".into());
        }
        offset = offset
            .checked_add(16)
            .and_then(|value| value.checked_add(captured))
            .ok_or("H3 pcap record offset overflow")?;
        if offset > data.len() {
            return Err("H3 pcap trailing partial packet refused".into());
        }
        records += 1;
    }
    if records == 0 {
        return Err("H3 pcap has no packet records".into());
    }
    let packets = parse_packets(data)?;
    if !packets.iter().any(|packet| packet.protocol == "udp") {
        return Err("H3 pcap has no IPv4 UDP packets".into());
    }
    Ok(packets)
}

#[cfg(all(test, unix))]
fn read_h3_pcap_snapshot_with_hook(
    path: &Path,
    after_first_read: impl FnOnce(),
) -> Result<Vec<u8>, String> {
    read_h3_pcap_snapshot_with_hooks(path, after_first_read, || {}).map(|snapshot| snapshot.bytes)
}

#[cfg(unix)]
fn read_h3_capture_snapshot(path: &Path) -> Result<H3PcapSnapshot, String> {
    read_h3_pcap_snapshot_with_hooks(path, || {}, || {})
}

#[cfg(not(unix))]
fn read_h3_capture_snapshot(_path: &Path) -> Result<H3PcapSnapshot, String> {
    Err("H3 pcap requires Unix no-follow file custody".into())
}

#[cfg(unix)]
fn read_h3_pcap_snapshot_with_hooks(
    path: &Path,
    after_first_read: impl FnOnce(),
    after_parse: impl FnOnce(),
) -> Result<H3PcapSnapshot, String> {
    use std::io::{Seek, SeekFrom};
    use std::os::unix::fs::MetadataExt;
    let mut file = open_h3_input_nofollow(path)?;
    let before = file
        .metadata()
        .map_err(|_| "H3 pcap metadata unavailable")?;
    if !before.is_file()
        || before.nlink() != 1
        || before.len() == 0
        || before.len() > MAX_H3_STRICT_PCAP_BYTES as u64
    {
        return Err("H3 pcap bounded regular-file custody refused".into());
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_H3_STRICT_PCAP_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "H3 pcap read refused")?;
    after_first_read();
    if bytes.len() as u64 != before.len() {
        return Err("H3 pcap changed during bounded read".into());
    }
    let packets = parse_h3_packets_strict(&bytes)?;
    after_parse();
    file.seek(SeekFrom::Start(0))
        .map_err(|_| "H3 pcap rewind refused")?;
    let mut second = Vec::new();
    (&mut file)
        .take(MAX_H3_STRICT_PCAP_BYTES as u64 + 1)
        .read_to_end(&mut second)
        .map_err(|_| "H3 pcap second bounded read refused")?;
    let after = file
        .metadata()
        .map_err(|_| "H3 pcap post-read metadata unavailable")?;
    let named = open_h3_input_nofollow(path)?
        .metadata()
        .map_err(|_| "H3 pcap name changed during read")?;
    if second != bytes
        || after.dev() != before.dev()
        || after.ino() != before.ino()
        || after.nlink() != 1
        || after.len() != before.len()
        || after.mtime() != before.mtime()
        || after.mtime_nsec() != before.mtime_nsec()
        || after.ctime() != before.ctime()
        || after.ctime_nsec() != before.ctime_nsec()
        || !named.is_file()
        || named.nlink() != 1
        || named.dev() != before.dev()
        || named.ino() != before.ino()
        || named.len() != before.len()
        || named.mtime() != before.mtime()
        || named.mtime_nsec() != before.mtime_nsec()
        || named.ctime() != before.ctime()
        || named.ctime_nsec() != before.ctime_nsec()
    {
        return Err("H3 pcap changed during held snapshot".into());
    }
    let sha256 = sha256_bytes(&bytes);
    Ok(H3PcapSnapshot {
        bytes,
        packets,
        sha256,
    })
}

struct H3PcapSnapshot {
    bytes: Vec<u8>,
    packets: Vec<Packet>,
    sha256: String,
}

fn read_h3_candidate_packets(cell: &Value, path: &Path) -> Result<Vec<Packet>, String> {
    let snapshot = read_h3_capture_snapshot(path)?;
    if cell["pcap_sha256"].as_str() != Some(snapshot.sha256.as_str()) {
        return Err("enrolled H3 capture SHA-256 does not match its cell".into());
    }
    Ok(snapshot.packets)
}

#[cfg(all(test, unix))]
fn read_h3_capture_snapshot_with_hook(
    path: &Path,
    after_parse: impl FnOnce(),
) -> Result<H3PcapSnapshot, String> {
    read_h3_pcap_snapshot_with_hooks(path, || {}, after_parse)
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn read_h3_packets_after_capture(
    pcap: &Path,
    output: &Path,
    workload: &str,
    exact_candidate: bool,
    uid: u32,
    gid: u32,
) -> Result<H3PcapSnapshot, String> {
    match read_h3_capture_snapshot(pcap) {
        Ok(snapshot) => Ok(snapshot),
        Err(error) => {
            if exact_candidate {
                write_h3_chrome_failure_receipt(
                    output,
                    workload,
                    H3FailurePhase::PcapFraming,
                    None,
                    uid,
                    gid,
                )
                .map_err(|receipt_error| {
                    format!("H3 pcap framing refused; diagnostic receipt refused: {receipt_error}")
                })?;
            }
            Err(error)
        }
    }
}

fn parse_packets(data: &[u8]) -> Result<Vec<Packet>, String> {
    if data.len() < 24 {
        return Err("pcap is short".into());
    }
    let (little, nanos) = match &data[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
        [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
        [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
        [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
        _ => return Err("pcap magic rejected".into()),
    };
    let u16s = |bytes: &[u8]| {
        if little {
            u16::from_le_bytes([bytes[0], bytes[1]])
        } else {
            u16::from_be_bytes([bytes[0], bytes[1]])
        }
    };
    let u32s = |bytes: &[u8]| {
        if little {
            u32::from_le_bytes(bytes.try_into().unwrap())
        } else {
            u32::from_be_bytes(bytes.try_into().unwrap())
        }
    };
    if u16s(&data[4..6]) != 2 || u16s(&data[6..8]) != 4 {
        return Err("pcap version rejected".into());
    }
    let link = u32s(&data[20..24]);
    let mut offset = 24usize;
    let mut packets = Vec::new();
    while offset + 16 <= data.len() {
        let header = &data[offset..offset + 16];
        let seconds = u64::from(u32s(&header[..4]));
        let fraction = u64::from(u32s(&header[4..8]));
        let timestamp_us = seconds * 1_000_000 + if nanos { fraction / 1000 } else { fraction };
        let captured = u32s(&header[8..12]) as usize;
        let original = u32s(&header[12..16]) as usize;
        offset += 16;
        if offset + captured > data.len() || captured != original {
            break;
        }
        let frame = &data[offset..offset + captured];
        offset += captured;
        if let Some(packet) = parse_frame(link, frame, timestamp_us, original as u64) {
            packets.push(packet);
        }
    }
    Ok(packets)
}

fn parse_frame(link: u32, frame: &[u8], timestamp_us: u64, frame_len: u64) -> Option<Packet> {
    let ip = match link {
        1 if frame.len() >= 14 && u16::from_be_bytes([frame[12], frame[13]]) == 0x0800 => {
            &frame[14..]
        }
        113 if frame.len() >= 16 && u16::from_be_bytes([frame[14], frame[15]]) == 0x0800 => {
            &frame[16..]
        }
        276 if frame.len() >= 20 && u16::from_be_bytes([frame[0], frame[1]]) == 0x0800 => {
            &frame[20..]
        }
        _ => return None,
    };
    if ip.first()? >> 4 != 4 || ip.len() < 20 {
        return None;
    }
    let header = usize::from(ip[0] & 0x0f) * 4;
    if header < 20 || ip.len() < header {
        return None;
    }
    let source = IpAddr::V4(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]));
    let destination = IpAddr::V4(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]));
    let protocol = ip[9];
    let transport = &ip[header..];
    let (name, flags, payload, source_port, destination_port) =
        if protocol == 6 && transport.len() >= 20 {
            let offset = usize::from(transport[12] >> 4) * 4;
            if offset < 20 || transport.len() < offset {
                return None;
            }
            (
                "tcp",
                transport[13],
                transport[offset..].to_vec(),
                u16::from_be_bytes([transport[0], transport[1]]),
                u16::from_be_bytes([transport[2], transport[3]]),
            )
        } else if protocol == 17 && transport.len() >= 8 {
            (
                "udp",
                0,
                transport[8..].to_vec(),
                u16::from_be_bytes([transport[0], transport[1]]),
                u16::from_be_bytes([transport[2], transport[3]]),
            )
        } else {
            return None;
        };
    Some(Packet {
        timestamp_us,
        frame_len,
        source,
        destination,
        source_port,
        destination_port,
        protocol: name,
        tcp_flags: flags,
        payload,
    })
}

fn tsv_for_trial(
    packets: &[Packet],
    relay_ip: IpAddr,
    relay_port: u16,
    protocol: &str,
    started: u64,
    finished: u64,
    client_port: Option<u16>,
) -> (Vec<u8>, (u64, u64)) {
    let start = started.max(1);
    let end = finished.max(start.saturating_add(1));
    let mut rows = Vec::new();
    for packet in packets {
        if packet.protocol != protocol || packet.timestamp_us < start || packet.timestamp_us >= end
        {
            continue;
        }
        let to_relay = packet.destination == relay_ip && packet.destination_port == relay_port;
        let from_relay = packet.source == relay_ip && packet.source_port == relay_port;
        if !to_relay && !from_relay {
            continue;
        }
        if let Some(expected) = client_port {
            let observed = if to_relay {
                packet.source_port
            } else {
                packet.destination_port
            };
            if observed != expected {
                continue;
            }
        }
        let (src_ip, src_port, dst_ip, dst_port) = if from_relay {
            (
                relay_ip,
                relay_port,
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                CANON_CLIENT_PORT,
            )
        } else {
            (
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                CANON_CLIENT_PORT,
                relay_ip,
                relay_port,
            )
        };
        rows.push(format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            packet.timestamp_us,
            packet.frame_len,
            packet.frame_len,
            src_ip,
            dst_ip,
            protocol,
            src_port,
            dst_port,
            if protocol == "udp" {
                0
            } else {
                packet.tcp_flags
            }
        ));
    }
    let mut tsv = format!("{PACKET_ROWS_V2_HEADER}\n");
    if !rows.is_empty() {
        tsv.push_str(&rows.join("\n"));
        tsv.push('\n');
    }
    (tsv.into_bytes(), (start, end.saturating_add(1)))
}

struct Hello {
    hello: Vec<u8>,
    alpn: String,
}

struct QuicFlight {
    hello: Vec<u8>,
    source: IpAddr,
    peer_port: u16,
    dcid: Vec<u8>,
}

/// Client Initial CRYPTO bytes. A Chrome-sized hello is split across coalesced
/// Initial packets in one datagram; each is decrypted and reassembled. Used
/// for both enrolled QUIC and the live Chrome H3 reference.
fn quic_client_hello(
    packets: &[Packet],
    relay_ip: IpAddr,
    relay_port: u16,
    started: u64,
    finished: u64,
) -> Option<Vec<u8>> {
    quic_client_flight(packets, relay_ip, relay_port, started, finished).map(|flight| flight.hello)
}

fn quic_client_hello_from_peer(
    packets: &[Packet],
    relay_ip: IpAddr,
    relay_port: u16,
    started: u64,
    finished: u64,
    peer_port: u16,
) -> Option<Vec<u8>> {
    quic_client_flights(packets, relay_ip, relay_port, started, finished)
        .into_iter()
        .find(|flight| flight.peer_port == peer_port)
        .map(|flight| flight.hello)
}

fn quic_bound_hello(
    packets: &[Packet],
    relay_ip: IpAddr,
    relay_port: u16,
    started: u64,
    finished: u64,
    peer: (IpAddr, u16),
    dcid: &[u8],
) -> Option<Vec<u8>> {
    let mut matching = quic_client_flights(packets, relay_ip, relay_port, started, finished)
        .into_iter()
        .filter(|flight| {
            flight.source == peer.0 && flight.peer_port == peer.1 && flight.dcid == dcid
        });
    let first = matching.next()?;
    matching.next().is_none().then_some(first.hello)
}

fn quic_client_flight(
    packets: &[Packet],
    relay_ip: IpAddr,
    relay_port: u16,
    started: u64,
    finished: u64,
) -> Option<QuicFlight> {
    quic_client_flights(packets, relay_ip, relay_port, started, finished)
        .into_iter()
        .next()
}

/// Every completed ClientHello in the window, in the order each flow finished.
/// One Chrome trial can open more than one QUIC connection.
fn quic_client_flights(
    packets: &[Packet],
    relay_ip: IpAddr,
    relay_port: u16,
    started: u64,
    finished: u64,
) -> Vec<QuicFlight> {
    use aegis_quic_boring::fingerprint::initial_packet::{
        decode_coalesced_client_initials, CryptoStream,
    };
    let mut selected: Vec<&Packet> = packets
        .iter()
        .filter(|packet| {
            packet.protocol == "udp"
                && packet.destination == relay_ip
                && packet.destination_port == relay_port
                && packet.timestamp_us >= started
                && packet.timestamp_us < finished
                && !packet.payload.is_empty()
        })
        .collect();
    selected.sort_by_key(|packet| packet.timestamp_us);
    struct Flow {
        source: IpAddr,
        source_port: u16,
        dcid: Vec<u8>,
        stream: CryptoStream,
        done: bool,
    }
    let mut flows = Vec::new();
    let mut hellos = Vec::new();
    for packet in selected {
        let Ok(initials) = decode_coalesced_client_initials(&packet.payload) else {
            continue;
        };
        for initial in &initials {
            let pos = flows.iter().position(|flow: &Flow| {
                flow.source == packet.source
                    && flow.source_port == packet.source_port
                    && flow.dcid == initial.dcid
            });
            let pos = match pos {
                Some(pos) => pos,
                None => {
                    flows.push(Flow {
                        source: packet.source,
                        source_port: packet.source_port,
                        dcid: initial.dcid.clone(),
                        stream: CryptoStream::new(),
                        done: false,
                    });
                    flows.len() - 1
                }
            };
            if flows[pos].done {
                continue;
            }
            flows[pos].stream.push_packet(initial);
            if let Some(message) = flows[pos].stream.complete_message() {
                if message.first() == Some(&1) {
                    hellos.push(QuicFlight {
                        hello: message.to_vec(),
                        source: flows[pos].source,
                        peer_port: flows[pos].source_port,
                        dcid: flows[pos].dcid.clone(),
                    });
                    flows[pos].done = true;
                }
            }
        }
    }
    hellos
}

/// Fixed Chrome QUIC profile from the 2026-11-06 capture pinned in
/// `aegis-quic-boring/tests/chrome_quic_clienthello.rs`. Diagnostic only;
/// release comparison uses the live Chrome H3 reference, not these constants.
fn quic_profile_report(hello: &ClientHelloFamily) -> Value {
    const VERSIONS: [u16; 1] = [0x0304];
    const CIPHERS: [u16; 3] = [0x1301, 0x1302, 0x1303];
    const GROUPS: [u16; 4] = [0x11ec, 0x001d, 0x0017, 0x0018];
    const SIGALGS: [u16; 9] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
    ];
    const QUIC_TRANSPORT_PARAMETERS: u16 = 57;
    let mut matched = Vec::new();
    let mut differed = Vec::new();
    if hello.ja4 == "unobserved" {
        differed.push("client_hello");
    }
    for (name, same) in [
        (
            "supported_versions",
            hello.supported_versions.as_slice() == VERSIONS,
        ),
        ("cipher_suites", hello.cipher_suites.as_slice() == CIPHERS),
        (
            "supported_groups",
            hello.supported_groups.as_slice() == GROUPS,
        ),
        (
            "signature_algorithms",
            hello.signature_algorithms.as_slice() == SIGALGS,
        ),
        ("alpn", hello.alpn == ["h3".to_string()]),
        (
            "quic_transport_parameters",
            hello.extensions.contains(&QUIC_TRANSPORT_PARAMETERS),
        ),
        (
            "key_share_first",
            hello.key_share_groups.first() == Some(&0x11ec),
        ),
    ] {
        if same {
            matched.push(name);
        } else {
            differed.push(name);
        }
    }
    json!({
        "reference_kind": "repo_chrome_quic_profile_2026_11_06",
        "live_http3": false,
        "emitter": "observed_client_initial",
        "chrome_like_quic_on_this_carrier": false,
        "observed_ja4": hello.ja4,
        "matched": matched,
        "differed": differed,
        "real_network_claim": false,
    })
}

fn client_flight(
    packets: &[Packet],
    relay_ip: IpAddr,
    relay_port: u16,
    protocol: &str,
    started: u64,
    finished: u64,
) -> Option<Vec<u8>> {
    let mut selected: Vec<&Packet> = packets
        .iter()
        .filter(|packet| {
            packet.protocol == protocol
                && packet.destination == relay_ip
                && packet.destination_port == relay_port
                && packet.timestamp_us >= started
                && packet.timestamp_us < finished
                && !packet.payload.is_empty()
        })
        .collect();
    if selected.is_empty() {
        return None;
    }
    selected.sort_by_key(|packet| packet.timestamp_us);
    let mut flight = Vec::new();
    for packet in selected {
        if flight.len() >= 65_536 {
            break;
        }
        flight.extend_from_slice(&packet.payload);
    }
    Some(flight)
}

fn parse_client_hello(flight: &[u8]) -> Option<Hello> {
    let mut offset = 0;
    while offset + 5 <= flight.len() {
        let kind = flight[offset];
        let length = u16::from_be_bytes([flight[offset + 3], flight[offset + 4]]) as usize;
        offset += 5;
        if offset + length > flight.len() {
            return None;
        }
        let record = &flight[offset..offset + length];
        offset += length;
        if kind != 22 || record.is_empty() || record[0] != 1 || record.len() < 4 {
            continue;
        }
        let hello_len = u32::from_be_bytes([0, record[1], record[2], record[3]]) as usize;
        if record.len() < 4 + hello_len {
            return None;
        }
        let message = &record[..4 + hello_len];
        let body = &record[4..4 + hello_len];
        return Some(Hello {
            hello: message.to_vec(),
            alpn: alpn_of(body).unwrap_or_else(|| "none".into()),
        });
    }
    None
}

fn alpn_of(body: &[u8]) -> Option<String> {
    if body.len() < 35 {
        return None;
    }
    let mut offset = 34; // version + random
    let session = *body.get(offset)? as usize;
    offset += 1 + session;
    let ciphers = u16::from_be_bytes([*body.get(offset)?, *body.get(offset + 1)?]) as usize;
    offset += 2 + ciphers;
    let compression = *body.get(offset)? as usize;
    offset += 1 + compression;
    if offset + 2 > body.len() {
        return None;
    }
    let extensions = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
    offset += 2;
    let end = offset.checked_add(extensions)?.min(body.len());
    while offset + 4 <= end {
        let kind = u16::from_be_bytes([body[offset], body[offset + 1]]);
        let length = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
        offset += 4;
        if offset + length > end {
            return None;
        }
        if kind == 16 && length >= 3 {
            let list = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
            let mut name_at = offset + 2;
            let list_end = (offset + 2 + list).min(offset + length);
            if name_at < list_end {
                let name_len = body[name_at] as usize;
                name_at += 1;
                if name_at + name_len <= list_end {
                    return String::from_utf8(body[name_at..name_at + name_len].to_vec()).ok();
                }
            }
        }
        offset += length;
    }
    None
}

#[cfg(any(test, target_os = "linux"))]
const CHROME_SNI_FIXTURE: &str =
    include_str!("../../../aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos-sni.hex");
#[cfg(test)]
const CHROME_IP_FIXTURE: &str =
    include_str!("../../../aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos.hex");

#[cfg(any(test, target_os = "linux"))]
fn fixture_families(text: &str) -> Result<Vec<ClientHelloFamily>, String> {
    let mut families = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bytes = hex_decode(line);
        let family = ClientHelloFamily::from_handshake(&bytes, Transport::Tcp)
            .ok_or_else(|| "chrome fixture hello did not parse".to_string())?;
        families.push(family);
    }
    if families.is_empty() {
        return Err("chrome fixture has no ClientHello".into());
    }
    Ok(families)
}

/// The 2026-11-08 Chrome 157 DNS-SNI capture. AEGIS's enrolled outer hello is
/// tested equal to this family. JA4 is `t13d…` because SNI is present.
#[cfg(any(test, target_os = "linux"))]
fn pinned_chrome_sni_family() -> Result<ClientHelloFamily, String> {
    let families = fixture_families(CHROME_SNI_FIXTURE)?;
    let first = families[0].clone();
    for other in &families[1..] {
        let diff = first.diff(other);
        if !diff.is_empty() {
            return Err(format!(
                "pinned chrome SNI fixture is not one family: {diff:?}"
            ));
        }
    }
    if !first.ja4.starts_with("t13d") || !first.sni_present {
        return Err(format!(
            "pinned chrome SNI fixture is not a DNS family: {}",
            first.ja4
        ));
    }
    Ok(first)
}

/// A full-handshake reference has no pre_shared_key. Extension 41 means the
/// ClientHello resumed an earlier ticket, so it is not comparable to the
/// enrolled-quic full handshake.
fn refuse_resumed_h3_hello(family: &ClientHelloFamily) -> Result<(), String> {
    if family.extensions.contains(&EXT_PRE_SHARED_KEY) {
        return Err(H3_RESUMPTION_REFUSAL.into());
    }
    Ok(())
}

fn chrome_dns_hello(
    packets: &[Packet],
    relay_port: u16,
    protocol: &str,
    exchange: Option<&H3Exchange>,
) -> Result<ClientHelloFamily, String> {
    let relay_ip: IpAddr = "10.0.0.1".parse().map_err(|_| "relay ip".to_string())?;
    let (hello, transport, ja4_prefix) = if protocol == "udp" {
        let exchange = exchange.ok_or("Chrome H3 fetch peer port is missing")?;
        let hello = quic_bound_hello(
            packets,
            relay_ip,
            relay_port,
            exchange.started,
            exchange.finished,
            (exchange.peer_ip, exchange.peer_port),
            &exchange.dcid,
        )
        .ok_or("Chrome QUIC Initial ClientHello did not parse")?;
        (hello, Transport::Quic, "q13d")
    } else {
        let flight = client_flight(packets, relay_ip, relay_port, "tcp", 0, u64::MAX)
            .ok_or_else(|| "chrome client flight is empty".to_string())?;
        let parsed = parse_client_hello(&flight)
            .ok_or_else(|| "chrome ClientHello did not parse".to_string())?;
        (parsed.hello, Transport::Tcp, "t13d")
    };
    let host = CHROME_REFERENCE_HOST.as_bytes();
    if !hello.windows(host.len()).any(|window| window == host) {
        return Err(format!(
            "chrome ClientHello has no {CHROME_REFERENCE_HOST} SNI"
        ));
    }
    let family = ClientHelloFamily::from_handshake(&hello, transport)
        .ok_or_else(|| "chrome ClientHello family refused".to_string())?;
    if !family.sni_present
        || !family.ja4.starts_with(ja4_prefix)
        || (protocol == "udp" && family.alpn != ["h3"])
    {
        return Err(format!(
            "chrome JA4 {} is not the DNS-SNI family",
            family.ja4
        ));
    }
    Ok(family)
}

fn hex_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut index = 0;
    while index + 1 < bytes.len() {
        let hi = (bytes[index] as char).to_digit(16);
        let lo = (bytes[index + 1] as char).to_digit(16);
        match (hi, lo) {
            (Some(hi), Some(lo)) => out.push((hi * 16 + lo) as u8),
            _ => break,
        }
        index += 2;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn chrome_launch_uses_exact_existing_apparmor_sandbox_profile() {
        let chain = chrome_exec_chain("dpi", Path::new("/opt/chrome/chrome"), &["--headless=new"]);
        let words: Vec<_> = chain
            .iter()
            .map(|word| word.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            words.join("|"),
            "/usr/sbin/runuser|-u|dpi|--|/usr/bin/aa-exec|-p|chrome|--|/opt/chrome/chrome|--headless=new"
        );
        let version = chrome_exec_chain("dpi", Path::new("/opt/chrome/chrome"), &["--version"]);
        assert_eq!(version[4].to_string_lossy(), "/usr/bin/aa-exec");
        assert_eq!(version.last().unwrap().to_string_lossy(), "--version");
        assert_eq!(CHROME_SANDBOX_LAUNCHER, "runuser_aa_exec_chrome");
        let url = chrome_reference_url(4433, "short");
        let h2_args = chrome_launch_args(Path::new("/tmp/chrome-profile"), &url);
        let h3_args = chrome_h3_launch_args(
            Path::new("/tmp/chrome-profile"),
            &url,
            4433,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )
        .unwrap();
        for args in [&h2_args, &h3_args] {
            assert!(!args.iter().any(|arg| arg == "--no-sandbox"));
        }
    }

    fn canonical_tempdir() -> tempfile::TempDir {
        tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap()
    }

    /// A well-formed SHA with no checkout to compare. Not a real commit.
    const FIXTURE_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    // Synthetic parser inputs, NOT browser captures or release evidence.
    fn observation_error(result: Result<ChromeObs, Box<dyn std::error::Error>>) -> String {
        match result {
            Ok(_) => panic!("expected the Chrome observation to be refused"),
            Err(error) => error.to_string(),
        }
    }
    fn synthetic_h3_hello() -> Vec<u8> {
        synthetic_h3_hello_with(&[])
    }

    fn synthetic_h3_hello_with(extra: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([0x11; 32]);
        body.extend([0, 0, 2, 0x13, 1, 1, 0]);
        let host = CHROME_REFERENCE_HOST.as_bytes();
        let mut sni = ((host.len() + 3) as u16).to_be_bytes().to_vec();
        sni.push(0);
        sni.extend((host.len() as u16).to_be_bytes());
        sni.extend(host);
        let mut extensions = Vec::new();
        let mut parts = vec![
            (0u16, sni),
            (16, vec![0, 3, 2, b'h', b'3']),
            (43, vec![2, 3, 4]),
            (57, vec![]),
        ];
        parts.extend(extra.iter().cloned());
        for (kind, bytes) in parts {
            extensions.extend(kind.to_be_bytes());
            extensions.extend((bytes.len() as u16).to_be_bytes());
            extensions.extend(bytes);
        }
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut hello = vec![1];
        hello.extend(&(body.len() as u32).to_be_bytes()[1..]);
        hello.extend(body);
        hello
    }

    fn dcid_for(port: u16) -> [u8; 8] {
        let mut dcid = [0xA5; 8];
        dcid[..2].copy_from_slice(&port.to_be_bytes());
        dcid
    }

    fn dcid_hex(port: u16) -> String {
        hex_encode(&dcid_for(port))
    }

    fn h3_post_log(port: u16) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "alpn": "h3", "method": "POST", "path": "/short", "request_bytes": 32,
            "peer_port": port, "dcid": dcid_hex(port),
            "response_finished": true, "observed_at": "lab_h3_terminator",
        }))
        .unwrap()
    }

    fn synthetic_initial(fragment: &[u8], offset: u16, number: u8, dcid: &[u8]) -> Vec<u8> {
        use aegis_quic_boring::crypto::initial::client_initial;
        use aegis_quic_boring::fingerprint::initial_packet::hp_mask;
        use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
        let keys = client_initial(dcid);
        let mut payload = vec![6];
        payload.extend((offset | 0x4000).to_be_bytes());
        payload.extend(((fragment.len() as u16) | 0x4000).to_be_bytes());
        payload.extend(fragment);
        payload.resize(1180, 0);
        let mut header = vec![0xc0, 0, 0, 0, 1, dcid.len() as u8];
        header.extend(dcid);
        header.extend([0, 0]); // SCID, token
        header.extend(((1 + payload.len() + 16) as u16 | 0x4000).to_be_bytes());
        let pn_offset = header.len();
        header.push(number);
        let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &keys.key).unwrap());
        let mut nonce = keys.iv;
        nonce[11] ^= number;
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&header),
            &mut payload,
        )
        .unwrap();
        header.extend(payload);
        let sample = header[pn_offset + 4..pn_offset + 20].try_into().unwrap();
        let mask = hp_mask(&keys.hp, sample);
        header[0] ^= mask[0] & 0x0f;
        header[pn_offset] ^= mask[1];
        header
    }

    fn synthetic_quic_packets() -> Vec<Packet> {
        synthetic_quic_flow(40_000, 1_000)
    }

    fn synthetic_quic_flow(source_port: u16, started_us: u64) -> Vec<Packet> {
        synthetic_quic_flow_hello(source_port, started_us, &synthetic_h3_hello())
    }

    fn synthetic_quic_flow_hello(source_port: u16, started_us: u64, hello: &[u8]) -> Vec<Packet> {
        let dcid = dcid_for(source_port);
        let split = hello.len() / 2;
        [(0, &hello[..split]), (split, &hello[split..])]
            .into_iter()
            .enumerate()
            .map(|(index, (offset, fragment))| {
                let payload = synthetic_initial(fragment, offset as u16, index as u8, &dcid);
                Packet {
                    timestamp_us: started_us + index as u64 * 1000,
                    frame_len: payload.len() as u64 + 42,
                    source: "10.0.0.2".parse().unwrap(),
                    destination: "10.0.0.1".parse().unwrap(),
                    source_port,
                    destination_port: 4433,
                    protocol: "udp",
                    tcp_flags: 0,
                    payload,
                }
            })
            .collect()
    }

    fn synthetic_pcap(packets: &[Packet]) -> Vec<u8> {
        let mut data = hex_decode("d4c3b2a1020004000000000000000000ffff000001000000");
        for packet in packets {
            let mut frame = vec![0u8; 14 + 20 + 8];
            frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            frame[14] = 0x45;
            frame[16..18].copy_from_slice(&((28 + packet.payload.len()) as u16).to_be_bytes());
            frame[23] = 17;
            frame[26..30].copy_from_slice(&[10, 0, 0, 2]);
            frame[30..34].copy_from_slice(&[10, 0, 0, 1]);
            frame[34..36].copy_from_slice(&packet.source_port.to_be_bytes());
            frame[36..38].copy_from_slice(&packet.destination_port.to_be_bytes());
            frame[38..40].copy_from_slice(&((8 + packet.payload.len()) as u16).to_be_bytes());
            frame.extend(&packet.payload);
            data.extend(0u32.to_le_bytes());
            data.extend((packet.timestamp_us as u32).to_le_bytes());
            data.extend((frame.len() as u32).to_le_bytes());
            data.extend((frame.len() as u32).to_le_bytes());
            data.extend(frame);
        }
        data
    }

    #[test]
    fn synthetic_h3_reference_binds_the_quic_flow_and_refuses_missing_or_changed_h3_log() {
        let dir = canonical_tempdir();
        let reference_dir = dir.path().join("chrome-h3/short");
        fs::create_dir_all(&reference_dir).unwrap();
        let packets = synthetic_quic_packets();
        let pcap = synthetic_pcap(&packets);
        let pcap_path = reference_dir.join("capture.pcap");
        fs::write(&pcap_path, &pcap).unwrap();
        let log = h3_post_log(40_000);
        let mut cell = json!({
            "kind": "chrome", "carrier": "chrome-h3", "protocol": "udp",
            "workload": "short", "reference_host": CHROME_REFERENCE_HOST,
            "relay_ip": "10.0.0.1", "relay_port": 4433, "pcap": pcap_path,
            "live_namespace_capture": true,
            "chrome_version": "Google Chrome for Testing 157.0.8103.38",
            "pcap_sha256": sha256_bytes(&pcap), "h3_exchange_sha256": sha256_bytes(&log),
            "h3_fetch_peer_ip": "10.0.0.2", "h3_fetch_peer_port": 40_000,
            "h3_fetch_dcid": dcid_hex(40_000),
            "h3_handshake": "full",
            "trials": [{"outcome": 1, "started_unix_us": 500, "finished_unix_us": 5000}],
        });
        let cell_path = reference_dir.join("cell.json");
        fs::write(&cell_path, serde_json::to_vec(&cell).unwrap()).unwrap();
        // A valid Initial alone must not be called a completed HTTP/3 reference.
        assert!(chrome_observation(dir.path(), "enrolled-quic", "short", None).is_err());
        let log_path = reference_dir.join(format!("h3-{}.json", dcid_hex(40_000)));
        fs::write(&log_path, &log).unwrap();
        let observed = chrome_observation(dir.path(), "enrolled-quic", "short", None).unwrap();
        assert!(observed.live);
        assert_eq!(observed.reference.observation.handshake.alpn, "h3");
        assert!(observed
            .reference
            .observation
            .handshake
            .client_hello
            .ja4
            .starts_with("q13d"));
        assert_eq!(observed.reference.capture_sha256, sha256_bytes(&pcap));
        // A claimed qualification must not be accepted without authenticated
        // one-RTT request/response and client control/QPACK proof.
        cell["chrome_reference_qualified"] = json!(true);
        fs::write(&cell_path, serde_json::to_vec(&cell).unwrap()).unwrap();
        let false_claim = observation_error(chrome_observation(
            dir.path(),
            "enrolled-quic",
            "short",
            None,
        ));
        assert!(false_claim.contains("qualification"), "{false_claim}");
        cell["chrome_reference_qualified"] = json!(false);
        fs::write(&cell_path, serde_json::to_vec(&cell).unwrap()).unwrap();
        fs::write(&log_path, b"{}").unwrap();
        assert!(chrome_observation(dir.path(), "enrolled-quic", "short", None).is_err());
        cell["h3_exchange_sha256"] = json!(sha256_bytes(b"{}"));
        fs::write(&cell_path, serde_json::to_vec(&cell).unwrap()).unwrap();
        assert!(chrome_observation(dir.path(), "enrolled-quic", "short", None).is_err());
    }

    #[test]
    fn h3_tp_claim_must_match_selected_post_flow_initial() {
        let dir = canonical_tempdir();
        let reference_dir = dir.path().join("chrome-h3/short");
        fs::create_dir_all(&reference_dir).unwrap();
        let packets = synthetic_quic_packets();
        let pcap = synthetic_pcap(&packets);
        let pcap_path = reference_dir.join("capture.pcap");
        fs::write(&pcap_path, &pcap).unwrap();
        let log = h3_post_log(40_000);
        fs::write(
            reference_dir.join(format!("h3-{}.json", dcid_hex(40_000))),
            &log,
        )
        .unwrap();
        let mut cell = json!({
            "kind": "chrome", "carrier": "chrome-h3", "protocol": "udp",
            "workload": "short", "reference_host": CHROME_REFERENCE_HOST,
            "relay_ip": "10.0.0.1", "relay_port": 4433, "pcap": pcap_path,
            "live_namespace_capture": true,
            "chrome_version": "Google Chrome for Testing 157.0.8103.38",
            "pcap_sha256": sha256_bytes(&pcap), "h3_exchange_sha256": sha256_bytes(&log),
            "h3_fetch_peer_ip": "10.0.0.2", "h3_fetch_peer_port": 40_000,
            "h3_fetch_dcid": dcid_hex(40_000),
            "h3_transport_parameters_sha256": sha256_bytes(b"wrong flow"),
            "h3_handshake": "full",
            "trials": [{"outcome": 1, "started_unix_us": 500, "finished_unix_us": 5000}],
        });
        fs::write(
            reference_dir.join("cell.json"),
            serde_json::to_vec(&cell).unwrap(),
        )
        .unwrap();
        assert!(chrome_observation(dir.path(), "enrolled-quic", "short", None).is_err());
        cell["h3_transport_parameters_sha256"] = json!(42);
        fs::write(
            reference_dir.join("cell.json"),
            serde_json::to_vec(&cell).unwrap(),
        )
        .unwrap();
        assert!(chrome_observation(dir.path(), "enrolled-quic", "short", None).is_err());
        cell["h3_transport_parameters_sha256"] = json!(sha256_bytes(b""));
        fs::write(
            reference_dir.join("cell.json"),
            serde_json::to_vec(&cell).unwrap(),
        )
        .unwrap();
        assert!(chrome_observation(dir.path(), "enrolled-quic", "short", None).is_ok());

        let path = reference_dir.join(format!("decoded-h3-{}.json", dcid_hex(40_000)));
        let mut claim = json!({
            "schema": "aegis_h3_decoded_claim_v1",
            "qualified": false, "independently_verified": false,
            "capture_sha256": sha256_bytes(&pcap),
            "exchange_sha256": sha256_bytes(&log),
            "client_hello_sha256": sha256_bytes(&synthetic_h3_hello()),
            "transport_parameters_sha256": sha256_bytes(b""),
            "peer_port": 40_000, "dcid": dcid_hex(40_000),
            "decoder_artifact_sha256": sha256_bytes(b"external decoder"),
            "tls_keylog_sha256": sha256_bytes(b"private keylog"),
            "control_stream_sha256": sha256_bytes(b"control"),
            "settings_frame_sha256": sha256_bytes(b"settings"),
            "qpack_encoder_stream_sha256": sha256_bytes(b""),
            "qpack_decoder_stream_sha256": sha256_bytes(b""),
        });
        let bytes = serde_json::to_vec(&claim).unwrap();
        fs::write(&path, &bytes).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        cell["h3_decoded_claim_sha256"] = json!(sha256_bytes(&bytes));
        fs::write(
            reference_dir.join("cell.json"),
            serde_json::to_vec(&cell).unwrap(),
        )
        .unwrap();
        let observation = chrome_observation(dir.path(), "enrolled-quic", "short", None).unwrap();
        assert!(observation
            .reference
            .observation
            .handshake
            .quic_h3
            .is_none());

        let h3_dir = dir.path().join("chrome-h3");
        let moved = dir.path().join("chrome-h3-real");
        fs::rename(&h3_dir, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &h3_dir).unwrap();
        assert!(chrome_observation(dir.path(), "enrolled-quic", "short", None).is_err());
        fs::remove_file(&h3_dir).unwrap();
        fs::rename(&moved, &h3_dir).unwrap();

        let other_link = reference_dir.join("another-claim-link.json");
        fs::hard_link(&path, &other_link).unwrap();
        assert!(chrome_observation(dir.path(), "enrolled-quic", "short", None).is_err());
        fs::remove_file(&other_link).unwrap();

        claim["independently_verified"] = json!(true);
        let bytes = serde_json::to_vec(&claim).unwrap();
        fs::write(&path, &bytes).unwrap();
        cell["h3_decoded_claim_sha256"] = json!(sha256_bytes(&bytes));
        fs::write(
            reference_dir.join("cell.json"),
            serde_json::to_vec(&cell).unwrap(),
        )
        .unwrap();
        assert!(chrome_observation(dir.path(), "enrolled-quic", "short", None).is_err());

        claim["independently_verified"] = json!(false);
        claim["dcid"] = json!(dcid_hex(40_001));
        let bytes = serde_json::to_vec(&claim).unwrap();
        fs::write(&path, &bytes).unwrap();
        cell["h3_decoded_claim_sha256"] = json!(sha256_bytes(&bytes));
        fs::write(
            reference_dir.join("cell.json"),
            serde_json::to_vec(&cell).unwrap(),
        )
        .unwrap();
        assert!(chrome_observation(dir.path(), "enrolled-quic", "short", None).is_err());

        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(reference_dir.join("cell.json"), &path).unwrap();
        assert!(chrome_observation(dir.path(), "enrolled-quic", "short", None).is_err());

        let duplicate_tp = synthetic_h3_hello_with(&[(57, vec![1])]);
        let duplicate_packets = synthetic_quic_flow_hello(40_000, 1_000, &duplicate_tp);
        let exchange = recorded_h3_bind(&cell, &duplicate_packets).unwrap();
        assert!(h3_tp_digest(&cell, &duplicate_packets, &exchange).is_err());
    }

    #[test]
    fn h3_exchange_rejects_post_log_swapped_after_flow_selection() {
        let dir = canonical_tempdir();
        let reference_dir = dir.path().join("chrome-h3/short");
        fs::create_dir_all(&reference_dir).unwrap();
        let packets = synthetic_quic_packets();
        let original = h3_post_log(40_000);
        let log_path = reference_dir.join(format!("h3-{}.json", dcid_hex(40_000)));
        fs::write(&log_path, &original).unwrap();
        let mut cell = json!({
            "workload": "short", "pcap": reference_dir.join("capture.pcap"),
            "relay_ip": "10.0.0.1", "relay_port": 4433,
            "h3_fetch_peer_ip": "10.0.0.2", "h3_fetch_peer_port": 40_000,
            "h3_fetch_dcid": dcid_hex(40_000),
            "trials": [{"outcome": 1, "started_unix_us": 500, "finished_unix_us": 5000}],
        });
        let selected = recorded_h3_bind(&cell, &packets).unwrap();
        let mut forged: Value = serde_json::from_slice(&original).unwrap();
        forged["peer_port"] = json!(40_001);
        forged["dcid"] = json!(dcid_hex(40_001));
        let forged = serde_json::to_vec(&forged).unwrap();
        fs::write(&log_path, &forged).unwrap();
        cell["h3_exchange_sha256"] = json!(sha256_bytes(&forged));
        assert!(validate_selected_h3_exchange(&cell, selected).is_err());
        fs::rename(&log_path, reference_dir.join("h3-log-original.json")).unwrap();
        std::os::unix::fs::symlink(reference_dir.join("h3-log-original.json"), &log_path).unwrap();
        assert!(recorded_h3_bind(&cell, &packets).is_err());
        fs::remove_file(&log_path).unwrap();
        fs::write(&log_path, &original).unwrap();
        let h3_dir = dir.path().join("chrome-h3");
        let moved = dir.path().join("chrome-h3-real");
        fs::rename(&h3_dir, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &h3_dir).unwrap();
        assert!(recorded_h3_bind(&cell, &packets).is_err());
    }

    #[test]
    fn h3_flow_rejects_same_port_and_dcid_from_two_client_ips() {
        let dir = canonical_tempdir();
        let reference_dir = dir.path().join("chrome-h3/short");
        fs::create_dir_all(&reference_dir).unwrap();
        let log = h3_post_log(40_000);
        fs::write(
            reference_dir.join(format!("h3-{}.json", dcid_hex(40_000))),
            &log,
        )
        .unwrap();
        let mut packets = synthetic_quic_flow(40_000, 1_000);
        let mut other = synthetic_quic_flow(40_000, 1_200);
        for packet in &mut other {
            packet.source = "10.0.0.3".parse().unwrap();
        }
        packets.extend(other);
        let cell = json!({
            "workload": "short", "pcap": reference_dir.join("capture.pcap"),
            "relay_ip": "10.0.0.1", "relay_port": 4433,
            "h3_fetch_peer_ip": "10.0.0.2", "h3_fetch_peer_port": 40_000,
            "h3_fetch_dcid": dcid_hex(40_000),
            "trials": [{"outcome": 1, "started_unix_us": 500, "finished_unix_us": 5000}],
        });
        assert!(recorded_h3_bind(&cell, &packets).is_err());
        assert!(quic_bound_hello(
            &packets,
            "10.0.0.1".parse().unwrap(),
            4433,
            500,
            5000,
            ("10.0.0.4".parse().unwrap(), 40_000),
            &dcid_for(40_000),
        )
        .is_none());
    }

    #[test]
    fn quic_reassembly_never_combines_different_client_flows() {
        let mut packets = synthetic_quic_packets();
        let relay = "10.0.0.1".parse().unwrap();
        assert_eq!(
            quic_client_hello(&packets, relay, 4433, 0, 5000).unwrap(),
            synthetic_h3_hello()
        );
        packets[1].source_port += 1;
        assert!(quic_client_hello(&packets, relay, 4433, 0, 5000).is_none());
        assert!(quic_client_hello(&packets, relay, 4434, 0, 5000).is_none());
        assert!(quic_client_hello(&packets, relay, 4433, 3000, 5000).is_none());
    }

    #[test]
    fn assemble_reports_the_old_probe_sfu_refusal_instead_of_omitting_coverage() {
        let dir = canonical_tempdir();
        fs::write(
            dir.path().join("freeze.json"),
            serde_json::to_vec(&json!({
                "bins_frozen_unix_ms": LIMITS_DECLARED_UNIX_MS + 1,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            dir.path().join("binary.json"),
            serde_json::to_vec(&json!({
                "trial_bin": "synthetic-not-executed",
                "build_source_commit": FIXTURE_COMMIT,
                "build_source_dirty": "clean",
                "probe": {"carriers": [{"id": "webrtc-sfu", "profiles": []}]},
                "capture_scope": {"carriers": "all"},
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(assemble(dir.path(), None).is_err());
        let summary: Value =
            serde_json::from_slice(&fs::read(dir.path().join("comparison.json")).unwrap()).unwrap();
        assert_eq!(summary["cells"][0]["carrier"], "webrtc-sfu");
        assert_eq!(summary["cells"][0]["status"], "refused");
        assert_eq!(summary["cells"][0]["admitted"], false);
        assert!(summary["cells"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("Chrome WebRTC reference"));
    }

    #[test]
    fn assembled_candidate_is_the_profile_arm_not_the_first_control_trial() {
        let dir = canonical_tempdir();
        let pcap = dir.path().join("synthetic.pcap");
        fs::write(&pcap, synthetic_pcap(&synthetic_quic_packets())).unwrap();
        let mut cells = Vec::new();
        for (split, started) in [("train", 500), ("eval", 200_000)] {
            for (arm, label) in [("none", 0), ("profile", 1)] {
                cells.push(json!({
                    "kind": "aegis", "carrier": "enrolled-quic", "workload": "short",
                    "comparison_profile": "synthetic", "arm": arm, "label": label, "split": split,
                    "protocol": if label == 0 { "tcp" } else { "udp" },
                    "relay_ip": "10.0.0.1", "relay_port": 4433,
                    "binary_sha256": "ab".repeat(32), "profile_sha256": "cd".repeat(32),
                    "pcap": pcap, "pcap_sha256": sha256_bytes(&fs::read(&pcap).unwrap()),
                    "trials": [
                        {"index": 0, "outcome": 1, "started_unix_us": started, "finished_unix_us": started + 4500},
                        {"index": 1, "outcome": 1, "started_unix_us": started + 5000, "finished_unix_us": started + 9500},
                    ],
                }));
            }
        }
        let spec = feature_spec();
        let built = build_pair(
            &cells.iter().collect::<Vec<_>>(),
            100,
            &spec,
            &privacy_detector_eval::feature_spec_sha256(&spec).unwrap(),
            Path::new("synthetic-not-executed"),
        )
        .unwrap()
        .unwrap();
        assert_eq!(built.candidate.handshake.alpn, "h3");
        assert!(built
            .candidate
            .handshake
            .client_hello
            .ja4
            .starts_with("q13d"));
        assert!(built.profile_reached_outcome_1);
        assert_eq!(built.candidate_source, "outcome_1");
        assert_eq!(built.candidate_outcome, Some(1));
    }

    #[test]
    fn profile_arm_keeps_the_observed_first_flight_when_every_trial_errors() {
        // Outcome 2 still has a first flight. It stays on the report as a
        // diagnostic. Admission is refused because no attempt reached outcome 1.
        let dir = canonical_tempdir();
        let pcap = dir.path().join("synthetic.pcap");
        fs::write(&pcap, synthetic_pcap(&synthetic_quic_packets())).unwrap();
        let mut cells = Vec::new();
        for (split, started) in [("train", 500u64), ("eval", 200_000)] {
            for (arm, label) in [("none", 0), ("profile", 1)] {
                cells.push(json!({
                    "kind": "aegis", "carrier": "enrolled-quic", "workload": "short",
                    "comparison_profile": "synthetic", "arm": arm, "label": label, "split": split,
                    "protocol": if label == 0 { "tcp" } else { "udp" },
                    "relay_ip": "10.0.0.1", "relay_port": 4433,
                    "binary_sha256": "ab".repeat(32), "profile_sha256": "cd".repeat(32),
                    "pcap": &pcap, "pcap_sha256": sha256_bytes(&fs::read(&pcap).unwrap()),
                    "trials": [
                        {"index": 0, "outcome": if label == 1 { 2 } else { 1 }, "started_unix_us": started, "finished_unix_us": started + 4500},
                        {"index": 1, "outcome": if label == 1 { 2 } else { 1 }, "started_unix_us": started + 5000, "finished_unix_us": started + 9500},
                    ],
                }));
            }
        }
        let spec = feature_spec();
        let built = build_pair(
            &cells.iter().collect::<Vec<_>>(),
            100,
            &spec,
            &privacy_detector_eval::feature_spec_sha256(&spec).unwrap(),
            Path::new("synthetic-not-executed"),
        )
        .unwrap()
        .unwrap();
        assert_ne!(
            built.candidate.handshake.client_hello.ja4, "unobserved",
            "an errored profile arm still sent a ClientHello"
        );
        assert_eq!(built.candidate.handshake.alpn, "h3");
        assert!(built
            .candidate
            .handshake
            .client_hello
            .ja4
            .starts_with("q13d"));
        assert!(!built.profile_reached_outcome_1);
        assert_eq!(built.candidate_source, "diagnostic_fallback");
        assert_eq!(built.candidate_outcome, Some(2));
    }

    fn profile_cells(train_trials: Value, eval_trials: Value, pcap: &Path) -> Vec<Value> {
        let mut cells = Vec::new();
        for (split, started) in [("train", 500u64), ("eval", 200_000)] {
            for (arm, label) in [("none", 0), ("profile", 1)] {
                let trials = if label == 1 {
                    if split == "train" {
                        train_trials.clone()
                    } else {
                        eval_trials.clone()
                    }
                } else {
                    json!([
                        {"index": 0, "outcome": 1, "started_unix_us": started, "finished_unix_us": started + 4500},
                        {"index": 1, "outcome": 1, "started_unix_us": started + 5000, "finished_unix_us": started + 9500},
                    ])
                };
                cells.push(json!({
                    "kind": "aegis", "carrier": "enrolled-quic", "workload": "short",
                    "comparison_profile": "synthetic", "arm": arm, "label": label, "split": split,
                    "protocol": if label == 0 { "tcp" } else { "udp" },
                    "relay_ip": "10.0.0.1", "relay_port": 4433,
                    "binary_sha256": "ab".repeat(32), "profile_sha256": "cd".repeat(32),
                    "pcap": pcap, "pcap_sha256": sha256_bytes(&fs::read(pcap).unwrap()),
                    "trials": trials,
                }));
            }
        }
        cells
    }

    fn built_from(cells: &[Value]) -> BuiltPair {
        let spec = feature_spec();
        build_pair(
            &cells.iter().collect::<Vec<_>>(),
            100,
            &spec,
            &privacy_detector_eval::feature_spec_sha256(&spec).unwrap(),
            Path::new("synthetic-not-executed"),
        )
        .unwrap()
        .unwrap()
    }

    #[test]
    fn outcome_1_overrides_an_earlier_fallback_and_unobserved_hellos_are_skipped() {
        let dir = canonical_tempdir();
        let pcap = dir.path().join("synthetic.pcap");
        fs::write(&pcap, synthetic_pcap(&synthetic_quic_packets())).unwrap();
        // Trial 0 is outcome 2 and sees the hello. Trial 1 is outcome 1 and
        // also sees it. The successful attempt is the candidate.
        let override_cells = profile_cells(
            json!([
                {"index": 0, "outcome": 2, "started_unix_us": 500, "finished_unix_us": 4500},
                {"index": 1, "outcome": 1, "started_unix_us": 500, "finished_unix_us": 4500},
            ]),
            json!([
                {"index": 0, "outcome": 1, "started_unix_us": 200_000, "finished_unix_us": 204_500},
                {"index": 1, "outcome": 1, "started_unix_us": 210_000, "finished_unix_us": 214_500},
            ]),
            &pcap,
        );
        let built = built_from(&override_cells);
        assert!(built.profile_reached_outcome_1);
        assert_eq!(built.candidate_source, "outcome_1");
        assert_eq!(built.candidate_outcome, Some(1));
        assert!(built
            .candidate
            .handshake
            .client_hello
            .ja4
            .starts_with("q13d"));
        // Trial 0's window is far from the packets, so its hello is unobserved
        // and must not become the diagnostic. Trial 1 is outcome 0 and is observed.
        let skipped = profile_cells(
            json!([
                {"index": 0, "outcome": 3, "started_unix_us": 40_000, "finished_unix_us": 45_000},
                {"index": 1, "outcome": 0, "started_unix_us": 500, "finished_unix_us": 4500},
            ]),
            json!([
                {"index": 0, "outcome": 0, "started_unix_us": 200_000, "finished_unix_us": 204_500},
                {"index": 1, "outcome": 0, "started_unix_us": 210_000, "finished_unix_us": 214_500},
            ]),
            &pcap,
        );
        let built = built_from(&skipped);
        assert!(!built.profile_reached_outcome_1);
        assert_eq!(built.candidate_source, "diagnostic_fallback");
        assert_eq!(built.candidate_outcome, Some(0));
        assert_ne!(built.candidate.handshake.client_hello.ja4, "unobserved");
    }

    #[test]
    fn assemble_refuses_admission_when_no_profile_attempt_reached_outcome_1() {
        let dir = canonical_tempdir();
        let pcap = dir.path().join("synthetic.pcap");
        let packets = synthetic_quic_packets();
        fs::write(&pcap, synthetic_pcap(&packets)).unwrap();
        fs::write(
            dir.path().join("freeze.json"),
            serde_json::to_vec(&json!({"bins_frozen_unix_ms": LIMITS_DECLARED_UNIX_MS + 1}))
                .unwrap(),
        )
        .unwrap();
        fs::write(
            dir.path().join("binary.json"),
            serde_json::to_vec(&json!({
                "trial_bin": "synthetic-not-executed",
                "binary_sha256": "ab".repeat(32),
                "build_source_commit": FIXTURE_COMMIT,
                "build_source_dirty": "clean",
                "probe": {"carriers": []},
                "capture_scope": {"carriers": []},
            }))
            .unwrap(),
        )
        .unwrap();
        let eval_start = (LIMITS_DECLARED_UNIX_MS + 1) * 1000 + 60_000;
        for (split, started, profile_outcome) in [("train", 500u64, 2), ("eval", eval_start, 3)] {
            for (arm, label) in [("none", 0), ("profile", 1)] {
                let cell_dir = dir
                    .path()
                    .join("enrolled-quic")
                    .join("short")
                    .join("synthetic")
                    .join(arm)
                    .join(split);
                fs::create_dir_all(&cell_dir).unwrap();
                let outcome = if label == 1 { profile_outcome } else { 1 };
                fs::write(
                    cell_dir.join("cell.json"),
                    serde_json::to_vec(&json!({
                        "kind": "aegis", "carrier": "enrolled-quic", "workload": "short",
                        "comparison_profile": "synthetic", "arm": arm, "label": label, "split": split,
                        "protocol": if label == 0 { "tcp" } else { "udp" },
                        "relay_ip": "10.0.0.1", "relay_port": 4433,
                        "binary_sha256": "ab".repeat(32), "profile_sha256": "cd".repeat(32),
                        "pcap": &pcap, "pcap_sha256": sha256_bytes(&fs::read(&pcap).unwrap()),
                        "trials": [
                            {"index": 0, "outcome": outcome, "started_unix_us": started, "finished_unix_us": started + 4_000},
                            {"index": 1, "outcome": outcome, "started_unix_us": started + 5_000, "finished_unix_us": started + 9_000},
                        ],
                    }))
                    .unwrap(),
                )
                .unwrap();
            }
        }
        assert!(assemble(dir.path(), None).is_ok());
        let bytes = fs::read(dir.path().join("comparison.json")).unwrap();
        let summary: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("comparison.sha256"))
                .unwrap()
                .trim(),
            sha256_bytes(&bytes)
        );
        assert_eq!(
            summary["evidence_binding"]["trial_binary_sha256"],
            json!("ab".repeat(32))
        );
        assert_eq!(
            summary["evidence_binding"]["pcap_sha256"],
            json!([sha256_bytes(&fs::read(&pcap).unwrap())])
        );
        assert_eq!(
            summary["evidence_binding"]["source_commit"],
            json!(FIXTURE_COMMIT)
        );
        assert_eq!(summary["evidence_binding"]["source_dirty"], "clean");
        let cell = &summary["cells"][0];
        assert_eq!(cell["status"], "refused");
        assert_eq!(cell["admitted"], false);
        assert_eq!(cell["reason"], PROFILE_OUTCOME_REFUSAL);
        assert_eq!(cell["candidate_source"], "diagnostic_fallback");
        assert_eq!(cell["candidate_outcome"], 2);
        assert_ne!(cell["diagnostic_ja4"], "unobserved");
        assert!(cell.get("gate").is_none());
    }

    #[test]
    fn mixed_catalog_assembles_each_session_on_its_own_freeze() {
        let root = canonical_tempdir();
        let pcap = root.path().join("synthetic.pcap");
        fs::write(&pcap, synthetic_pcap(&synthetic_quic_packets())).unwrap();
        let early = LIMITS_DECLARED_UNIX_MS + 1;
        let later = early + 5_000;
        let write_session = |dir: &Path, freeze: u64, eval_start: u64| {
            fs::create_dir_all(dir).unwrap();
            let freeze_bytes = serde_json::to_vec(&json!({"bins_frozen_unix_ms": freeze})).unwrap();
            fs::write(dir.join("freeze.json"), &freeze_bytes).unwrap();
            fs::write(
                dir.join("binary.json"),
                serde_json::to_vec(&json!({
                    "trial_bin": "synthetic-not-executed",
                    "binary_sha256": "ab".repeat(32),
                    "build_source_commit": FIXTURE_COMMIT,
                    "build_source_dirty": "clean",
                    "probe": {"carriers": []},
                    "capture_scope": {"carriers": []},
                }))
                .unwrap(),
            )
            .unwrap();
            for (split, started) in [("train", 500u64), ("eval", eval_start)] {
                for (arm, label) in [("none", 0), ("profile", 1)] {
                    let cell_dir = dir
                        .join("enrolled-quic")
                        .join("short")
                        .join("synthetic")
                        .join(arm)
                        .join(split);
                    fs::create_dir_all(&cell_dir).unwrap();
                    fs::write(
                        cell_dir.join("cell.json"),
                        serde_json::to_vec(&json!({
                            "kind": "aegis", "carrier": "enrolled-quic", "workload": "short",
                            "comparison_profile": "synthetic", "arm": arm, "label": label, "split": split,
                            "protocol": if label == 0 { "tcp" } else { "udp" },
                            "relay_ip": "10.0.0.1", "relay_port": 4433,
                            "binary_sha256": "ab".repeat(32), "profile_sha256": "cd".repeat(32),
                            "pcap": &pcap, "pcap_sha256": sha256_bytes(&fs::read(&pcap).unwrap()),
                            "trials": [
                                {"index": 0, "outcome": if label == 1 { 2 } else { 1 }, "started_unix_us": started, "finished_unix_us": started + 4_000},
                                {"index": 1, "outcome": if label == 1 { 2 } else { 1 }, "started_unix_us": started + 5_000, "finished_unix_us": started + 9_000},
                            ],
                        }))
                        .unwrap(),
                    )
                    .unwrap();
                }
            }
            freeze_bytes
        };
        let early_eval = early * 1000 + 60_000;
        let later_eval = later * 1000 + 60_000;
        let catalog = root.path().join("catalog");
        let early_freeze = write_session(&catalog.join("early"), early, early_eval);
        let later_freeze = write_session(&catalog.join("later"), later, later_eval);
        let flat = root.path().join("flat");
        write_session(&flat, later, early_eval);
        // The early evaluation is also copied under the later freeze.
        let extra = flat
            .join("enrolled-quic")
            .join("short")
            .join("early-session")
            .join("profile")
            .join("eval");
        fs::create_dir_all(&extra).unwrap();
        fs::write(
            extra.join("cell.json"),
            serde_json::to_vec(&json!({
                "kind": "aegis", "carrier": "enrolled-quic", "workload": "short",
                "comparison_profile": "early-session", "arm": "profile", "label": 1, "split": "eval",
                "protocol": "udp", "relay_ip": "10.0.0.1", "relay_port": 4433,
                "binary_sha256": "ab".repeat(32), "profile_sha256": "cd".repeat(32),
                "pcap": &pcap, "pcap_sha256": sha256_bytes(&fs::read(&pcap).unwrap()),
                "trials": [
                    {"index": 0, "outcome": 1, "started_unix_us": early_eval, "finished_unix_us": early_eval + 4_000},
                    {"index": 1, "outcome": 1, "started_unix_us": early_eval + 5_000, "finished_unix_us": early_eval + 9_000},
                ],
            }))
            .unwrap(),
        )
        .unwrap();
        let flat_error = assemble(&flat, None).unwrap_err().to_string();
        assert!(
            flat_error.contains("evaluation capture starts at or before the feature freeze"),
            "{flat_error}"
        );
        assert!(assemble(&catalog, None).is_ok());
        assert_eq!(
            fs::read(catalog.join("early").join("freeze.json")).unwrap(),
            early_freeze
        );
        assert_eq!(
            fs::read(catalog.join("later").join("freeze.json")).unwrap(),
            later_freeze
        );
        let merged: Value =
            serde_json::from_slice(&fs::read(catalog.join("comparison.json")).unwrap()).unwrap();
        assert_eq!(merged["assembly"], "per_session");
        assert_eq!(merged["freeze_moved"], false);
        assert_eq!(merged["sessions"][0]["directory"], "early");
        assert_eq!(merged["sessions"][0]["bins_frozen_unix_ms"], early);
        assert_eq!(merged["sessions"][1]["directory"], "later");
        assert_eq!(merged["sessions"][1]["bins_frozen_unix_ms"], later);
        assert!(merged["sessions"][0]["assemble_error"].is_null());
        assert!(merged["sessions"][1]["assemble_error"].is_null());
        for session in merged["sessions"].as_array().unwrap() {
            let cells = session["comparison"]["cells"].as_array().unwrap();
            assert!(!cells.is_empty(), "{session}");
            assert!(cells.iter().all(|cell| cell["admitted"] != json!(true)));
        }
        let marker_name = "chrome-reference-candidate.json";
        let child_marker = catalog.join("later").join(marker_name);
        fs::write(&child_marker, b"unqualified candidate").unwrap();
        let child_error = assemble(&catalog, None).unwrap_err().to_string();
        assert!(
            child_error.contains("unqualified Chrome version candidate"),
            "{child_error}"
        );
        assert!(!catalog.join("later/comparison.json").exists());
        fs::remove_file(&child_marker).unwrap();
        let root_marker = catalog.join(marker_name);
        fs::write(&root_marker, b"unqualified candidate").unwrap();
        let root_error = assemble(&catalog, None).unwrap_err().to_string();
        assert!(
            root_error.contains("unqualified Chrome version candidate"),
            "{root_error}"
        );
        fs::remove_file(&root_marker).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(catalog.join("missing-marker"), &child_marker).unwrap();
            let child_link_error = assemble(&catalog, None).unwrap_err().to_string();
            assert!(
                child_link_error.contains("unqualified Chrome version candidate"),
                "{child_link_error}"
            );
            fs::remove_file(&child_marker).unwrap();
            std::os::unix::fs::symlink(catalog.join("missing-marker"), &root_marker).unwrap();
            let root_link_error = assemble(&catalog, None).unwrap_err().to_string();
            assert!(
                root_link_error.contains("unqualified Chrome version candidate"),
                "{root_link_error}"
            );
        }
    }

    #[test]
    fn assemble_drops_a_stale_admitted_comparison_when_the_session_is_not_a_clean_commit() {
        let root = canonical_tempdir();
        let session = root.path().join("stale");
        fs::create_dir_all(&session).unwrap();
        fs::write(
            session.join("freeze.json"),
            serde_json::to_vec(&json!({"bins_frozen_unix_ms": LIMITS_DECLARED_UNIX_MS + 1}))
                .unwrap(),
        )
        .unwrap();
        fs::write(
            session.join("binary.json"),
            serde_json::to_vec(&json!({
                "trial_bin": "synthetic-not-executed",
                "build_source_commit": "unknown",
                "build_source_dirty": "unknown",
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(session.join("comparison.json"), br#"{"admitted":true}"#).unwrap();
        fs::write(session.join("comparison.sha256"), b"stale\n").unwrap();
        let error = assemble(root.path(), None).unwrap_err().to_string();
        assert!(
            error.contains("clean commit") || error.contains("session assemble failed"),
            "{error}"
        );
        assert!(!session.join("comparison.json").exists());
        assert!(!session.join("comparison.sha256").exists());
        let merged: Value =
            serde_json::from_slice(&fs::read(root.path().join("comparison.json")).unwrap())
                .unwrap();
        assert!(merged["sessions"][0]["comparison"].is_null());
        assert!(merged["sessions"][0]["assemble_error"]
            .as_str()
            .unwrap()
            .contains("clean commit"));
    }

    #[test]
    fn assemble_refuses_a_root_capture_mixed_with_session_directories() {
        for root_file in ["freeze.json", "cell.json"] {
            let root = canonical_tempdir();
            fs::write(root.path().join(root_file), b"{}").unwrap();
            let session = root.path().join("one");
            fs::create_dir_all(&session).unwrap();
            fs::write(session.join("freeze.json"), b"{}").unwrap();
            let error = assemble(root.path(), None).unwrap_err().to_string();
            assert!(error.contains("mixes"), "{root_file}: {error}");
        }
    }

    #[test]
    fn h3_reference_requires_the_fetch_peer_port_and_refuses_a_mismatch() {
        let dir = canonical_tempdir();
        let reference_dir = dir.path().join("chrome-h3/short");
        fs::create_dir_all(&reference_dir).unwrap();
        let mut packets = synthetic_quic_flow_hello(
            1111,
            1_000,
            &synthetic_h3_hello_with(&[(EXT_PRE_SHARED_KEY, vec![0, 0])]),
        );
        packets.extend(synthetic_quic_flow(2222, 4_000));
        let pcap = synthetic_pcap(&packets);
        let pcap_path = reference_dir.join("capture.pcap");
        fs::write(&pcap_path, &pcap).unwrap();
        let log = h3_post_log(2222);
        fs::write(
            reference_dir.join(format!("h3-{}.json", dcid_hex(2222))),
            &log,
        )
        .unwrap();
        let mut cell = json!({
            "kind": "chrome", "carrier": "chrome-h3", "protocol": "udp",
            "workload": "short", "reference_host": CHROME_REFERENCE_HOST,
            "relay_ip": "10.0.0.1", "relay_port": 4433, "pcap": pcap_path,
            "live_namespace_capture": true,
            "chrome_version": "Google Chrome for Testing 157.0.8103.38",
            "pcap_sha256": sha256_bytes(&pcap), "h3_exchange_sha256": sha256_bytes(&log),
            "h3_fetch_dcid": dcid_hex(2222),
            "h3_fetch_peer_ip": "10.0.0.2",
            "trials": [{"outcome": 1, "started_unix_us": 0, "finished_unix_us": 20_000}],
        });
        let cell_path = reference_dir.join("cell.json");
        fs::write(&cell_path, serde_json::to_vec(&cell).unwrap()).unwrap();
        let missing = observation_error(chrome_observation(
            dir.path(),
            "enrolled-quic",
            "short",
            None,
        ));
        assert!(missing.contains("peer port is missing"), "{missing}");
        cell["h3_fetch_peer_port"] = json!(1111);
        fs::write(&cell_path, serde_json::to_vec(&cell).unwrap()).unwrap();
        let mismatch = observation_error(chrome_observation(
            dir.path(),
            "enrolled-quic",
            "short",
            None,
        ));
        assert!(mismatch.contains("does not match"), "{mismatch}");
        cell["h3_fetch_peer_port"] = json!(2222);
        cell["h3_fetch_peer_ip"] = json!("10.0.0.3");
        fs::write(&cell_path, serde_json::to_vec(&cell).unwrap()).unwrap();
        let wrong_ip = observation_error(chrome_observation(
            dir.path(),
            "enrolled-quic",
            "short",
            None,
        ));
        assert!(wrong_ip.contains("peer IP"), "{wrong_ip}");
        cell["h3_fetch_peer_ip"] = json!("10.0.0.2");
        fs::write(&cell_path, serde_json::to_vec(&cell).unwrap()).unwrap();
        let observed = chrome_observation(dir.path(), "enrolled-quic", "short", None).unwrap();
        assert!(!observed
            .reference
            .observation
            .handshake
            .client_hello
            .extensions
            .contains(&EXT_PRE_SHARED_KEY));
        #[cfg(unix)]
        {
            let candidate = dir.path().join("candidate-158");
            begin_chrome_candidate(&candidate, "158.0.8127.18").unwrap();
            let candidate_h3 = candidate.join("chrome-h3/short");
            fs::create_dir_all(&candidate_h3).unwrap();
            let candidate_pcap = candidate_h3.join("capture.pcap");
            fs::write(&candidate_pcap, &pcap).unwrap();
            fs::write(
                candidate_h3.join(format!("h3-{}.json", dcid_hex(2222))),
                &log,
            )
            .unwrap();
            let mut candidate_cell = cell.clone();
            candidate_cell["pcap"] = json!(candidate_pcap);
            candidate_cell["chrome_version"] = json!("Google Chrome for Testing 158.0.8127.18");
            candidate_cell["chrome_expected_version"] = json!("158.0.8127.18");
            candidate_cell["chrome_reference_qualified"] = json!(false);
            let candidate_cell_path = candidate_h3.join("cell.json");
            fs::write(
                &candidate_cell_path,
                serde_json::to_vec(&candidate_cell).unwrap(),
            )
            .unwrap();
            let candidate_observed =
                chrome_observation(&candidate, "enrolled-quic", "short", None).unwrap();
            assert_eq!(
                candidate_observed.reference.observation.handshake.alpn,
                "h3"
            );
            assert!(
                candidate_observed
                    .reference
                    .observation
                    .handshake
                    .client_hello
                    .sni_present
            );
            let marker = candidate.join("chrome-reference-candidate.json");
            let held_marker = candidate.join("held-marker.json");
            fs::rename(&marker, &held_marker).unwrap();
            std::os::unix::fs::symlink(&held_marker, &marker).unwrap();
            assert!(chrome_observation(&candidate, "enrolled-quic", "short", None).is_err());
            fs::remove_file(&marker).unwrap();
            fs::rename(&held_marker, &marker).unwrap();
            candidate_cell["trials"][0]["outcome"] = json!(3);
            fs::write(
                &candidate_cell_path,
                serde_json::to_vec(&candidate_cell).unwrap(),
            )
            .unwrap();
            let unfinished = observation_error(chrome_observation(
                &candidate,
                "enrolled-quic",
                "short",
                None,
            ));
            assert!(unfinished.contains("did not finish"), "{unfinished}");
            candidate_cell["trials"][0]["outcome"] = json!(1);
            candidate_cell["chrome_expected_version"] = json!("158.0.8127.19");
            fs::write(
                &candidate_cell_path,
                serde_json::to_vec(&candidate_cell).unwrap(),
            )
            .unwrap();
            assert!(chrome_observation(&candidate, "enrolled-quic", "short", None).is_err());
        }
        let fetch_only = synthetic_pcap(&synthetic_quic_flow(2222, 4_000));
        let fetch_path = reference_dir.join("fetch-only.pcap");
        fs::write(&fetch_path, &fetch_only).unwrap();
        cell["pcap"] = json!(fetch_path);
        cell["pcap_sha256"] = json!(sha256_bytes(&fetch_only));
        let mixed = observed
            .reference
            .observation
            .post_handshake
            .selected_wire_frame_bytes;
        let alone = observation_from_pcap(&fetch_path, &cell)
            .unwrap()
            .post_handshake
            .selected_wire_frame_bytes;
        assert_eq!(mixed, alone);
        assert!(mixed > 0);
    }

    #[test]
    fn h3_reference_refuses_trailing_partial_pcap_record() {
        let dir = canonical_tempdir();
        let reference_dir = dir.path().join("chrome-h3/short");
        fs::create_dir_all(&reference_dir).unwrap();
        let packets = synthetic_quic_flow(40_000, 1_000);
        let mut pcap = synthetic_pcap(&packets);
        pcap.extend_from_slice(&[0x5a; 8]); // Incomplete classic-pcap record header.
        let pcap_path = reference_dir.join("capture.pcap");
        fs::write(&pcap_path, &pcap).unwrap();
        let log = h3_post_log(40_000);
        fs::write(
            reference_dir.join(format!("h3-{}.json", dcid_hex(40_000))),
            &log,
        )
        .unwrap();
        let cell = json!({
            "kind": "chrome", "carrier": "chrome-h3", "protocol": "udp",
            "workload": "short", "reference_host": CHROME_REFERENCE_HOST,
            "relay_ip": "10.0.0.1", "relay_port": 4433, "pcap": pcap_path,
            "live_namespace_capture": true,
            "chrome_version": "Google Chrome for Testing 157.0.8103.38",
            "pcap_sha256": sha256_bytes(&pcap), "h3_exchange_sha256": sha256_bytes(&log),
            "h3_fetch_peer_port": 40_000, "h3_fetch_peer_ip": "10.0.0.2",
            "h3_fetch_dcid": dcid_hex(40_000),
            "trials": [{"outcome": 1, "started_unix_us": 0, "finished_unix_us": 20_000}],
        });
        fs::write(
            reference_dir.join("cell.json"),
            serde_json::to_vec(&cell).unwrap(),
        )
        .unwrap();
        let error = observation_error(chrome_observation(
            dir.path(),
            "enrolled-quic",
            "short",
            None,
        ));
        assert!(error.contains("pcap"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn h3_pcap_snapshot_refuses_same_size_in_place_mutation_after_first_read() {
        use std::os::unix::fs::FileExt;
        let dir = canonical_tempdir();
        let path = dir.path().join("capture.pcap");
        fs::write(&path, synthetic_pcap(&synthetic_quic_flow(40_000, 1_000))).unwrap();
        let mutator_path = path.clone();
        let result = read_h3_pcap_snapshot_with_hook(&path, move || {
            let file = fs::OpenOptions::new()
                .write(true)
                .open(mutator_path)
                .unwrap();
            assert_eq!(file.write_at(&[0x5a], 24).unwrap(), 1);
            file.sync_all().unwrap();
        });
        assert!(result.is_err(), "same-size H3 pcap mutation was accepted");
    }

    #[test]
    fn h3_pcap_refuses_zero_and_under_record_snaplen() {
        let mut pcap = synthetic_pcap(&synthetic_quic_flow(40_000, 1_000));
        pcap[16..20].copy_from_slice(&0u32.to_le_bytes());
        assert!(
            parse_h3_packets_strict(&pcap).is_err(),
            "zero snaplen accepted"
        );
        pcap[16..20].copy_from_slice(&1u32.to_le_bytes());
        assert!(
            parse_h3_packets_strict(&pcap).is_err(),
            "record exceeds snaplen but was accepted"
        );
    }

    #[test]
    fn h3_candidate_refuses_cell_digest_from_other_capture() {
        let dir = canonical_tempdir();
        let path = dir.path().join("capture.pcap");
        fs::write(&path, synthetic_pcap(&synthetic_quic_flow(40_000, 1_000))).unwrap();
        let cell = json!({"pcap_sha256": sha256_bytes(b"a different capture")});
        let error = match read_h3_candidate_packets(&cell, &path) {
            Ok(_) => panic!("candidate accepted a mismatched capture digest"),
            Err(error) => error,
        };
        assert!(error.contains("SHA-256"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn h3_capture_snapshot_cannot_hash_replaced_name_after_parsing() {
        let dir = canonical_tempdir();
        let path = dir.path().join("capture.pcap");
        let replacement = dir.path().join("replacement.pcap");
        let a = synthetic_pcap(&synthetic_quic_flow(40_000, 1_000));
        let b = synthetic_pcap(&synthetic_quic_flow(41_000, 1_000));
        fs::write(&path, &a).unwrap();
        fs::write(&replacement, &b).unwrap();
        let replaced_name = path.clone();
        let snapshot = read_h3_capture_snapshot_with_hook(&path, move || {
            fs::rename(replacement, replaced_name).unwrap();
        });
        assert!(
            snapshot.is_err(),
            "renamed H3 pcap was accepted after parsing"
        );
    }

    #[cfg(unix)]
    #[test]
    fn h3_chrome_only_pcap_framing_failure_keeps_private_refusal() {
        let temp = canonical_tempdir();
        let output = temp.path().join("candidate");
        begin_chrome_candidate(&output, "158.0.8127.18").unwrap();
        let dir = output.join("chrome-h3/short");
        fs::create_dir_all(&dir).unwrap();
        let pcap = dir.join("capture.pcap");
        let mut bytes = synthetic_pcap(&synthetic_quic_flow(40_000, 1_000));
        bytes.extend_from_slice(&[0x5a; 8]);
        fs::write(&pcap, bytes).unwrap();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        assert!(read_h3_packets_after_capture(&pcap, &output, "short", true, uid, gid).is_err());
        let receipt: Value =
            serde_json::from_slice(&fs::read(dir.join("chrome-failure.json")).unwrap()).unwrap();
        assert_eq!(receipt["status"], "refused");
        assert_eq!(receipt["phase"], "pcap_framing");
        assert_eq!(receipt["qualified"], false);
    }

    #[test]
    fn h3_reference_refuses_a_resumption_client_hello() {
        let dir = canonical_tempdir();
        let reference_dir = dir.path().join("chrome-h3/short");
        fs::create_dir_all(&reference_dir).unwrap();
        let packets = synthetic_quic_flow_hello(
            40_000,
            1_000,
            &synthetic_h3_hello_with(&[(EXT_PRE_SHARED_KEY, vec![0, 0])]),
        );
        let pcap = synthetic_pcap(&packets);
        let pcap_path = reference_dir.join("capture.pcap");
        fs::write(&pcap_path, &pcap).unwrap();
        let log = h3_post_log(40_000);
        fs::write(
            reference_dir.join(format!("h3-{}.json", dcid_hex(40_000))),
            &log,
        )
        .unwrap();
        let cell = json!({
            "kind": "chrome", "carrier": "chrome-h3", "protocol": "udp",
            "workload": "short", "reference_host": CHROME_REFERENCE_HOST,
            "relay_ip": "10.0.0.1", "relay_port": 4433, "pcap": pcap_path,
            "live_namespace_capture": true,
            "chrome_version": "Google Chrome for Testing 157.0.8103.38",
            "pcap_sha256": sha256_bytes(&pcap), "h3_exchange_sha256": sha256_bytes(&log),
            "h3_fetch_peer_ip": "10.0.0.2", "h3_fetch_peer_port": 40_000,
            "h3_fetch_dcid": dcid_hex(40_000),
            "trials": [{"outcome": 1, "started_unix_us": 500, "finished_unix_us": 5000}],
        });
        fs::write(
            reference_dir.join("cell.json"),
            serde_json::to_vec(&cell).unwrap(),
        )
        .unwrap();
        let error = observation_error(chrome_observation(
            dir.path(),
            "enrolled-quic",
            "short",
            None,
        ));
        assert!(error.contains("pre_shared_key"), "{error}");
    }

    #[test]
    fn cells_sort_in_the_documented_capture_order() {
        let mut cells = [
            json!({"carrier":"enrolled-quic","workload":"idle","comparison_profile":"b","split":"eval","arm":"profile","pcap":"z"}),
            json!({"carrier":"zzz","workload":"short","comparison_profile":"a","split":"train","arm":"none","pcap":"d"}),
            json!({"carrier":"aaa","workload":"later","comparison_profile":"m","split":"hold","arm":"other","pcap":"e"}),
            json!({"carrier":"secure-h2","workload":"bulk","comparison_profile":"a","split":"train","arm":"none","pcap":"a"}),
            json!({"carrier":"secure-h2","workload":"short","comparison_profile":"a","split":"eval","arm":"profile","pcap":"b"}),
            json!({"carrier":"web-response","workload":"short","comparison_profile":"a","split":"train","arm":"none","pcap":"c"}),
        ];
        cells.sort_by_key(cell_sort_key);
        let labels: Vec<String> = cells
            .iter()
            .map(|cell| {
                format!(
                    "{} {} {}",
                    cell["carrier"].as_str().unwrap(),
                    cell["workload"].as_str().unwrap(),
                    cell["split"].as_str().unwrap()
                )
            })
            .collect();
        assert_eq!(
            labels,
            vec![
                "secure-h2 short eval",
                "secure-h2 bulk train",
                "web-response short train",
                "enrolled-quic idle eval",
                "aaa later hold",
                "zzz short train",
            ]
        );
    }

    #[test]
    fn chrome_h3_plan_forces_only_the_lab_origin_and_pins_version() {
        let url = chrome_reference_url(4433, "bulk");
        let pin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        assert!(chrome_spki_pin(pin).is_ok());
        assert!(chrome_spki_pin("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").is_err());
        assert!(chrome_spki_pin(&format!("{pin}x")).is_err());
        let mut noncanonical = pin.as_bytes().to_vec();
        noncanonical[42] = b'B';
        assert!(chrome_spki_pin(std::str::from_utf8(&noncanonical).unwrap()).is_err());
        let args = chrome_h3_launch_args(Path::new("lab-profile"), &url, 4433, pin).unwrap();
        assert!(args.contains(&"--enable-quic".into()));
        assert!(args.contains(&"--origin-to-force-quic-on=relay.lab.invalid:4433".into()));
        assert!(args.contains(&format!("--ignore-certificate-errors-spki-list={pin}")));
        assert!(args.contains(&"--host-resolver-rules=MAP relay.lab.invalid 10.0.0.1".into()));
        assert!(!args.iter().any(|arg| arg.contains("MAP *")));
        assert!(!args
            .iter()
            .any(|arg| arg.contains("origin-to-force-quic-on=*")));
        assert!(chrome_h3_launch_args(Path::new("lab-profile"), &url, 4433, "not-a-pin").is_err());
        assert!(chrome_version_157("Google Chrome for Testing 157.0.8103.38\n").is_ok());
        assert!(chrome_version_157("Google Chrome for Testing 156.0.1.1").is_err());
        assert!(chrome_version_157("Google Chrome for Testing 1570.0.1.1").is_err());
        assert!(chrome_version_157("Chromium 157.0.1.1").is_err());
        let plan = chrome_plan_text(None, None);
        assert!(plan.contains("chrome-h3"));
        assert!(plan.contains("--origin-to-force-quic-on=relay.lab.invalid:PORT"));
        assert!(plan.contains("--ignore-certificate-errors-spki-list"));
        assert!(plan.contains("never a wildcard"));
        assert!(plan.contains("no TLS 1.3 session ticket"));
        assert!(plan.contains("extension 41"));
        assert!(plan.contains("full handshake"));
        assert!(plan.contains("destination connection ID"));
    }

    #[cfg(unix)]
    #[test]
    fn explicit_chrome_build_requires_exact_match_and_fresh_candidate_custody() {
        let wanted = "158.0.8127.18";
        assert!(
            chrome_version_matches("Google Chrome for Testing 158.0.8127.18\n", Some(wanted))
                .is_ok()
        );
        assert!(
            chrome_version_matches("Google Chrome for Testing 158.0.8127.19", Some(wanted))
                .is_err()
        );
        assert!(chrome_version_matches(
            "Google Chrome for Testing 158.0.8127.18 extra",
            Some(wanted)
        )
        .is_err());
        assert!(chrome_version_matches("Chromium 158.0.8127.18", Some(wanted)).is_err());
        assert!(
            chrome_version_matches("Google Chrome for Testing 158.0.8127.18", Some("158")).is_err()
        );
        assert!(chrome_version_matches("Google Chrome for Testing 158.0.8127.18", None).is_err());
        assert!(chrome_version_matches("Google Chrome for Testing 157.0.8103.38", None).is_ok());
        let root = canonical_tempdir();
        let candidate = root.path().join("chrome-158-candidate");
        begin_chrome_candidate(&candidate, wanted).unwrap();
        let marker: Value = serde_json::from_slice(
            &fs::read(candidate.join("chrome-reference-candidate.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(marker["chrome_exact_version"], wanted);
        assert_eq!(marker["qualified"], false);
        assert!(begin_chrome_candidate(&candidate, wanted).is_err());
        assert!(begin_chrome_candidate(&candidate, "158.0.8127.19").is_err());
        assert!(candidate.join("chrome-reference-candidate.json").is_file());
        let missing_h2 = chrome_observation(&candidate, "secure-h2", "short", None)
            .err()
            .unwrap()
            .to_string();
        assert!(
            missing_h2.contains("unqualified Chrome candidate"),
            "{missing_h2}"
        );
        let admission = assemble(&candidate, None).err().unwrap().to_string();
        assert!(
            admission.contains("cannot be assembled for admission"),
            "{admission}"
        );
        assert!(chrome_observation(&candidate, "webrtc-sfu", "short", None).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn h3_chrome_only_failure_receipt_is_private_exclusive_and_bound_to_held_inputs() {
        use std::os::unix::fs::symlink;
        let temp = canonical_tempdir();
        let output = temp.path().join("candidate");
        begin_chrome_candidate(&output, "158.0.8127.18").unwrap();
        let dir = output.join("chrome-h3/short");
        fs::create_dir_all(&dir).unwrap();
        let pcap = dir.join("capture.pcap");
        fs::write(&pcap, b"synthetic pcap bytes").unwrap();
        let log = dir.join("h3-0102.json");
        fs::write(&log, b"synthetic log bytes").unwrap();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        write_h3_chrome_failure_receipt(
            &output,
            "short",
            H3FailurePhase::FetchPost,
            None,
            uid,
            gid,
        )
        .unwrap();
        let receipt_path = dir.join("chrome-failure.json");
        let receipt_bytes = fs::read(&receipt_path).unwrap();
        let receipt: Value = serde_json::from_slice(&receipt_bytes).unwrap();
        assert_eq!(receipt["phase"], "fetch_post");
        assert_eq!(receipt["category"], "h3_reference_incomplete");
        assert_eq!(
            H3FailurePhase::TransportParameters.label(),
            "transport_parameters"
        );
        assert_eq!(H3FailurePhase::ClientHello.label(), "client_hello");
        assert_eq!(H3FailurePhase::CellValidation.label(), "cell_validation");
        assert_eq!(
            H3FailurePhase::ExchangeValidation.label(),
            "exchange_validation"
        );
        assert_eq!(
            receipt["pcap_sha256"],
            sha256_bytes(b"synthetic pcap bytes")
        );
        assert!(receipt["h3_log_sha256"].is_null());
        assert_eq!(receipt["qualified"], false);
        assert!(!String::from_utf8_lossy(&receipt_bytes).contains("synthetic pcap bytes"));
        assert!(write_h3_chrome_failure_receipt(
            &output,
            "short",
            H3FailurePhase::FetchPost,
            None,
            uid,
            gid
        )
        .is_err());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&receipt_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let logged = temp.path().join("logged");
        begin_chrome_candidate(&logged, "158.0.8127.18").unwrap();
        let logged_dir = logged.join("chrome-h3/short");
        fs::create_dir_all(&logged_dir).unwrap();
        fs::write(logged_dir.join("capture.pcap"), b"second synthetic pcap").unwrap();
        let logged_log = logged_dir.join("h3-0102.json");
        fs::write(&logged_log, b"selected synthetic log").unwrap();
        let expected_log_sha = sha256_bytes(b"selected synthetic log");
        write_h3_chrome_failure_receipt(
            &logged,
            "short",
            H3FailurePhase::TransportParameters,
            Some((&logged_log, &expected_log_sha)),
            uid,
            gid,
        )
        .unwrap();
        let logged_receipt: Value =
            serde_json::from_slice(&fs::read(logged_dir.join("chrome-failure.json")).unwrap())
                .unwrap();
        assert_eq!(logged_receipt["h3_log_sha256"], expected_log_sha);

        let bad = temp.path().join("bad");
        begin_chrome_candidate(&bad, "158.0.8127.18").unwrap();
        let bad_dir = bad.join("chrome-h3/short");
        fs::create_dir_all(&bad_dir).unwrap();
        symlink(&pcap, bad_dir.join("capture.pcap")).unwrap();
        assert!(write_h3_chrome_failure_receipt(
            &bad,
            "short",
            H3FailurePhase::FetchPost,
            None,
            uid,
            gid
        )
        .is_err());
        assert!(!bad_dir.join("chrome-failure.json").exists());
        fs::remove_file(bad_dir.join("capture.pcap")).unwrap();
        let large = fs::File::create(bad_dir.join("capture.pcap")).unwrap();
        large.set_len(MAX_H3_FAILURE_PCAP_BYTES + 1).unwrap();
        assert!(write_h3_chrome_failure_receipt(
            &bad,
            "short",
            H3FailurePhase::FetchPost,
            Some((&log, &sha256_bytes(b"synthetic log bytes"))),
            uid,
            gid
        )
        .is_err());
        assert!(!bad_dir.join("chrome-failure.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn h3_failure_receipt_uses_the_same_held_workload_dir_after_name_swap() {
        let temp = canonical_tempdir();
        let output = temp.path().join("candidate");
        begin_chrome_candidate(&output, "158.0.8127.18").unwrap();
        let h3 = output.join("chrome-h3");
        let a = h3.join("short");
        let b = h3.join("staged-b");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        fs::write(a.join("capture.pcap"), b"capture from A").unwrap();
        fs::write(b.join("capture.pcap"), b"capture from B").unwrap();
        let held_name = h3.join("held-a");
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let refused = write_h3_chrome_failure_receipt_with_hooks(
            &output,
            "short",
            H3FailurePhase::FetchPost,
            None,
            uid,
            gid,
            || {
                fs::rename(&a, &held_name).unwrap();
                fs::rename(&b, &a).unwrap();
            },
            || {},
        )
        .unwrap_err();
        assert!(refused.contains("name changed before receipt"), "{refused}");
        assert!(!held_name.join("chrome-failure.json").exists());
        assert!(!a.join("chrome-failure.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn h3_failure_receipt_refuses_same_size_edit_after_first_hash() {
        let temp = canonical_tempdir();
        let output = temp.path().join("candidate");
        begin_chrome_candidate(&output, "158.0.8127.18").unwrap();
        let dir = output.join("chrome-h3/short");
        fs::create_dir_all(&dir).unwrap();
        let pcap = dir.join("capture.pcap");
        fs::write(&pcap, b"AAAA").unwrap();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let result = write_h3_chrome_failure_receipt_with_hooks(
            &output,
            "short",
            H3FailurePhase::FetchPost,
            None,
            uid,
            gid,
            || {},
            || fs::write(&pcap, b"BBBB").unwrap(),
        );
        assert!(result.is_err());
        assert!(!dir.join("chrome-failure.json").exists());
    }

    #[test]
    fn h3_exchange_binds_the_fetch_post_not_the_earlier_initial() {
        let dir = canonical_tempdir();
        let pcap = dir.path().join("capture.pcap");
        let log = h3_post_log(2222);
        std::fs::write(dir.path().join(format!("h3-{}.json", dcid_hex(2222))), &log).unwrap();
        let mut packets = synthetic_quic_flow(1111, 1_000);
        packets.extend(synthetic_quic_flow(2222, 5_000));
        let cell = json!({
            "relay_port": 4433,
            "pcap": pcap,
            "trials": [{"started_unix_us": 0, "finished_unix_us": 100_000}],
        });
        let exchange = h3_exchange_path(&cell, &packets).unwrap();
        assert_eq!(exchange.peer_port, 2222);
        assert_eq!(
            exchange.path,
            dir.path().join(format!("h3-{}.json", dcid_hex(2222)))
        );
        assert_eq!(exchange.dcid, dcid_for(2222));
        let hello = quic_bound_hello(
            &packets,
            "10.0.0.1".parse().unwrap(),
            4433,
            0,
            100_000,
            (exchange.peer_ip, exchange.peer_port),
            &exchange.dcid,
        )
        .unwrap();
        let family = ClientHelloFamily::from_handshake(&hello, Transport::Quic).unwrap();
        assert_eq!(family.alpn, ["h3"]);
        let first =
            quic_client_flight(&packets, "10.0.0.1".parse().unwrap(), 4433, 0, 100_000).unwrap();
        assert_eq!(first.peer_port, 1111);
        assert_eq!(first.dcid, dcid_for(1111));
    }

    #[test]
    fn chrome_reference_selection_never_falls_back_from_quic_or_webrtc_to_tcp() {
        let dir = canonical_tempdir();
        assert!(chrome_observation(dir.path(), "enrolled-quic", "short", None).is_err());
        let error = chrome_observation(dir.path(), "webrtc-sfu", "short", None)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("Chrome WebRTC reference"));
        let tcp = chrome_observation(dir.path(), "secure-h2", "short", None).unwrap();
        assert!(!tcp.live);
        assert_eq!(tcp.reference.observation.handshake.alpn, "h2");
    }

    #[test]
    fn chrome_h3_reference_refuses_wrong_transport_hash_and_unfinished_response() {
        let mut cell = json!({
            "kind": "chrome", "carrier": "chrome-h3", "protocol": "udp",
            "reference_host": CHROME_REFERENCE_HOST,
            "chrome_version": "Google Chrome for Testing 157.0.8103.38",
            "pcap_sha256": sha256_bytes(b"pcap"),
            "trials": [{"outcome": 1}],
        });
        assert!(validate_h3_cell(&cell, b"pcap").is_ok());
        assert!(validate_h3_cell(&cell, b"different capture").is_err());
        cell["protocol"] = json!("tcp");
        assert!(validate_h3_cell(&cell, b"pcap").is_err());
        cell["protocol"] = json!("udp");
        cell["trials"][0]["outcome"] = json!(3);
        assert!(validate_h3_cell(&cell, b"pcap").is_err());
    }

    #[test]
    fn plan_stays_inside_the_stand_namespaces_and_declares_thresholds() {
        let (up, down) = namespace_plan();
        plan_is_namespace_only(&up).unwrap();
        plan_is_namespace_only(&down).unwrap();
        let joined = up
            .iter()
            .chain(&down)
            .map(|step| step.argv.join(" "))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("mtu 1500"));
        assert!(!joined.contains("netem"));
        assert!(!joined.contains("eth0"));
        assert_eq!(feature_spec().bins().unwrap(), 216);
        assert_eq!(LIMITS_DECLARED_UNIX_MS, 1_794_093_296_682);
        const {
            assert!(MAX_EMPIRICAL_FPR < 1.0 && MAX_EMPIRICAL_FNR < 1.0);
            assert!(MIN_OBSERVATIONS >= 15);
        }
        let text = chrome_plan_text(None, None);
        assert!(text.contains("nothing is downloaded") || text.contains("No package is installed"));
        assert!(text.contains("real_network_claim=false"));
        assert!(text.contains("Sixteen trials"));
        assert!(text.contains("not the stop"));
        assert!(text.contains("fetch() POST"));
        assert!(text.contains("recorded separately"));
        let url = chrome_reference_url(9, "short");
        assert_eq!(url, "https://relay.lab.invalid:9/page?workload=short");
        assert!(!url.contains("10.0.0.1"));
        assert!(!url.ends_with("/short"));
        assert_eq!(
            chrome_host_resolver_rules(),
            "MAP relay.lab.invalid 10.0.0.1"
        );
        assert!(!chrome_host_resolver_rules().contains('*'));
        let launch = chrome_launch_args(Path::new("/tmp/chrome-profile"), &url);
        assert!(launch
            .iter()
            .any(|arg| { arg == "--host-resolver-rules=MAP relay.lab.invalid 10.0.0.1" }));
        assert!(launch
            .iter()
            .any(|arg| arg == "https://relay.lab.invalid:9/page?workload=short"));
        assert!(!launch.iter().any(|arg| arg.contains("MAP *")));
        assert!(!launch.iter().any(|arg| arg.contains("https://10.0.0.1")));
        assert!(text.contains("relay.lab.invalid"));
        assert!(text.contains("JA4 t13d"));
        assert_eq!(CHROME_TRIALS, 16);
        assert_eq!(chrome_trial_outcome(true), 1);
        assert_eq!(chrome_trial_outcome(false), 3);
        let dir = canonical_tempdir();
        assert!(!wait_for_chrome_response(
            dir.path(),
            0,
            Duration::from_millis(30)
        ));
        std::fs::write(dir.path().join("responses.count"), "1\n1\n").unwrap();
        assert!(wait_for_chrome_response(
            dir.path(),
            1,
            Duration::from_millis(200)
        ));
        assert!(!wait_for_chrome_response(
            dir.path(),
            2,
            Duration::from_millis(30)
        ));
    }

    #[test]
    fn chrome_dns_reference_is_the_pinned_sni_family_not_the_ip_capture() {
        assert_eq!(CHROME_REFERENCE_HOST, "relay.lab.invalid");
        assert!(CHROME_REFERENCE_HOST.parse::<IpAddr>().is_err());
        let sni = pinned_chrome_sni_family().unwrap();
        assert_eq!(sni.ja4, "t13d1518h2_8daaf6152771_4980c97edce0");
        assert!(sni.sni_present);
        let ip = fixture_families(CHROME_IP_FIXTURE).unwrap();
        assert!(ip[0].ja4.starts_with("t13i"));
        assert!(!ip[0].sni_present);
        assert_eq!(ip[0].diff(&sni), vec!["ja4", "extensions", "sni"]);
        for other in &ip[1..] {
            assert_eq!(ip[0].diff(other), Vec::<&str>::new());
        }
    }

    #[test]
    fn client_hello_parser_reads_the_alpn_extension() {
        let mut hello = vec![0x03, 0x03];
        hello.extend(std::iter::repeat_n(0x11, 32));
        hello.push(0); // session
        hello.extend([0x00, 0x02, 0x13, 0x01]); // one cipher
        hello.extend([0x01, 0x00]); // compression
        let alpn = [0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2'];
        hello.extend([0x00, alpn.len() as u8]);
        hello.extend(alpn);
        let mut record = vec![0x16, 0x03, 0x03];
        let message_len = 4 + hello.len();
        record.extend((message_len as u16).to_be_bytes());
        record.push(1);
        record.extend((hello.len() as u32).to_be_bytes()[1..].iter().copied());
        record.extend(&hello);
        let parsed = parse_client_hello(&record).unwrap();
        assert_eq!(parsed.alpn, "h2");
        assert_eq!(parsed.hello[0], 1);
        let family = ClientHelloFamily::from_handshake(&parsed.hello, Transport::Tcp).unwrap();
        assert_eq!(family.alpn, vec!["h2".to_string()]);
        assert_ne!(family, ClientHelloFamily::unobserved());
    }

    #[test]
    fn recorded_h2_plaintext_fills_an_aegis_cell_and_not_only_chrome() {
        let dir = canonical_tempdir();
        let pcap = dir.path().join("capture.pcap");
        let mut header = vec![0u8; 24];
        header[..4].copy_from_slice(&[0xa1, 0xb2, 0xc3, 0xd4]);
        header[5] = 2;
        header[7] = 4;
        header[20..24].copy_from_slice(&1u32.to_be_bytes());
        std::fs::write(&pcap, &header).unwrap();
        let cell = json!({
            "carrier": "web-response",
            "relay_ip": "10.0.0.1",
            "relay_port": 443,
            "protocol": "tcp",
            "pcap": pcap,
            "trials": [{"started_unix_us": 1, "finished_unix_us": 2, "outcome": 1}],
        });
        let bare = observation_from_pcap(&pcap, &cell).unwrap();
        assert_eq!(
            bare.handshake.h2_preface_sha256,
            sha256_bytes(b"aegis-outer-h2-not-decrypted-in-this-stand")
        );
        assert_eq!(bare.handshake.h2_window_update_increment, 0);
        assert_eq!(bare.handshake.h2_client_pings, 0);
        let preface = "ab".repeat(32);
        let settings = "cd".repeat(32);
        std::fs::write(
            dir.path().join("plaintext.json"),
            serde_json::to_vec(&json!({
                "h2_preface_sha256": preface,
                "h2_settings_sha256": settings,
                "headers_priority_weight": 255,
                "h2_window_update_increment": 15663105,
                "h2_headers_priority_exclusive": true,
                "h2_headers_priority_dependency": 0,
                "h2_client_pings": 2,
            }))
            .unwrap(),
        )
        .unwrap();
        let filled = observation_from_pcap(&pcap, &cell).unwrap();
        assert_eq!(filled.handshake.h2_preface_sha256, preface);
        assert_eq!(filled.handshake.h2_settings_sha256, settings);
        assert_eq!(filled.handshake.headers_priority_weight, 255);
        assert_eq!(filled.handshake.h2_window_update_increment, 15_663_105);
        assert!(filled.handshake.h2_headers_priority_exclusive);
        assert_eq!(filled.handshake.h2_headers_priority_dependency, 0);
        assert_eq!(filled.handshake.h2_client_pings, 2);
    }

    #[test]
    fn receipt_copies_sorted_probe_features_and_refuses_an_unknown_name() {
        let probe = json!({
            "compiled_features": ["chrome-like-quic", "chrome-like-tls"],
            "tls_backend": "rustls",
            "outer_hello_stack": "explicit_outer_tls_rustls",
        });
        let scope = CaptureScope {
            carriers: Some(vec!["secure-h2".into(), "web-response".into()]),
            workloads: Some(vec!["short".into()]),
            profiles: Some(vec!["nc-guard".into()]),
            splits: None,
        };
        let receipt = trial_receipt(&probe, &"ab".repeat(32), Path::new("/trial"), &scope).unwrap();
        assert_eq!(
            receipt["compiled_features"],
            json!(["chrome-like-quic", "chrome-like-tls"])
        );
        assert_eq!(
            receipt["feature_provenance"],
            "trial binary probe cfg, not an operator flag"
        );
        assert_eq!(receipt["tls_backend"], "rustls");
        assert_eq!(receipt["outer_hello_stack"], "explicit_outer_tls_rustls");
        assert_eq!(receipt["capture_scope"]["carriers"][0], "secure-h2");
        assert_eq!(receipt["capture_scope"]["splits"], "all");
        assert_eq!(receipt["real_network_claim"], json!(false));
        let recorded = receipt["build_source_commit"].as_str().unwrap();
        let recorded_dirty = receipt["build_source_dirty"].as_str().unwrap();
        assert!(
            recorded == "unknown" || is_commit_sha(recorded),
            "{recorded}"
        );
        assert!(matches!(recorded_dirty, "clean" | "dirty" | "unknown"));
        assert!(!source_is_admissible("unknown", "unknown"));
        assert!(!source_is_admissible("unknown", "clean"));
        assert!(!source_is_admissible(FIXTURE_COMMIT, "dirty"));
        assert!(!source_is_admissible(FIXTURE_COMMIT, "unknown"));
        assert!(source_is_admissible(FIXTURE_COMMIT, "clean"));
        assert_eq!(
            source_is_admissible(recorded, recorded_dirty),
            is_commit_sha(recorded) && recorded_dirty == "clean"
        );
        assert!(scope.restricted());
        assert!(scope.allows_carrier("secure-h2"));
        assert!(!scope.allows_carrier("enrolled-quic"));
        assert!(scope.allows_split("eval"));
        assert!(scope.allows_workload("short"));
        assert!(scope.allows_profile("nc-guard"));
        assert!(!scope.allows_profile("liu"));
        let mut unsorted = probe.clone();
        unsorted["compiled_features"] = json!(["chrome-like-tls", "chrome-like-quic"]);
        assert!(trial_receipt(&unsorted, &"ab".repeat(32), Path::new("/trial"), &scope).is_err());
        let mut unknown = probe.clone();
        unknown["compiled_features"] = json!(["raw-socket"]);
        assert!(trial_receipt(&unknown, &"ab".repeat(32), Path::new("/trial"), &scope).is_err());
        let mut missing = probe.clone();
        missing.as_object_mut().unwrap().remove("compiled_features");
        let bare = trial_receipt(&missing, &"cd".repeat(32), Path::new("/trial"), &scope).unwrap();
        assert!(bare["compiled_features"].is_null());
    }

    #[test]
    fn receipt_accepts_the_chrome_class_stack_and_refuses_a_mixed_pair() {
        let scope = CaptureScope {
            carriers: None,
            workloads: None,
            profiles: None,
            splits: None,
        };
        let chrome = json!({
            "compiled_features": ["chrome-like-quic", "chrome-like-tls"],
            "tls_backend": "chrome-like-aws-lc",
            "outer_hello_stack": "chrome_outer_tls_aws_lc",
        });
        let receipt =
            trial_receipt(&chrome, &"ab".repeat(32), Path::new("/trial"), &scope).unwrap();
        assert_eq!(receipt["tls_backend"], "chrome-like-aws-lc");
        assert_eq!(receipt["outer_hello_stack"], "chrome_outer_tls_aws_lc");
        for (backend, stack) in [
            ("rustls", "chrome_outer_tls_aws_lc"),
            ("chrome-like-aws-lc", "explicit_outer_tls_rustls"),
            ("undeclared", "chrome_outer_tls_aws_lc"),
            ("boringssl", "chrome_outer_tls_aws_lc"),
        ] {
            let probe = json!({
                "compiled_features": ["chrome-like-tls"],
                "tls_backend": backend,
                "outer_hello_stack": stack,
            });
            assert!(
                trial_receipt(&probe, &"ab".repeat(32), Path::new("/trial"), &scope).is_err(),
                "{backend} {stack}"
            );
        }
    }

    #[test]
    fn capture_scope_lists_are_tokens_or_absent() {
        assert!(parse_scope_list(None).unwrap().is_none());
        assert!(parse_scope_list(Some("")).unwrap().is_none());
        assert!(parse_scope_list(Some("  ")).unwrap().is_none());
        assert_eq!(
            parse_scope_list(Some("secure-h2,web-response")).unwrap(),
            Some(vec!["secure-h2".into(), "web-response".into()])
        );
        assert!(parse_scope_list(Some("secure-h2,secure-h2")).is_err());
        assert!(parse_scope_list(Some("../x")).is_err());
        assert!(parse_scope_list(Some("has space")).is_err());
        assert!(scope_allows(None, "bulk"));
        let selected = vec!["short".into()];
        assert!(scope_allows(Some(&selected), "short"));
        assert!(!scope_allows(Some(&selected), "bulk"));
    }

    fn chrome_quic_shaped() -> ClientHelloFamily {
        let mut hello = ClientHelloFamily::unobserved();
        hello.ja4 = "q13d0311h3_8daaf6152771_b6f405a658e9".into();
        hello.supported_versions = vec![0x0304];
        hello.cipher_suites = vec![0x1301, 0x1302, 0x1303];
        hello.supported_groups = vec![0x11ec, 0x001d, 0x0017, 0x0018];
        hello.signature_algorithms = vec![
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ];
        hello.alpn = vec!["h3".into()];
        hello.extensions = vec![57];
        hello.key_share_groups = vec![0x11ec, 0x001d];
        hello
    }

    #[test]
    fn quic_profile_report_uses_the_repo_capture_and_not_live_http3() {
        let matched = quic_profile_report(&chrome_quic_shaped());
        assert_eq!(
            matched["reference_kind"],
            "repo_chrome_quic_profile_2026_11_06"
        );
        assert_eq!(matched["live_http3"], false);
        assert_eq!(matched["chrome_like_quic_on_this_carrier"], false);
        assert_eq!(matched["emitter"], "observed_client_initial");
        assert!(matched["differed"].as_array().unwrap().is_empty());
        let mut rustls = ClientHelloFamily::unobserved();
        rustls.ja4 = "q13d0910h3_f91f431d341e_6a7d638fc319".into();
        rustls.supported_versions = vec![0x0304];
        rustls.cipher_suites = vec![0x1301];
        rustls.alpn = vec!["h3".into()];
        let differed = quic_profile_report(&rustls);
        let names: Vec<&str> = differed["differed"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|value| value.as_str())
            .collect();
        assert!(names.contains(&"cipher_suites"));
        assert!(names.contains(&"supported_groups"));
        assert!(names.contains(&"key_share_first"));
        assert!(names.contains(&"quic_transport_parameters"));
        assert!(!names.contains(&"alpn"));
        assert!(!names.contains(&"supported_versions"));
    }

    #[test]
    fn quic_initial_reassembly_recovers_the_rfc9001_client_hello() {
        let datagram = hex_decode(concat!(
            "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11",
            "d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399",
            "1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c",
            "8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212",
            "30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5",
            "457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208",
            "4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec",
            "4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3",
            "485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db",
            "059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c",
            "7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8",
            "9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556",
            "be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74",
            "68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a",
            "c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00",
            "f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632",
            "291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964",
            "25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd",
            "14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff",
            "ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198",
            "e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd",
            "c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73",
            "203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f",
            "cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e",
            "fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade",
            "a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047",
            "90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2",
            "162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4",
            "40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0",
            "6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e",
            "8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0",
            "be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400",
            "54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab",
            "760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9",
            "f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4",
            "056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064",
            "7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241",
            "e221af44860018ab0856972e194cd934"
        ));
        let relay: IpAddr = "10.0.0.1".parse().unwrap();
        let packets = vec![Packet {
            timestamp_us: 1_000,
            frame_len: datagram.len() as u64,
            source: "10.0.0.2".parse().unwrap(),
            destination: relay,
            source_port: 4433,
            destination_port: 443,
            protocol: "udp",
            tcp_flags: 0,
            payload: datagram,
        }];
        let message = quic_client_hello(&packets, relay, 443, 0, 10_000).unwrap();
        assert_eq!(message[0], 1);
        assert!(message.windows(11).any(|window| window == b"example.com"));
        let family = ClientHelloFamily::from_handshake(&message, Transport::Quic).unwrap();
        assert_ne!(family.ja4, "unobserved");
        assert!(family.sni_present);
        assert_eq!(family.supported_versions, vec![0x0304]);
    }

    #[test]
    fn source_commit_reads_a_linked_worktree_through_commondir() {
        let dir = canonical_tempdir();
        let sha = "186531e388bcfb534f6f4160a567b7d406df9a74";
        let common = dir.path().join("common.git");
        let wt_git = common.join("worktrees").join("wt");
        fs::create_dir_all(wt_git.join("refs/heads")).unwrap();
        fs::write(wt_git.join("HEAD"), "ref: refs/heads/degree\n").unwrap();
        fs::write(wt_git.join("commondir"), "../..\n").unwrap();
        fs::create_dir_all(common.join("refs/heads")).unwrap();
        fs::write(common.join("refs/heads/degree"), format!("{sha}\n")).unwrap();
        let checkout = dir.path().join("checkout");
        fs::create_dir_all(&checkout).unwrap();
        fs::write(
            checkout.join(".git"),
            format!("gitdir: {}\n", wt_git.display()),
        )
        .unwrap();
        assert_eq!(
            source_commit(Some(checkout.as_path())).as_deref(),
            Some(sha)
        );

        fs::remove_file(common.join("refs/heads/degree")).unwrap();
        fs::write(
            common.join("packed-refs"),
            format!("# pack-refs with: peeled fully-peeled sorted\n{sha} refs/heads/degree\n"),
        )
        .unwrap();
        assert_eq!(
            source_commit(Some(checkout.as_path())).as_deref(),
            Some(sha)
        );

        let stand = dir.path().join("stand");
        fs::create_dir_all(&stand).unwrap();
        fs::write(
            stand.join("freeze.json"),
            serde_json::to_vec(&json!({
                "bins_frozen_unix_ms": LIMITS_DECLARED_UNIX_MS + 1,
            }))
            .unwrap(),
        )
        .unwrap();
        let mut binary = json!({
            "trial_bin": "synthetic-not-executed",
            "binary_sha256": "ab".repeat(32),
            "build_source_commit": sha,
            "build_source_dirty": "clean",
            "probe": {"carriers": []},
            "capture_scope": {"carriers": []},
        });
        fs::write(
            stand.join("binary.json"),
            serde_json::to_vec(&binary).unwrap(),
        )
        .unwrap();
        assert!(assemble(&stand, Some(checkout.as_path())).is_ok());
        let summary: Value =
            serde_json::from_slice(&fs::read(stand.join("comparison.json")).unwrap()).unwrap();
        assert_eq!(summary["evidence_binding"]["source_commit"], json!(sha));
        assert_eq!(summary["evidence_binding"]["source_dirty"], "clean");

        binary["build_source_dirty"] = json!("dirty");
        fs::write(
            stand.join("binary.json"),
            serde_json::to_vec(&binary).unwrap(),
        )
        .unwrap();
        let dirty = assemble(&stand, Some(checkout.as_path()))
            .unwrap_err()
            .to_string();
        assert!(dirty.contains("dirty tree"), "{dirty}");

        binary["build_source_dirty"] = json!("clean");
        binary["build_source_commit"] = json!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        fs::write(
            stand.join("binary.json"),
            serde_json::to_vec(&binary).unwrap(),
        )
        .unwrap();
        let mismatch = assemble(&stand, Some(checkout.as_path()))
            .unwrap_err()
            .to_string();
        assert!(mismatch.contains("does not match"), "{mismatch}");
    }
}
