use super::common::{ancestors, hash, need, read, sha, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const REFERENCE_VERSION: &str = "157.0.8103.78";
pub const REFERENCE_REPORT: &str =
    "845f241d60dd9ee113c3af459c41c9de329967a7973c898578c9c659325a5821";
pub const REFERENCE_SOURCES: &str =
    "138a57d3044e94a9785050f2da50452d1dc335c985d45dbec4a40935ad4b93fa";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub path: PathBuf,
    pub sha256: String,
}
impl Pin {
    pub fn bytes(&self, max: usize) -> Result<Vec<u8>> {
        ancestors(&self.path)?;
        need(
            hash(&self.sha256) && self.path.is_absolute() && self.path.canonicalize()? == self.path,
            "pin_path",
        )?;
        let raw = read(&self.path, max)?;
        need(sha(&raw) == self.sha256, "pin_bytes")?;
        Ok(raw)
    }
    #[cfg(target_os = "linux")]
    pub fn inside(&self, path: &str) -> Self {
        Self {
            path: PathBuf::from(path),
            sha256: self.sha256.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Actor {
    QuicEnrolled,
    QuicMasque,
    QuicSignedMasque,
    QuicHeld,
    TcpIp,
    TcpDns,
}
impl Actor {
    pub fn is_tcp(self) -> bool {
        matches!(self, Self::TcpIp | Self::TcpDns)
    }
    #[cfg(any(target_os = "linux", test))]
    pub fn test(self) -> &'static str {
        match self {
            Self::QuicHeld => {
                "prepared_enrolled_quic::quic_first_flight_tests::capture_client_initial_probe"
            }
            Self::TcpIp | Self::TcpDns => {
                "relay::secure::wire_evidence_tests::capture_client_tcp_probe"
            }
            _ => "relay::masque_crypto::quic_first_flight_tests::capture_client_initial_probe",
        }
    }
    #[cfg(any(target_os = "linux", test))]
    pub fn carrier(self) -> &'static str {
        match self {
            Self::QuicMasque => "masque",
            Self::QuicSignedMasque => "signed-masque",
            _ => "enrolled",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub schema: String,
    pub observed: String,
    pub reference_version: String,
    pub actor: Actor,
    pub sni: String,
    pub reference_report_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Build {
    pub schema: String,
    pub source_commit: String,
    pub source_archive_sha256: String,
    pub client_sha256: String,
    pub observer_sha256: String,
    pub target: String,
    pub features: Vec<String>,
    pub artifact_kind: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub schema: String,
    pub run_id: String,
    pub observed: String,
    pub source_commit: String,
    pub job_root: PathBuf,
    pub lock: PathBuf,
    pub apparmor_label: String,
    pub foreign_d6_active: bool,
    pub qemu_count: u8,
    pub wrapper: Pin,
    pub adapter: Pin,
    pub provenance: Pin,
    pub source_archive: Pin,
    pub observer: Pin,
    pub client: Pin,
    pub build: Pin,
    pub target: Pin,
    pub reference_tcp: Pin,
    pub reference_quic: Pin,
    pub reference_receipt: Pin,
    pub reference_report: Pin,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    pub schema: String,
    pub version: String,
    pub report_sha256: String,
    pub tcp_sha256: String,
    pub quic_sha256: String,
    pub controller_seal_sha256: String,
    pub capture_source_manifest_sha256: String,
}

pub fn reference(plan: &Plan) -> Result<()> {
    let receipt: Reference = super::common::json(&plan.reference_receipt.bytes(16384)?)?;
    need(
        receipt.schema == "aegis_chrome15778_reference_v1"
            && receipt.version == REFERENCE_VERSION
            && receipt.report_sha256 == REFERENCE_REPORT
            && sha(&plan.reference_report.bytes(256 * 1024)?) == receipt.report_sha256
            && receipt.tcp_sha256 == plan.reference_tcp.sha256
            && receipt.quic_sha256 == plan.reference_quic.sha256
            && hash(&receipt.controller_seal_sha256)
            && receipt.capture_source_manifest_sha256 == REFERENCE_SOURCES,
        "reference_receipt",
    )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Go {
    pub schema: String,
    pub decision: String,
    pub run_id: String,
    pub plan_sha256: String,
    pub not_before: u64,
    pub not_after: u64,
    pub review_receipt_sha256: String,
}

fn host_policy(plan: &Plan) -> Result<()> {
    need(
        plan.lock.is_absolute()
            && !plan.foreign_d6_active
            && plan.qemu_count <= 1
            && matches!(
                plan.apparmor_label.as_str(),
                "chrome (enforce)" | "chrome (unconfined)"
            ),
        "host_policy",
    )
}

pub fn validate(
    plan: &Plan,
    target: &Target,
    build: &Build,
    go: &Go,
    pin: &str,
    now: u64,
) -> Result<()> {
    need(
        plan.schema == "aegis_client_wire_plan_v1"
            && plan.observed == "aegis-client"
            && !plan.run_id.is_empty()
            && plan.run_id.len() <= 64
            && plan
                .run_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "plan_identity",
    )?;
    host_policy(plan)?;
    need(
        plan.source_commit.len() == 40
            && plan
                .source_commit
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "source_commit",
    )?;
    need(
        target.schema == "aegis_client_wire_target_v1"
            && target.observed == plan.observed
            && target.reference_version == REFERENCE_VERSION
            && target.reference_report_sha256 == REFERENCE_REPORT,
        "reference_target",
    )?;
    need(
        target.sni
            == if target.actor == Actor::TcpDns {
                "aegis-profile-capture.invalid"
            } else {
                "127.0.0.1"
            },
        "sni_context",
    )?;
    need(
        build.schema == "aegis_client_wire_build_v1"
            && build.source_commit == plan.source_commit
            && hash(&build.source_archive_sha256)
            && build.source_archive_sha256 == plan.source_archive.sha256
            && build.client_sha256 == plan.client.sha256
            && build.observer_sha256 == plan.observer.sha256
            && build.target == "x86_64-unknown-linux-gnu"
            && build.artifact_kind == "client-test-elf"
            && build
                .features
                .iter()
                .map(String::as_str)
                .eq(["chrome-like-tls", "chrome-like-quic"]),
        "build_origin",
    )?;
    need(
        go.schema == "aegis_client_wire_go_v1"
            && go.decision == "GO_CLIENT_CHARACTERIZATION_ONLY"
            && go.run_id == plan.run_id
            && go.plan_sha256 == pin
            && hash(pin)
            && hash(&go.review_receipt_sha256)
            && go.not_before <= now
            && now < go.not_after
            && go.not_after.saturating_sub(go.not_before) <= 3600,
        "scoped_go",
    )?;
    Ok(())
}

pub fn private_job(path: &Path, fresh: bool) -> Result<()> {
    ancestors(path)?;
    need(
        path.is_absolute() && path.canonicalize()? == path,
        "job_path",
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let row = path.metadata()?;
        // SAFETY: getuid has no pointer arguments or side effects.
        need(
            row.uid() == unsafe { libc::getuid() } && row.mode() & 0o777 == 0o700,
            "job_custody",
        )?;
    }
    need(
        !fresh || path.read_dir()?.next().is_none(),
        "job_already_used",
    )
}
