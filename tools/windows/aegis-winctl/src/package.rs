//! An exact client-only Windows kit. Integrity pins are supplied independently;
//! this local developer package does not claim a release signature.
use super::WinctlError;
#[cfg(windows)]
mod adapter;
mod authenticode;
pub(crate) mod desktop;
pub(crate) mod driver;
mod research;
pub(super) mod trust;
pub(crate) mod wintun;
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const MAX_BINARY: u64 = 256 * 1024 * 1024;
const RESEARCH_NOTICE: &str = "RESEARCH-THIRD-PARTY-NOTICES";
// Preserve the exact legal leaf set of schemas 1/6-9; do not reinterpret them.
const LEGACY_PROJECT_LICENSE_FILES: [(&str, &[u8]); 3] = [
    (
        "LICENSE-APACHE",
        include_bytes!("../../../../LICENSE-APACHE"),
    ),
    ("LICENSE-MIT", include_bytes!("../../../../LICENSE-MIT")),
    ("NOTICE", include_bytes!("../../../../NOTICE")),
];
const PROJECT_LICENSE_FILES: [(&str, &[u8]); 4] = [
    LEGACY_PROJECT_LICENSE_FILES[0],
    LEGACY_PROJECT_LICENSE_FILES[1],
    LEGACY_PROJECT_LICENSE_FILES[2],
    (
        "THIRD-PARTY-NOTICES",
        include_bytes!("../../../../THIRD-PARTY-NOTICES"),
    ),
];
/// Notices of the mingw-w64, libunwind and compiler_rt code that the GNU
/// toolchain links into each executable; kits of schemas 21 and 22 carry it.
const GNU_RUNTIME_NOTICE: (&str, &[u8]) = (
    "GNU-RUNTIME-NOTICES.txt",
    include_bytes!("../../../../packaging/notices/windows-gnu-runtime-notices.txt"),
);
fn gnu_runtime_schema(schema: u32) -> bool {
    matches!(schema, wintun::SCHEMA | desktop::GNU_DRIVER_SCHEMA)
}
/// Kit manifest schemas. 2-5 were layouts with an unpinned-era wintun.dll and
/// stay refused; schema 21 carries the pinned Wintun 0.14.1 release.
// 10-13 are reserved by the separate tray/own-server kit branch. Notice-bearing
// RC kits use fresh numbers, without stealing that branch's wire identities.
pub(crate) const KIT_SCHEMA_UNSIGNED: u32 = 14;
pub(crate) const KIT_SCHEMA_SIGNED: u32 = 15;
pub(crate) const KIT_SCHEMA_RESEARCH: u32 = 16;
pub(crate) const KIT_SCHEMA_SIGNED_RESEARCH: u32 = 17;
/// v2 also pinned the Wintun DLL; v3 has the nine fields without it.
#[cfg(windows)]
const AUTHENTICODE_POLICY_SCHEMA: &str = "aegis_windows_authenticode_policy_v3";
fn signed_kit_schema(schema: u32) -> bool {
    matches!(
        schema,
        7 | 9 | KIT_SCHEMA_SIGNED | KIT_SCHEMA_SIGNED_RESEARCH
    )
}
fn research_kit_schema(schema: u32) -> bool {
    matches!(
        schema,
        8 | 9 | KIT_SCHEMA_RESEARCH | KIT_SCHEMA_SIGNED_RESEARCH
    )
}
fn notices_kit_schema(schema: u32) -> bool {
    (14..=desktop::GNU_DRIVER_SCHEMA).contains(&schema)
}
const README: &str = concat!(
    "AEGIS Windows developer kit\n\nFor legacy/offline profiles, use aegis-winctl client prepare-config --help,\nthen aegis-winctl client install --help. For managed online device identities\nand the private HTTPS bridge, follow the appended native preparation guide. Supply a manifest SHA-256 obtained\nthrough an authenticated channel, or a detached publisher signature.\nThis developer kit is not a signed stable release.\nThe client includes Chrome-like TLS and QUIC backends. A windows_tunnel\nconfiguration selects the aegis-tun adapter. This kit does not contain\na kernel driver. Windows loads that adapter only after Microsoft attestation\nsigning, so a normal PC cannot load it from this archive. The full tunnel\nrequires Administrator or its LocalSystem service.\nUse aegis-winctl client connect, disconnect and doctor for an installed client.\nStopping the service retains the kill switch; client disconnect removes\nthe owned tunnel routes and filters to restore ordinary networking.\nNo access configuration, CA, credentials, server or source is included.\n",
    "\nManaged online identity and private HTTPS bridge\n\n",
    include_str!("../../../../docs/operations/https-bridge.md"),
);
#[cfg(windows)]
#[derive(Args, Default)]
pub(super) struct AuthenticodePolicyArgs {
    /// Independently provisioned v2 policy; never inferred from the package.
    #[arg(long)]
    pub(super) authenticode_policy: Option<PathBuf>,
}

#[cfg(windows)]
impl AuthenticodePolicyArgs {
    pub(super) fn path(&self) -> Option<&Path> {
        self.authenticode_policy.as_deref()
    }
}

#[derive(Args)]
pub(super) struct PackageArgs {
    #[command(subcommand)]
    command: PackageCommand,
}
#[derive(Subcommand)]
enum PackageCommand {
    /// Build an unsigned kit with the tray and both authenticated own-server packages.
    BuildDesktop(desktop::BuildArgs),
    Build {
        #[arg(long)]
        client: PathBuf,
        #[arg(long)]
        winctl: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        source_commit: String,
        /// Output of build-driver.ps1 with ARM64 and x64 test-signed packages.
        #[arg(long, conflicts_with = "research_operators")]
        driver: Option<PathBuf>,
        /// Explicit private research pair; directory has two EXEs and research-operators.json.
        #[arg(long)]
        research_operators: Option<PathBuf>,
        /// Target-specific output of research-tool-notices; required with research operators.
        #[arg(long)]
        research_notices: Option<PathBuf>,
    },
    Verify {
        #[arg(long)]
        package: PathBuf,
        #[arg(long)]
        manifest_sha256: String,
    },
    /// Verify a detached Ed25519 manifest signature using the pinned AEGIS publisher key.
    VerifySignature {
        #[arg(long)]
        package: PathBuf,
        #[arg(long)]
        signature: PathBuf,
        /// Independently provisioned policy; never load this from the package.
        #[arg(long)]
        authenticode_policy: Option<PathBuf>,
    },
    /// Verify the signed Windows provenance envelope against trusted CI inputs.
    VerifyProvenance {
        #[arg(long)]
        provenance: PathBuf,
        #[arg(long)]
        signature: PathBuf,
        #[arg(long)]
        expected_source_commit: String,
        #[arg(long)]
        expected_workflow: String,
        #[arg(long)]
        expected_ref: String,
        #[arg(long)]
        expected_manifest_sha256: String,
        #[arg(long)]
        expected_inner_zip_sha256: String,
        #[arg(long)]
        expected_github_artifact_digest: String,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    schema: u32,
    platform: String,
    source_commit: String,
    signed_release: bool,
    /// False/missing retains only old schemas' closed inventory; 14-20 require four legal files.
    #[serde(default)]
    project_licenses: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authenticode: Option<Authenticode>,
    files: BTreeMap<String, String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Authenticode {
    publisher_certificate_sha256: String,
    timestamp: String,
    executables: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WindowsProvenance {
    schema: String,
    source_commit: String,
    workflow: String,
    r#ref: String,
    manifest_sha256: String,
    inner_zip_sha256: String,
    github_artifact_digest: String,
}
#[cfg(windows)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustedAuthenticodePolicy {
    schema: String,
    publisher_certificate_sha256: Option<String>,
    timestamp_protocol: String,
    timestamp_attribute_oid: String,
    rfc3161_structural_verifier: Option<PathBuf>,
    provider_attestation_verifier: Option<PathBuf>,
    authenticode_provider_sha256: Option<String>,
    rfc3161_structural_verifier_sha256: Option<String>,
    provider_attestation_verifier_sha256: Option<String>,
}
pub(super) fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn invalid() -> WinctlError {
    WinctlError::ArtifactValidation("Windows package identity, file set or hash rejected".into())
}
pub(super) fn read_regular(path: &Path, limit: u64) -> Result<Vec<u8>, WinctlError> {
    #[cfg(windows)]
    aegis_core::windows_file::reject_reparse_ancestry(path)?;
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() > limit {
        return Err(invalid());
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        options
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(invalid());
    }
    Ok(bytes)
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum PeMachine {
    X64,
    Arm64,
}

impl PeMachine {
    fn platform(self) -> &'static str {
        match self {
            Self::X64 => "windows-x86_64",
            Self::Arm64 => "windows-aarch64",
        }
    }

    fn from_platform(value: &str) -> Result<Self, WinctlError> {
        match value {
            "windows-x86_64" => Ok(Self::X64),
            "windows-aarch64" => Ok(Self::Arm64),
            _ => Err(invalid()),
        }
    }
}

fn pe_machine(bytes: &[u8]) -> Result<PeMachine, WinctlError> {
    if bytes.len() < 64 || &bytes[..2] != b"MZ" {
        return Err(invalid());
    }
    let offset = u32::from_le_bytes(bytes[60..64].try_into().unwrap()) as usize;
    match bytes.get(offset..offset.saturating_add(6)) {
        Some(b"PE\0\0\x64\x86") => Ok(PeMachine::X64),
        Some(b"PE\0\0\x64\xaa") => Ok(PeMachine::Arm64),
        _ => Err(invalid()),
    }
}

fn verify_pe(bytes: &[u8], expected: PeMachine) -> Result<(), WinctlError> {
    if pe_machine(bytes)? != expected {
        return Err(invalid());
    }
    Ok(())
}
pub(super) fn verify(
    path: &Path,
    expected: &str,
) -> Result<BTreeMap<String, Vec<u8>>, WinctlError> {
    verify_with_policy(path, expected, None).map(|(files, _)| files)
}
#[cfg(any(windows, test))]
pub(super) fn verify_for_install(
    path: &Path,
    expected: &str,
    trusted_policy: Option<&Path>,
) -> Result<BTreeMap<String, Vec<u8>>, WinctlError> {
    verify_with_policy(path, expected, trusted_policy).map(|(files, _)| files)
}

fn verify_with_policy(
    path: &Path,
    expected: &str,
    trusted_policy: Option<&Path>,
) -> Result<(BTreeMap<String, Vec<u8>>, Manifest), WinctlError> {
    if expected.len() != 64 || !expected.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let raw = read_regular(&path.join("manifest.json"), 65536)?;
    if !hash(&raw).eq_ignore_ascii_case(expected) {
        return Err(invalid());
    }
    let manifest: Manifest = serde_json::from_slice(&raw).map_err(|_| invalid())?;
    let machine = PeMachine::from_platform(&manifest.platform)?;
    // Schemas 2-5 named kits that carried wintun.dll. Kits without any
    // third-party driver use 6-9. Notice-bearing kits use 14-17.
    if ![
        1,
        6,
        7,
        8,
        9,
        14,
        15,
        16,
        17,
        desktop::SCHEMA,
        driver::SCHEMA,
        desktop::DRIVER_SCHEMA,
        wintun::SCHEMA,
        desktop::GNU_DRIVER_SCHEMA,
    ]
    .contains(&manifest.schema)
        || (machine == PeMachine::Arm64
            && (manifest.signed_release
                || !([1, 6, KIT_SCHEMA_UNSIGNED].contains(&manifest.schema)
                    || desktop::included(manifest.schema)
                    || driver::included(manifest.schema))))
        || (notices_kit_schema(manifest.schema) && !manifest.project_licenses)
        || manifest.source_commit.len() != 40
        || !manifest
            .source_commit
            .bytes()
            .all(|c| c.is_ascii_hexdigit())
    {
        return Err(invalid());
    }
    let signed_metadata_valid = match (&manifest.authenticode, manifest.signed_release) {
        (None, false) => !signed_kit_schema(manifest.schema),
        (Some(auth), true) => {
            signed_kit_schema(manifest.schema)
                && auth.publisher_certificate_sha256.len() == 64
                && auth
                    .publisher_certificate_sha256
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit())
                && auth.timestamp == "rfc3161"
                && auth
                    .executables
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    == if research_kit_schema(manifest.schema) {
                        research::EXES.to_vec()
                    } else {
                        vec!["aegis-client.exe", "aegis-winctl.exe"]
                    }
        }
        _ => false,
    };
    if !signed_metadata_valid {
        return Err(invalid());
    }
    let mut expected_names = if research_kit_schema(manifest.schema) {
        vec![
            "README.txt",
            "aegis-client.exe",
            "aegis-measure.exe",
            "aegis-transport-lab.exe",
            "aegis-winctl.exe",
            "research-operators.json",
        ]
    } else {
        vec!["README.txt", "aegis-client.exe", "aegis-winctl.exe"]
    };
    if desktop::included(manifest.schema) {
        expected_names.extend(desktop::EXTRAS);
    }
    if driver::included(manifest.schema) {
        expected_names.extend(driver::LEAVES);
    }
    if wintun::included(manifest.schema) {
        expected_names.extend(wintun::LEAVES);
    }
    if gnu_runtime_schema(manifest.schema) {
        expected_names.push(GNU_RUNTIME_NOTICE.0);
    }
    if manifest.project_licenses {
        let legal = if notices_kit_schema(manifest.schema) {
            &PROJECT_LICENSE_FILES[..]
        } else {
            &LEGACY_PROJECT_LICENSE_FILES[..]
        };
        expected_names.extend(legal.iter().map(|(name, _)| *name));
        if notices_kit_schema(manifest.schema) && research_kit_schema(manifest.schema) {
            expected_names.push(RESEARCH_NOTICE);
        }
        expected_names.sort_unstable();
    }
    if manifest
        .files
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>()
        != expected_names
    {
        return Err(invalid());
    }
    let mut entries = fs::read_dir(path)?
        .map(|entry| entry.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<io::Result<Vec<_>>>()?;
    entries.sort();
    let mut expected_entries = expected_names.clone();
    expected_entries.push("manifest.json");
    expected_entries.sort();
    if entries != expected_entries {
        return Err(invalid());
    }
    let mut files = BTreeMap::new();
    for (name, digest) in &manifest.files {
        let bytes = read_regular(&path.join(name), MAX_BINARY)?;
        if hash(&bytes) != *digest {
            return Err(invalid());
        }
        if !wintun::included(manifest.schema)
            && (name.eq_ignore_ascii_case("wintun.dll")
                || name.eq_ignore_ascii_case("WINTUN-LICENSE.txt"))
        {
            return Err(invalid());
        }
        if name.ends_with(".exe") || name.ends_with(".dll") {
            verify_pe(&bytes, machine)?;
        }
        files.insert(name.clone(), bytes);
    }
    if research_kit_schema(manifest.schema) {
        research::validate_for_build(
            files.get(research::LEAF).ok_or_else(invalid)?,
            &files,
            &manifest.source_commit,
            manifest.signed_release,
        )?;
    }
    if desktop::included(manifest.schema) {
        desktop::validate(&files)?;
    }
    if driver::included(manifest.schema) {
        driver::validate(&files)?;
    }
    if wintun::included(manifest.schema) {
        wintun::validate(&files, machine)?;
    }
    if manifest.signed_release {
        verify_signed_authenticode(
            path,
            manifest.authenticode.as_ref().ok_or_else(invalid)?,
            trusted_policy.ok_or_else(invalid)?,
        )?;
    }
    Ok((files, manifest))
}

#[cfg(not(windows))]
fn verify_signed_authenticode(
    _path: &Path,
    _manifest_policy: &Authenticode,
    _trusted_policy: &Path,
) -> Result<(), WinctlError> {
    // WinVerifyTrust is the authority for this claim. Cross-platform tools may
    // inspect a signed manifest, but cannot promote it to signed_release.
    Err(invalid())
}

#[cfg(windows)]
fn verify_signed_authenticode(
    path: &Path,
    manifest_policy: &Authenticode,
    trusted_policy_path: &Path,
) -> Result<(), WinctlError> {
    let trusted_raw = read_regular(trusted_policy_path, 65536)?;
    let trusted: TrustedAuthenticodePolicy =
        serde_json::from_slice(&trusted_raw).map_err(|_| invalid())?;
    let trusted_pin = trusted.publisher_certificate_sha256.ok_or_else(invalid)?;
    let structural_verifier = trusted.rfc3161_structural_verifier.ok_or_else(invalid)?;
    // Candidate/output binding is enforced before finalization. Requiring the
    // independently provisioned verifier here prevents a policy stripped of
    // that release-stage trust anchor from promoting signed_release.
    let provider_attestation_verifier =
        trusted.provider_attestation_verifier.ok_or_else(invalid)?;
    let provider_pin = trusted.authenticode_provider_sha256.ok_or_else(invalid)?;
    let structural_pin = trusted
        .rfc3161_structural_verifier_sha256
        .ok_or_else(invalid)?;
    let attestation_pin = trusted
        .provider_attestation_verifier_sha256
        .ok_or_else(invalid)?;
    if trusted.schema != AUTHENTICODE_POLICY_SCHEMA
        || trusted.timestamp_protocol != "rfc3161"
        || trusted.timestamp_attribute_oid != "1.3.6.1.4.1.311.3.3.1"
        || trusted_pin.len() != 64
        || !trusted_pin.bytes().all(|c| c.is_ascii_hexdigit())
        || !trusted_pin.eq_ignore_ascii_case(&manifest_policy.publisher_certificate_sha256)
        || provider_pin.len() != 64
        || !provider_pin.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err(invalid());
    }
    // A client never opens/invokes the signing provider. Only its applicable
    // verifier entries get leases, retained across the actual child wait.
    let structural = adapter::AdapterLease::acquire(&structural_verifier, &structural_pin)?;
    let attestation =
        adapter::AdapterLease::acquire(&provider_attestation_verifier, &attestation_pin)?;
    let system_root = std::env::var_os("SystemRoot").ok_or_else(invalid)?;
    let powershell =
        PathBuf::from(system_root).join("System32/WindowsPowerShell/v1.0/powershell.exe");
    structural.verify()?;
    attestation.verify()?;
    let result = authenticode::invoke(
        &powershell,
        path,
        &trusted_pin.to_ascii_lowercase(),
        &structural_verifier,
        manifest_policy.executables.len() == 4,
    );
    // Evaluate cleanup/readback even on a failed child, but preserve its error.
    let custody = structural.verify().and_then(|_| attestation.verify());
    let status = result?;
    if !status.success() {
        return Err(invalid());
    }
    custody?;
    Ok(())
}
pub(super) fn build(
    client: &Path,
    winctl: &Path,
    output: &Path,
    source_commit: String,
) -> Result<Value, WinctlError> {
    build_with_research(client, winctl, output, source_commit, None, None)
}
pub(super) fn build_with_driver(
    client: &Path,
    winctl: &Path,
    output: &Path,
    source_commit: String,
    packages: Option<&Path>,
) -> Result<Value, WinctlError> {
    let Some(packages) = packages else {
        return build(client, winctl, output, source_commit);
    };
    let stage = tempfile::tempdir()?;
    let base = stage.path().join("client");
    let built = build(client, winctl, &base, source_commit)?;
    let pin = built["manifest_sha256"].as_str().ok_or_else(invalid)?;
    driver::extend(verify_with_policy(&base, pin, None)?, packages, output)
}
/// Write a complete kit into a new directory and verify what was written.
fn write_kit(
    output: &Path,
    mut files: BTreeMap<String, Vec<u8>>,
    mut manifest: Manifest,
) -> Result<String, WinctlError> {
    manifest.files = files
        .iter()
        .map(|(name, bytes)| (name.clone(), hash(bytes)))
        .collect();
    let raw = serde_json::to_vec_pretty(&manifest)?;
    let pin = hash(&raw);
    files.insert("manifest.json".into(), raw);
    fs::create_dir(output)?;
    for (name, bytes) in files {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(output.join(name))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    verify(output, &pin)?;
    Ok(pin)
}
fn build_with_research(
    client: &Path,
    winctl: &Path,
    output: &Path,
    source_commit: String,
    research_dir: Option<&Path>,
    research_notices: Option<&Path>,
) -> Result<Value, WinctlError> {
    if research_dir.is_some() != research_notices.is_some() {
        return Err(invalid());
    }
    if source_commit.len() != 40 || !source_commit.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let mut files = BTreeMap::from([
        (
            "aegis-client.exe".to_string(),
            read_regular(client, MAX_BINARY)?,
        ),
        (
            "aegis-winctl.exe".to_string(),
            read_regular(winctl, MAX_BINARY)?,
        ),
        ("README.txt".to_string(), README.as_bytes().to_vec()),
    ]);
    for (name, bytes) in PROJECT_LICENSE_FILES {
        files.insert(name.into(), bytes.to_vec());
    }
    let machine = pe_machine(&files["aegis-client.exe"])?;
    verify_pe(&files["aegis-winctl.exe"], machine)?;
    if machine == PeMachine::Arm64 && research_dir.is_some() {
        // The private research metadata and builder remain x86_64-only.
        return Err(invalid());
    }
    if let Some(dir) = research_dir {
        let notice = read_regular(research_notices.ok_or_else(invalid)?, 8 * 1024 * 1024)?;
        if !notice.starts_with(b"AEGIS private research operators")
            || std::str::from_utf8(&notice).is_err()
        {
            return Err(invalid());
        }
        files.insert(RESEARCH_NOTICE.into(), notice);
        for name in ["aegis-measure.exe", "aegis-transport-lab.exe"] {
            files.insert(name.into(), read_regular(&dir.join(name), MAX_BINARY)?);
        }
        let metadata = read_regular(&dir.join(research::LEAF), 16384)?;
        research::validate_for_build(&metadata, &files, &source_commit, false)?;
        files.insert(research::LEAF.into(), metadata);
        files.get_mut("README.txt").ok_or_else(invalid)?.extend_from_slice(b"\nPrivate research operators (experimental)\nThis kit also includes aegis-measure.exe and aegis-transport-lab.exe.\nUse aegis-measure.exe research-build-info and aegis-transport-lab.exe --build-info\nto inspect local build identity. The retained research-operators.json hashes\nrefer to unsigned candidate bytes; signed EXE hashes are in manifest.json.\nUse aegis-measure.exe private-control --help, poisson-control --help, or\npoisson-insertion --help for explicitly owned, authenticated operator sessions.\nNo profiles, keys or access credentials are included. Transport-lab models\nare offline analyses; this kit does not prove field, native or beta acceptance.\n");
    }
    verify_pe(&files["aegis-client.exe"], machine)?;
    verify_pe(&files["aegis-winctl.exe"], machine)?;
    let manifest = Manifest {
        schema: if research_dir.is_some() {
            KIT_SCHEMA_RESEARCH
        } else {
            KIT_SCHEMA_UNSIGNED
        },
        platform: machine.platform().into(),
        source_commit,
        signed_release: false,
        project_licenses: true,
        authenticode: None,
        files: BTreeMap::new(),
    };
    let pin = write_kit(output, files, manifest)?;
    Ok(
        json!({"ok":true,"package":output,"manifest_sha256":pin,"signed_release":false,"client_only":research_dir.is_none()}),
    )
}
pub(super) fn run(args: PackageArgs) -> Result<Value, WinctlError> {
    match args.command {
        PackageCommand::BuildDesktop(args) => desktop::build(args),
        PackageCommand::VerifyProvenance {
            provenance,
            signature,
            expected_source_commit,
            expected_workflow,
            expected_ref,
            expected_manifest_sha256,
            expected_inner_zip_sha256,
            expected_github_artifact_digest,
        } => {
            let raw = trust::verify_detached(&provenance, &signature)?;
            let envelope: WindowsProvenance =
                serde_json::from_slice(&raw).map_err(|_| invalid())?;
            let hex = |value: &str, length: usize| {
                value.len() == length && value.bytes().all(|c| c.is_ascii_hexdigit())
            };
            if envelope.schema != "aegis_windows_release_provenance_v1"
                || !hex(&expected_source_commit, 40)
                || !hex(&expected_manifest_sha256, 64)
                || !hex(&expected_inner_zip_sha256, 64)
                || !(expected_github_artifact_digest == "not-used"
                    || hex(&expected_github_artifact_digest, 64))
                || !envelope
                    .source_commit
                    .eq_ignore_ascii_case(&expected_source_commit)
                || envelope.workflow != expected_workflow
                || envelope.r#ref != expected_ref
                || !envelope
                    .manifest_sha256
                    .eq_ignore_ascii_case(&expected_manifest_sha256)
                || !envelope
                    .inner_zip_sha256
                    .eq_ignore_ascii_case(&expected_inner_zip_sha256)
                || !envelope
                    .github_artifact_digest
                    .eq_ignore_ascii_case(&expected_github_artifact_digest)
            {
                return Err(invalid());
            }
            Ok(json!({"ok":true,"provenance_signature_verified":true,
                "source_commit":envelope.source_commit,
                "manifest_sha256":envelope.manifest_sha256,
                "inner_zip_sha256":envelope.inner_zip_sha256,
                "github_artifact_digest":envelope.github_artifact_digest}))
        }
        PackageCommand::VerifySignature {
            package,
            signature,
            authenticode_policy,
        } => {
            let digest = trust::verify_signature(&package, &signature)?;
            let (_, manifest) =
                verify_with_policy(&package, &digest, authenticode_policy.as_deref())?;
            Ok(json!({"ok":true,"package":package,"manifest_sha256":digest,
                "publisher_signature_verified":true,
                "signed_release":manifest.signed_release,
                "authenticode_verified":manifest.signed_release}))
        }
        PackageCommand::Build {
            client,
            winctl,
            output,
            source_commit,
            driver,
            research_operators,
            research_notices,
        } => match (&research_operators, &research_notices) {
            (None, None) => {
                build_with_driver(&client, &winctl, &output, source_commit, driver.as_deref())
            }
            (Some(research), Some(notices)) => build_with_research(
                &client,
                &winctl,
                &output,
                source_commit,
                Some(research),
                Some(notices),
            ),
            _ => Err(invalid()),
        },
        PackageCommand::Verify {
            package,
            manifest_sha256,
        } => {
            verify(&package, &manifest_sha256)?;
            Ok(json!({"ok":true,"verified":true,"signed_release":false,"package":package}))
        }
    }
}
#[cfg(test)]
#[path = "package/tests.rs"]
mod tests;
