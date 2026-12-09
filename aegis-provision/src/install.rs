use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use ring::rand::SecureRandom;

use crate::error::{ErrorCode, ProvisionError};
use crate::hostkey;
use crate::identity::decode_identity;
use crate::package::{self, Package};
use crate::preflight::{
    self, AuthKind, Choice, ExistingIntent, ExistingKind, Facts, Plan, SudoMode, Want,
};
use crate::profile::{self, usable_address, Carriers, ProductMode, ProfileOffer};
use crate::secret::{self, SecretString};
use crate::ssh::{self, ConfirmHostKey, Session};
use crate::sudo_reply::{self, SudoRefusal};

#[path = "local_invitation.rs"]
mod local_invitation;
#[path = "remote_reply.rs"]
mod remote_reply;
#[cfg(test)]
use remote_reply::parse_remote;
use remote_reply::{commit_outcome_unknown, parse_reply};
#[cfg(test)]
#[path = "install_budget_tests.rs"]
mod install_budget_tests;
#[cfg(test)]
#[path = "install_sudo_rs_tests.rs"]
mod install_sudo_rs_tests;
#[cfg(test)]
#[path = "remote_error_privacy_tests.rs"]
mod remote_error_privacy_tests;
#[path = "update_precheck.rs"]
mod update_precheck;

pub type ChooseExisting = Arc<dyn Fn(&ExistingKind) -> Choice + Send + Sync>;
pub type ProgressReport = Arc<dyn Fn(Stage, &str) + Send + Sync>;
use crate::text::{stage_title, Lang, Stage};

/// Seconds the client waits for `commit`.
///
/// A failed update rolls back inside this same exec. The authority restart
/// is bounded by `TimeoutStartSec` (45s). The readiness probe can run one
/// `is-active` (10s) and TLS round (2s) past its 45s deadline. Rollback
/// then starts the previous authority, and `systemctl` may sit for its own
/// 60s timeout, after the restored-binary registry check (two tries of
/// up to 20s each). Active UFW re-admits the session before its reload
/// (20s status, 10s package checksum query, 75s reload).
/// The rollback itself stops all units in one call (30s), reloads units
/// (30s) and the restored filter (135s), checks the restored binary twice,
/// starts the units in one call (60s) and checks two of them (10s each).
/// Registry refresh, the config checks and the invitation need the
/// remaining slack. 180s ended while that rollback was still running, so
/// the client reported a timeout and the server kept going. The installer's
/// budget self-test computes this worst case (582s) and bounds the limit.
const OWN_SERVER_COMMIT_SECONDS: u64 = 600;

// Former 90s work allowance + two 20s UFW admission probes + the 10s ufw
// package checksum query + 20s slack. Kept in sync with the installer's
// budget_self_test.
// Retained-config admission adds five bounded 30s candidate commands and I/O.
const OWN_SERVER_MATERIALS_SECONDS: u64 = 340;

// Privileged admission: two 20s UFW probes and the 10s package checksum
// query. Admit returns right after the verdict without the slow facts.
const OWN_SERVER_ADMIT_SECONDS: u64 = 60;

// The facts probe runs `ufw status` (20s), `systemctl list-unit-files` (20s) and
// `sudo -n` (15s), each with its own limit, on a server that may still be in
// the package work of its first minutes.
const OWN_SERVER_FACTS_SECONDS: u64 = 90;

// Every removal step has its own limit on the server. 60s ended while a slow
// server was still removing, and the client reported a stopped installer.
const OWN_SERVER_REMOVE_SECONDS: u64 = 960;

fn accepted_lab_fault(value: &str) -> bool {
    matches!(
        value,
        "after-units" | "authority-silent" | "between-restarts" | "hold-before-restart"
    )
}

pub const INSTALLER_SOURCE: &str = include_str!("../installer/install-own-server.py");

#[path = "install_firewall_probe.rs"]
mod firewall_probe;
#[path = "invite_commit_error.rs"]
mod invite_commit_error;
#[path = "install_lifecycle.rs"]
mod owner_label;
#[path = "install_owner_profile.rs"]
mod owner_profile;
#[path = "install_package_guard.rs"]
mod package_guard;
#[path = "renewal_capability.rs"]
mod renewal_capability;

/// Packages the caller can offer. `One` is the old call: that single package
/// must match the server. `Set` is one or two packages; an empty set is
/// `package_invalid` and is refused before a connection.
#[derive(Clone)]
pub enum OfferedPackages {
    One(Vec<u8>),
    Set(Vec<Vec<u8>>),
}

pub struct InstallRequest {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: Option<SecretString>,
    pub identity_pem: Option<SecretString>,
    pub passphrase: Option<SecretString>,
    pub fingerprint: Option<String>,
    pub confirm_host_key: Option<ConfirmHostKey>,
    pub packages: OfferedPackages,
    pub verify_key: [u8; 32],
    pub device_id: String,
    pub product_mode: ProductMode,
    pub relay_port: u16,
    pub enroll_port: u16,
    pub advertise: Option<Ipv4Addr>,
    pub lang: Lang,
    pub existing: ExistingIntent,
    pub choose_existing: Option<ChooseExisting>,
    pub on_progress: Option<ProgressReport>,
    pub lab_fault: Option<String>,
    pub invite_only: bool,
    /// Explicit adoption of packages predating signed anti-rollback state.
    pub adopt_legacy_package_state: bool,
    /// Supplied only by explicit add-device flows, never inferred on update.
    pub device_name: Option<String>,
    /// The carriers the profile offers. `None`: a new server offers enrolled
    /// QUIC, an update keeps what the installed profile offers
    /// (`resolve_offer`).
    pub carriers: Option<Carriers>,
    /// Set by the phone when the person cancels. Checked before each stage.
    /// A remote command that has already started still finishes.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl fmt::Debug for InstallRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InstallRequest")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &self.password)
            .field("identity_pem", &self.identity_pem)
            .finish()
    }
}

pub struct Outcome {
    pub fingerprint: String,
    pub device_id: String,
    pub digest: String,
    pub advertise: String,
    pub relay_port: u16,
    pub enroll_port: u16,
    pub product_mode: String,
    pub decision: String,
    /// What the returned profile offers (`tcp-only` or `quic`).
    pub carriers: String,
    /// The returned profile carries the macOS packet section, so a Mac can
    /// start its tunnel to this server.
    pub macos_packet: bool,
    pub profile: Vec<u8>,
    pub ca_pem: Vec<u8>,
    pub invitation: SecretString,
    /// Invitation is already registered. The command must not exit as success.
    pub completion_warning: Option<String>,
}

impl fmt::Debug for Outcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Outcome")
            .field("device_id", &self.device_id)
            .field("digest", &self.digest)
            .field("invitation", &self.invitation)
            .finish()
    }
}

struct Secrets {
    password: Option<SecretString>,
    identity_pem: Option<SecretString>,
    passphrase: Option<SecretString>,
}

impl Secrets {
    fn wipe(&mut self) {
        if let Some(secret) = &mut self.password {
            secret.wipe();
        }
        if let Some(secret) = &mut self.identity_pem {
            secret.wipe();
        }
        if let Some(secret) = &mut self.passphrase {
            secret.wipe();
        }
    }
}

impl Drop for Secrets {
    fn drop(&mut self) {
        self.wipe();
    }
}

pub async fn install(request: &mut InstallRequest) -> Result<Outcome, ProvisionError> {
    let name = request.device_name.clone();
    install_named(request, name.as_deref()).await
}

/// Name the invitation before returning its locally generated secret.
pub async fn install_named(
    request: &mut InstallRequest,
    name: Option<&str>,
) -> Result<Outcome, ProvisionError> {
    let mut secrets = Secrets {
        password: request.password.take(),
        identity_pem: request.identity_pem.take(),
        passphrase: request.passphrase.take(),
    };
    let result = install_with(request, &secrets, name).await;
    secrets.wipe();
    result
}

/// The set entry used by the phone. The old `install` call still accepts one
/// package.
pub async fn install_set(request: &mut InstallRequest) -> Result<Outcome, ProvisionError> {
    if !matches!(request.packages, OfferedPackages::Set(_)) {
        return Err(ProvisionError::new(
            ErrorCode::Internal,
            "packages",
            request.lang,
        ));
    }
    install(request).await
}

async fn install_with(
    request: &InstallRequest,
    secrets: &Secrets,
    name: Option<&str>,
) -> Result<Outcome, ProvisionError> {
    validate(request, secrets)?;
    cancelled(request)?;
    owner_label::validate_name(name, request.lang)?;
    crate::package_gate::require_product_key(&request.verify_key)?;
    let verified_one = match &request.packages {
        OfferedPackages::One(bytes) => Some(package::verify_package(bytes, &request.verify_key)?),
        OfferedPackages::Set(blobs) => {
            package::inspect_set(blobs)
                .map_err(|error| ProvisionError::new(error.code, error.detail, request.lang))?;
            None
        }
    };
    let private_key = match &secrets.identity_pem {
        Some(pem) => Some(decode_identity(
            pem.expose(),
            secrets.passphrase.as_ref().map(|value| value.expose()),
            request.lang,
        )?),
        None => None,
    };
    if let Some(package) = &verified_one {
        package::release::require_install_identity(package)?;
    }
    let (advertise, dial) = connection_target(request).await?;
    progress(request, Stage::Connecting)?;
    let pinned = hostkey::pinned_host_key(request.fingerprint.as_deref(), request.lang)?;
    let mut session = Session::connect(
        &dial,
        request.port,
        pinned,
        request.confirm_host_key.clone(),
        request.lang,
    )
    .await?;
    let authed = async {
        if let Some(key) = private_key {
            session.auth_key(&request.user, key).await
        } else {
            let password = secrets
                .password
                .as_ref()
                .ok_or_else(|| ProvisionError::new(ErrorCode::AuthMissing, "", request.lang))?;
            session
                .auth_password(&request.user, password.expose())
                .await
        }
    }
    .await;
    if let Err(error) = authed {
        session.close().await;
        return Err(error);
    }
    if let Err(error) = cancelled(request) {
        session.close().await;
        return Err(error);
    }
    let machine = match remote_machine(&mut session, request.lang).await {
        Ok(machine) => machine,
        Err(error) => {
            session.close().await;
            return Err(error);
        }
    };
    // `uname -m` chooses the package. amd64 and arm64 are the same machines
    // as x86_64 and aarch64. Nothing has been uploaded yet: a missing
    // architecture, and a bad signature or sha256 of the chosen package,
    // return here. `drive` is the first upload.
    let package = match resolve_package(request, verified_one, &machine) {
        Ok(package) => package,
        Err(error) => {
            session.close().await;
            return Err(error);
        }
    };
    if let Err(error) = cancelled(request) {
        session.close().await;
        return Err(error);
    }
    let stage = stage_dir()?;
    package::release::require_install_identity(&package)?;
    let outcome = drive(
        request,
        secrets,
        &package,
        advertise,
        &mut session,
        &stage,
        name,
    )
    .await;
    let _ = cleanup(&mut session, &stage).await;
    session.close().await;
    outcome
}

fn resolve_package(
    request: &InstallRequest,
    verified_one: Option<Package>,
    machine: &str,
) -> Result<Package, ProvisionError> {
    if let Some(package) = verified_one {
        package::require_server_arch(&package, machine, request.lang)?;
        return Ok(package);
    }
    match &request.packages {
        OfferedPackages::Set(blobs) => {
            package::select_for_server(blobs, machine, &request.verify_key, request.lang)
        }
        OfferedPackages::One(_) => Err(ProvisionError::new(
            ErrorCode::Internal,
            "packages",
            request.lang,
        )),
    }
}

fn machine_from_uname(stdout: &[u8], lang: Lang) -> Result<String, ProvisionError> {
    let text = String::from_utf8_lossy(stdout);
    let machine = text.split_whitespace().next().unwrap_or("");
    if machine.is_empty()
        || machine.len() > 32
        || !machine
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(ProvisionError::new(
            ErrorCode::ArchUnsupported,
            "uname",
            lang,
        ));
    }
    Ok(machine.to_owned())
}

async fn remote_machine(session: &mut Session, lang: Lang) -> Result<String, ProvisionError> {
    let output = session.exec("uname -m", &[], ssh::SHORT_COMMAND).await?;
    if output.status != 0 {
        return Err(ProvisionError::new(ErrorCode::RemoteFailed, "uname", lang));
    }
    machine_from_uname(&output.stdout, lang)
}

fn validate(request: &InstallRequest, secrets: &Secrets) -> Result<(), ProvisionError> {
    let lang = request.lang;
    if request.host.is_empty()
        || request.host.len() > 253
        || !request
            .host
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | ':'))
    {
        return Err(ProvisionError::new(ErrorCode::EmptyHost, "", lang));
    }
    if request.port == 0 {
        return Err(ProvisionError::new(ErrorCode::BadPort, "ssh", lang));
    }
    if request.user.is_empty()
        || request.user.len() > 32
        || !request
            .user
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    {
        return Err(ProvisionError::new(ErrorCode::EmptyUser, "", lang));
    }
    if request.relay_port == 0
        || request.enroll_port == 0
        || request.relay_port == request.enroll_port
        || request.relay_port == request.port
        || request.enroll_port == request.port
    {
        return Err(ProvisionError::new(ErrorCode::BadPort, "", lang));
    }
    match (&secrets.password, &secrets.identity_pem) {
        (None, None) => return Err(ProvisionError::new(ErrorCode::AuthMissing, "", lang)),
        (Some(_), Some(_)) => return Err(ProvisionError::new(ErrorCode::AuthAmbiguous, "", lang)),
        (Some(password), None) if !secret::password_allowed(password.expose()) => {
            return Err(ProvisionError::new(ErrorCode::PasswordInvalid, "", lang));
        }
        _ => {}
    }
    if let Some(passphrase) = &secrets.passphrase {
        if !secret::password_allowed(passphrase.expose()) {
            return Err(ProvisionError::new(ErrorCode::KeyPassphrase, "", lang));
        }
    }
    if !request.device_id.is_empty() && !profile::device_id_ok(&request.device_id) {
        return Err(ProvisionError::new(ErrorCode::Internal, "device-id", lang));
    }
    if request
        .lab_fault
        .as_deref()
        .is_some_and(|value| !accepted_lab_fault(value))
    {
        return Err(ProvisionError::new(ErrorCode::Internal, "lab-fault", lang));
    }
    if let OfferedPackages::Set(blobs) = &request.packages {
        if blobs.is_empty() {
            return Err(ProvisionError::new(
                ErrorCode::PackageInvalid,
                "count",
                lang,
            ));
        }
    }
    Ok(())
}

async fn drive(
    request: &InstallRequest,
    secrets: &Secrets,
    package: &Package,
    advertise: Ipv4Addr,
    session: &mut Session,
    stage: &str,
    name: Option<&str>,
) -> Result<Outcome, ProvisionError> {
    let script = format!("{stage}/install-own-server.py");
    let binary = format!("{stage}/aegis-server");
    let installer_sha256 = package::sha256_hex(&package.installer);
    session.upload(&script, "0700", &package.installer).await?;
    cancelled(request)?;
    progress(request, Stage::Checking)?;
    let mut proved = false;
    let mut facts = probe_facts(
        session,
        &script,
        &installer_sha256,
        secrets,
        request.lang,
        &mut proved,
    )
    .await?;
    let mut plan = choose_plan(request, secrets, &facts, package).await?;
    // A partial install is checked after its rollback, below: its own relay
    // may still hold the port until then.
    if matches!(plan, Plan::Install | Plan::Update) {
        preflight::require_quic_port_free(
            &facts,
            request.relay_port,
            resolve_offer(request.carriers, plan_decision(plan), &facts).carriers,
            request.lang,
        )?;
    }
    if request.invite_only && !matches!(plan, Plan::Update | Plan::Reuse) {
        return Err(ProvisionError::new(
            ErrorCode::ExistingChoiceRequired,
            "not_installed",
            request.lang,
        ));
    }
    let mode = facts.sudo;
    if mode == SudoMode::NeedsPassword && !proved {
        let password = secrets.password.as_ref().ok_or_else(|| {
            ProvisionError::new(ErrorCode::SudoPasswordRequired, "", request.lang)
        })?;
        prove_sudo(session, password.expose(), request.lang).await?;
    }
    // Privileged read-only admission, before journal recovery, apt or materials.
    // The initial facts probe runs as the SSH user and cannot inspect sshd fds.
    if !matches!(plan, Plan::Reuse) {
        run_remote(
            session,
            mode,
            &script,
            &installer_sha256,
            &[
                "preflight".into(),
                "admit".into(),
                package.manifest.registry_format.clone(),
            ],
            secrets,
            b"",
            Duration::from_secs(OWN_SERVER_ADMIT_SECONDS),
            request.lang,
            false,
        )
        .await?;
    }
    // A crashed update leaves its journal next to a finished state. Append
    // would replay that journal and overwrite its binary backup. Roll it
    // back first; the previous server stays installed.
    if facts.open_journal && matches!(plan, Plan::Update) {
        run_remote(
            session,
            mode,
            &script,
            &installer_sha256,
            &["rollback".into()],
            secrets,
            b"",
            Duration::from_secs(OWN_SERVER_COMMIT_SECONDS),
            request.lang,
            false,
        )
        .await?;
        facts = probe_facts(
            session,
            &script,
            &installer_sha256,
            secrets,
            request.lang,
            &mut proved,
        )
        .await?;
        if facts.open_journal || !matches!(facts.existing, Some(ExistingKind::Own { .. })) {
            return Err(ProvisionError::new(
                ErrorCode::ForeignJournal,
                "journal",
                request.lang,
            ));
        }
    }
    if matches!(plan, Plan::RollbackThenInstall) {
        cancelled(request)?;
        run_remote(
            session,
            mode,
            &script,
            &installer_sha256,
            &["rollback".into()],
            secrets,
            b"",
            Duration::from_secs(OWN_SERVER_COMMIT_SECONDS),
            request.lang,
            false,
        )
        .await?;
        facts = probe_facts(
            session,
            &script,
            &installer_sha256,
            secrets,
            request.lang,
            &mut proved,
        )
        .await?;
        plan = choose_plan(request, secrets, &facts, package).await?;
        if plan != Plan::Install {
            return Err(ProvisionError::new(
                ErrorCode::RemoteFailed,
                "rollback",
                request.lang,
            ));
        }
        preflight::require_quic_port_free(
            &facts,
            request.relay_port,
            resolve_offer(request.carriers, "install", &facts).carriers,
            request.lang,
        )?;
    }
    let decision = plan_decision(plan);
    let checked_update = update_precheck::prepare(update_precheck::Context {
        request,
        secrets,
        session,
        mode,
        script: &script,
        installer_sha256: &installer_sha256,
        registry_format: &package.manifest.registry_format,
        facts: &facts,
        advertise,
        decision,
    })
    .await?;
    if let Some(checked) = &checked_update {
        session.upload(&binary, "0700", &package.server).await?;
        run_remote(
            session,
            mode,
            &script,
            &installer_sha256,
            &[
                "preflight".into(),
                "admit".into(),
                package.manifest.registry_format.clone(),
                binary.clone(),
                package.manifest.server_sha256.clone(),
                package.manifest.arch.clone(),
                advertise.to_string(),
                checked.bundle_digest.clone(),
            ],
            secrets,
            b"",
            Duration::from_secs(340),
            request.lang,
            false,
        )
        .await?;
    }
    if plan != Plan::Reuse && !facts.nft {
        // Apt runs only after the read-only admission and the kernel's own
        // answer that no packet filter exists, and before the server binary
        // is installed. Distro packages are not part of the AEGIS
        // journal, so a later rollback does not remove nftables.
        progress(request, Stage::Installing)?;
        firewall_probe::require_empty_kernel(
            session,
            mode,
            package,
            &binary,
            secrets,
            request.lang,
        )
        .await?;
        run_remote(
            session,
            mode,
            &script,
            &installer_sha256,
            &["ensure-firewall".into(), "kernel-empty".into()],
            secrets,
            b"",
            Duration::from_secs(firewall_probe::ENSURE_FIREWALL_SECONDS),
            request.lang,
            false,
        )
        .await?;
        facts = probe_facts(
            session,
            &script,
            &installer_sha256,
            secrets,
            request.lang,
            &mut proved,
        )
        .await?;
        if !facts.nft {
            return Err(ProvisionError::new(
                ErrorCode::PackagesUnavailable,
                "nftables",
                request.lang,
            ));
        }
    }
    cancelled(request)?;
    // Recovery and H's read-only profile check precede L's durable P0 capture.
    // Only the signed staged candidate is uploaded, not the installed BIN.
    let preserved_profile = if decision != "reuse" {
        package_guard::require_preserving_offer(request, &facts, plan)?;
        let saved = package_guard::prepare(
            session,
            mode,
            package,
            &binary,
            secrets,
            request,
            &advertise.to_string(),
        )
        .await?;
        if let Some(checked) = &checked_update {
            let exact = saved.as_ref().ok_or_else(|| {
                ProvisionError::new(
                    ErrorCode::PackageSignature,
                    "update requires saved P0",
                    request.lang,
                )
            })?;
            if exact.profile != checked.profile
                || profile::profile_digest(&exact.profile, &exact.ca) != checked.bundle_digest
            {
                return Err(ProvisionError::new(
                    ErrorCode::PackageSignature,
                    "P0 changed between precheck and owner capture; existing server untouched",
                    request.lang,
                ));
            }
        }
        saved
    } else {
        None
    };
    progress(request, Stage::Installing)?;
    let mut run_id = String::new();
    let mut certificate_materials = serde_json::Value::Null;
    let ca_for_profile = if decision == "reuse" {
        Vec::new()
    } else {
        // package_guard::prepare already uploaded/admitted this exact candidate.
        cancelled(request)?;
        let materials = run_remote(
            session,
            mode,
            &script,
            &installer_sha256,
            &[
                "materials".into(),
                binary.clone(),
                package.manifest.server_sha256.clone(),
                package.manifest.arch.clone(),
                advertise.to_string(),
                decision.into(),
                package.manifest.registry_format.clone(),
                checked_update
                    .as_ref()
                    .map(|checked| checked.bundle_digest.clone())
                    .unwrap_or_default(),
            ],
            secrets,
            b"",
            Duration::from_secs(OWN_SERVER_MATERIALS_SECONDS),
            request.lang,
            false,
        )
        .await?;
        run_id = materials_run_id(&materials, request.lang)?;
        let ca = decode_b64(field(&materials, "ca_pem_b64")?, request.lang)?;
        certificate_materials = materials;
        ca
    };
    progress(request, Stage::Configuring)?;
    let device_id = owner_profile::device_id(request)?;
    let (mut profile, _) = owner_profile::prepare(
        request,
        advertise,
        decision,
        facts,
        preserved_profile,
        ca_for_profile.clone(),
    )?;
    if decision != "reuse" {
        profile = crate::certificate_names::bind_profile(
            profile,
            &certificate_materials,
            decision,
            request.lang,
        )?;
        if let Some(checked) = &checked_update {
            if profile != checked.profile
                || profile::profile_digest(&profile, &ca_for_profile) != checked.bundle_digest
            {
                return Err(ProvisionError::new(
                    ErrorCode::RemoteFailed,
                    "owner P0 changed after materials; recovery required",
                    request.lang,
                ));
            }
        }
    }
    let digest = if decision == "reuse" {
        String::new()
    } else {
        profile::profile_digest(&profile, &ca_for_profile)
    };
    progress(request, Stage::Enrolling)?;
    cancelled(request)?;
    let mut body = commit_body(
        request,
        &package.manifest.server_sha256,
        &package.manifest.registry_format,
        advertise,
        decision,
        &device_id,
        &digest,
        &profile,
        &run_id,
    );
    if decision != "reuse" {
        if let Some(fault) = lab_fault_to_send(request) {
            body["lab_fault"] = serde_json::Value::String(fault.to_owned());
        }
    }
    body["defer_invitation"] = true.into();
    let payload = serde_json::to_vec(&body)
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "commit", request.lang))?;
    let commit = run_remote(
        session,
        mode,
        &script,
        &installer_sha256,
        &["commit".into()],
        secrets,
        &payload,
        Duration::from_secs(OWN_SERVER_COMMIT_SECONDS),
        request.lang,
        body.get("lab_fault").is_some(),
    )
    .await
    .map_err(|error| commit_outcome_unknown(error, request.lang))?;
    if decision != "reuse" {
        package_guard::commit(session, mode, package, &binary, secrets, request.lang).await?;
    }
    let profile_out = decode_b64(field(&commit, "profile_b64")?, request.lang)?;
    let ca_out = decode_b64(field(&commit, "ca_pem_b64")?, request.lang)?;
    let offered = ProfileOffer::of_profile(&profile_out);
    let outcome = Outcome {
        fingerprint: session.fingerprint(),
        device_id: field(&commit, "device_id").unwrap_or_else(|_| device_id.clone()),
        digest: field(&commit, "digest").unwrap_or(digest),
        advertise: field(&commit, "advertise").unwrap_or_else(|_| advertise.to_string()),
        relay_port: number(&commit, "relay_port", request.relay_port),
        enroll_port: number(&commit, "enroll_port", request.enroll_port),
        product_mode: field(&commit, "product_mode")
            .unwrap_or_else(|_| request.product_mode.as_str().to_owned()),
        decision: field(&commit, "decision").unwrap_or_else(|_| decision.to_owned()),
        carriers: offered.carriers.as_str().to_owned(),
        macos_packet: offered.macos_packet,
        profile: profile_out,
        ca_pem: ca_out,
        invitation: SecretString::new(String::new()),
        completion_warning: None,
    };
    // A binary with --defer-start enables the leaf here. An older binary waits
    // until the invitation hash is recorded, then the same no-flag call starts it.
    let (mut outcome, leaf) =
        owner_label::enable_leaf_before_invite(session, request, secrets, outcome).await?;
    let local_invitation = local_invitation::LocalInvitation::new(request.lang).map_err(|_| {
        ProvisionError::new(
            ErrorCode::CommitApplied,
            format!("invite_missing:{decision}:"),
            request.lang,
        )
    })?;
    body["decision"] = "reuse".into();
    body["defer_invitation"] = false.into();
    body["device_name"] = serde_json::json!(name);
    body["auto_created"] = request.device_id.is_empty().into();
    local_invitation.attach(&mut body);
    let payload = serde_json::to_vec(&body).map_err(|_| {
        ProvisionError::new(
            ErrorCode::CommitApplied,
            format!("invite_missing:{decision}:"),
            request.lang,
        )
    })?;
    let manual = || {
        ProvisionError::new(
            ErrorCode::CommitApplied,
            format!("invite_manual:{decision}:{device_id}"),
            request.lang,
        )
    };
    let issued = match run_remote_stderr(
        session,
        mode,
        &script,
        &installer_sha256,
        &["commit".into()],
        secrets,
        &payload,
        Duration::from_secs(OWN_SERVER_COMMIT_SECONDS),
        request.lang,
        false,
    )
    .await
    {
        Ok(issued) => issued,
        Err((error, stderr)) => {
            if let Some(warning) = owner_label::timer_warning_from(&stderr) {
                outcome.completion_warning = Some(warning.to_owned());
                local_invitation.registered_ack()
            } else {
                return Err(invite_commit_error::manual_invitation(
                    decision, &device_id, &stderr, &error,
                ));
            }
        }
    };
    if issued["ok"] != true {
        return Err(if issued["invitation_cancelled"] == true {
            ProvisionError::new(
                ErrorCode::CommitApplied,
                format!("invite_cancelled:{decision}:{device_id}"),
                request.lang,
            )
        } else {
            manual()
        });
    }
    outcome.invitation = local_invitation
        .finish(&issued, request.lang)
        .map_err(|_| manual())?;
    // After the installer has released its lock. A deferred binary already
    // enabled the timer; a failure there still leaves the next boot. An older
    // binary's only call is this one, so its failure stays on the receipt.
    if let Some(warning) =
        owner_label::start_leaf_after_invite(session, request, secrets, leaf).await
    {
        if outcome.completion_warning.is_none() {
            outcome.completion_warning = Some(warning.to_owned());
        }
    }
    Ok(outcome)
}

fn plan_decision(plan: Plan) -> &'static str {
    match plan {
        Plan::Update => "update",
        Plan::Reuse => "reuse",
        Plan::Install | Plan::RollbackThenInstall => "install",
    }
}

/// What this run writes into the profile.
///
/// Fresh installs use the explicit/current offer. Updates preserve the installed
/// offer; an explicit carrier is only an equality assertion, checked before
/// materials. Changing an authority-pinned profile requires lifecycle transition.
/// An update keeps what the installed profile
/// offers: the enrollment authority pins the profile digest, so a changed
/// profile would stop the renewal of every device enrolled on the old one
/// until it joins again with a new invitation. A server installed before
/// QUIC records nothing and offers TCP only; one installed before the
/// section records nothing and keeps a profile without it.
fn resolve_offer(requested: Option<Carriers>, decision: &str, facts: &Facts) -> ProfileOffer {
    match (requested, decision, &facts.existing) {
        (
            _,
            "update",
            Some(ExistingKind::Own {
                quic, macos_packet, ..
            }),
        ) => ProfileOffer {
            carriers: if *quic {
                Carriers::Quic
            } else {
                Carriers::TcpOnly
            },
            macos_packet: *macos_packet,
        },
        (Some(carriers), _, _) => ProfileOffer::current(carriers),
        _ => ProfileOffer::current(Carriers::Quic),
    }
}

/// The id the installer's materials gave this client run. Commit presents
/// it; a run that another client superseded in between is refused there.
fn materials_run_id(materials: &serde_json::Value, lang: Lang) -> Result<String, ProvisionError> {
    match materials.get("run_id").and_then(|value| value.as_str()) {
        Some(id)
            if id.len() == 32
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) =>
        {
            Ok(id.to_owned())
        }
        _ => Err(ProvisionError::new(ErrorCode::RemoteFailed, "run_id", lang)),
    }
}

#[allow(clippy::too_many_arguments)]
fn commit_body(
    request: &InstallRequest,
    binary_sha256: &str,
    registry_format: &str,
    advertise: Ipv4Addr,
    decision: &str,
    device_id: &str,
    digest: &str,
    profile: &[u8],
    run_id: &str,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "advertise": advertise.to_string(),
        "binary_sha256": binary_sha256,
        "registry_format": registry_format,
        "decision": decision,
        "device_id": device_id,
        "digest": digest,
        "enroll_port": request.enroll_port,
        "product_mode": request.product_mode.as_str(),
        "profile_b64": base64::engine::general_purpose::STANDARD.encode(profile),
        "relay_port": request.relay_port,
        "ssh_port": request.port
    });
    if decision != "reuse" {
        body["run_id"] = serde_json::Value::String(run_id.to_owned());
    }
    body
}

/// Facts from the SSH user, rerun under sudo when that user could not look
/// inside the state directory. A user without sudo gets the same typed
/// refusal as for the install itself.
async fn probe_facts(
    session: &mut Session,
    script: &str,
    installer_sha256: &str,
    secrets: &Secrets,
    lang: Lang,
    proved: &mut bool,
) -> Result<Facts, ProvisionError> {
    let facts = preflight(session, script, installer_sha256, lang).await?;
    let Some(mode) = privileged_facts_mode(&facts, secrets.password.is_some(), lang)? else {
        return Ok(facts);
    };
    if mode == SudoMode::NeedsPassword && !*proved {
        let password = secrets
            .password
            .as_ref()
            .ok_or_else(|| ProvisionError::new(ErrorCode::SudoPasswordRequired, "", lang))?;
        prove_sudo(session, password.expose(), lang).await?;
        *proved = true;
    }
    let stdout = run_remote(
        session,
        mode,
        script,
        installer_sha256,
        &["preflight".into()],
        secrets,
        b"",
        Duration::from_secs(OWN_SERVER_FACTS_SECONDS),
        lang,
        false,
    )
    .await?;
    let privileged: Facts = serde_json::from_value(stdout)
        .map_err(|_| ProvisionError::new(ErrorCode::RemoteFailed, "facts", lang))?;
    merge_privileged_facts(&facts, privileged, lang)
}

/// How to rerun the facts probe, or `None` when the first one could see.
fn privileged_facts_mode(
    facts: &Facts,
    has_password: bool,
    lang: Lang,
) -> Result<Option<SudoMode>, ProvisionError> {
    if !matches!(facts.existing, Some(ExistingKind::NeedsPrivilegedProbe)) {
        return Ok(None);
    }
    match facts.sudo {
        SudoMode::Passwordless => Ok(Some(SudoMode::Passwordless)),
        SudoMode::NeedsPassword if has_password => Ok(Some(SudoMode::NeedsPassword)),
        SudoMode::NeedsPassword => Err(ProvisionError::new(
            ErrorCode::SudoPasswordRequired,
            "",
            lang,
        )),
        SudoMode::No => Err(ProvisionError::new(ErrorCode::SudoRequired, "", lang)),
        // root reads everything; a root probe that could not is broken.
        SudoMode::Root => Err(ProvisionError::new(ErrorCode::RemoteFailed, "facts", lang)),
    }
}

/// The privileged probe decides what is installed; the SSH user's own sudo
/// mode and uid still decide how every later command runs.
fn merge_privileged_facts(
    unprivileged: &Facts,
    mut privileged: Facts,
    lang: Lang,
) -> Result<Facts, ProvisionError> {
    if matches!(
        privileged.existing,
        Some(ExistingKind::NeedsPrivilegedProbe)
    ) {
        return Err(ProvisionError::new(ErrorCode::RemoteFailed, "facts", lang));
    }
    privileged.sudo = unprivileged.sudo;
    privileged.uid = unprivileged.uid;
    Ok(privileged)
}

async fn prove_sudo(
    session: &mut Session,
    password: &str,
    lang: Lang,
) -> Result<(), ProvisionError> {
    let prepared = ssh::sudo_probe(password)?;
    let output = session
        .exec(&prepared.command, &prepared.stdin, ssh::SHORT_COMMAND)
        .await?;
    sudo_probe_status(output.status, &output.stderr, password, lang)
}

fn sudo_probe_status(
    status: u32,
    stderr: &[u8],
    _password: &str,
    lang: Lang,
) -> Result<(), ProvisionError> {
    if status == 0 {
        return Ok(());
    }
    Err(match sudo_reply::probe_refusal(stderr) {
        Some(SudoRefusal::Forbidden) => ProvisionError::new(ErrorCode::SudoRequired, "", lang),
        Some(SudoRefusal::Password) => ProvisionError::new(ErrorCode::SudoFailed, "", lang),
        None => ProvisionError::new(ErrorCode::SudoFailed, "sudo probe failed", lang),
    })
}

fn number(value: &serde_json::Value, key: &str, fallback: u16) -> u16 {
    value
        .get(key)
        .and_then(|item| item.as_u64())
        .and_then(|item| u16::try_from(item).ok())
        .unwrap_or(fallback)
}

fn field(value: &serde_json::Value, key: &str) -> Result<String, ProvisionError> {
    value
        .get(key)
        .and_then(|item| item.as_str())
        .map(str::to_owned)
        .ok_or_else(|| ProvisionError::new(ErrorCode::RemoteFailed, key, Lang::En))
}

fn decode_b64(value: String, lang: Lang) -> Result<Vec<u8>, ProvisionError> {
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|_| ProvisionError::new(ErrorCode::RemoteFailed, "base64", lang))
}

async fn preflight(
    session: &mut Session,
    script: &str,
    installer_sha256: &str,
    lang: Lang,
) -> Result<Facts, ProvisionError> {
    let stdout = run_remote(
        session,
        SudoMode::Root,
        script,
        installer_sha256,
        &["preflight".into()],
        &Secrets {
            password: None,
            identity_pem: None,
            passphrase: None,
        },
        b"",
        Duration::from_secs(OWN_SERVER_FACTS_SECONDS),
        lang,
        false,
    )
    .await?;
    serde_json::from_value(stdout)
        .map_err(|_| ProvisionError::new(ErrorCode::RemoteFailed, "facts", lang))
}

async fn choose_plan(
    request: &InstallRequest,
    secrets: &Secrets,
    facts: &Facts,
    package: &Package,
) -> Result<Plan, ProvisionError> {
    let arch: &'static str = match package.manifest.arch.as_str() {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        _ => {
            return Err(ProvisionError::new(
                ErrorCode::PackageArch,
                "",
                request.lang,
            ))
        }
    };
    let intent = if request.existing == ExistingIntent::Ask {
        if let Some(ExistingKind::Own { .. }) = &facts.existing {
            let Some(callback) = request.choose_existing.clone() else {
                return Err(ProvisionError::new(
                    ErrorCode::ExistingChoiceRequired,
                    "",
                    request.lang,
                ));
            };
            let kind = facts.existing.clone().expect("own install");
            let choice = tokio::task::spawn_blocking(move || callback(&kind))
                .await
                .map_err(|_| ProvisionError::new(ErrorCode::Internal, "choice", request.lang))?;
            match choice {
                Choice::Update => ExistingIntent::Update,
                Choice::Reuse => ExistingIntent::Reuse,
                Choice::Cancel => {
                    return Err(ProvisionError::new(
                        ErrorCode::ExistingCancelled,
                        "",
                        request.lang,
                    ));
                }
            }
        } else {
            ExistingIntent::Ask
        }
    } else {
        request.existing
    };
    let want = Want {
        arch,
        relay_port: request.relay_port,
        enroll_port: request.enroll_port,
        auth: if secrets.identity_pem.is_some() {
            AuthKind::Key
        } else {
            AuthKind::Password
        },
        has_password: secrets.password.is_some(),
        required_free: preflight::required_free(package.server.len() as u64),
        lang: request.lang,
    };
    preflight::admit(facts, want, intent, |_| Choice::Cancel)
}

#[allow(clippy::too_many_arguments)]
async fn run_remote(
    session: &mut Session,
    mode: SudoMode,
    script: &str,
    installer_sha256: &str,
    args: &[String],
    secrets: &Secrets,
    payload: &[u8],
    limit: Duration,
    lang: Lang,
    lab: bool,
) -> Result<serde_json::Value, ProvisionError> {
    run_remote_stderr(
        session,
        mode,
        script,
        installer_sha256,
        args,
        secrets,
        payload,
        limit,
        lang,
        lab,
    )
    .await
    .map_err(|(error, _stderr)| error)
}

#[allow(clippy::too_many_arguments)]
async fn run_remote_stderr(
    session: &mut Session,
    mode: SudoMode,
    script: &str,
    installer_sha256: &str,
    args: &[String],
    secrets: &Secrets,
    payload: &[u8],
    limit: Duration,
    lang: Lang,
    lab: bool,
) -> Result<serde_json::Value, (ProvisionError, Vec<u8>)> {
    let password = secrets.password.as_ref().map(|value| value.expose());
    let prepared = ssh::privileged(mode, script, installer_sha256, args, password, payload, lab)
        .map_err(|error| (error, Vec::new()))?;
    let output = session
        .exec(&prepared.command, &prepared.stdin, limit)
        .await
        .map_err(|error| (error, Vec::new()))?;
    parse_reply(
        output.status,
        &output.stdout,
        &output.stderr,
        mode == SudoMode::NeedsPassword,
        password,
        lang,
    )
    .map_err(|error| (error, output.stderr.to_vec()))
}

async fn cleanup(session: &mut Session, stage: &str) -> Result<(), ProvisionError> {
    if !stage.starts_with("/tmp/aegis-own-stage-") {
        return Ok(());
    }
    let command = format!("rm -rf {}", ssh::shell_quote(stage)?);
    let _ = session.exec(&command, &[], Duration::from_secs(20)).await;
    Ok(())
}

fn stage_dir() -> Result<String, ProvisionError> {
    let mut bytes = [0u8; 8];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "stage", Lang::En))?;
    Ok(format!("/tmp/aegis-own-stage-{}", hex::encode(bytes)))
}

fn lab_fault_to_send(request: &InstallRequest) -> Option<&str> {
    let fault = request.lab_fault.as_deref()?;
    if !accepted_lab_fault(fault) {
        return None;
    }
    match std::env::var("AEGIS_OWN_LAB") {
        Ok(value) if value == "1" => Some(fault),
        _ => None,
    }
}

fn ssh_dial_host(host: &str, resolved: Ipv4Addr) -> String {
    if host.parse::<Ipv4Addr>().is_ok() {
        host.to_owned()
    } else {
        resolved.to_string()
    }
}

async fn connection_target(request: &InstallRequest) -> Result<(Ipv4Addr, String), ProvisionError> {
    if let Some(address) = request.advertise {
        if !usable_address(address) {
            return Err(ProvisionError::new(
                ErrorCode::BadPort,
                "advertise",
                request.lang,
            ));
        }
    }
    let resolved = if let Ok(address) = request.host.parse::<Ipv4Addr>() {
        if !usable_address(address) {
            return Err(ProvisionError::new(
                ErrorCode::BadPort,
                "advertise",
                request.lang,
            ));
        }
        address
    } else {
        let mut looked = tokio::net::lookup_host((request.host.as_str(), request.port))
            .await
            .map_err(|_| ProvisionError::new(ErrorCode::ConnectFailed, "dns", request.lang))?;
        looked
            .find_map(|address| match address.ip() {
                IpAddr::V4(ip) if usable_address(ip) => Some(ip),
                _ => None,
            })
            .ok_or_else(|| ProvisionError::new(ErrorCode::BadPort, "ipv4", request.lang))?
    };
    let advertise = request.advertise.unwrap_or(resolved);
    Ok((advertise, ssh_dial_host(&request.host, resolved)))
}

fn cancelled(request: &InstallRequest) -> Result<(), ProvisionError> {
    if request
        .cancel
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::Acquire))
    {
        return Err(ProvisionError::new(
            ErrorCode::ExistingCancelled,
            "",
            request.lang,
        ));
    }
    Ok(())
}

fn progress(request: &InstallRequest, stage: Stage) -> Result<(), ProvisionError> {
    cancelled(request)?;
    if let Some(callback) = &request.on_progress {
        callback(stage, stage_title(stage, request.lang));
    }
    Ok(())
}

fn blocking_runtime(lang: Lang) -> Result<tokio::runtime::Runtime, ProvisionError> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "runtime", lang))
}

pub fn install_blocking(request: &mut InstallRequest) -> Result<Outcome, ProvisionError> {
    blocking_runtime(request.lang)?.block_on(install(request))
}

pub fn install_set_blocking(request: &mut InstallRequest) -> Result<Outcome, ProvisionError> {
    blocking_runtime(request.lang)?.block_on(install_set(request))
}

pub fn remove_blocking(request: &mut InstallRequest) -> Result<(), ProvisionError> {
    blocking_runtime(request.lang)?.block_on(remove_remote(request))
}

pub fn write_outcome(directory: &Path, outcome: &Outcome) -> Result<(), ProvisionError> {
    fs::create_dir_all(directory)
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "outdir", Lang::En))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(directory, fs::Permissions::from_mode(0o700));
    }
    let bundle = directory.join("bundle");
    fs::create_dir_all(&bundle)
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "bundle", Lang::En))?;
    write_file(&bundle.join("bundle.json"), &outcome.profile, 0o644)?;
    write_file(&bundle.join("outer-ca.pem"), &outcome.ca_pem, 0o644)?;
    write_file(&bundle.join("inner-ca.pem"), &outcome.ca_pem, 0o644)?;
    write_file(&bundle.join("device-ca.pem"), &outcome.ca_pem, 0o644)?;
    write_file(
        directory.join("invitation").as_path(),
        outcome.invitation.expose().as_bytes(),
        0o600,
    )?;
    let mut public = serde_json::json!({
        "advertise": outcome.advertise,
        "carriers": outcome.carriers,
        "decision": outcome.decision,
        "device_id": outcome.device_id,
        "digest": outcome.digest,
        "enroll_port": outcome.enroll_port,
        "fingerprint": outcome.fingerprint,
        "macos_packet": outcome.macos_packet,
        "product_mode": outcome.product_mode,
        "relay_port": outcome.relay_port
    });
    if let Some(warning) = &outcome.completion_warning {
        public["completion_warning"] = serde_json::Value::String(warning.clone());
    }
    let bytes = serde_json::to_vec_pretty(&public)
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "result", Lang::En))?;
    write_file(&directory.join("result.json"), &bytes, 0o644)?;
    crate::invitation_file::write(directory, outcome)
}

fn write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), ProvisionError> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options
        .open(path)
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "write", Lang::En))?;
    file.write_all(bytes)
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "write", Lang::En))?;
    Ok(())
}

pub async fn remove_remote(request: &mut InstallRequest) -> Result<(), ProvisionError> {
    remove_remote_with_warnings(request).await.map(|_| ())
}

/// Remove the server and retain non-fatal firewall cleanup warnings.
pub async fn remove_remote_with_warnings(
    request: &mut InstallRequest,
) -> Result<Vec<String>, ProvisionError> {
    let mut secrets = Secrets {
        password: request.password.take(),
        identity_pem: request.identity_pem.take(),
        passphrase: request.passphrase.take(),
    };
    let result = remove_with(request, &secrets).await;
    secrets.wipe();
    result
}

async fn remove_with(
    request: &InstallRequest,
    secrets: &Secrets,
) -> Result<Vec<String>, ProvisionError> {
    validate(request, secrets)?;
    cancelled(request)?;
    let private_key = match &secrets.identity_pem {
        Some(pem) => Some(decode_identity(
            pem.expose(),
            secrets.passphrase.as_ref().map(|value| value.expose()),
            request.lang,
        )?),
        None => None,
    };
    let (_advertise, dial) = connection_target(request).await?;
    let pinned = hostkey::pinned_host_key(request.fingerprint.as_deref(), request.lang)?;
    let mut session = Session::connect(
        &dial,
        request.port,
        pinned,
        request.confirm_host_key.clone(),
        request.lang,
    )
    .await?;
    let authed = if let Some(key) = private_key {
        session.auth_key(&request.user, key).await
    } else {
        let password = secrets
            .password
            .as_ref()
            .ok_or_else(|| ProvisionError::new(ErrorCode::AuthMissing, "", request.lang))?;
        session
            .auth_password(&request.user, password.expose())
            .await
    };
    if let Err(error) = authed {
        session.close().await;
        return Err(error);
    }
    let stage = stage_dir()?;
    let script = format!("{stage}/install-own-server.py");
    let installer_sha256 = package::sha256_hex(INSTALLER_SOURCE.as_bytes());
    let uploaded = session
        .upload(&script, "0700", INSTALLER_SOURCE.as_bytes())
        .await;
    let removed = match uploaded {
        Ok(()) => {
            let mut proved = false;
            let facts = probe_facts(
                &mut session,
                &script,
                &installer_sha256,
                secrets,
                request.lang,
                &mut proved,
            )
            .await?;
            cancelled(request)?;
            run_remote(
                &mut session,
                facts.sudo,
                &script,
                &installer_sha256,
                &["remove".into(), "confirm".into()],
                secrets,
                b"",
                Duration::from_secs(OWN_SERVER_REMOVE_SECONDS),
                request.lang,
                false,
            )
            .await
            .map(|payload| removal_warnings(&payload))
        }
        Err(error) => Err(error),
    };
    let _ = cleanup(&mut session, &stage).await;
    session.close().await;
    removed
}

fn removal_warnings(payload: &serde_json::Value) -> Vec<String> {
    payload
        .get("warnings")
        .and_then(|value| value.as_array())
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_str())
        .take(16)
        .map(crate::text::bound_detail)
        .collect()
}

#[cfg(test)]
#[path = "install_tests.rs"]
mod tests;
