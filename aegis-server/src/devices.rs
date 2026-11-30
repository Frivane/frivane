//! Offline enrollment commands; no HTTP surface or daemon access to CA/device keys.
use aegis_core::secure_channel::{
    ca_transition::CaTransition,
    enrollment,
    registry::{
        self, DeviceRegistry, InvitationPurpose, InvitationRecord,
        RegistryTransaction as Transaction,
    },
};
use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

mod cohort;
mod generation;
use generation::advance;
mod invitation_hash;

#[derive(Debug, Args)]
pub struct DeviceArgs {
    #[arg(long)]
    pub registry: PathBuf,
    #[command(subcommand)]
    pub command: DeviceCommand,
}

#[derive(Debug, Subcommand)]
pub enum DeviceCommand {
    /// Register a client-retained token's SHA-256 from stdin; no token output.
    RegisterInviteHash(invitation_hash::RegisterArgs),
    /// Create an empty authorization registry in an operator-owned directory.
    Init,
    /// Issue an expiring single-use invitation into a new private file.
    Invite {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        token_out: PathBuf,
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
        /// Bind this new-device invitation to one signed public bundle digest.
        #[arg(long)]
        expected_profile_sha256: Option<String>,
        /// Operator-owned exact-bundle Chrome cohort plan.
        #[arg(long, conflicts_with = "expected_profile_sha256")]
        cohort_plan: Option<PathBuf>,
    },
    /// Authorize one replacement certificate for a non-revoked device identity.
    RotateInvite {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        token_out: PathBuf,
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
    },
    /// Withdraw this rotation's unconsumed invitations at a newer generation.
    /// The durable floor only moves forward, under the ordinary registry lock.
    CompensateRotation {
        #[arg(long)]
        manifest: PathBuf,
    },
    /// Sign the predecessor-CA statement that lets an old device renew onto this CA.
    /// Does not read or write the registry. The registry flag is accepted because
    /// every device command carries it.
    SignCaTransition {
        #[arg(long)]
        predecessor_ca: PathBuf,
        #[arg(long)]
        predecessor_key: PathBuf,
        #[arg(long)]
        successor_ca: PathBuf,
        #[arg(long)]
        predecessor_profile: String,
        #[arg(long)]
        successor_profile: String,
        #[arg(long)]
        not_before: u64,
        #[arg(long)]
        not_after: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a client-generated CSR and consume an invitation while signing.
    Issue {
        #[arg(long)]
        csr: PathBuf,
        #[arg(long)]
        invitation_file: PathBuf,
        #[arg(long)]
        ca_cert: PathBuf,
        #[arg(long)]
        ca_key: PathBuf,
        #[arg(long)]
        certificate_out: PathBuf,
        #[arg(
            long,
            default_value_t = aegis_core::secure_channel::enrollment::DEFAULT_DEVICE_CERTIFICATE_LIFETIME_SECS
        )]
        lifetime_secs: u64,
    },
    /// Revoke one device; running relays close its existing authorized sessions.
    Revoke {
        #[arg(long)]
        device_id: String,
    },
    /// Permanently cancel one enrollment; publication/live ACK remain separate.
    CancelEnrollment {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        authority_config: PathBuf,
        /// Required for any already-published certificate; never adopt a prior ID.
        #[arg(long)]
        expected_certificate_sha256: Option<String>,
    },
    /// Inspect an exact cancellation target under an existing read-only lock.
    InspectCancellation {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        authority_config: PathBuf,
    },
    /// Cancel one inspected selection; a stale selection refuses without retry.
    CancelSelectedEnrollment {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        authority_config: PathBuf,
        #[arg(long)]
        expected_certificate_sha256: Option<String>,
        #[arg(long)]
        selection_sha256: String,
    },
    /// Apply a trusted authorization snapshot without decreasing its generation.
    ApplySnapshot {
        #[arg(long)]
        input: PathBuf,
    },
    /// Refresh policy validity or explicitly migrate a legacy registry.
    RefreshRegistry {
        #[arg(long, default_value_t = registry::DEFAULT_POLICY_TTL_SECS)]
        ttl_secs: u64,
    },
    /// Read generation, devices and aggregate invitation counts, without tokens.
    Status,
}

pub fn run(args: DeviceArgs) -> Result<()> {
    match args.command {
        DeviceCommand::RegisterInviteHash(register) => {
            invitation_hash::run(&args.registry, register)?
        }
        DeviceCommand::Init => {
            initialize(&args.registry)?;
            println!("device registry initialized");
        }
        DeviceCommand::Invite {
            device_id,
            token_out,
            ttl_secs,
            expected_profile_sha256,
            cohort_plan,
        } => {
            let now = registry::unix_now()?;
            if let Some(plan) = cohort_plan {
                invite_with_chrome_cohort_plan(
                    &args.registry,
                    &device_id,
                    &token_out,
                    ttl_secs,
                    now,
                    &plan,
                )?;
            } else {
                invite_with_expected_profile(
                    &args.registry,
                    &device_id,
                    &token_out,
                    ttl_secs,
                    now,
                    expected_profile_sha256.as_deref(),
                )?;
            }
            println!("single-use device invitation written");
        }
        DeviceCommand::RotateInvite {
            device_id,
            token_out,
            ttl_secs,
        } => {
            rotate_invite(
                &args.registry,
                &device_id,
                &token_out,
                ttl_secs,
                registry::unix_now()?,
            )?;
            println!("single-use rotation invitation written; current certificate remains authorized until issue commits or expires");
        }
        DeviceCommand::SignCaTransition {
            predecessor_ca,
            predecessor_key,
            successor_ca,
            predecessor_profile,
            successor_profile,
            not_before,
            not_after,
            out,
        } => {
            sign_ca_transition(
                &predecessor_ca,
                &predecessor_key,
                &successor_ca,
                &predecessor_profile,
                &successor_profile,
                not_before,
                not_after,
                &out,
            )?;
            println!("CA transition signed");
        }
        DeviceCommand::CompensateRotation { manifest } => {
            let outcome = compensate_rotation(&args.registry, &manifest)?;
            println!(
                "{}",
                serde_json::json!({
                    "generation": outcome.generation,
                    "withdrawn": outcome.withdrawn,
                    "floor_lowered": false,
                })
            );
        }
        DeviceCommand::Issue {
            csr,
            invitation_file,
            ca_cert,
            ca_key,
            certificate_out,
            lifetime_secs,
        } => {
            let record = issue(
                &args.registry,
                &csr,
                &invitation_file,
                &ca_cert,
                &ca_key,
                &certificate_out,
                lifetime_secs,
            )?;
            println!("{}", serde_json::to_string(&record)?);
        }
        DeviceCommand::Revoke { device_id } => {
            revoke(&args.registry, &device_id)?;
            println!("device revoked; relay reload must be observed separately");
        }
        DeviceCommand::CancelEnrollment {
            device_id,
            authority_config,
            expected_certificate_sha256,
        } => {
            crate::enrollment_service::cancel_enrollment(
                &authority_config,
                &args.registry,
                &device_id,
                expected_certificate_sha256.as_deref(),
            )?;
            println!("enrollment permanently cancelled; registry publication and live relay acknowledgement remain required");
        }
        DeviceCommand::InspectCancellation {
            device_id,
            authority_config,
        } => {
            let selection = crate::enrollment_service::inspect_cancellation(
                &authority_config,
                &args.registry,
                &device_id,
            )?;
            println!("{}", serde_json::to_string(&selection)?);
        }
        DeviceCommand::CancelSelectedEnrollment {
            device_id,
            authority_config,
            expected_certificate_sha256,
            selection_sha256,
        } => {
            let outcome = crate::enrollment_service::cancel_selected_enrollment(
                &authority_config,
                &args.registry,
                &device_id,
                expected_certificate_sha256.as_deref(),
                &selection_sha256,
            )?;
            println!("{}", serde_json::to_string(&outcome)?);
        }
        DeviceCommand::ApplySnapshot { input } => {
            registry::apply_snapshot(&args.registry, &input)
                .context("device registry snapshot application failed")?;
            println!("device registry snapshot applied; relay reload must be observed separately");
        }
        DeviceCommand::RefreshRegistry { ttl_secs } => {
            let registry = refresh_registry(&args.registry, ttl_secs)?;
            println!(
                "{}",
                serde_json::json!({"version": registry.version,
                    "generation": registry.generation, "validity": registry.validity})
            );
        }
        DeviceCommand::Status => {
            let registry = DeviceRegistry::load(&args.registry)?;
            let now = registry::unix_now()?;
            println!(
                "{}",
                serde_json::json!({"version":registry.version,"generation":registry.generation,
                "validity":registry.validity,"observed_at_unix_secs":now,"devices":registry.devices,
                "invitations": {"total":registry.invitations.len(), "active":registry.invitations.iter().filter(|i| !i.consumed && i.expires_unix_secs > now).count()}})
            );
        }
    }
    Ok(())
}

pub fn initialize(path: &Path) -> Result<()> {
    let transaction = Transaction::begin(path)?;
    let registry = DeviceRegistry::new(registry::unix_now()?, registry::DEFAULT_POLICY_TTL_SECS)?;
    transaction.save(path, &registry, true)?;
    Ok(())
}

pub fn refresh_registry(path: &Path, ttl_secs: u64) -> Result<DeviceRegistry> {
    refresh_registry_with_clock(path, ttl_secs, registry::unix_now)
}

fn refresh_registry_with_clock(
    path: &Path,
    ttl_secs: u64,
    clock: impl FnOnce() -> std::io::Result<u64>,
) -> Result<DeviceRegistry> {
    let transaction = Transaction::begin(path)?;
    let mut registry = transaction.load()?;
    registry.refresh_validity(clock()?, ttl_secs)?;
    transaction.save(path, &registry, false)?;
    Ok(registry)
}

pub fn invite(
    path: &Path,
    device_id: &str,
    token_out: &Path,
    ttl_secs: u64,
    now: u64,
) -> Result<()> {
    invite_with_expected_profile(path, device_id, token_out, ttl_secs, now, None)
}

/// Pin an invitation for a new device to an issuer's exact public bundle.
/// `None` keeps the legacy operator command and snapshot bytes unchanged.
pub fn invite_with_expected_profile(
    path: &Path,
    device_id: &str,
    token_out: &Path,
    ttl_secs: u64,
    now: u64,
    expected_profile_sha256: Option<&str>,
) -> Result<()> {
    invite_with_purpose(
        path,
        device_id,
        invitation_hash::Delivery::File(token_out),
        ttl_secs,
        now,
        false,
        InvitationProfile::Manual(expected_profile_sha256),
    )
}

/// Select an operator-approved Chrome cohort and persist its exact bundle
/// digest in a new-device invitation. No client-supplied profile is accepted.
pub fn invite_with_chrome_cohort_plan(
    path: &Path,
    device_id: &str,
    token_out: &Path,
    ttl_secs: u64,
    now: u64,
    plan_path: &Path,
) -> Result<()> {
    registry::validate_device_id(device_id)?;
    let selected = cohort::select_profile_digest(plan_path, path, device_id)?;
    invite_with_purpose(
        path,
        device_id,
        invitation_hash::Delivery::File(token_out),
        ttl_secs,
        now,
        false,
        InvitationProfile::Cohort(&selected),
    )
}

pub fn rotate_invite(
    path: &Path,
    device_id: &str,
    token_out: &Path,
    ttl_secs: u64,
    now: u64,
) -> Result<()> {
    invite_with_purpose(
        path,
        device_id,
        invitation_hash::Delivery::File(token_out),
        ttl_secs,
        now,
        true,
        InvitationProfile::Manual(None),
    )
}

enum InvitationProfile<'a> {
    Manual(Option<&'a str>),
    Cohort(&'a str),
}

fn invite_with_purpose(
    path: &Path,
    device_id: &str,
    delivery: invitation_hash::Delivery<'_>,
    ttl_secs: u64,
    now: u64,
    rotate: bool,
    profile: InvitationProfile<'_>,
) -> Result<()> {
    let (expected_profile_sha256, preserve_previous_cohort) = match profile {
        InvitationProfile::Manual(expected) => (expected, false),
        InvitationProfile::Cohort(expected) => (Some(expected), true),
    };
    registry::validate_device_id(device_id)?;
    anyhow::ensure!(
        !rotate || expected_profile_sha256.is_none(),
        "profile-bound invitations are only for new devices"
    );
    if let Some(expected) = expected_profile_sha256 {
        enrollment::protocol::digest(expected)?;
    }
    anyhow::ensure!(
        (1..=86400).contains(&ttl_secs),
        "invitation lifetime must be 1 second..24 hours"
    );
    let transaction = Transaction::begin(path)?;
    let mut registry = transaction.load()?;
    if preserve_previous_cohort {
        anyhow::ensure!(
            registry
                .invitations
                .iter()
                .filter(|invitation| invitation.device_id == device_id)
                .all(|invitation| {
                    matches!(invitation.purpose, InvitationPurpose::Enroll)
                        && invitation.expected_profile_sha256.as_deref() == expected_profile_sha256
                }),
            "device's prior invitation pins another profile"
        );
    }
    anyhow::ensure!(
        transaction.enrollment_cancellation(device_id)?.is_none(),
        "device enrollment is permanently cancelled"
    );
    anyhow::ensure!(
        !registry
            .invitations
            .iter()
            .any(|i| i.device_id == device_id && !i.consumed && i.expires_unix_secs > now),
        "device already has an active invitation"
    );
    let existing = registry.devices.iter().find(|d| d.device_id == device_id);
    let purpose = if rotate {
        let existing = existing.context("rotation requires an existing device identity")?;
        anyhow::ensure!(
            !existing.revoked,
            "revoked device identities cannot be renewed"
        );
        // Explicit operator authorization can renew an expired certificate,
        // but never resurrect a revoked identity or replace an unexpected key.
        InvitationPurpose::Rotate {
            replaces_certificate_sha256: existing.certificate_sha256.clone(),
        }
    } else {
        anyhow::ensure!(
            existing.is_none(),
            "device id already registered; use rotate-invite explicitly"
        );
        InvitationPurpose::Enroll
    };
    let (token, token_sha256) = invitation_hash::prepare(&delivery);
    registry.invitations.push(InvitationRecord {
        device_id: device_id.into(),
        token_sha256,
        expires_unix_secs: now
            .checked_add(ttl_secs)
            .context("invitation expiry overflow")?,
        consumed: false,
        purpose,
        expected_profile_sha256: expected_profile_sha256.map(str::to_owned),
    });
    advance(&mut registry)?;
    // A failed transaction leaves a harmless, unrecognized token file. Never
    // report success or expose an invitation before durable registration.
    if let (invitation_hash::Delivery::File(path), Some(token)) = (delivery, token) {
        enrollment::write_private_new(path, token.as_bytes())?;
    }
    transaction.save(path, &registry, false)?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RotationManifest {
    version: u8,
    devices: Vec<RotationDevice>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RotationDevice {
    device_id: String,
    replaces_certificate_sha256: String,
}

pub struct RotationCompensation {
    pub generation: u64,
    pub withdrawn: usize,
}

/// Drop the unconsumed rotation invitations named by the operator manifest.
/// One new generation is published through the ordinary locked transaction, so
/// the floor moves forward with the snapshot. A second call is a no-op. A
/// consumed invitation or a changed device certificate refuses without a write.
pub fn compensate_rotation(path: &Path, manifest_path: &Path) -> Result<RotationCompensation> {
    let manifest: RotationManifest = serde_json::from_slice(&read_public(manifest_path)?)
        .map_err(|_| anyhow::anyhow!("rotation manifest invalid"))?;
    anyhow::ensure!(manifest.version == 1, "rotation manifest version rejected");
    let mut seen = HashSet::new();
    for device in &manifest.devices {
        registry::validate_device_id(&device.device_id)?;
        anyhow::ensure!(
            seen.insert(device.device_id.as_str()),
            "rotation manifest repeats a device"
        );
    }
    let transaction = Transaction::begin(path)?;
    let mut registry = transaction.load()?;
    let mut remove = Vec::new();
    for spec in &manifest.devices {
        let device = registry
            .devices
            .iter()
            .find(|row| row.device_id == spec.device_id)
            .context("rotation device is not in the registry")?;
        anyhow::ensure!(
            !device.revoked && device.certificate_sha256 == spec.replaces_certificate_sha256,
            "rotation device certificate changed"
        );
        for invitation in &registry.invitations {
            if invitation.device_id != spec.device_id {
                continue;
            }
            match &invitation.purpose {
                InvitationPurpose::Rotate {
                    replaces_certificate_sha256,
                } if replaces_certificate_sha256 == &spec.replaces_certificate_sha256 => {
                    anyhow::ensure!(
                        !invitation.consumed,
                        "consumed rotation invitation cannot be withdrawn"
                    );
                    remove.push(invitation.token_sha256.clone());
                }
                InvitationPurpose::Rotate { .. } if !invitation.consumed => {
                    anyhow::bail!("unexpected rotation invitation");
                }
                InvitationPurpose::Rotate { .. } | InvitationPurpose::Enroll => {}
            }
        }
    }
    let withdrawn = remove.len();
    let generation = if withdrawn == 0 {
        registry.generation
    } else {
        registry
            .invitations
            .retain(|invitation| !remove.contains(&invitation.token_sha256));
        advance(&mut registry)?;
        transaction.save(path, &registry, false)?;
        registry.generation
    };
    Ok(RotationCompensation {
        generation,
        withdrawn,
    })
}

pub fn issue(
    path: &Path,
    csr: &Path,
    invitation_file: &Path,
    ca_cert: &Path,
    ca_key: &Path,
    certificate_out: &Path,
    lifetime_secs: u64,
) -> Result<registry::DeviceRecord> {
    issue_with_clock(
        path,
        csr,
        invitation_file,
        ca_cert,
        ca_key,
        certificate_out,
        lifetime_secs,
        registry::unix_now,
    )
}

#[allow(clippy::too_many_arguments)]
fn issue_with_clock(
    path: &Path,
    csr: &Path,
    invitation_file: &Path,
    ca_cert: &Path,
    ca_key: &Path,
    certificate_out: &Path,
    lifetime_secs: u64,
    clock: impl FnOnce() -> std::io::Result<u64>,
) -> Result<registry::DeviceRecord> {
    for input in [csr, invitation_file, ca_cert, ca_key] {
        enrollment::trusted_parent(input)?;
    }
    let token_bytes = aegis_core::secret_file::read(invitation_file, 256)?;
    let token = std::str::from_utf8(&token_bytes)
        .context("invitation encoding invalid")?
        .trim();
    aegis_core::auth_token::validate(token).map_err(anyhow::Error::msg)?;
    let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
    let transaction = Transaction::begin(path)?;
    let mut registry = transaction.load()?;
    // Lock contention may outlast a short-lived invitation. Decide its
    // validity using the clock after obtaining the exclusive transaction.
    let now = clock()?;
    let invitation_index = registry
        .invitations
        .iter()
        .position(|i| i.token_sha256 == token_hash)
        .context("invitation unknown")?;
    let invitation = &registry.invitations[invitation_index];
    // This administrative path has a caller-supplied CA and no authenticated
    // issuer public-profile identity. Only the online issuer may redeem a
    // profile-bound invitation.
    anyhow::ensure!(
        invitation.expected_profile_sha256.is_none(),
        "profile-bound invitation requires issuer enrollment"
    );
    anyhow::ensure!(
        transaction
            .enrollment_cancellation(&invitation.device_id)?
            .is_none(),
        "device enrollment is permanently cancelled"
    );
    anyhow::ensure!(
        !invitation.consumed && invitation.expires_unix_secs > now,
        "invitation expired or already consumed"
    );
    let existing_index = registry
        .devices
        .iter()
        .position(|d| d.device_id == invitation.device_id);
    let replacement = match &invitation.purpose {
        InvitationPurpose::Enroll => {
            anyhow::ensure!(existing_index.is_none(), "device id already registered");
            None
        }
        InvitationPurpose::Rotate {
            replaces_certificate_sha256,
        } => {
            let index = existing_index.context("rotation device no longer exists")?;
            let existing = &registry.devices[index];
            anyhow::ensure!(
                !existing.revoked && existing.certificate_sha256 == *replaces_certificate_sha256,
                "rotation target revoked or superseded"
            );
            Some(index)
        }
    };
    let csr_bytes = read_public(csr)?;
    let ca_bytes = read_public(ca_cert)?;
    let key_bytes = aegis_core::secret_file::read(ca_key, 1024 * 1024)?;
    let issued = enrollment::sign_csr(
        &invitation.device_id,
        std::str::from_utf8(&csr_bytes).context("CSR encoding invalid")?,
        std::str::from_utf8(&ca_bytes).context("CA encoding invalid")?,
        std::str::from_utf8(&key_bytes).context("CA key encoding invalid")?,
        now,
        lifetime_secs,
    )?;
    registry.invitations[invitation_index].consumed = true;
    if let Some(index) = replacement {
        registry.devices[index] = issued.record.clone();
    } else {
        registry.devices.push(issued.record.clone());
    }
    advance(&mut registry)?;
    // Write the public certificate before consuming the invitation. An orphaned
    // certificate after commit failure is NOT in the authorization registry.
    enrollment::write_private_new(certificate_out, issued.certificate_pem.as_bytes())?;
    transaction.save(path, &registry, false)?;
    Ok(issued.record)
}

#[allow(clippy::too_many_arguments)] // The CLI passes each predecessor and successor input separately.
fn sign_ca_transition(
    predecessor_ca: &Path,
    predecessor_key: &Path,
    successor_ca: &Path,
    predecessor_profile: &str,
    successor_profile: &str,
    not_before: u64,
    not_after: u64,
    out: &Path,
) -> Result<()> {
    let predecessor = read_public(predecessor_ca)?;
    let successor = read_public(successor_ca)?;
    let key = aegis_core::secret_file::read(predecessor_key, 64 * 1024)?;
    let statement = CaTransition::sign(
        &predecessor,
        &key,
        &successor,
        predecessor_profile,
        successor_profile,
        not_before,
        not_after,
        registry::unix_now()?,
    )?;
    let bytes = serde_json::to_vec(&statement)?;
    enrollment::write_private_new(out, &bytes)?;
    Ok(())
}

fn read_public(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file() && metadata.len() <= 1024 * 1024,
        "public credential must be a bounded regular file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid reads the operator identity only.
        let uid = unsafe { libc::geteuid() };
        anyhow::ensure!(
            (metadata.uid() == 0 || metadata.uid() == uid) && metadata.mode() & 0o022 == 0,
            "public enrollment input must be operator-owned and deny group/other writes"
        );
    }
    let mut bytes = Vec::new();
    file.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() <= 1024 * 1024,
        "public credential exceeds bound"
    );
    Ok(bytes)
}

pub fn revoke(path: &Path, device_id: &str) -> Result<()> {
    let transaction = Transaction::begin(path)?;
    let mut registry = transaction.load()?;
    let device = registry
        .devices
        .iter_mut()
        .find(|d| d.device_id == device_id)
        .context("device not found")?;
    if device.revoked {
        return Ok(());
    }
    device.revoked = true;
    advance(&mut registry)?;
    transaction.save(path, &registry, false)?;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests;
