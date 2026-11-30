//! Product owner lifecycle, served by the existing signed server binary.
use crate::enrollment_store::{CancellationOutcome, Issuer};
use aegis_core::secure_channel::{cert_lifecycle, registry};
use clap::{Args, Subcommand};
use serde_json::{json, Value};
use std::io;

mod certificate_publish;
mod host_firewall;
mod installed;
pub(crate) mod inventory;
mod package_guard;
mod private_registry_repair;
mod renewal_boot;
mod renewal_job;
mod renewal_units;

pub const SCHEMA: &str = "aegis.own-server.lifecycle.v1";
pub const REVOCATION_BOUND_MS: u64 = 5000;

#[derive(Debug, Args)]
pub struct OwnServerArgs {
    #[command(subcommand)]
    action: OwnServerAction,
}

#[derive(Debug, Subcommand)]
enum OwnServerAction {
    /// Explicit forward-only private registry mode maintenance; local root only.
    RepairRegistryPrivate {
        #[arg(long, conflicts_with = "apply", required_unless_present = "apply")]
        dry_run: bool,
        #[arg(long)]
        apply: bool,
    },
    /// Read-only: does this kernel hold any packet filter? Asked before apt.
    HostFirewall,
    /// Whole-server removal only: take away the boot file exactly as written.
    RemoveBootFile,
    /// Install/enable the bounded Rust renewal job for the common-cert layout.
    ConfigureCertificateRenewal {
        /// Enable the timer without starting it. Install starts it after the invitation.
        #[arg(long)]
        defer_start: bool,
    },
    /// Renew the common public leaf under the current CA; never changes names/keys.
    RenewLeaf {
        /// Local expired-leaf-only recovery. CA must still be valid.
        #[arg(long)]
        recover_expired: bool,
    },
    /// Signed candidate admission; the build floor is never lowered by rollback.
    PackagePrepare {
        #[arg(long)]
        manifest_file: std::path::PathBuf,
        #[arg(long)]
        adopt_legacy: bool,
        #[command(flatten)]
        preserve: package_guard::PreserveRequest,
    },
    /// Finalize only the exact installed signed candidate after installer commit.
    PackageCommit {
        #[arg(long)]
        manifest_file: std::path::PathBuf,
    },
    /// Verify unchanged P0 before an update restarts services; no migration implied.
    OwnerUpdatePreserve {
        #[arg(long)]
        profile_sha256: String,
    },
    /// Read the owner update journal even while installed-layout validation fails.
    OwnerUpdateStatus,
    /// Explicitly restore only saved public P0/config files, never security floors.
    OwnerUpdateRecover {
        #[arg(long)]
        confirm_profile_sha256: String,
    },
    /// Read CA/server/enrollment lifetimes; never rotates keys or weakens TLS.
    Status,
    /// List public device identities, labels and available issuance history.
    Devices,
    /// Owner annotation only; does not authorize or un-revoke a device.
    NameDevice {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        name: String,
    },
    /// Permanently cancel this exact ID, including its unconsumed invitations.
    RevokeDevice {
        #[arg(long)]
        device_id: String,
    },
}

pub fn run(args: OwnServerArgs) -> anyhow::Result<Value> {
    match &args.action {
        OwnServerAction::RepairRegistryPrivate { dry_run, apply } => {
            return private_registry_repair::run(*dry_run, *apply)
        }
        OwnServerAction::HostFirewall => return host_firewall::run(),
        OwnServerAction::RemoveBootFile => return renewal_boot::remove_installed(),
        OwnServerAction::ConfigureCertificateRenewal { defer_start } => {
            return renewal_units::install(*defer_start)
        }
        OwnServerAction::RenewLeaf { recover_expired } => {
            return renewal_job::run(*recover_expired)
        }
        OwnServerAction::PackagePrepare {
            manifest_file,
            adopt_legacy,
            preserve,
        } => return package_guard::run(manifest_file, false, *adopt_legacy, preserve),
        OwnServerAction::PackageCommit { manifest_file } => {
            return package_guard::run(manifest_file, true, false, &Default::default())
        }
        OwnServerAction::OwnerUpdatePreserve { profile_sha256 } => {
            return package_guard::preserve_installed(profile_sha256)
        }
        OwnServerAction::OwnerUpdateStatus => return package_guard::owner_update_status(),
        OwnServerAction::OwnerUpdateRecover {
            confirm_profile_sha256,
        } => return package_guard::recover_installed(confirm_profile_sha256),
        _ => {}
    }
    if let OwnServerAction::RevokeDevice { device_id } = &args.action {
        registry::validate_device_id(device_id)?;
    }
    let installed = installed::load()?;
    match args.action {
        OwnServerAction::PackagePrepare { .. }
        | OwnServerAction::RepairRegistryPrivate { .. }
        | OwnServerAction::PackageCommit { .. }
        | OwnServerAction::OwnerUpdatePreserve { .. }
        | OwnServerAction::OwnerUpdateStatus
        | OwnServerAction::OwnerUpdateRecover { .. }
        | OwnServerAction::ConfigureCertificateRenewal { .. }
        | OwnServerAction::HostFirewall
        | OwnServerAction::RemoveBootFile
        | OwnServerAction::RenewLeaf { .. } => {
            unreachable!("package actions handled before installed-layout load")
        }
        OwnServerAction::Devices => inventory::report(&installed),
        OwnServerAction::NameDevice { device_id, name } => {
            inventory::name_device(&device_id, &name)
        }
        OwnServerAction::Status => status(&installed),
        OwnServerAction::RevokeDevice { device_id } => {
            let issuer = Issuer::open_cancellation(&installed.authority.issuer)?;
            let result = revoke_issuer(&issuer, &installed.authority_context, &device_id)?;
            Ok(
                json!({"schema":SCHEMA,"action":"revoke-device","device_id":result.device_id,
                "revoked":true,"registry_generation":result.registry_generation,
                "software_enforcement_bound_ms":REVOCATION_BOUND_MS,
                "live_sessions_confirmed":false,"installed_acceptance":false}),
            )
        }
    }
}

fn status(installed: &installed::Installed) -> anyhow::Result<Value> {
    let now = registry::unix_now()?;
    let mut report = certificate_report(
        now,
        &[
            ("ca", &installed.authority.issuer.ca_cert),
            ("relay", &installed.relay_certificate),
            ("enrollment_outer", &installed.authority.outer_cert),
            ("enrollment_inner", &installed.authority.inner_tls.cert),
        ],
        |path| installed::read(path, 65536),
    )?;
    report["package_version"] = package_guard::status()?;
    Ok(report)
}

fn certificate_report(
    now: u64,
    paths: &[(&str, &std::path::PathBuf)],
    mut read: impl FnMut(&std::path::Path) -> anyhow::Result<Vec<u8>>,
) -> anyhow::Result<Value> {
    anyhow::ensure!(
        !paths.is_empty() && paths.len() <= 4,
        "own-server certificate roles missing"
    );
    let mut certificates = Vec::new();
    for (role, path) in paths {
        certificates.extend(cert_lifecycle::inspect_pem(role, &read(path)?, now)?);
    }
    let action_required = certificates.iter().any(|cert| cert.action_required);
    Ok(
        json!({"schema":aegis_own_server_policy::certificate_time::STATUS_SCHEMA,
        "certificate_time_policy":aegis_own_server_policy::certificate_time::POLICY,
        "action":"status","observed_at_unix_secs":now,
        "certificate_action_required":action_required,"certificates":certificates,
        "installed_acceptance":false}),
    )
}

#[cfg(test)]
mod tests;

pub(crate) fn revoke_issuer(
    issuer: &Issuer,
    authority_context: &str,
    device_id: &str,
) -> io::Result<CancellationOutcome> {
    let selected = issuer.inspect_cancellation(device_id, authority_context)?;
    issuer.cancel_selected_enrollment(
        device_id,
        selected
            .target
            .expected_published_certificate_sha256
            .as_deref(),
        &selected.selection_sha256,
        authority_context,
    )
}
