use super::{service, WinctlError};
use aegis_core::windows_tunnel::{firewall, lifecycle};
use clap::{Args, Subcommand};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
#[derive(Args)]
pub(super) struct TunnelArgs {
    #[command(subcommand)]
    command: TunnelCommand,
}
#[derive(Subcommand)]
enum TunnelCommand {
    Status,
    /// Restore direct networking even when installed files are missing or corrupt.
    /// Stop foreground clients first. This deliberately removes all AEGIS protection.
    RestoreInternet {
        #[arg(long, default_value = "AegisClient")]
        service_name: String,
    },
    /// Stop the explicitly named service, restore only journaled routes, then
    /// remove AEGIS protection even if route recovery did not finish.
    /// Foreground clients must be stopped first.
    Disconnect {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        service_name: Option<String>,
    },
    /// Repair a crashed session while retaining persistent network protection.
    Recover {
        #[arg(long)]
        config: PathBuf,
    },
}
pub(super) fn run(args: TunnelArgs) -> Result<Value, WinctlError> {
    match args.command {
        TunnelCommand::Status => Ok(
            json!({"ok":true,"persistent_filter_count":firewall::status()?,"protection":firewall::inspect(None)?,"filter_presence_is_not_relay_health":true}),
        ),
        TunnelCommand::RestoreInternet { service_name } => {
            // The last resort: neither a service that cannot be stopped nor a
            // busy mutex may keep the computer offline. Both are reported after
            // the block is gone.
            let stopped = service::disable_then_stop(&service_name);
            let exclusive = lifecycle::Exclusive::acquire_within(lifecycle::DISCONNECT_MUTEX_WAIT);
            firewall::disconnect()?;
            let unfinished = [
                stopped.err().map(|error| format!("service: {error}")),
                exclusive
                    .as_ref()
                    .err()
                    .map(|error| format!("client: {error}")),
            ];
            let unfinished: Vec<_> = unfinished.into_iter().flatten().collect();
            if !unfinished.is_empty() {
                return Err(WinctlError::ArtifactValidation(format!(
                    "network protection was removed, but a running client can restore it; \
                     stop it and repeat this command ({})",
                    unfinished.join("; ")
                )));
            }
            Ok(
                json!({"ok":true,"protection_removed":true,"direct_networking":true,
                "routes_recovered":false,"reboot_clears_remaining_volatile_routes":true}),
            )
        }
        TunnelCommand::Disconnect {
            config,
            service_name,
        } => {
            if let Some(service_name) = service_name {
                service::disable_then_stop(&service_name)?;
            }
            let (routes, ()) =
                release_network(&lifecycle::journal_path(&config), firewall::disconnect)?;
            Ok(
                json!({"ok":true,"disconnected":true,"recovered_routes":routes.recovered_routes,"route_release":routes}),
            )
        }
        TunnelCommand::Recover { config } => {
            let _exclusive = lifecycle::Exclusive::acquire()?;
            let recovery = lifecycle::recover_routes(&lifecycle::journal_path(&config))?;
            Ok(
                json!({"ok":true,"recovered_routes":recovery.recovered_routes(),"routes_left_in_place":recovery.left_in_place,"legacy_journal":recovery.legacy_schema,"persistent_filter_count":firewall::status()?}),
            )
        }
    }
}

/// Explicit disconnect, uninstall or abandoned version switch: recover the
/// journal's routes, then remove the persistent block whatever recovery
/// reported, so a refused journal or busy mutex never keeps the PC offline.
/// Only a failed block removal is this command's error; unfinished route
/// recovery is reported beside the successful disconnect.
pub(crate) fn release_network<T>(
    journal: &Path,
    unblock: impl FnOnce() -> std::io::Result<T>,
) -> Result<(lifecycle::RouteRelease, T), WinctlError> {
    let (routes, unblocked) = lifecycle::disconnect(journal, unblock);
    match unblocked {
        Ok(value) => Ok((routes, value)),
        Err(error) => Err(WinctlError::Io(std::io::Error::new(
            error.kind(),
            format!(
                "remove AEGIS network protection: {error}; route release: {}",
                serde_json::to_string(&routes).unwrap_or_default()
            ),
        ))),
    }
}

#[cfg(test)]
#[path = "tunnel_tests.rs"]
mod tests;
