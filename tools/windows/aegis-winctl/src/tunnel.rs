use super::{service, ServiceCommand, ServiceNameArg, WinctlError};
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
        TunnelCommand::Disconnect {
            config,
            service_name,
        } => {
            if let Some(service_name) = service_name {
                if service::query(&service_name)?["exists"] == true {
                    service::run(ServiceCommand::Stop(ServiceNameArg { service_name }))?;
                }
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
