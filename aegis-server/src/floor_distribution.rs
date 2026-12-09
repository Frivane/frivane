//! Owner-controlled publication and the existing authority-to-relay SSH lane.
use aegis_core::secure_channel::{
    kx_floor_delivery::{self, Delivery},
    kx_floor_local::LocalConfig,
    registry,
};
use clap::{Args, Subcommand};
use std::{io::Write, path::PathBuf};

pub(crate) const SSH_COMMAND: &str = "aegis-inner-kx-floor-v1";

#[derive(Debug, Args)]
pub struct FloorArgs {
    #[command(subcommand)]
    command: Operation,
}

#[derive(Debug, Subcommand)]
enum Operation {
    /// Install an already signed owner publication. Never signs or raises a default.
    Publish {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        delivery: PathBuf,
    },
    /// Read one publication over the existing pinned authority SSH transport.
    Sync {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        transport_config: PathBuf,
    },
    /// Export only the configured signed publication, optionally as a forced SSH command.
    Export {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        forced_ssh: bool,
        /// Preserve the existing policy export on this same forced SSH key.
        #[arg(long)]
        policy_registry: Option<PathBuf>,
    },
}

pub async fn run(args: FloorArgs) -> anyhow::Result<()> {
    match args.command {
        Operation::Publish { config, delivery } => {
            let config = LocalConfig::load(&config)?;
            let bytes = aegis_core::secret_file::read(
                &delivery,
                kx_floor_delivery::MAX_DELIVERY_BYTES as u64,
            )?;
            install(&config, &bytes)
        }
        Operation::Sync {
            config,
            transport_config,
        } => {
            let config = LocalConfig::load(&config)?;
            let transport = crate::device_policy::SyncConfig::load(&transport_config)?;
            let bytes = crate::device_policy::receive_floor(&transport).await?;
            install(&config, &bytes)
        }
        Operation::Export {
            config,
            forced_ssh,
            policy_registry,
        } => {
            let original = forced_ssh
                .then(|| std::env::var("SSH_ORIGINAL_COMMAND").ok())
                .flatten();
            if exports_policy(forced_ssh, original.as_deref(), policy_registry.as_deref())? {
                let path = policy_registry
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("floor SSH command rejected"))?;
                let bytes = crate::device_policy::export(path, registry::unix_now()?)?;
                std::io::stdout().lock().write_all(&bytes)?;
                return Ok(());
            }
            let config = LocalConfig::load(&config)?;
            let bytes = kx_floor_delivery::read_stored(
                &aegis_core::secure_channel::kx_floor_paths::FloorPaths {
                    document: config.candidate_directory.join("inner-kx-floor.json"),
                    state: config.paths.state.clone(),
                },
                &config.ca()?,
                registry::unix_now()?,
            )?;
            std::io::stdout().lock().write_all(&bytes)?;
            Ok(())
        }
    }
}

fn install(config: &LocalConfig, bytes: &[u8]) -> anyhow::Result<()> {
    let successor = Delivery::parse(bytes)?.stage(
        &config.paths,
        &config.candidate_directory,
        &config.ca()?,
        &config.base_profile_sha256,
        &config.current_profile_sha256,
        registry::unix_now()?,
    )?;
    println!(
        "{}",
        serde_json::json!({"event": "inner_kx_floor_staged", "acknowledgement": "candidate_only", "successor_profile_sha256": successor})
    );
    Ok(())
}

fn exports_policy(
    forced: bool,
    command: Option<&str>,
    policy: Option<&std::path::Path>,
) -> anyhow::Result<bool> {
    match (forced, command) {
        (false, _) if policy.is_none() => Ok(false),
        (true, Some(SSH_COMMAND)) => Ok(false),
        (true, Some(crate::device_policy::REMOTE_COMMAND)) if policy.is_some() => Ok(true),
        _ => anyhow::bail!("floor SSH command rejected"),
    }
}

#[cfg(test)]
#[path = "floor_ssh_tests.rs"]
mod tests;
