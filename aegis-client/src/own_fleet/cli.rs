//! Explicit local trust handoff. The signed list never supplies its own key.
use super::{Binding, State};
use anyhow::{ensure, Context, Result};
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Clone, Debug, Args)]
pub struct FleetArgs {
    #[arg(long)]
    identity_dir: PathBuf,
    #[command(subcommand)]
    command: Command,
}
#[derive(Clone, Debug, Subcommand)]
enum Command {
    /// Import an owner-authenticated binding beside an already installed device.
    Install {
        #[arg(long)]
        trust_file: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        /// Extra owner-delivered CA certificates, addressed by their DER digest.
        #[arg(long)]
        ca_file: Vec<PathBuf>,
    },
    /// Import a newer signed list without changing the existing trust key.
    Update {
        #[arg(long)]
        manifest: PathBuf,
    },
    /// Recover addresses using existing fleet trust, without contacting servers.
    ImportEnvelope {
        /// Received text file; omit or use '-' to paste/read from stdin.
        #[arg(long)]
        input: Option<PathBuf>,
    },
}

pub async fn run_async(args: &FleetArgs) -> Result<()> {
    let args = args.clone();
    tokio::task::spawn_blocking(move || run(args))
        .await
        .context("fleet command worker unavailable")?
}

pub fn run(args: FleetArgs) -> Result<()> {
    let now = aegis_core::secure_channel::registry::unix_now()?;
    match args.command {
        Command::Install {
            trust_file,
            manifest,
            ca_file,
        } => {
            let trust_bytes = crate::public_profile_file::read_public(&trust_file)?;
            let binding: Binding = serde_json::from_slice(&trust_bytes)
                .map_err(|_| anyhow::anyhow!("fleet trust binding rejected"))?;
            let bytes = crate::public_profile_file::read_public(&manifest)?;
            let state = State::install(binding.clone(), &bytes, now)?;
            // Validate every imported root before writing the first one.
            let mut anchors = Vec::new();
            for path in ca_file {
                let pem = crate::public_profile_file::read_public(&path)?;
                let pin = super::ca_digest(&pem)?;
                let fleet = state.verify(now)?;
                ensure!(
                    fleet.servers().iter().any(
                        |server| server.outer_ca_sha256 == pin || server.inner_ca_sha256 == pin
                    ),
                    "extra CA is not authorized by the fleet"
                );
                anchors.push((pin, pem));
            }
            for (pin, pem) in anchors {
                let path = args.identity_dir.join(format!("fleet-ca-{pin}.pem"));
                match crate::protected_identity_file::read_private(&path) {
                    Ok(existing) => ensure!(existing.as_slice() == pem, "fleet CA file differs"),
                    Err(_) if !path.try_exists()? => {
                        aegis_core::secret_file::write_private_new(&path, &pem)?
                    }
                    Err(_) => anyhow::bail!("fleet CA file rejected"),
                }
            }
            super::install(&args.identity_dir, binding, &bytes, now)
        }
        Command::Update { manifest } => {
            let bytes = crate::public_profile_file::read_public(&manifest)?;
            super::mutate(&args.identity_dir, |state| state.update(&bytes, now)).inspect_err(|_| {
                tracing::warn!("fleet update rejected; current list retained");
            })
        }
        Command::ImportEnvelope { input } => {
            let bytes = super::envelope_input::read(input.as_deref(), std::io::stdin().lock())?;
            // Read the clock after a possibly interactive paste, not before it.
            let now = aegis_core::secure_channel::registry::unix_now()?;
            super::import_envelope(&args.identity_dir, &bytes, now)?;
            println!("Конверт флота принят. Для следующего подключения выбран новый список.");
            Ok(())
        }
    }
}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod tests;
