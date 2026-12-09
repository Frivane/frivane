use aegis_core::{
    own_fleet::{Manifest, Server, MAX_DOCUMENT_BYTES},
    secret_file,
};
use aegis_provision::{
    fleet::{Edit, Refused},
    fleet_store, ErrorCode, Lang, ProvisionError,
};
use clap::{Args, Subcommand};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Args)]
pub struct FleetArgs {
    /// Existing private owner key directory. Never distribute it to fleet nodes.
    #[arg(long)]
    directory: PathBuf,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Init {
        #[arg(long)]
        manifest: PathBuf,
    },
    Add {
        #[arg(long)]
        server: PathBuf,
        #[arg(long)]
        expires_at_unix_secs: u64,
    },
    Remove {
        #[arg(long)]
        id: String,
        #[arg(long)]
        expires_at_unix_secs: u64,
    },
    Refresh {
        #[arg(long)]
        expires_at_unix_secs: u64,
    },
    /// Explicitly require both signatures on subsequent fleet lists.
    UpgradeV2 {
        #[arg(long)]
        expires_at_unix_secs: u64,
    },
    /// Export a trust binding for explicit authenticated local device import.
    Bind {
        #[arg(long)]
        profile_sha256: String,
        #[arg(long)]
        output: PathBuf,
    },
    /// Issue user-carried ASCII armor for the current signed fleet list.
    IssueEnvelope {
        /// New private file (0600); omit to write the envelope to stdout.
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

pub fn run(args: FleetArgs) -> Result<(), ProvisionError> {
    run_inner(args)
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "fleet-operation-rejected", Lang::Ru))
}
fn run_inner(args: FleetArgs) -> Result<(), Refused> {
    let now = aegis_core::secure_channel::registry::unix_now().map_err(|_| Refused)?;
    match args.command {
        Command::Init { manifest } => {
            let bytes =
                secret_file::read(&manifest, MAX_DOCUMENT_BYTES as u64).map_err(|_| Refused)?;
            let manifest: Manifest = serde_json::from_slice(&bytes).map_err(|_| Refused)?;
            fleet_store::initialize(&args.directory, manifest, now)
        }
        Command::Add {
            server,
            expires_at_unix_secs,
        } => {
            let bytes = secret_file::read(&server, 8192).map_err(|_| Refused)?;
            let server: Server = serde_json::from_slice(&bytes).map_err(|_| Refused)?;
            fleet_store::change(
                &args.directory,
                Edit::Add(Box::new(server)),
                expires_at_unix_secs,
                now,
            )
        }
        Command::Remove {
            id,
            expires_at_unix_secs,
        } => fleet_store::change(&args.directory, Edit::Remove(id), expires_at_unix_secs, now),
        Command::Refresh {
            expires_at_unix_secs,
        } => fleet_store::change(&args.directory, Edit::Refresh, expires_at_unix_secs, now),
        Command::UpgradeV2 {
            expires_at_unix_secs,
        } => fleet_store::upgrade_v2(&args.directory, expires_at_unix_secs, now),
        Command::Bind {
            profile_sha256,
            output,
        } => {
            let bytes = fleet_store::binding(&args.directory, &profile_sha256, now)?;
            secret_file::write_private_new(&output, &bytes).map_err(|_| Refused)
        }
        Command::IssueEnvelope { output } => {
            let text = fleet_store::envelope(&args.directory, now)?;
            write_envelope(output.as_deref(), &text, std::io::stdout().lock())
        }
    }
}

fn write_envelope(
    output: Option<&Path>,
    text: &str,
    mut stdout: impl Write,
) -> Result<(), Refused> {
    match output {
        Some(path) => secret_file::write_private_new(path, text.as_bytes()).map_err(|_| Refused),
        None => {
            stdout.write_all(text.as_bytes()).map_err(|_| Refused)?;
            stdout.flush().map_err(|_| Refused)
        }
    }
}

#[cfg(test)]
#[path = "fleet_cli_tests.rs"]
mod tests;
