//! Local key administration. These commands run on the server that owns the keys.
use aegis_provision::{ErrorCode, Lang, ProvisionError};
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Args)]
pub struct EchArgs {
    #[command(subcommand)]
    command: EchCommand,
}

#[derive(Subcommand)]
enum EchCommand {
    /// Create a server HPKE key file (0600) and print the public profile pin.
    Issue {
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long)]
        public_name: String,
    },
    /// Show the current public ECHConfigList without printing private keys.
    Show {
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Rotate atomically, accepting the previous key for the specified overlap.
    Rotate {
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long)]
        overlap_secs: u64,
    },
}

pub fn run(args: EchArgs) -> Result<(), ProvisionError> {
    let public = match args.command {
        EchCommand::Issue {
            key_file,
            public_name,
        } => aegis_ech_server::issue(&key_file, &public_name),
        EchCommand::Show { key_file } => aegis_ech_server::public_config(&key_file),
        EchCommand::Rotate {
            key_file,
            overlap_secs,
        } => aegis_ech_server::rotate(&key_file, overlap_secs),
    }
    .map_err(|error| ProvisionError::new(ErrorCode::KeyInvalid, format!("{error:#}"), Lang::Ru))?;
    // PublicProfile uses ech_config_list; relay settings use ech_config_list_base64.
    // Both names encode the same public TLS ECHConfigList, never an HPKE private key.
    println!("{}", serde_json::json!({"ech_config_list": public}));
    Ok(())
}
