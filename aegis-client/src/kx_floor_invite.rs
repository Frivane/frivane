//! New-device opt-in writer. Existing invite commands keep writing v1.
use clap::Args;
use std::path::PathBuf;

#[derive(Clone, Debug, Args)]
pub(crate) struct InviteArgs {
    #[arg(long)]
    invitation: PathBuf,
    #[arg(long)]
    floor: PathBuf,
    #[arg(long)]
    output: PathBuf,
}

pub(crate) fn run(args: &InviteArgs) -> anyhow::Result<()> {
    let legacy = aegis_core::secret_file::read(
        &args.invitation,
        aegis_client::floor_invite::MAX_BYTES as u64,
    )?;
    let floor = aegis_client::public_profile_file::read_public(&args.floor)?;
    let now = aegis_core::secure_channel::registry::unix_now()?;
    let bytes = aegis_client::floor_invite::create(&legacy, &floor, now)?;
    let parent = args
        .output
        .parent()
        .ok_or_else(|| anyhow::anyhow!("floor invitation output rejected"))?;
    // The sidecar is deliberately not inserted into the invitation's bundle.
    let sidecar = parent.join(aegis_client::floor_profile::FLOOR_FILE);
    if sidecar != args.floor {
        aegis_core::secret_file::write_private_new(&sidecar, &floor)?;
    }
    aegis_core::secret_file::write_private_new(&args.output, &bytes)?;
    Ok(())
}
