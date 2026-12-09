//! Явный локальный сброс памяти сети без запуска клиента и сетевых запросов.
use std::path::PathBuf;

#[derive(Clone, Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub action: Action,
}

#[derive(Clone, Debug, clap::Subcommand)]
pub enum Action {
    /// Forget network history. Stop the client before running this command.
    Reset {
        /// Existing carrier-memory directory owned by the current account.
        #[arg(long)]
        directory: PathBuf,
    },
}

pub fn run(args: &Args) -> anyhow::Result<()> {
    let Action::Reset { directory } = &args.action;
    super::reset_memory(directory, std::time::SystemTime::now())?;
    println!("Память сетей сброшена. При следующем запуске используется порядок профиля.");
    Ok(())
}
