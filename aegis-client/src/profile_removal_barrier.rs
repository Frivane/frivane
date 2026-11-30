#[cfg(target_os = "linux")]
#[path = "removal_barrier/mod.rs"]
mod barrier;

#[derive(clap::Args, Clone, Debug)]
pub struct Args {
    #[command(subcommand)]
    action: Action,
}

#[derive(clap::Subcommand, Clone, Debug)]
enum Action {
    /// Close the network before the device guard is disarmed for a removal.
    Arm,
    /// Keep the network closed until the removal is decided.
    Watch,
    /// Lift the barrier of a finished removal; refuse for an unfinished one.
    Settle,
    /// Administrative rescue: give up the block and restore the ordinary network.
    Release {
        #[arg(long)]
        restore_native_network: bool,
    },
}

#[cfg(not(target_os = "linux"))]
pub fn run(args: &Args) -> Result<(), String> {
    match args.action {
        Action::Release {
            restore_native_network: false,
        } => Err("release requires --restore-native-network".to_owned()),
        _ => Err("removal barrier refused: it requires Linux".to_owned()),
    }
}

#[cfg(target_os = "linux")]
pub fn run(args: &Args) -> Result<(), String> {
    match args.action {
        Action::Arm => barrier::arm(),
        Action::Watch => barrier::watch(),
        Action::Settle => barrier::settle(),
        Action::Release {
            restore_native_network: true,
        } => barrier::release(),
        Action::Release { .. } => {
            return Err("release requires --restore-native-network".to_owned());
        }
    }
    .map_err(|error| format!("removal barrier refused: {error}"))
}
