#[derive(clap::Args, Clone, Debug)]
pub struct Args {
    #[command(subcommand)]
    action: Action,
}

#[derive(clap::Subcommand, Clone, Debug)]
enum Action {
    Version,
    RuntimeVersion,
    Admit {
        #[arg(long)]
        channel_fd: i32,
    },
    AdmitBound {
        #[arg(long)]
        channel_fd: i32,
        #[arg(long)]
        inherited_install_fd: Option<i32>,
    },
    /// Prepare custody from the authenticated administrative release.
    ProvisionRuntime {
        #[arg(long)]
        source_fd: i32,
        #[arg(long)]
        binary_sha256: String,
        #[arg(long)]
        owner_sha256: String,
        #[arg(long)]
        opt_in: bool,
    },
    /// Restore only the digest already pinned in the current owner.
    RestoreRuntime {
        #[arg(long)]
        source_fd: i32,
        #[arg(long)]
        owner_sha256: String,
        #[arg(long)]
        opt_in: bool,
    },
    VerifyRuntime,
    ProbeRuntime {
        #[arg(long)]
        source_fd: i32,
        #[arg(long)]
        binary_sha256: String,
    },
    ExecAdmission {
        #[arg(long)]
        channel_fd: i32,
    },
    /// Recheck the three inherited, already admitted lock descriptors.
    RecheckHeld {
        #[arg(long)]
        install_fd: i32,
        #[arg(long)]
        guard_fd: i32,
        #[arg(long)]
        initrd_fd: i32,
        #[arg(long)]
        state_fd: i32,
        #[arg(long)]
        expected: String,
    },
    WaitNativeWriter {
        #[arg(long)]
        guard_fd: i32,
    },
}

pub fn run(args: &Args) -> Result<(), String> {
    match &args.action {
        Action::Version => {
            println!("{}", aegis_boot_policy::PROTOCOL);
            Ok(())
        }
        Action::RuntimeVersion => {
            println!("{}", aegis_boot_policy::RUNTIME_PROTOCOL);
            Ok(())
        }
        Action::Admit { channel_fd } => {
            aegis_boot_policy::admit(*channel_fd).map_err(|error| error.to_string())
        }
        Action::AdmitBound {
            channel_fd,
            inherited_install_fd,
        } => aegis_boot_policy::runtime::admit_bound(*channel_fd, *inherited_install_fd)
            .map_err(|error| error.to_string()),
        Action::ProvisionRuntime {
            source_fd,
            binary_sha256,
            owner_sha256,
            opt_in,
        } => {
            aegis_boot_policy::runtime::provision(*source_fd, binary_sha256, owner_sha256, *opt_in)
                .map_err(|error| error.to_string())
        }
        Action::RestoreRuntime {
            source_fd,
            owner_sha256,
            opt_in,
        } => aegis_boot_policy::runtime::restore(*source_fd, owner_sha256, *opt_in)
            .map_err(|error| error.to_string()),
        Action::VerifyRuntime => {
            aegis_boot_policy::runtime::verify().map_err(|error| error.to_string())
        }
        Action::ProbeRuntime {
            source_fd,
            binary_sha256,
        } => aegis_boot_policy::runtime::probe_source(*source_fd, binary_sha256)
            .map_err(|error| error.to_string()),
        Action::ExecAdmission { channel_fd } => {
            aegis_boot_policy::runtime::exec_admission(*channel_fd)
                .map_err(|error| error.to_string())
        }
        Action::RecheckHeld {
            install_fd,
            guard_fd,
            initrd_fd,
            state_fd,
            expected,
        } => aegis_boot_policy::runtime::recheck_held(
            [*install_fd, *guard_fd, *initrd_fd, *state_fd],
            expected,
        )
        .map_err(|error| error.to_string()),
        Action::WaitNativeWriter { guard_fd } => {
            let acquired = aegis_boot_policy::runtime::wait_native_writer(*guard_fd)
                .map_err(|error| error.to_string())?;
            println!("{}", if acquired { "acquired" } else { "not-native" });
            Ok(())
        }
    }
}
