use super::*;
use aegis_provision::{owner_lifecycle, OwnerAction, OwnerRequest};

#[derive(Args)]
pub(super) struct AccessArgs {
    /// Optional carried packages for a verified update-availability comparison.
    #[arg(long = "offered-package")]
    offered_packages: Vec<PathBuf>,
    #[arg(long)]
    host: String,
    #[arg(long, default_value_t = 22)]
    port: u16,
    #[arg(long)]
    user: String,
    #[arg(long)]
    password_file: Option<PathBuf>,
    #[arg(long)]
    identity_file: Option<PathBuf>,
    #[arg(long)]
    passphrase_file: Option<PathBuf>,
    #[arg(long)]
    fingerprint: Option<String>,
    #[arg(long)]
    state_dir: Option<PathBuf>,
    #[arg(long, default_value = "en")]
    lang: String,
}

#[derive(Args)]
pub(super) struct RevokeArgs {
    #[command(flatten)]
    access: AccessArgs,
    #[arg(long)]
    device_id: String,
}

pub(super) fn revoke(args: RevokeArgs) -> Result<(), ProvisionError> {
    run(args.access, OwnerAction::RevokeDevice(args.device_id))
}

pub(super) fn status(args: AccessArgs) -> Result<(), ProvisionError> {
    run(args, OwnerAction::Status)
}

#[derive(Args)]
pub(super) struct NameArgs {
    #[command(flatten)]
    access: AccessArgs,
    #[arg(long)]
    device_id: String,
    #[arg(long)]
    name: String,
}

pub(super) fn devices(args: AccessArgs) -> Result<(), ProvisionError> {
    run(args, OwnerAction::Devices)
}

pub(super) fn name(args: NameArgs) -> Result<(), ProvisionError> {
    run(
        args.access,
        OwnerAction::NameDevice {
            device_id: args.device_id,
            name: args.name,
        },
    )
}

fn run(args: AccessArgs, action: OwnerAction) -> Result<(), ProvisionError> {
    let lang = parse_lang(&args.lang)?;
    let fingerprint = args
        .fingerprint
        .or_else(|| {
            args.state_dir
                .as_ref()
                .and_then(|dir| load_pin(dir, &args.host, args.port))
        })
        .ok_or_else(|| {
            failed(
                ErrorCode::HostKeyUnconfirmed,
                "known host pin required",
                lang,
            )
        })?;
    let mut request = OwnerRequest {
        host: args.host,
        port: args.port,
        user: args.user,
        fingerprint,
        password: read_optional_secret(args.password_file.as_deref(), true)?,
        identity_pem: read_optional_secret(args.identity_file.as_deref(), false)?,
        passphrase: read_optional_secret(args.passphrase_file.as_deref(), true)?,
        lang,
    };
    let runtime =
        tokio::runtime::Runtime::new().map_err(|_| failed(ErrorCode::Internal, "runtime", lang))?;
    let reply = runtime.block_on(owner_lifecycle(&mut request, action))?;
    let update = aegis_provision::owner_update_text(&reply, &args.offered_packages);
    if !update.is_empty() {
        eprintln!("{update}");
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&reply).map_err(|_| failed(
            ErrorCode::Internal,
            "lifecycle output",
            lang
        ))?
    );
    Ok(())
}
