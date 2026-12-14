use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use aegis_provision::{
    enroll_local, generate_keypair, public_key, remove_remote_with_warnings, verify_package,
    write_outcome, AuthKind, Carriers, EnrollRequest, ErrorCode, ExistingIntent, Facts,
    InstallRequest, Lang, OfferedPackages, ProductMode, ProvisionError, SecretString, Want,
    INSTALLER_SOURCE,
};
use clap::{Args, Parser, Subcommand};
use zeroize::Zeroize;
#[cfg(feature = "server-ech")]
mod ech_cli;
#[cfg(unix)]
mod fleet_cli;
#[cfg(unix)]
mod group_cli;
mod lifecycle_cli;

const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (git ",
    env!("AEGIS_BUILD_GIT_SHA"),
    ")"
);

#[derive(Parser)]
#[command(
    name = "aegis-provision",
    about = "Install AEGIS on a server you already have",
    version = VERSION
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[cfg(unix)]
    Fleet(fleet_cli::FleetArgs),
    /// Owner group center and one-run install of a group of servers over SSH.
    #[cfg(unix)]
    Group(group_cli::GroupArgs),
    /// Local server ECH keys and public device-profile pins.
    #[cfg(feature = "server-ech")]
    Ech(ech_cli::EchArgs),
    /// Release-only package gate: ignores laboratory trust, fails without a compiled key.
    ReleaseGate(VerifyArgs),
    /// List device identifiers, names and available enrollment history.
    Devices(lifecycle_cli::AccessArgs),
    /// Owner annotation; does not change authorization.
    NameDevice(lifecycle_cli::NameArgs),
    /// Read public certificate deadlines through the owner's pinned SSH channel.
    Status(lifecycle_cli::AccessArgs),
    /// Permanently revoke one device identifier; never uploads unsigned helpers.
    RevokeDevice(lifecycle_cli::RevokeArgs),
    Install(InstallArgs),
    Invite(InstallArgs),
    Remove(RemoveArgs),
    Pack(PackArgs),
    Verify(VerifyArgs),
    Keygen(KeygenArgs),
    Admit(AdmitArgs),
    EnrollLocal(EnrollArgs),
}

#[derive(Args)]
struct InstallArgs {
    /// Explicitly adopt unknown legacy build state; never permits lowering a known floor.
    #[arg(long)]
    adopt_legacy_package_state: bool,
    /// Display name of the device receiving this invitation.
    #[arg(long)]
    device_name: Option<String>,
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
    /// Repeat for a second architecture. One package is the old call and is
    /// checked before connecting. Two packages are a set: `uname -m` on the
    /// server chooses after login and before anything is written.
    #[arg(long, action = clap::ArgAction::Append, required = true)]
    package: Vec<PathBuf>,
    #[arg(long)]
    pubkey: PathBuf,
    #[arg(long, default_value = "")]
    device_id: String,
    #[arg(long, default_value = "full-wide-tun")]
    product_mode: String,
    #[arg(long, default_value_t = 443)]
    relay_port: u16,
    #[arg(long, default_value_t = 9445)]
    enroll_port: u16,
    #[arg(long)]
    advertise: Option<String>,
    #[arg(long, default_value = "en")]
    lang: String,
    #[arg(long, default_value = "ask")]
    existing: String,
    #[arg(long)]
    lab_fault: Option<String>,
    /// `quic` (enrolled QUIC first, direct H2 its fallback) or `tcp-only`
    /// (the profile older clients admit). Absent: a new server offers QUIC,
    /// an update keeps what the installed profile offers.
    #[arg(long)]
    carriers: Option<String>,
    #[arg(long)]
    out_dir: PathBuf,
}

#[derive(Args)]
struct RemoveArgs {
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
    #[arg(long)]
    confirm_remove: bool,
}

#[derive(Args)]
struct PackArgs {
    /// Global monotonically increasing server package build (never a timestamp guess).
    #[arg(long)]
    build_number: u64,
    #[arg(long)]
    server: PathBuf,
    #[arg(long)]
    arch: String,
    #[arg(long)]
    key: PathBuf,
    /// 32-byte hex public key. Pack refuses when it is not this key's public half.
    #[arg(long = "pub")]
    expected_pub: PathBuf,
    #[arg(long)]
    output: PathBuf,
}

#[derive(Args)]
struct VerifyArgs {
    #[arg(long)]
    package: PathBuf,
    #[arg(long = "pub")]
    expected_pub: PathBuf,
}

#[derive(Args)]
struct KeygenArgs {
    #[arg(long)]
    private: PathBuf,
    #[arg(long)]
    public: PathBuf,
}

#[derive(Args)]
struct AdmitArgs {
    #[arg(long)]
    facts: PathBuf,
    #[arg(long)]
    arch: String,
    #[arg(long, default_value_t = 443)]
    relay_port: u16,
    #[arg(long, default_value_t = 9445)]
    enroll_port: u16,
    #[arg(long, default_value = "password")]
    auth: String,
    #[arg(long, default_value_t = false)]
    has_password: bool,
    #[arg(long, default_value = "ask")]
    existing: String,
    #[arg(long, default_value = "en")]
    lang: String,
}

#[derive(Args)]
struct EnrollArgs {
    #[arg(long)]
    client_bin: PathBuf,
    #[arg(long)]
    bundle_dir: PathBuf,
    #[arg(long)]
    identity_dir: PathBuf,
    #[arg(long)]
    config_dir: PathBuf,
    #[arg(long)]
    invitation: PathBuf,
    #[arg(long)]
    device_id: String,
    #[arg(long, default_value = "en")]
    lang: String,
}

fn main() {
    if aegis_provision::inline_secret_args::refuse(std::env::args_os().skip(1)) {
        eprintln!("Inline secrets are refused. Use --password-file, --passphrase-file or a private invitation/bundle file; never put credentials in argv.");
        std::process::exit(2);
    }
    if let Err(error) = dispatch() {
        let body = serde_json::json!({
            "code": error.code.as_str(),
            "detail": error.detail,
            "text": error.to_string()
        });
        eprintln!("{body}");
        std::process::exit(2);
    }
}

fn dispatch() -> Result<(), ProvisionError> {
    match Cli::parse().command {
        #[cfg(unix)]
        Command::Fleet(args) => fleet_cli::run(args),
        #[cfg(unix)]
        Command::Group(args) => group_cli::run(args).map_err(|error| {
            eprintln!("group: {error}");
            failed(ErrorCode::Internal, "group", Lang::En)
        }),
        #[cfg(feature = "server-ech")]
        Command::Ech(args) => ech_cli::run(args),
        Command::Devices(args) => lifecycle_cli::devices(args),
        Command::NameDevice(args) => lifecycle_cli::name(args),
        Command::Status(args) => lifecycle_cli::status(args),
        Command::RevokeDevice(args) => lifecycle_cli::revoke(args),
        Command::Install(args) => install_command(args, false),
        Command::Invite(args) => install_command(args, true),
        Command::Remove(args) => remove_command(args),
        Command::Pack(args) => pack_command(args),
        Command::Verify(args) => verify_command(args),
        Command::ReleaseGate(args) => release_gate_command(args),
        Command::Keygen(args) => keygen_command(args),
        Command::Admit(args) => admit_command(args),
        Command::EnrollLocal(args) => enroll_local(&EnrollRequest {
            client_bin: args.client_bin,
            bundle_dir: args.bundle_dir,
            identity_dir: args.identity_dir,
            config_dir: args.config_dir,
            invitation: args.invitation,
            device_id: args.device_id,
            lang: parse_lang(&args.lang)?,
        }),
    }
}

fn offered_from_files(paths: &[PathBuf], lang: Lang) -> Result<OfferedPackages, ProvisionError> {
    let mut blobs = Vec::with_capacity(paths.len());
    for path in paths {
        blobs.push(fs::read(path).map_err(|_| failed(ErrorCode::PackageInvalid, "read", lang))?);
    }
    match blobs.len() {
        1 => Ok(OfferedPackages::One(blobs.remove(0))),
        2 => Ok(OfferedPackages::Set(blobs)),
        _ => Err(failed(ErrorCode::PackageInvalid, "count", lang)),
    }
}

fn install_command(args: InstallArgs, invite_only: bool) -> Result<(), ProvisionError> {
    let lang = parse_lang(&args.lang)?;
    let mut fingerprint = args.fingerprint.clone();
    if fingerprint.is_none() {
        if let Some(dir) = &args.state_dir {
            fingerprint = load_pin(dir, &args.host, args.port);
        }
    }
    let mut request = InstallRequest {
        adopt_legacy_package_state: args.adopt_legacy_package_state,
        device_name: None,
        host: args.host.clone(),
        port: args.port,
        user: args.user,
        password: read_optional_secret(args.password_file.as_deref(), true)?,
        identity_pem: read_optional_secret(args.identity_file.as_deref(), false)?,
        passphrase: read_optional_secret(args.passphrase_file.as_deref(), true)?,
        fingerprint,
        confirm_host_key: None,
        packages: offered_from_files(&args.package, lang)?,
        verify_key: read_pubkey(&args.pubkey)?,
        device_id: args.device_id,
        product_mode: ProductMode::parse(&args.product_mode)
            .ok_or_else(|| failed(ErrorCode::Internal, "product-mode", lang))?,
        relay_port: args.relay_port,
        enroll_port: args.enroll_port,
        advertise: parse_advertise(args.advertise.as_deref(), lang)?,
        lang,
        existing: if invite_only && args.existing == "ask" {
            ExistingIntent::Reuse
        } else {
            parse_existing(&args.existing, lang)?
        },
        choose_existing: None,
        on_progress: Some(std::sync::Arc::new(move |stage, title| {
            eprintln!("{title} ({})", stage.code());
        })),
        lab_fault: args.lab_fault,
        invite_only,
        carriers: match args.carriers.as_deref() {
            None => None,
            Some(value) => Some(
                Carriers::parse(value)
                    .ok_or_else(|| failed(ErrorCode::Internal, "carriers", lang))?,
            ),
        },
        cancel: None,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| failed(ErrorCode::Internal, "runtime", lang))?;
    let outcome = runtime.block_on(aegis_provision::install_named(
        &mut request,
        args.device_name.as_deref(),
    ))?;
    if let Some(dir) = &args.state_dir {
        save_pin(dir, &args.host, args.port, &outcome.fingerprint)?;
    }
    write_outcome(&args.out_dir, &outcome)?;
    if let Some(warning) = outcome.completion_warning.as_deref() {
        return Err(failed(ErrorCode::CommitApplied, warning, lang));
    }
    println!(
        "{}",
        serde_json::json!({
            "advertise": outcome.advertise,
            "carriers": outcome.carriers,
            "decision": outcome.decision,
            "device_id": outcome.device_id,
            "digest": outcome.digest,
            "fingerprint": outcome.fingerprint,
            "macos_packet": outcome.macos_packet,
            "out_dir": args.out_dir
        })
    );
    Ok(())
}

fn remove_command(args: RemoveArgs) -> Result<(), ProvisionError> {
    let lang = parse_lang(&args.lang)?;
    if !args.confirm_remove {
        return Err(failed(ErrorCode::ConfirmationRequired, "remove", lang));
    }
    let mut fingerprint = args.fingerprint.clone();
    if fingerprint.is_none() {
        if let Some(dir) = &args.state_dir {
            fingerprint = load_pin(dir, &args.host, args.port);
        }
    }
    let mut request = InstallRequest {
        adopt_legacy_package_state: false,
        device_name: None,
        host: args.host,
        port: args.port,
        user: args.user,
        password: read_optional_secret(args.password_file.as_deref(), true)?,
        identity_pem: read_optional_secret(args.identity_file.as_deref(), false)?,
        passphrase: read_optional_secret(args.passphrase_file.as_deref(), true)?,
        fingerprint,
        confirm_host_key: None,
        packages: OfferedPackages::One(Vec::new()),
        verify_key: [0; 32],
        device_id: String::new(),
        product_mode: ProductMode::SocksOnly,
        relay_port: if args.port == 443 { 444 } else { 443 },
        enroll_port: if args.port == 9445 { 9446 } else { 9445 },
        advertise: None,
        lang,
        existing: ExistingIntent::Ask,
        choose_existing: None,
        on_progress: None,
        lab_fault: None,
        invite_only: false,
        carriers: None,
        cancel: None,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| failed(ErrorCode::Internal, "runtime", lang))?;
    let warnings = runtime.block_on(remove_remote_with_warnings(&mut request))?;
    println!(
        "{}",
        serde_json::json!({"removed": true, "warnings": warnings})
    );
    Ok(())
}

fn pack_command(args: PackArgs) -> Result<(), ProvisionError> {
    let server = fs::read(&args.server)
        .map_err(|_| failed(ErrorCode::PackageInvalid, "server", Lang::En))?;
    let mut key =
        fs::read(&args.key).map_err(|_| failed(ErrorCode::PackageSignature, "key", Lang::En))?;
    let expected = match read_pubkey(&args.expected_pub) {
        Ok(public) => public,
        Err(error) => {
            key.zeroize();
            return Err(error);
        }
    };
    let derived = match public_key(&key) {
        Ok(public) => public,
        Err(error) => {
            key.zeroize();
            return Err(error);
        }
    };
    if expected != derived {
        key.zeroize();
        return Err(failed(ErrorCode::PackageSignature, "pub", Lang::En));
    }
    let packed = aegis_provision::sign_release_package(
        &server,
        INSTALLER_SOURCE.as_bytes(),
        &args.arch,
        env!("CARGO_PKG_VERSION"),
        args.build_number,
        &key,
    );
    let verified = packed.and_then(|bytes| verify_package(&bytes, &expected).map(|_| bytes));
    key.zeroize();
    let packed = verified?;
    write_private(&args.output, &packed, 0o644)?;
    println!(
        "{}",
        serde_json::json!({"bytes": packed.len(), "output": args.output})
    );
    Ok(())
}

fn verify_command(args: VerifyArgs) -> Result<(), ProvisionError> {
    let bytes = fs::read(&args.package)
        .map_err(|_| failed(ErrorCode::PackageInvalid, "package", Lang::En))?;
    let public = read_pubkey(&args.expected_pub)?;
    let package = verify_package(&bytes, &public)?;
    println!(
        "{}",
        serde_json::json!({"verified": true, "arch": package.manifest.arch})
    );
    Ok(())
}

fn release_gate_command(args: VerifyArgs) -> Result<(), ProvisionError> {
    let bytes = fs::read(&args.package)
        .map_err(|_| failed(ErrorCode::PackageInvalid, "package", Lang::En))?;
    let key = read_pubkey(&args.expected_pub)?;
    let package = aegis_provision::verify_release_package(&bytes, &key)?;
    println!(
        "{}",
        serde_json::json!({"release_package_verified":true,"arch":package.manifest.arch})
    );
    Ok(())
}

fn keygen_command(args: KeygenArgs) -> Result<(), ProvisionError> {
    let (private, public) = generate_keypair()?;
    write_private(&args.private, &private, 0o600)?;
    write_private(&args.public, hex::encode(public).as_bytes(), 0o644)?;
    println!(
        "{}",
        serde_json::json!({"public": args.public, "private": args.private})
    );
    Ok(())
}

fn admit_command(args: AdmitArgs) -> Result<(), ProvisionError> {
    let lang = parse_lang(&args.lang)?;
    let facts: Facts = serde_json::from_slice(
        &fs::read(&args.facts).map_err(|_| failed(ErrorCode::Internal, "facts", lang))?,
    )
    .map_err(|_| failed(ErrorCode::Internal, "facts", lang))?;
    let arch: &'static str = match args.arch.as_str() {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        _ => return Err(failed(ErrorCode::ArchUnsupported, "", lang)),
    };
    let auth = match args.auth.as_str() {
        "password" => AuthKind::Password,
        "key" => AuthKind::Key,
        _ => return Err(failed(ErrorCode::Internal, "auth", lang)),
    };
    let want = Want {
        arch,
        relay_port: args.relay_port,
        enroll_port: args.enroll_port,
        auth,
        has_password: args.has_password,
        required_free: aegis_provision::required_free(1024),
        lang,
    };
    let plan = aegis_provision::admit(&facts, want, parse_existing(&args.existing, lang)?, |_| {
        aegis_provision::Choice::Cancel
    })?;
    println!("{}", serde_json::json!({"plan": format!("{plan:?}")}));
    Ok(())
}

fn parse_lang(value: &str) -> Result<Lang, ProvisionError> {
    Lang::parse(value).ok_or_else(|| failed(ErrorCode::Internal, "lang", Lang::En))
}

fn parse_existing(value: &str, lang: Lang) -> Result<ExistingIntent, ProvisionError> {
    match value {
        "ask" => Ok(ExistingIntent::Ask),
        "update" => Ok(ExistingIntent::Update),
        "reuse" => Ok(ExistingIntent::Reuse),
        _ => Err(failed(ErrorCode::Internal, "existing", lang)),
    }
}

fn parse_advertise(value: Option<&str>, lang: Lang) -> Result<Option<Ipv4Addr>, ProvisionError> {
    match value {
        None => Ok(None),
        Some(text) => text
            .parse()
            .map(Some)
            .map_err(|_| failed(ErrorCode::BadPort, "advertise", lang)),
    }
}

fn read_optional_secret(
    path: Option<&Path>,
    trim_newline: bool,
) -> Result<Option<SecretString>, ProvisionError> {
    match path {
        None => Ok(None),
        Some(path) => Ok(Some(read_secret_file(path, trim_newline)?)),
    }
}

fn read_pubkey(path: &Path) -> Result<[u8; 32], ProvisionError> {
    let bytes =
        fs::read(path).map_err(|_| failed(ErrorCode::PackageSignature, "pubkey", Lang::En))?;
    let decoded = if bytes.len() == 32 {
        bytes
    } else {
        let text = String::from_utf8_lossy(&bytes);
        hex::decode(text.trim())
            .map_err(|_| failed(ErrorCode::PackageSignature, "pubkey", Lang::En))?
    };
    decoded
        .try_into()
        .map_err(|_| failed(ErrorCode::PackageSignature, "pubkey", Lang::En))
}

fn failed(code: ErrorCode, detail: &str, lang: Lang) -> ProvisionError {
    ProvisionError::new(code, detail, lang)
}

fn read_secret_file(path: &Path, trim_newline: bool) -> Result<SecretString, ProvisionError> {
    let bytes = fs::read(path).map_err(|_| failed(ErrorCode::Internal, "secret", Lang::En))?;
    let mut bytes = bytes;
    if trim_newline {
        if bytes.last() == Some(&b'\n') {
            bytes.pop();
        }
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => {
            let mut owned = error.into_bytes();
            owned.zeroize();
            return Err(failed(ErrorCode::PasswordInvalid, "", Lang::En));
        }
    };
    Ok(SecretString::new(text))
}

fn load_pin(dir: &Path, host: &str, port: u16) -> Option<String> {
    let bytes = fs::read(dir.join("fingerprints.json")).ok()?;
    let map: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(&bytes).ok()?;
    map.get(&format!("{host}:{port}"))?
        .as_str()
        .map(str::to_owned)
}

fn save_pin(dir: &Path, host: &str, port: u16, fingerprint: &str) -> Result<(), ProvisionError> {
    fs::create_dir_all(dir).map_err(|_| failed(ErrorCode::Internal, "state", Lang::En))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    let path = dir.join("fingerprints.json");
    let mut map: serde_json::Map<String, serde_json::Value> = fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    map.insert(
        format!("{host}:{port}"),
        serde_json::Value::String(fingerprint.to_owned()),
    );
    let bytes = serde_json::to_vec_pretty(&map)
        .map_err(|_| failed(ErrorCode::Internal, "state", Lang::En))?;
    write_private(&path, &bytes, 0o600)
}

fn write_private(path: &Path, bytes: &[u8], mode: u32) -> Result<(), ProvisionError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|_| failed(ErrorCode::Internal, "write", Lang::En))?;
        }
    }
    // The pinned host key: a power cut must not leave an empty pin file.
    aegis_provision::durable_file::write(path, bytes, mode)
        .map_err(|_| failed(ErrorCode::Internal, "write", Lang::En))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_flag_prints_the_package_version_without_a_subcommand() {
        use clap::CommandFactory;
        let error = match Cli::try_parse_from(["aegis-provision", "--version"]) {
            Err(error) => error,
            Ok(_) => panic!("--version must not run a command"),
        };
        assert_eq!(error.kind(), clap::error::ErrorKind::DisplayVersion);
        let text = Cli::command().render_version();
        assert!(text.starts_with(concat!(
            "aegis-provision ",
            env!("CARGO_PKG_VERSION"),
            " (git "
        )));
    }

    #[test]
    fn one_file_stays_the_old_call_and_two_files_are_a_set() {
        let dir = tempfile::tempdir().unwrap();
        let x86 = dir.path().join("x86");
        let arm = dir.path().join("arm");
        let third = dir.path().join("third");
        fs::write(&x86, b"x86-bytes").unwrap();
        fs::write(&arm, b"arm-bytes").unwrap();
        fs::write(&third, b"third").unwrap();
        match offered_from_files(std::slice::from_ref(&x86), Lang::En).unwrap() {
            OfferedPackages::One(bytes) => assert_eq!(bytes, b"x86-bytes"),
            OfferedPackages::Set(_) => panic!("one file must stay the old call"),
        }
        match offered_from_files(&[arm.clone(), x86.clone()], Lang::En).unwrap() {
            OfferedPackages::Set(blobs) => {
                assert_eq!(blobs, [b"arm-bytes".to_vec(), b"x86-bytes".to_vec()]);
            }
            OfferedPackages::One(_) => panic!("two files must be a set"),
        }
        assert!(matches!(
            offered_from_files(&[], Lang::En),
            Err(error) if error.code == ErrorCode::PackageInvalid
        ));
        assert!(matches!(
            offered_from_files(&[x86, arm, third], Lang::En),
            Err(error) if error.code == ErrorCode::PackageInvalid
        ));
    }

    #[test]
    fn a_private_file_is_mode_0600_even_when_it_already_exists() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        fs::write(&path, b"loose").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        write_private(&path, b"secret", 0o600).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"secret");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn pack_refuses_a_public_key_that_is_not_the_signing_key_and_verify_accepts_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let (private, public) = generate_keypair().unwrap();
        let key = dir.path().join("key");
        let pub_path = dir.path().join("pub");
        let wrong = dir.path().join("wrong.pub");
        let server = dir.path().join("server");
        let output = dir.path().join("out.aegis");
        write_private(&key, &private, 0o600).unwrap();
        fs::write(&pub_path, hex::encode(public)).unwrap();
        let mut other = public;
        other[0] ^= 0xff;
        fs::write(&wrong, hex::encode(other)).unwrap();
        fs::write(&server, b"elf-bytes").unwrap();
        let mismatch = pack_command(PackArgs {
            build_number: 17,
            server: server.clone(),
            arch: "x86_64".into(),
            key: key.clone(),
            expected_pub: wrong,
            output: output.clone(),
        })
        .unwrap_err();
        assert_eq!(mismatch.code, ErrorCode::PackageSignature);
        assert_eq!(mismatch.detail, "pub");
        assert!(!output.exists());
        pack_command(PackArgs {
            build_number: 17,
            server: server.clone(),
            arch: "x86_64".into(),
            key,
            expected_pub: pub_path.clone(),
            output: output.clone(),
        })
        .unwrap();
        verify_command(VerifyArgs {
            package: output.clone(),
            expected_pub: pub_path.clone(),
        })
        .unwrap();
        let mut flipped = fs::read(&output).unwrap();
        let last = flipped.len() - 1;
        flipped[last] ^= 0xff;
        let tampered = dir.path().join("tampered.aegis");
        fs::write(&tampered, flipped).unwrap();
        let bad = verify_command(VerifyArgs {
            package: tampered,
            expected_pub: pub_path,
        })
        .unwrap_err();
        assert_eq!(bad.code, ErrorCode::PackageSignature);
    }
}
