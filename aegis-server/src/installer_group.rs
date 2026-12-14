//! `aegis-server installer-group prepare`: a clean group server.
//!
//! Run by the owner's installer over the pinned SSH session, on the server.
//! It makes the server's outer and inner CAs, issues the server certificates
//! and drops both CA private keys, makes the neighbor-exchange key, and writes
//! the group-mode configuration with the owner's public record. It prints
//! only public facts (`group_devices::ServerFacts`) for the owner's program.
//! No enrollment authority, bundle endpoint, device CA or invitation store is
//! set up. Until the owner's signed lists arrive the server admits nobody.
use aegis_core::group_devices::{self_signed_identity, spki_sha256, ServerFacts};
use aegis_core::owner_center::CenterRecord;
use anyhow::{ensure, Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[derive(clap::Subcommand, Debug)]
pub enum Command {
    /// Fresh group-server material in an empty directory; prints its facts.
    Prepare(PrepareArgs),
}

#[derive(clap::Args, Debug)]
pub struct PrepareArgs {
    /// Absolute, empty (or absent) directory for keys, config and state.
    #[arg(long)]
    pub directory: PathBuf,
    #[arg(long)]
    pub server_id: String,
    /// Address the server listens on (TCP and QUIC).
    #[arg(long)]
    pub listen: SocketAddr,
    /// Address devices and neighbors dial; defaults to `--listen`.
    #[arg(long)]
    pub advertise: Option<SocketAddr>,
    #[arg(long)]
    pub outer_name: String,
    #[arg(long)]
    pub inner_name: String,
    /// The owner's public record (`owner.json`), uploaded by the installer.
    #[arg(long)]
    pub owner_record: PathBuf,
}

pub fn run(command: Command) -> Result<()> {
    match command {
        Command::Prepare(args) => {
            let facts = prepare(&args)?;
            println!("{}", serde_json::to_string(&facts)?);
            Ok(())
        }
    }
}

fn ca(name: &str) -> Result<(rcgen::Certificate, KeyPair)> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    Ok((params.self_signed(&key)?, key))
}

/// A server certificate for `name`; the CA key is dropped by the caller.
fn leaf(
    name: &str,
    issuer: &rcgen::Certificate,
    issuer_key: &KeyPair,
) -> Result<(rcgen::Certificate, KeyPair)> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::new(vec![name.to_owned()])?;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    Ok((params.signed_by(&key, issuer, issuer_key)?, key))
}

fn private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    if !path.exists() {
        std::fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

pub fn prepare(args: &PrepareArgs) -> Result<ServerFacts> {
    let dir = &args.directory;
    ensure!(dir.is_absolute(), "group directory must be absolute");
    ensure!(
        !args.server_id.is_empty() && args.server_id.len() <= 64,
        "server id length"
    );
    let record_bytes = std::fs::read(&args.owner_record).context("read owner record")?;
    let record: CenterRecord =
        serde_json::from_slice(&record_bytes).context("owner record format")?;
    record
        .public()
        .map_err(|_| anyhow::anyhow!("owner record does not verify"))?;
    private_dir(dir)?;
    // Only a clean host: anything already here is someone else's install.
    ensure!(
        std::fs::read_dir(dir)?.next().is_none(),
        "group directory is not empty; group install needs a clean host"
    );
    let write = |name: &str, bytes: &[u8]| {
        aegis_core::secret_file::write_private_new(&dir.join(name), bytes)
            .with_context(|| format!("write {name}"))
    };
    let (outer_ca, outer_ca_key) = ca("outer")?;
    let (outer, outer_key) = leaf(&args.outer_name, &outer_ca, &outer_ca_key)?;
    drop(outer_ca_key);
    let (inner_ca, inner_ca_key) = ca("inner")?;
    let (inner, inner_key) = leaf(&args.inner_name, &inner_ca, &inner_ca_key)?;
    drop(inner_ca_key);
    let group_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let server_spki = spki_sha256(
        &self_signed_identity(&group_key, &args.server_id)
            .map_err(|_| anyhow::anyhow!("server identity"))?,
    )
    .map_err(|_| anyhow::anyhow!("server identity key"))?;
    write(
        "outer.pem",
        format!("{}{}", outer.pem(), outer_ca.pem()).as_bytes(),
    )?;
    write("outer.key", outer_key.serialize_pem().as_bytes())?;
    write("inner.pem", inner.pem().as_bytes())?;
    write("inner.key", inner_key.serialize_pem().as_bytes())?;
    write("outer-ca.pem", outer_ca.pem().as_bytes())?;
    write("inner-ca.pem", inner_ca.pem().as_bytes())?;
    write("group.key", group_key.serialize_pem().as_bytes())?;
    write("owner.json", &record_bytes)?;
    let state = dir.join("state");
    private_dir(&state)?;
    private_dir(&state.join("incoming"))?;
    private_dir(&state.join("ca"))?;
    write("server.toml", config(args, &state).as_bytes())?;
    Ok(ServerFacts {
        server_id: args.server_id.clone(),
        address: args.advertise.unwrap_or(args.listen),
        outer_server_name: args.outer_name.clone(),
        inner_server_name: args.inner_name.clone(),
        outer_ca_pem: outer_ca.pem(),
        inner_ca_pem: inner_ca.pem(),
        server_spki_sha256: hex::encode(server_spki),
    })
}

/// Group-mode configuration. The inner `client_ca` is the server's own inner
/// CA, whose key is gone: group mode admits by the owner-signed list.
fn config(args: &PrepareArgs, state: &Path) -> String {
    format!(
        r#"listen = "{listen}"
cert = "outer.pem"
key = "outer.key"
fallback = "close"
[target_policy]
profile = "full_vpn_egress"
[rate_limit]
enabled = true
[transport]
quic_listen = "{listen}"
secure_quic_authority = "device.aegis.invalid:443"
[transport.inner_tls]
cert = "inner.pem"
key = "inner.key"
client_ca = "inner-ca.pem"
[transport.inner_tls_group]
owner_record = "owner.json"
state_dir = "{state}"
server_id = "{id}"
server_key = "group.key"
"#,
        listen = args.listen,
        state = state.display(),
        id = args.server_id,
    )
}
