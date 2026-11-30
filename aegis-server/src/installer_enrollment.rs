//! Thin installer IPC for the Rust-owned enrollment network/config plan.
use anyhow::{ensure, Context};
use clap::{Args, Subcommand};
use std::{
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Debug, Args)]
pub struct InstallerArgs {
    #[command(subcommand)]
    action: Action,
}

#[derive(Debug, Subcommand)]
enum Action {
    Plan {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long)]
        port: u16,
    },
    Authority {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long)]
        port: u16,
        #[arg(long)]
        config_root: PathBuf,
        #[arg(long)]
        state_root: PathBuf,
        #[arg(long)]
        digest: String,
    },
}

pub fn read_profile(path: &Path) -> anyhow::Result<serde_json::Value> {
    aegis_core::secret_file::trusted_parent(path)?;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(65_537)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 65_536, "enrollment profile exceeds bound");
    serde_json::from_slice(&bytes).context("enrollment profile rejected")
}

pub fn run(args: InstallerArgs) -> anyhow::Result<()> {
    match args.action {
        Action::Plan { profile, port } => println!(
            "{}",
            crate::same_tuple::plan(&read_profile(&profile)?, port)?
        ),
        Action::Authority {
            profile,
            port,
            config_root,
            state_root,
            digest,
        } => {
            ensure!(
                config_root.is_absolute() && state_root.is_absolute(),
                "absolute owned roots required"
            );
            ensure!(
                digest.len() == 64 && digest.bytes().all(|c| c.is_ascii_hexdigit()),
                "profile digest rejected"
            );
            let plan = crate::same_tuple::plan(&read_profile(&profile)?, port)?;
            let quote = |s: &str| toml::Value::String(s.to_owned()).to_string();
            let file = |base: &Path, name: &str| quote(&base.join(name).to_string_lossy());
            print!("listen = {}\nouter_cert = {}\nouter_key = {}\n[inner_tls]\ncert = {}\nkey = {}\n[issuer]\nregistry = {}\nca_cert = {}\nca_key = {}\nprofile_sha256 = {}\nlifetime_secs = 2592000\nmax_receipts = 16\nmax_receipt_bytes_total = 1048576\nreceipt_grace_secs = 3600\n",
                quote(plan["listen"].as_str().context("authority listen missing")?), file(&config_root,"server.pem"),
                file(&config_root,"authority-key.pem"),file(&config_root,"server.pem"),file(&config_root,"authority-key.pem"),
                file(&state_root,"registry.json"),file(&config_root,"ca.pem"),file(&config_root,"ca-key.pem"), quote(&digest));
        }
    }
    Ok(())
}
