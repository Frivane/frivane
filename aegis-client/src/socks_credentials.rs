//! Explicit local disclosure and production credential admission. No network IO.
use aegis_core::{local_socks_auth::LocalSocksAuth, SocksSettings};
use clap::Args;
use std::{io, net::SocketAddr, path::PathBuf};

#[cfg(test)]
#[path = "socks_credentials_tests.rs"]
mod tests;

#[path = "socks_setup.rs"]
mod setup;
pub(crate) use setup::{backup, load_settings, publish_switch};

const AUTH_REQUIRED: &str = "SOCKS authentication required: upgrade/reapply the installation, or run socks-credentials --config <path> --initialize; then update the browser username/password";
pub(super) const PORT_REQUIRED: &str =
    "SOCKS port not saved; run socks-credentials --config <path> --initialize";

/// Static migration instructions remain visible with private diagnostics.
/// Never print an arbitrary error chain or configuration contents here.
pub(crate) fn report_failure(error: &anyhow::Error) {
    for cause in error.chain() {
        let message = cause.to_string();
        if message == AUTH_REQUIRED || message == PORT_REQUIRED {
            eprintln!("{message}");
            break;
        }
    }
}

#[derive(Clone, Debug, Args)]
pub struct CredentialsArgs {
    /// Existing absolute owner-private RFC 1929 record. Prints its secrets.
    #[arg(long, required_unless_present = "config", conflicts_with = "config")]
    pub file: Option<PathBuf>,
    /// Private TOML settings. Explicitly prints the saved endpoint and secrets.
    #[arg(long, conflicts_with = "file")]
    pub config: Option<PathBuf>,
    /// First enablement or migration: save a free port and missing credentials.
    #[arg(long, requires = "config")]
    pub initialize: bool,
}

pub fn show(args: &CredentialsArgs) -> anyhow::Result<()> {
    if let Some(path) = &args.config {
        return setup::show_config(path, args.initialize);
    }
    let auth = LocalSocksAuth::load(args.file.as_deref().expect("file or config required"))?;
    // This explicit command runs before runtime logging/status initialization.
    print_credentials(None, auth.username(), auth.password());
    Ok(())
}

fn print_credentials(listen: Option<SocketAddr>, username: &str, password: &str) {
    if let Some(listen) = listen {
        println!("listen: {listen}");
    }
    println!("username: {username}\npassword: {password}");
}

pub fn auth_required() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, AUTH_REQUIRED)
}

pub fn configured_auth(settings: &SocksSettings) -> io::Result<crate::socks5::SocksAuthCfg> {
    if let Some(path) = &settings.auth_file {
        if settings.auth_token.is_some() || settings.auth_user.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS auth_file cannot be combined with auth_token or auth_user",
            ));
        }
        return LocalSocksAuth::load(path)
            .map(|auth| crate::socks5::SocksAuthCfg::from_local(&auth));
    }
    let password = settings.auth_token.as_deref().ok_or_else(auth_required)?;
    let user = settings.auth_user.as_deref().unwrap_or("aegis");
    if !(1..=255).contains(&password.len()) || !(1..=255).contains(&user.len()) {
        return Err(auth_required());
    }
    Ok(crate::socks5::SocksAuthCfg::from_config(
        password,
        Some(user),
    ))
}
