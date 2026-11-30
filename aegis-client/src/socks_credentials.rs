//! Explicit local disclosure and production credential admission. No network IO.
use aegis_core::{local_socks_auth::LocalSocksAuth, SocksSettings};
use clap::Args;
use std::{io, path::PathBuf};

#[cfg(test)]
#[path = "socks_credentials_tests.rs"]
mod tests;

#[derive(Clone, Debug, Args)]
pub struct CredentialsArgs {
    /// Existing absolute owner-private RFC 1929 record. Prints its secrets.
    #[arg(long)]
    pub file: PathBuf,
}

pub fn show(args: &CredentialsArgs) -> anyhow::Result<()> {
    let auth = LocalSocksAuth::load(&args.file)?;
    // This explicit command runs before runtime logging/status initialization.
    println!(
        "username: {}\npassword: {}",
        auth.username(),
        auth.password()
    );
    Ok(())
}

pub fn auth_required() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "SOCKS authentication required: upgrade/reapply the installation to provision credentials; configure socks.auth_file or socks.auth_token",
    )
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
