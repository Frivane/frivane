//! Private managed render boundary, never a public bundle or activation API.
use crate::SocksSettings;
use rand::RngCore;
use std::io;
use zeroize::Zeroizing;

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "managed local SOCKS credential rejected",
    )
}

/// Preserve a usable credential exactly; missing passwords get independent
/// OS randomness. The caller must stage the result privately and prepare its
/// RFC1929 consumer before activation. Never use relay/device-derived bytes.
pub fn prepare(settings: &mut SocksSettings) -> io::Result<()> {
    prepare_using(settings, &mut rand::rngs::OsRng)
}

fn prepare_using(settings: &mut SocksSettings, rng: &mut impl RngCore) -> io::Result<()> {
    settings.validate_tcp_policy().map_err(|_| refused())?;
    if !settings.listen.ip().is_loopback() || !settings.require_loopback {
        return Err(refused());
    }
    let user = settings.auth_user.as_deref().unwrap_or("aegis");
    if !(1..=255).contains(&user.len()) {
        return Err(refused());
    }
    if let Some(password) = settings.auth_token.as_deref() {
        if !(1..=255).contains(&password.len()) {
            return Err(refused());
        }
    } else {
        let mut entropy = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(entropy.as_mut())
            .map_err(|_| io::Error::other("managed local SOCKS entropy unavailable"))?;
        settings.auth_token = Some(hex::encode(entropy.as_ref()));
    }
    if settings.auth_user.is_none() {
        settings.auth_user = Some("aegis".into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "managed_socks_tests.rs"]
mod tests;
