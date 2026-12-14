//! Requested feature sets for the explicit Linux media package variant.
use std::io;

pub(super) fn for_build(server: bool) -> Result<Vec<&'static str>, io::Error> {
    let mode = match std::env::var("AEGIS_BUILD_SFU_MEDIA") {
        Ok(mode) => Some(mode),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => return Err(invalid_mode()),
    };
    for_mode(mode.as_deref(), server)
}

fn invalid_mode() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "AEGIS_BUILD_SFU_MEDIA must be 0 or 1",
    )
}

fn for_mode(mode: Option<&str>, server: bool) -> Result<Vec<&'static str>, io::Error> {
    let enabled = match mode {
        None | Some("0") => false,
        Some("1") => true,
        Some(_) => return Err(invalid_mode()),
    };
    let mut features = if server {
        Vec::new()
    } else {
        vec!["raw-socket", "chrome-like-tls", "chrome-like-quic"]
    };
    if enabled {
        features.push("sfu-media-vp8");
    }
    Ok(features)
}

#[cfg(test)]
#[path = "release_sfu_features_tests.rs"]
mod tests;
