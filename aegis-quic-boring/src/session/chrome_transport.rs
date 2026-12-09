//! The Chrome transport-parameter rewrite moved to
//! `aegis_family_chromium::base::quic`. This facade keeps the old path and
//! decides, as before, whether the selected profile is the catalog's stable
//! entry by identity.

/// The diagnostic QUIC v2 handshake rewrites version information with the
/// same transport-parameter codec as the Chrome rewrite.
pub(super) use aegis_family_chromium::base::quic::{encode, parse};

pub(crate) fn chrome_client_parameters_for_profile(
    encoded: &[u8],
    profile: &aegis_chrome_profile::ChromeProfile,
) -> Result<Vec<u8>, &'static str> {
    aegis_family_chromium::base::quic::chrome_client_parameters_for_profile(
        encoded,
        profile,
        std::ptr::eq(profile, aegis_chrome_profile::chrome_stable()),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    pub(crate) use aegis_family_chromium::base::quic::fixtures::quinn_enrolled_block;
}
