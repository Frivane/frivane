//! Chrome HTTP wire offer vs raw legacy protocol. No rustls policy change.
use aegis_core::{RelaySettings, RelayTlsBackend, TunnelTransportFamily};

#[cfg(all(test, feature = "chrome-like-tls", any(unix, windows)))]
#[path = "chrome_offer_tests.rs"]
mod tests;

pub(crate) fn active(settings: &RelaySettings) -> bool {
    super::effective_tls_backend(settings.tls_backend) == RelayTlsBackend::ChromeLikeExperimental
}

pub(crate) fn admit_family(
    settings: &RelaySettings,
    family: TunnelTransportFamily,
) -> anyhow::Result<()> {
    if active(settings)
        && settings.browser_profile_id.is_some()
        && family == TunnelTransportFamily::LegacyTls
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Chrome HTTP identity cannot carry raw LegacyTls without HTTP/ALPN",
        )
        .into());
    }
    Ok(())
}

pub(crate) fn expected(settings: &RelaySettings) -> anyhow::Result<Vec<Vec<u8>>> {
    let profile =
        aegis_chrome_profile::profile_for_selection(settings.browser_profile_id.as_deref())
            .map_err(anyhow::Error::msg)?;
    Ok(profile
        .tls
        .alpn_h2_http11
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect())
}

pub(super) fn check(settings: &RelaySettings, protocols: &[Vec<u8>]) -> anyhow::Result<()> {
    if active(settings) {
        // An unsigned backend choice is not an authenticated browser identity.
        // Preserve both direct no-ALPN calls and run_legacy_tls_tunnel's single
        // http/1.1 offer. This carrier sends AEGIS frames, not HTTP/browser wire.
        let raw_offer = protocols.is_empty()
            || matches!(protocols, [protocol] if protocol.as_slice() == b"http/1.1");
        if raw_offer && settings.browser_profile_id.is_none() {
            return Ok(());
        }
        let expected = expected(settings)?;
        anyhow::ensure!(
            protocols == expected.as_slice(),
            "Chrome legacy TLS requires the measured HTTP ALPN offer"
        );
    }
    Ok(())
}
