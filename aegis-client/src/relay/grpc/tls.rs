//! Match enrolled Chrome's offer; still require h2 before any gRPC byte.
use super::super::{tls_backend, RelayTransportAuthority};
use aegis_core::RelaySettings;

pub(super) async fn connect(
    settings: &RelaySettings,
    tcp: impl Into<aegis_core::relay_geneva::RelayProtectedTcp>,
    authority: &RelayTransportAuthority,
    protocol: &[u8],
    #[cfg(test)] wire: Option<&aegis_server::phase_witness::IoWitness>,
) -> anyhow::Result<tls_backend::RelayTlsStream> {
    let chrome = tls_backend::chrome_offer::active(settings);
    let protocols = if chrome {
        tls_backend::chrome_offer::expected(settings)?
    } else {
        vec![protocol.to_vec()]
    };
    let (tls, selected) = tls_backend::connect_tls_with_negotiated_alpn_inner(
        settings,
        tcp,
        authority.tls_server_name.clone(),
        &authority.authority_host,
        &protocols,
        authority.send_sni,
        #[cfg(test)]
        wire,
    )
    .await?;
    if chrome && selected.as_deref() != Some(b"h2".as_slice()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Chrome gRPC carrier requires negotiated h2",
        )
        .into());
    }
    Ok(tls)
}

#[cfg(all(test, feature = "chrome-like-tls", any(unix, windows)))]
#[path = "tls_tests.rs"]
mod tests;
