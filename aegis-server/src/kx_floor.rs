//! Authority custody uses the issuer's pinned device CA.
use crate::enrollment_service::AuthorityConfig;
use aegis_core::secure_channel::enrollment_tls::Authority;

pub(crate) fn authority(config: &AuthorityConfig) -> anyhow::Result<Authority> {
    let authority = Authority::load(&config.inner_tls)?;
    match &config.kx_floor {
        None => Ok(authority),
        Some(paths) => {
            let ca =
                aegis_core::secure_channel::kx_floor_local::read_device_ca(&config.issuer.ca_cert)?;
            Ok(authority.with_kx_floor_paths(paths.clone(), &ca)?)
        }
    }
}

/// This is reached only after TLS, the floor gate and a live registry ACK.
pub(crate) async fn respond<S>(
    stream: &mut S,
    server: &aegis_core::secure_channel::Server,
    nonce: &str,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let bytes = server.floor_delivery()?;
    aegis_core::secure_channel::kx_floor_delivery::write_response(stream, nonce, &bytes).await?;
    stream.shutdown().await
}
