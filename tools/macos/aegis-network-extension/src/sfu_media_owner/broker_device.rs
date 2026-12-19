//! Paired v2 preflight inside the already verified and interface-bound broker TLS.
use aegis_core::secure_channel::Client;
use aegis_webrtc::AdmissionKey;
use std::io;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::client::TlsStream;

pub(super) async fn authenticate<S>(
    mut tls: TlsStream<S>,
    device: &Client,
    key: AdmissionKey,
    deadline: tokio::time::Instant,
) -> io::Result<TlsStream<TlsStream<S>>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let elapsed = || {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "SFU broker device authentication deadline elapsed",
        )
    };
    let refused = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SFU broker device authentication v2 refused",
        )
    };
    if tokio::time::Instant::now() >= deadline {
        return Err(elapsed());
    }
    aegis_core::secure_channel::kx_floor::KxFloorGate::default().check(tls.get_ref().1)?;
    aegis_webrtc::begin_media_device_v2(&mut tls, key, deadline)
        .await
        .map_err(|_| refused())?;
    let tls = tokio::time::timeout_at(deadline, device.connect(tls))
        .await
        .map_err(|_| elapsed())?
        .map_err(|_| refused())?;
    if tokio::time::Instant::now() >= deadline {
        return Err(elapsed());
    }
    Ok(tls)
}

#[cfg(test)]
mod tests;
