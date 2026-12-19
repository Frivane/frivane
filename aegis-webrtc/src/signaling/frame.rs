use super::{Error, OwnedBroker, Result, SignalingRequest, MAX_FRAME};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::time::Instant;

impl OwnedBroker {
    /// Consume at most the initial request on a refused connection. Both
    /// broker protocols use this frame. Never authenticate or dispatch it.
    pub async fn discard_first_request<S>(
        mut tls: tokio_rustls::server::TlsStream<S>,
        deadline: Instant,
    ) where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let _ =
            tokio::time::timeout_at(deadline, read_frame::<_, SignalingRequest>(&mut tls)).await;
    }
}

pub(super) async fn read_frame<S: AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
    stream: &mut S,
) -> Result<T> {
    let n = stream.read_u32().await.map_err(|_| Error::Signaling)? as usize;
    if n == 0 || n > MAX_FRAME {
        return Err(Error::Signaling);
    }
    let mut bytes = zeroize::Zeroizing::new(vec![0u8; n]);
    stream
        .read_exact(&mut bytes)
        .await
        .map_err(|_| Error::Signaling)?;
    serde_json::from_slice(&bytes).map_err(|_| Error::Signaling)
}
