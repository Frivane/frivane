//! Targetless policy ACK exchange on a caller-owned, already authenticated
//! inner TLS stream. The stream's transport and device identity remain the
//! caller's responsibility; this operation cannot grant packet capture.

use crate::{issuance_binding::IssuanceBinding, policy_ack_binding::verify_observed_ack};
use aegis_core::secure_channel::{policy_ack, registry};
use anyhow::Result;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

/// Send a fresh nonce, read one ACK and bind its expiry to the same request.
/// `half_close_request` preserves the Liu channel's request-end signal.
/// The caller must enforce its overall transport deadline around this future.
pub async fn exchange_on_authenticated_stream<S>(
    stream: &mut S,
    expected: IssuanceBinding<'_>,
    half_close_request: bool,
) -> Result<tokio::time::Instant>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    exchange(
        stream,
        policy_ack::PolicyAckRequest::new(),
        expected,
        half_close_request,
    )
    .await
}

async fn exchange<S>(
    stream: &mut S,
    request: policy_ack::PolicyAckRequest,
    expected: IssuanceBinding<'_>,
    half_close_request: bool,
) -> Result<tokio::time::Instant>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let requested = tokio::time::Instant::now();
    policy_ack::write_request(stream, &request).await?;
    if half_close_request {
        stream.shutdown().await?;
    }
    let ack = policy_ack::read_ack(stream).await?;
    let valid_for = verify_observed_ack(
        &ack,
        &request.nonce,
        expected,
        registry::unix_now()?,
        requested.elapsed(),
    )?;
    Ok(requested + valid_for)
}

/// One authenticated stream kept open for repeated PolicyAck refreshes
/// (request version 2). Every refresh is a fresh nonce bound to its own
/// reply; no TCP, TLS or inner-TLS handshake is repeated. A relay that does
/// not know version 2 refuses the first request and the open fails; there is
/// no fallback to per-connection version-1 ACKs.
pub struct RefreshStream<S> {
    stream: S,
}

impl<S> RefreshStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Ask the relay to keep `stream` for refreshes and return its first ACK.
    pub async fn open(
        mut stream: S,
        expected: IssuanceBinding<'_>,
    ) -> Result<(Self, tokio::time::Instant)> {
        let deadline = exchange(
            &mut stream,
            policy_ack::PolicyAckRequest::refresh_stream(),
            expected,
            false,
        )
        .await?;
        Ok((Self { stream }, deadline))
    }

    /// One more fresh-nonce ACK on the same stream. The caller bounds it.
    pub async fn refresh(&mut self, expected: IssuanceBinding<'_>) -> Result<tokio::time::Instant> {
        exchange(
            &mut self.stream,
            policy_ack::PolicyAckRequest::refresh_stream(),
            expected,
            false,
        )
        .await
    }

    /// End the stream cleanly (the relay answers EOF with close).
    pub async fn close(mut self) -> Result<()> {
        self.stream.shutdown().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::secure_channel::policy_ack::{ChannelRequest, RuntimePolicyAck};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const CERT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const SNAPSHOT: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn expected(expiry: u64) -> IssuanceBinding<'static> {
        IssuanceBinding {
            certificate_sha256: CERT,
            not_after_unix_secs: expiry,
            issued_generation: Some(7),
            snapshot_sha256: Some(SNAPSHOT),
        }
    }

    fn reply(nonce: String, expiry: u64) -> RuntimePolicyAck {
        RuntimePolicyAck {
            version: 1,
            nonce,
            generation: 7,
            snapshot_sha256: SNAPSHOT.into(),
            certificate_sha256: CERT.into(),
            policy_not_after_unix_secs: expiry,
            certificate_not_after_unix_secs: expiry,
            effective_valid_for_ms: 3_000,
        }
    }

    #[tokio::test]
    async fn actual_request_nonce_and_half_close_bind_one_reply() {
        let expiry = registry::unix_now().unwrap() + 60;
        let (mut client, mut peer) = tokio::io::duplex(2048);
        let server = tokio::spawn(async move {
            let ChannelRequest::PolicyAck(request) =
                policy_ack::read_request(&mut peer).await.unwrap()
            else {
                panic!("targetless ACK request required");
            };
            let mut eof = [0u8; 1];
            assert_eq!(peer.read(&mut eof).await.unwrap(), 0);
            policy_ack::write_ack(&mut peer, &reply(request.nonce, expiry))
                .await
                .unwrap();
        });
        let before = tokio::time::Instant::now();
        let deadline = exchange_on_authenticated_stream(&mut client, expected(expiry), true)
            .await
            .unwrap();
        let after = tokio::time::Instant::now();
        server.await.unwrap();
        assert!(deadline > after);
        assert!(deadline > before);
        assert!(deadline <= after + Duration::from_secs(3));
    }

    #[tokio::test]
    async fn refresh_stream_answers_repeated_fresh_nonces_on_one_stream() {
        let expiry = registry::unix_now().unwrap() + 60;
        let (client, mut peer) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let ChannelRequest::PolicyAck(first) =
                policy_ack::read_request(&mut peer).await.unwrap()
            else {
                panic!("targetless ACK request required");
            };
            assert!(first.refreshes());
            policy_ack::write_ack(&mut peer, &reply(first.nonce.clone(), expiry))
                .await
                .unwrap();
            let mut nonces = vec![first.nonce];
            while let Some(next) = policy_ack::read_refresh_request(&mut peer).await.unwrap() {
                assert!(!nonces.contains(&next.nonce));
                policy_ack::write_ack(&mut peer, &reply(next.nonce.clone(), expiry))
                    .await
                    .unwrap();
                nonces.push(next.nonce);
            }
            nonces.len()
        });
        let (mut stream, first) = RefreshStream::open(client, expected(expiry)).await.unwrap();
        assert!(first > tokio::time::Instant::now());
        for _ in 0..4 {
            let next = stream.refresh(expected(expiry)).await.unwrap();
            assert!(next > tokio::time::Instant::now());
            assert!(next <= tokio::time::Instant::now() + Duration::from_secs(3));
        }
        stream.close().await.unwrap();
        assert_eq!(server.await.unwrap(), 5);
    }

    #[tokio::test]
    async fn relay_without_refresh_streams_fails_the_open_without_v1_fallback() {
        // A relay that predates version 2 refuses the frame and closes. The
        // client must not retry with a version-1 request on this stream.
        let expiry = registry::unix_now().unwrap() + 60;
        let (client, mut peer) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let length = peer.read_u16().await.unwrap() as usize;
            let mut frame = vec![0; length];
            peer.read_exact(&mut frame).await.unwrap();
            peer.shutdown().await.unwrap();
            let mut rest = Vec::new();
            peer.read_to_end(&mut rest).await.unwrap();
            (frame, rest)
        });
        assert!(RefreshStream::open(client, expected(expiry)).await.is_err());
        let (frame, rest) = server.await.unwrap();
        let request: serde_json::Value = serde_json::from_slice(&frame).unwrap();
        assert_eq!(request["version"], 2);
        assert!(rest.is_empty(), "no second request after the refusal");
    }

    #[tokio::test]
    async fn changed_issuance_and_replayed_nonce_refuse() {
        let expiry = registry::unix_now().unwrap() + 60;
        for replay_nonce in [false, true] {
            let (mut client, mut peer) = tokio::io::duplex(2048);
            let server = tokio::spawn(async move {
                let ChannelRequest::PolicyAck(request) =
                    policy_ack::read_request(&mut peer).await.unwrap()
                else {
                    panic!("targetless ACK request required");
                };
                let mut ack = reply(request.nonce, expiry);
                if replay_nonce {
                    ack.nonce =
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into();
                } else {
                    ack.snapshot_sha256 =
                        "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into();
                }
                policy_ack::write_ack(&mut peer, &ack).await.unwrap();
            });
            assert!(
                exchange_on_authenticated_stream(&mut client, expected(expiry), false)
                    .await
                    .is_err()
            );
            server.await.unwrap();
        }
    }
}
