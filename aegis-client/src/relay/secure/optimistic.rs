//! A held SOCKS reply lets a client-first protocol enqueue its request
//! locally during setup. Only read it after mutual TLS and Open. The relay
//! still checks authorization and target policy before forwarding anything.
use super::super::{byte_progress::ByteProgress, endpoint_bandit::Attempt, RelaySessionCounters};
use super::*;
use crate::ingress::broker;

#[derive(Clone, Copy)]
pub(super) enum Post {
    Wait,
    Direct,
    Reused,
}

impl Post {
    pub(super) fn fresh(settings: &RelaySettings, channel: Option<CarrierChannel>) -> Self {
        if broker::holding_socks_connect()
            && matches!(channel, None | Some(CarrierChannel::DirectH2))
            && settings.https_bridge.is_none()
            && settings.authenticated_shaping.is_none()
        {
            Self::Direct
        } else {
            Self::Wait
        }
    }
}

const LIMIT: usize = 16 * 1024;

pub(super) struct Prefix<'a> {
    local: &'a TcpStream,
    counters: &'a RelaySessionCounters,
}

impl<'a> Prefix<'a> {
    pub(super) async fn begin(
        local: &'a mut TcpStream,
        settings: &RelaySettings,
        channel: Option<CarrierChannel>,
        initial: Option<&[u8]>,
        counters: &'a RelaySessionCounters,
    ) -> io::Result<Option<Self>> {
        if initial.is_some()
            || settings.https_bridge.is_some()
            || settings.authenticated_shaping.is_some()
            || !matches!(
                channel,
                None | Some(CarrierChannel::DirectH2 | CarrierChannel::MasqueQuic)
            )
            || !broker::holding_socks_connect()
        {
            return Ok(None);
        }
        broker::admit_held_socks_connect(local).await?;
        Ok(Some(Self { local, counters }))
    }

    /// Never wait for a client-first message. In particular a server-first
    /// protocol needs its Open to complete even when the local socket is quiet.
    pub(super) async fn forward(
        &self,
        inner: &mut (impl AsyncWrite + Unpin),
        endpoint: Option<&Attempt>,
    ) -> io::Result<()> {
        let mut bytes = vec![0; LIMIT];
        let count = match self.local.try_read(&mut bytes) {
            Ok(0) => return Ok(()),
            Ok(count) => count,
            Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(()),
            Err(error) => return Err(error),
        };
        // A cancelled or partial write is ambiguous. Forbid fallback before
        // polling it, retaining the actual Open ACK as the timing boundary.
        self.counters.opened.store(true, Ordering::Relaxed);
        let mut writer = ByteProgress::with_endpoint(inner, self.counters, endpoint);
        writer.write_all(&bytes[..count]).await?;
        writer.flush().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn pair() -> (TcpStream, TcpStream) {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = TcpStream::connect(socket.local_addr().unwrap())
            .await
            .unwrap();
        (app, socket.accept().await.unwrap().0)
    }

    #[tokio::test]
    async fn prefix_is_bounded_and_tail_stays_in_order() {
        let (mut app, mut local) = pair().await;
        let counters = RelaySessionCounters::default();
        let mut input = vec![7; LIMIT];
        input.extend_from_slice(b"tail");
        app.write_all(&input).await.unwrap();
        app.shutdown().await.unwrap();
        local.readable().await.unwrap();
        let prefix = Prefix {
            local: &local,
            counters: &counters,
        };
        let mut output = Vec::new();
        prefix.forward(&mut output, None).await.unwrap();
        assert!((1..=LIMIT).contains(&output.len()));
        assert!(counters.was_opened());
        assert_eq!(counters.sent(), output.len() as u64);
        local.read_to_end(&mut output).await.unwrap();
        assert_eq!(input, output);
    }

    #[tokio::test]
    async fn silent_client_does_not_block_and_failed_write_cannot_retry() {
        let (mut app, local) = pair().await;
        let counters = RelaySessionCounters::default();
        let prefix = Prefix {
            local: &local,
            counters: &counters,
        };
        let (mut writer, reader) = tokio::io::duplex(1);
        drop(reader);
        prefix.forward(&mut writer, None).await.unwrap();
        assert!(!counters.was_opened());
        app.write_all(b"request").await.unwrap();
        local.readable().await.unwrap();
        assert!(prefix.forward(&mut writer, None).await.is_err());
        assert!(counters.was_opened());
        assert_eq!(counters.sent(), 0);
    }
}

#[cfg(test)]
#[cfg(not(target_os = "android"))]
mod admission_tests {
    use super::*;
    use crate::ingress::broker::{with_held_socks_connect, HeldSocksConnect};
    use crate::ingress::IngressResponse;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn only_held_direct_connect_can_pipeline_and_refusal_writes_no_second_reply() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut app = TcpStream::connect(addr).await.unwrap();
        let (mut local, _) = listener.accept().await.unwrap();
        let settings = RelaySettings::default();
        let counters = RelaySessionCounters::default();
        assert!(matches!(Post::fresh(&settings, None), Post::Wait));
        assert!(Prefix::begin(&mut local, &settings, None, None, &counters)
            .await
            .unwrap()
            .is_none());
        let gate = HeldSocksConnect::hold(IngressResponse::Socks5, addr);
        with_held_socks_connect(gate, async {
            for channel in [
                CarrierChannel::FrontedH2,
                CarrierChannel::OwnHttpsBridge,
                CarrierChannel::WebResponse,
                CarrierChannel::HttpsWs,
            ] {
                assert!(matches!(Post::fresh(&settings, Some(channel)), Post::Wait));
                assert!(
                    Prefix::begin(&mut local, &settings, Some(channel), None, &counters)
                        .await
                        .unwrap()
                        .is_none()
                );
            }
            assert!(
                Prefix::begin(&mut local, &settings, None, Some(b"prior"), &counters)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(matches!(
                Post::fresh(&settings, Some(CarrierChannel::DirectH2)),
                Post::Direct
            ));
            assert!(Prefix::begin(&mut local, &settings, None, None, &counters)
                .await
                .unwrap()
                .is_some());
            broker::refuse_held_socks_connect(&mut local).await.unwrap();
            local.shutdown().await.unwrap();
        })
        .await;
        let mut reply = Vec::new();
        app.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply.len(), 10);
        assert_eq!(reply[..2], [5, 0]);
    }
}
