#[cfg(test)]
mod tunnel_recv_window {
    use super::*;
    use std::pin::Pin;
    use std::task::Poll;
    use std::time::Duration;
    use tokio::io::{AsyncRead, ReadBuf};
    use tokio::net::TcpListener;

    async fn until_capacity(
        send: &h2::SendStream<Bytes>,
        what: &'static str,
        ready: impl Fn(usize) -> bool,
    ) -> usize {
        let mut last = 0usize;
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                last = send.capacity();
                if ready(last) {
                    return last;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        match result {
            Ok(capacity) => capacity,
            Err(_) => panic!("{what}: capacity stayed {last}"),
        }
    }

    /// The secure carrier wraps the recv stream before the device handshake.
    /// The 1 MiB credit has to be armed on that wrapped stream and released
    /// only from the callback that runs after admission.
    #[test]
    fn secure_carrier_grants_the_tunnel_window() {
        let source = include_str!("secure.rs");
        let start = source
            .find("pub(super) async fn handle_with_admission")
            .expect("handle_with_admission");
        let call = source[start..]
            .find("serve_carrier_with_mode(")
            .map(|at| start + at)
            .expect("serve_carrier_with_mode");
        let before = &source[start..call];
        assert!(
            !before.contains("grant_tunnel_recv_window("),
            "1 MiB credit is granted before device authentication"
        );
        assert!(
            before.contains("defer_tunnel_recv_window("),
            "secure carrier lost the receive-window handle"
        );
        let handle_end = source[call..]
            .find("pub(super) enum PrivacyMode")
            .map(|at| call + at)
            .expect("end of handle_with_admission");
        assert!(
            source[call..handle_end].contains("admitted.store(true"),
            "extra credit is not armed from the post-admission callback"
        );
        let serve = source
            .find("async fn serve_carrier_with_mode")
            .expect("serve_carrier_with_mode");
        let admitted_at = source[serve..]
            .find("admission.authenticated()")
            .expect("admission");
        let after_admission = &source[serve + admitted_at + "admission.authenticated()".len()..];
        assert!(
            after_admission.contains("authenticated()?"),
            "device callback does not run after admission"
        );
    }

    /// The 1 MiB stream credit is a WINDOW_UPDATE sent before the device
    /// handshake. SETTINGS stay at 128 KiB, so a client that has not sent
    /// handshake bytes must not be assigned more than that.
    #[tokio::test]
    async fn secure_window_stays_at_settings_until_the_device_is_admitted() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let fixture = super::secure_tests::fixture(true);
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let mut client_builder = h2::client::Builder::new();
            // capacity() is also capped by the local send buffer. Raise it
            // above the tunnel window so an early grant is visible.
            client_builder.max_send_buffer_size(2 * 1024 * 1024);
            let mut server_builder = h2::server::Builder::new();
            server_builder
                .initial_window_size(GRPC_STREAM_WINDOW)
                .initial_connection_window_size(GRPC_CONNECTION_WINDOW)
                .max_send_buffer_size(GRPC_TUNNEL_RECV_WINDOW as usize);
            let (client_result, server_result) = tokio::join!(
                client_builder.handshake::<_, Bytes>(client_io),
                server_builder.handshake(server_io)
            );
            let (mut client, client_connection) = client_result.expect("client handshake");
            let mut server_connection = server_result.expect("server handshake");
            let client_driver = tokio::spawn(async move {
                let _ = client_connection.await;
            });
            let (response, mut request_send) = client
                .send_request(
                    http::Request::builder()
                        .method(http::Method::POST)
                        .uri(aegis_core::secure_channel::GRPC_PATH)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap(),
                    false,
                )
                .expect("request headers");
            request_send.reserve_capacity(GRPC_TUNNEL_RECV_WINDOW as usize);
            let (request, respond) = server_connection
                .accept()
                .await
                .expect("request queued")
                .expect("request accepted");
            let server_driver =
                tokio::spawn(async move { while server_connection.accept().await.is_some() {} });
            let server = fixture.server.clone();
            let policy = TargetPolicyConfig::default();
            let limiter = RateLimiter::new(8, 60, false);
            let handler = tokio::spawn(async move {
                let _ = super::super::secure::handle_with_admission(
                    request,
                    respond,
                    server,
                    &policy,
                    &limiter,
                    Some("192.0.2.10".parse().unwrap()),
                    None,
                    None,
                    None,
                    None,
                    crate::operational_log::OperationalLogPolicy::default(),
                    false,
                    None,
                    None,
                )
                .await;
            });
            let response = response.await.expect("response headers");
            assert_eq!(response.status(), 200);
            let settings = until_capacity(&request_send, "settings window", |capacity| {
                capacity >= GRPC_STREAM_WINDOW as usize
            })
            .await;
            assert_eq!(
                settings, GRPC_STREAM_WINDOW as usize,
                "secure stream opened past SETTINGS before device authentication"
            );
            let early = tokio::time::timeout(Duration::from_millis(400), async {
                loop {
                    if request_send.capacity() > GRPC_STREAM_WINDOW as usize {
                        return request_send.capacity();
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await;
            assert!(
                early.is_err(),
                "1 MiB window granted before device authentication: {}",
                request_send.capacity()
            );
            handler.abort();
            server_driver.abort();
            client_driver.abort();
            drop(response);
            drop(request_send);
            drop(client);
        })
        .await
        .expect("secure window fixture");
    }

    /// A poll of the wrapped stream does not grant. After admission, the same
    /// poll raises this stream to the tunnel window.
    #[tokio::test]
    async fn deferred_tunnel_window_opens_only_after_admission() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let mut client_builder = h2::client::Builder::new();
            client_builder.max_send_buffer_size(2 * 1024 * 1024);
            let mut server_builder = h2::server::Builder::new();
            server_builder
                .initial_window_size(GRPC_STREAM_WINDOW)
                .initial_connection_window_size(GRPC_CONNECTION_WINDOW)
                .max_send_buffer_size(GRPC_TUNNEL_RECV_WINDOW as usize);
            let (client_result, server_result) = tokio::join!(
                client_builder.handshake::<_, Bytes>(client_io),
                server_builder.handshake(server_io)
            );
            let (mut client, client_connection) = client_result.expect("client handshake");
            let mut server_connection = server_result.expect("server handshake");
            let client_driver = tokio::spawn(async move {
                let _ = client_connection.await;
            });
            let (response, mut request_send) = client
                .send_request(
                    http::Request::builder()
                        .method(http::Method::POST)
                        .uri(aegis_core::secure_channel::GRPC_PATH)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap(),
                    false,
                )
                .expect("request headers");
            request_send.reserve_capacity(GRPC_TUNNEL_RECV_WINDOW as usize);
            let (request, mut respond) = server_connection
                .accept()
                .await
                .expect("request queued")
                .expect("request accepted");
            let server_driver =
                tokio::spawn(async move { while server_connection.accept().await.is_some() {} });
            let send = respond
                .send_response(
                    http::Response::builder().status(200).body(()).unwrap(),
                    false,
                )
                .expect("response");
            let admitted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let mut stream = super::defer_tunnel_recv_window(
                aegis_core::h2_stream::H2Stream::new(send, request.into_body()),
                admitted.clone(),
            );
            let response = response.await.expect("response headers");
            assert_eq!(response.status(), 200);
            let settings = until_capacity(&request_send, "settings window", |capacity| {
                capacity >= GRPC_STREAM_WINDOW as usize
            })
            .await;
            assert_eq!(settings, GRPC_STREAM_WINDOW as usize);
            poll_stream_once(&mut stream).await;
            let early = tokio::time::timeout(Duration::from_millis(200), async {
                loop {
                    if request_send.capacity() > GRPC_STREAM_WINDOW as usize {
                        return request_send.capacity();
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await;
            assert!(
                early.is_err(),
                "wrapped stream granted before admission: {}",
                request_send.capacity()
            );
            admitted.store(true, std::sync::atomic::Ordering::Release);
            poll_stream_once(&mut stream).await;
            let opened = until_capacity(&request_send, "tunnel window", |capacity| {
                capacity == GRPC_TUNNEL_RECV_WINDOW as usize
            })
            .await;
            assert_eq!(opened, GRPC_TUNNEL_RECV_WINDOW as usize);
            drop(stream);
            drop(response);
            drop(request_send);
            drop(client);
            server_driver.abort();
            client_driver.abort();
        })
        .await
        .expect("deferred tunnel window");
    }

    async fn poll_stream_once(stream: &mut aegis_core::h2_stream::H2Stream) {
        let mut polled = false;
        std::future::poll_fn(|cx| {
            if polled {
                return Poll::Ready(());
            }
            polled = true;
            let mut buf = [0u8; 8];
            let mut read = ReadBuf::new(&mut buf);
            match Pin::new(&mut *stream).poll_read(cx, &mut read) {
                Poll::Ready(Err(err)) => panic!("deferred window read: {err}"),
                Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(()),
            }
        })
        .await;
    }

    /// The 1 MiB grant is a cap. The send buffer matches it and is not
    /// `usize::MAX`, so a peer that stops reading cannot grow the queue
    /// without a bound.
    #[test]
    fn grpc_send_buffer_matches_the_tunnel_window() {
        let source = include_str!("grpc.rs");
        let start = source
            .find("async fn handle_grpc_connection")
            .expect("handle_grpc_connection");
        let end = source[start..]
            .find("builder.handshake")
            .map(|at| start + at)
            .expect("handshake");
        let body = &source[start..end];
        assert!(
            body.contains(".max_send_buffer_size(GRPC_TUNNEL_RECV_WINDOW as usize)"),
            "send buffer is not the 1 MiB tunnel cap"
        );
        assert!(
            !body.contains("max_send_buffer_size(usize::MAX)"),
            "send buffer is unbounded"
        );
    }

    /// The open TCP tunnel must raise this stream's receive window above the
    /// SETTINGS value. A larger `SETTINGS_INITIAL_WINDOW_SIZE` would already
    /// show up before `run_grpc_stream_tunnel` runs.
    #[tokio::test]
    async fn open_tunnel_recv_window_exceeds_the_settings_window() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("owned local target");
            let address = listener.local_addr().unwrap();
            let target = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1];
                let _ = socket.read(&mut buf).await;
            });
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let mut client_builder = h2::client::Builder::new();
            // capacity() is also capped by the local send buffer. Raise it
            // above the tunnel window so the assertion sees the grant itself.
            client_builder.max_send_buffer_size(2 * 1024 * 1024);
            let mut server_builder = h2::server::Builder::new();
            server_builder
                .initial_window_size(GRPC_STREAM_WINDOW)
                .initial_connection_window_size(GRPC_CONNECTION_WINDOW)
                .max_send_buffer_size(GRPC_STREAM_WINDOW as usize);
            let (client_result, server_result) = tokio::join!(
                client_builder.handshake::<_, Bytes>(client_io),
                server_builder.handshake(server_io)
            );
            let (mut client, client_connection) = client_result.expect("client handshake");
            let mut server_connection = server_result.expect("server handshake");
            let client_driver = tokio::spawn(async move {
                let _ = client_connection.await;
            });
            let (response, mut request_send) = client
                .send_request(
                    http::Request::builder()
                        .uri("https://fixture.invalid/tcp")
                        .body(())
                        .unwrap(),
                    false,
                )
                .expect("request headers");
            // Ask for the whole tunnel window. Until the grant, only the
            // SETTINGS window can be assigned.
            request_send.reserve_capacity(GRPC_TUNNEL_RECV_WINDOW as usize);
            let (request, respond) = server_connection
                .accept()
                .await
                .expect("request queued")
                .expect("request accepted");
            let server_driver =
                tokio::spawn(async move { while server_connection.accept().await.is_some() {} });
            let settings = until_capacity(&request_send, "settings window", |capacity| {
                capacity == GRPC_STREAM_WINDOW as usize
            })
            .await;
            assert_eq!(settings, GRPC_STREAM_WINDOW as usize);
            let key = [7u8; 32];
            let policy = TargetPolicyConfig {
                profile: crate::config::TargetPolicyProfile::FullVpnEgress,
                allow_local_network: true,
                blocked_addresses: Vec::new(),
                allowed_ports: vec![address.port()],
            };
            let relay = tokio::spawn(async move {
                run_grpc_stream_tunnel(
                    request.into_body(),
                    Vec::new(),
                    respond,
                    TunnelRequest {
                        host: address.ip().to_string(),
                        port: address.port(),
                    },
                    &key,
                    &policy,
                    Default::default(),
                    None,
                    None,
                )
                .await
            });
            let opened = until_capacity(&request_send, "tunnel window", |capacity| {
                capacity == GRPC_TUNNEL_RECV_WINDOW as usize
            })
            .await;
            assert_eq!(opened, GRPC_TUNNEL_RECV_WINDOW as usize);
            assert!(opened > GRPC_STREAM_WINDOW as usize);
            drop(response);
            drop(request_send);
            drop(client);
            relay.abort();
            target.abort();
            server_driver.abort();
            client_driver.abort();
        })
        .await
        .expect("tunnel window fixture");
    }
}
