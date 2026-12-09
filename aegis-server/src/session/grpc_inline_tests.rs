#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_post_auth_idle_leaves_thirty_seconds_past_the_client_window() {
        let post = aegis_core::config_types::POST_AUTH_IDLE_MS;
        assert!(crate::config::ServerLimits::default()
            .post_auth_idle_ms
            .is_none());
        let signed = aegis_core::config_types::DIRECT_CARRIER_IDLE_MS;
        let margin = aegis_core::config_types::CARRIER_IDLE_MARGIN_MS;
        assert!(
            crate::config::post_auth_covers_client_idle(post, signed),
            "post_auth {post} ms does not cover a {signed} ms client window plus {margin} ms"
        );
    }

    #[test]
    fn direct_carrier_keeps_an_authenticated_connection_for_two_minutes() {
        assert!(crate::config::ServerLimits::default()
            .post_auth_idle_ms
            .is_none());
        assert_eq!(
            crate::config::ServerLimits::default().effective_post_auth_idle_ms(),
            crate::config::ServerLimits::default().read_timeout_ms
        );
        assert_eq!(
            aegis_core::config_types::POST_AUTH_IDLE_MS,
            aegis_core::config_types::DIRECT_CARRIER_IDLE_MS
                + aegis_core::config_types::CARRIER_IDLE_MARGIN_MS
        );
        let budget = super::super::AdmissionBudget::new(std::time::Duration::from_millis(30_000))
            .with_after_auth(std::time::Duration::from_millis(120_000));
        assert_eq!(
            carrier_idle_after_auth(&budget),
            std::time::Duration::from_millis(120_000)
        );
    }

    #[test]
    fn device_hold_is_only_the_direct_relay_and_closes_with_goaway() {
        let source = include_str!("grpc.rs");
        let production = source
            .split_once("mod tests {")
            .map(|(before, _)| before)
            .unwrap_or(source);
        assert!(
            !production
                .contains("let mut device_hold = super::device_hold::Registration::register();"),
            "device hold is registered for every h2 connection, including bridge and fronted"
        );
        let arm = production
            .split("device_hold.until_closed()")
            .nth(1)
            .expect("hold wait");
        let arm = arm
            .split("_ = tokio::time::sleep_until")
            .next()
            .unwrap_or(arm);
        assert!(
            !arm.contains("break Ok(())"),
            "device hold still drops the connection without GOAWAY: {arm}"
        );
        assert!(
            arm.contains("graceful_shutdown"),
            "device hold must close with GOAWAY"
        );
        let secure = include_str!("secure.rs");
        let start = secure
            .find("pub(super) async fn handle_with_admission")
            .expect("handle_with_admission");
        let end = secure[start..]
            .find("pub(super) enum PrivacyMode")
            .map(|at| start + at)
            .expect("end of handle_with_admission");
        assert!(
            secure[start..end].contains("begin_admission"),
            "a stream that already has HTTP 200 must not count as idle"
        );
    }

    #[test]
    fn the_h2_loop_uses_the_post_auth_idle() {
        let source = include_str!("grpc.rs");
        let production = source
            .split_once("mod tests {")
            .map(|(before, _)| before)
            .unwrap_or(source);
        assert!(
            production.contains("let carrier_idle = carrier_idle_after_auth(&admission);"),
            "the connection loop still closes on the admission timeout"
        );
        assert!(
            production.contains("activity.deadline_with_timeout(initial_deadline, carrier_idle)"),
            "an authenticated stream must not fall back to the 30s read timeout"
        );
        let server = include_str!("../lib.rs");
        let server_production = server
            .split_once("mod tests {")
            .map(|(before, _)| before)
            .unwrap_or(server);
        assert!(
            server_production.contains("limits.effective_post_auth_idle_ms()"),
            "direct relay still admits with the read timeout alone"
        );
        assert!(server_production
            .contains("transport.https_bridge.is_none() && transport.fronted_origin.is_none()"));
    }

    #[test]
    fn benign_h2_close_accepts_reset_reason() {
        assert!(benign_h2_close(&anyhow::Error::new(h2::Error::from(
            h2::Reason::CANCEL
        ))));
        assert!(!benign_h2_close(&anyhow::Error::from(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timeout"
        ))));
    }

    /// Finding 90: the legacy gRPC datagram open resolves a client-chosen
    /// name once and creates no socket for a policy-denied answer.
    #[tokio::test]
    async fn udp_open_refuses_resolved_forbidden_name_and_admits_it_under_full_vpn() {
        use crate::target_policy::tests::{
            assert_udp_reaches, full_vpn_policy, localhost_udp_target,
        };
        let (target, port) = localhost_udp_target().await;
        let request = TunnelRequest {
            host: "localhost".into(),
            port,
        };
        let refused =
            connect_udp_target(&request, &TargetPolicyConfig::default(), Default::default())
                .await
                .unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
        let connected = connect_udp_target(&request, &full_vpn_policy(), Default::default())
            .await
            .unwrap();
        assert_udp_reaches(&connected, &target).await;
    }
}

#[cfg(test)]
mod tcp_capacity_regression {
    use super::*;
    use std::time::Duration;
    use tokio::net::TcpListener;

    struct Owned<T>(tokio::task::JoinHandle<T>);
    impl<T> Drop for Owned<T> {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    impl<T> Owned<T> {
        async fn join(&mut self) -> T {
            tokio::time::timeout(Duration::from_secs(2), &mut self.0)
                .await
                .expect("owned fixture task join bounded")
                .expect("owned fixture task did not panic")
        }
        async fn stop(&mut self) {
            self.0.abort();
            match tokio::time::timeout(Duration::from_secs(2), &mut self.0)
                .await
                .expect("owned fixture abort joined")
            {
                Ok(_) => {}
                Err(e) => assert!(e.is_cancelled(), "owned driver cannot panic"),
            }
        }
    }

    #[tokio::test]
    async fn actual_tcp_response_retains_activity_until_h2_credit_and_exact_two_mib() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let expected: Vec<u8> = (0..2 * 1024 * 1024)
                .map(|i| ((i * 71 + i / 251) % 256) as u8).collect();
            let target_payload = expected.clone();
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await.expect("owned local target");
            let address = listener.local_addr().unwrap();
            let mut target = Owned(tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                socket.read_to_end(&mut request).await.unwrap();
                assert!(request.is_empty(), "clean request half-close reaches real target");
                socket.write_all(&target_payload).await.unwrap();
                socket.shutdown().await.unwrap();
                target_payload.len()
            }));
            let (client_io, server_io) = tokio::io::duplex(4096);
            let mut client_builder = h2::client::Builder::new();
            client_builder.initial_window_size(512);
            let (client_result, server_result) = tokio::join!(
                client_builder.handshake::<_, Bytes>(client_io),
                h2::server::handshake(server_io)
            );
            let (mut client, connection) = client_result.unwrap();
            let mut client_driver = Owned(tokio::spawn(async move { let _ = connection.await; }));
            let mut connection = server_result.unwrap();
            let (response, request_send) = client.send_request(
                http::Request::builder().uri("https://fixture.invalid/tcp")
                    .body(()).unwrap(), true
            ).unwrap();
            let (request, respond) = connection.accept().await.unwrap().unwrap();
            let mut server_driver = Owned(tokio::spawn(async move {
                while connection.accept().await.is_some() {}
            }));
            let activity = super::super::https_bridge::Activity::default();
            let lease = activity.authenticated();
            let initial = tokio::time::Instant::now();
            let key = [7u8; 32];
            let policy = TargetPolicyConfig {
                profile: crate::config::TargetPolicyProfile::FullVpnEgress,
                allow_local_network: true,
                blocked_addresses: Vec::new(),
                allowed_ports: vec![address.port()],
            };
            let mut relay = Owned(tokio::spawn(async move {
                // Actual request-local lease has the same lifetime as the actual
                // production TCP method. This seam does not claim auth admission.
                let _lease = lease;
                run_grpc_stream_tunnel(request.into_body(), Vec::new(), respond,
                    TunnelRequest {host: address.ip().to_string(), port: address.port()},
                    &key, &policy, Default::default(), None, None).await
            }));
            let mut body = response.await.unwrap().into_body();
            let mut pending = Vec::new();
            let ack = read_grpc_message(&mut body, &mut pending).await.unwrap().unwrap();
            assert_eq!(aegis_core::tunnel::open_tunnel_response(&ack, &key).unwrap().status,
                TunnelStatus::Ok);
            assert!(pending.is_empty(), "ACK parsing must not hide uncredited DATA");
            let held = body.data().await.unwrap().unwrap();
            assert!(!held.is_empty() && held.len() <= 512,
                "actual target DATA reached the closed-credit response window");
            // Do not release this chunk's capacity yet. Target DATA cannot drain.
            // Old unreserved TCP enqueue completes and drops the lease: that
            // actual completion is the causal failure, never a timeout as RED.
            let observed = tokio::time::timeout(Duration::from_millis(500), &mut relay.0).await;
            if let Ok(completed) = observed {
                completed.expect("old producer must not panic")
                    .expect("old enqueue completed without transport error");
                panic!("tcp_capacity_causal_failure: actual TCP producer completed while response credit was held");
            }
            assert!(activity.deadline_with_timeout(initial, Duration::from_secs(30)).is_none(),
                "authenticated activity must remain leased across actual credit wait");
            body.flow_control().release_capacity(held.len()).unwrap();
            pending.extend_from_slice(&held);
            let mut received = Vec::new();
            while let Some(message) = read_grpc_message(&mut body, &mut pending).await.unwrap() {
                received.extend_from_slice(&message);
                assert!(received.len() <= expected.len());
            }
            assert!(received == expected, "exact two MiB response and clean END_STREAM");
            relay.join().await.unwrap();
            assert_eq!(target.join().await, 2 * 1024 * 1024);
            assert!(activity.deadline_with_timeout(initial, Duration::from_secs(30)).is_some(),
                "lease releases only after bounded actual target transfer method completes");
            drop(body);drop(request_send);drop(client);
            server_driver.stop().await;client_driver.stop().await;
        }).await.expect("whole actual H2 and owned local target fixture bounded");
    }
}
