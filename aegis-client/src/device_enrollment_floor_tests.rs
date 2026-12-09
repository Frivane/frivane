//! Exercise the CLI profile and exchange, rather than installing a gate on a
//! test-only client. The classic authority sends a real challenge and records CSR.
use super::*;
use aegis_core::secure_channel::{
    enrollment::protocol::ConnectionChallenge, kx_floor::KxFloor, kx_floor_paths::FloorPaths,
};
use aegis_core::{h2_stream::H2Stream, secure_channel::grpc_io::GrpcIo};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;

fn acceptor(f: &Fixture, alpn: &[u8]) -> TlsAcceptor {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            CertificateDer::pem_slice_iter(&fs::read(&f.config.outer_cert).unwrap())
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            PrivateKeyDer::from_pem_slice(&fs::read(&f.config.outer_key).unwrap()).unwrap(),
        )
        .unwrap();
    if !alpn.is_empty() {
        config.alpn_protocols = vec![alpn.to_vec()];
    }
    config.send_tls13_tickets = 0;
    TlsAcceptor::from(Arc::new(config))
}

async fn peer(listener: tokio::net::TcpListener, outer: TlsAcceptor, inner: TlsAcceptor) -> bool {
    let tls = outer
        .accept(listener.accept().await.unwrap().0)
        .await
        .unwrap();
    let mut h2 = h2::server::handshake(tls).await.unwrap();
    let (request, mut response) = h2.accept().await.unwrap().unwrap();
    assert_eq!(request.uri().path(), enrollment_tls::GRPC_PATH);
    let send = response
        .send_response(
            http::Response::builder()
                .header("content-type", "application/grpc")
                .body(())
                .unwrap(),
            false,
        )
        .unwrap();
    let driver = tokio::spawn(async move { while let Some(Ok(_)) = h2.accept().await {} });
    let carrier = GrpcIo::new(H2Stream::new(send, request.into_body()));
    let mut received = false;
    if let Ok(mut tls) = inner.accept(carrier).await {
        assert_eq!(
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            rustls::NamedGroup::X25519
        );
        let challenge = ConnectionChallenge::new(registry::unix_now().unwrap()).unwrap();
        if wire::write_challenge(&mut tls, &challenge.message())
            .await
            .is_ok()
        {
            if let Ok(request) = wire::read_request(&mut tls).await {
                assert!(request.csr_pem.contains("CERTIFICATE REQUEST"));
                received = true;
                let _ = wire::write_response(
                    &mut tls,
                    &ExchangeResponse::Failed {
                        code: FailureCode::Rejected,
                    },
                )
                .await;
                let _ = tls.shutdown().await;
                let _ = tls.read(&mut [0]).await;
            }
        }
    }
    driver.abort();
    received
}

fn provision(f: &Fixture, minimum: u8) {
    let now = registry::unix_now().unwrap();
    let paths = FloorPaths {
        document: f.identity.join("floor.json"),
        state: f.identity.join("floor-state.json"),
    };
    let floor = KxFloor::sign(
        &fs::read(&f.config.issuer.ca_cert).unwrap(),
        &fs::read(&f.config.issuer.ca_key).unwrap(),
        1,
        minimum,
        now - 60,
        now + 3600,
        now,
    )
    .unwrap();
    enrollment::write_private_new(&paths.document, &serde_json::to_vec(&floor).unwrap()).unwrap();
    enrollment::write_private_new(
        &f.identity.join("kx-floor-paths.json"),
        &serde_json::to_vec(&paths).unwrap(),
    )
    .unwrap();
}

async fn classic_exchange(renewal: bool, minimum: Option<u8>, runtime: bool) {
    let f = Fixture::new().await;
    if renewal {
        f.install_due_predecessor().await;
    }
    if let Some(minimum) = minimum {
        provision(&f, minimum);
    }
    let profile = if runtime {
        let mut settings = f.settings();
        let pair = aegis_core::secure_channel::kx_floor_local::optional_paths(&f.identity).unwrap();
        fs::remove_file(f.identity.join("kx-floor-paths.json")).unwrap();
        settings.relay.inner_tls.as_mut().unwrap().kx_floor = pair;
        OnlineProfile::for_runtime(&f.bundle, &settings).unwrap().0
    } else if renewal {
        OnlineProfile::load_renewal(&f.bundle, &f.identity)
            .unwrap()
            .0
    } else {
        f.profile()
    };
    let material = store::begin_online_request(
        &f.identity,
        if renewal {
            Operation::Renew
        } else {
            Operation::Redeem
        },
        profile.digest(),
        if renewal {
            None
        } else {
            Some(f.invitation.as_path())
        },
        registry::unix_now().unwrap(),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind(f.config.listen)
        .await
        .unwrap();
    let server = tokio::spawn(peer(
        listener,
        acceptor(&f, b"h2"),
        acceptor(&f, b"aegis-enroll/1"),
    ));
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        exchange(
            &f.identity,
            &profile,
            &material,
            ProofPurpose::Authorize,
            &registry::unix_now,
        ),
    )
    .await
    .expect("exchange must finish without waiting for another challenge");
    let received = tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
    if minimum == Some(1) {
        assert!(!received, "configured device floor allowed CSR over X25519");
        assert!(
            result.is_err(),
            "floor rejection must precede enrollment response"
        );
    } else {
        assert!(received, "legacy minimum zero must still send the CSR");
        assert!(matches!(
            result.unwrap(),
            ExchangeResponse::Failed {
                code: FailureCode::Rejected
            }
        ));
    }
}

#[tokio::test]
async fn floor_online_profile_redeem_rejects_classic_before_csr() {
    classic_exchange(false, Some(1), false).await;
}

#[tokio::test]
async fn floor_online_profile_renewal_rejects_classic_before_csr() {
    classic_exchange(true, Some(1), false).await;
}

#[tokio::test]
async fn floor_online_profile_unset_keeps_classic_redeem() {
    classic_exchange(false, None, false).await;
}

#[tokio::test]
async fn floor_online_profile_signed_zero_keeps_classic_redeem() {
    classic_exchange(false, Some(0), false).await;
}

#[tokio::test]
async fn floor_online_profile_runtime_pair_rejects_classic_before_csr() {
    classic_exchange(true, Some(1), true).await;
}

#[tokio::test]
async fn floor_online_profile_malformed_sidecar_cannot_become_unset() {
    let f = Fixture::new().await;
    enrollment::write_private_new(&f.identity.join("kx-floor-paths.json"), b"{}").unwrap();
    assert!(OnlineProfile::load(&f.bundle, &f.identity).is_err());
    assert!(OnlineProfile::load_renewal(&f.bundle, &f.identity).is_err());
}

async fn data_peer(listener: tokio::net::TcpListener, outer: TlsAcceptor, inner: TlsAcceptor) {
    let tls = outer
        .accept(listener.accept().await.unwrap().0)
        .await
        .unwrap();
    let mut h2 = h2::server::handshake(tls).await.unwrap();
    let (request, mut response) = h2.accept().await.unwrap().unwrap();
    assert_eq!(request.uri().path(), aegis_core::secure_channel::GRPC_PATH);
    let send = response
        .send_response(
            http::Response::builder()
                .header("content-type", "application/grpc")
                .body(())
                .unwrap(),
            false,
        )
        .unwrap();
    let driver = tokio::spawn(async move { while let Some(Ok(_)) = h2.accept().await {} });
    let carrier = GrpcIo::new(H2Stream::new(send, request.into_body()));
    if let Ok(mut tls) = inner.accept(carrier).await {
        let mut byte = [0];
        assert!(
            !matches!(tls.read(&mut byte).await, Ok(n) if n > 0),
            "Open/control must follow the configured gate"
        );
    }
    driver.abort();
}

#[tokio::test]
async fn floor_device_settings_reach_data_and_both_control_constructors() {
    let f = Fixture::new().await;
    f.install_due_predecessor().await;
    provision(&f, 1);
    let mut settings = f.settings();
    settings.relay.udp_transport_priority =
        Some(vec![aegis_core::TunnelTransportFamily::GrpcDatagram]);
    settings.relay.inner_tls.as_mut().unwrap().kx_floor =
        aegis_core::secure_channel::kx_floor_local::optional_paths(&f.identity).unwrap();
    let config = f._dir.path().join("configured-floor.toml");
    enrollment::write_private_new(&config, toml::to_string(&settings).unwrap().as_bytes()).unwrap();
    let settings = crate::config::load_config(&config).unwrap();
    let expected = store::online_expectation(
        &f.identity,
        f.profile().digest(),
        registry::unix_now().unwrap(),
    )
    .unwrap();
    for mode in 0..3 {
        let listener = tokio::net::TcpListener::bind(f.relay_address)
            .await
            .unwrap();
        let server = tokio::spawn(data_peer(listener, acceptor(&f, b"h2"), acceptor(&f, b"")));
        tokio::time::timeout(Duration::from_secs(5), async {
            let result = match mode {
                0 => crate::relay::run_relay_udp_datagram_once(
                    &settings.relay,
                    crate::socks5::ConnectTarget {
                        host: "127.0.0.1".into(),
                        port: 9,
                    },
                    b"must-not-leave-device",
                )
                .await
                .map(|_| ()),
                1 => crate::relay::policy_ack(&settings.relay, &expected)
                    .await
                    .map(|_| ()),
                _ => crate::relay::open_policy_refresh(&settings.relay, &expected)
                    .await
                    .map(|_| ()),
            };
            let error = result.expect_err("configured floor must reject X25519");
            assert!(
                error.chain().any(|cause| cause
                    .to_string()
                    .contains("inner key exchange group rejected")),
                "unexpected refusal before the floor gate: {error:#}"
            );
            server.await.unwrap();
        })
        .await
        .unwrap_or_else(|_| {
            panic!("configured gate must precede application records, mode {mode}")
        });
    }
}
