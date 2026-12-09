//! Both real product entry points: outer TLS/H2, classic inner TLS, no
//! challenge sent. The gate must refuse immediately and journal no request.
use super::super::{AttemptError, Dials, EnrollmentAuthority};
use crate::{
    app_group::CapturedRenewalInputs, identity_renewal::FailureClass, relay_socket::RelayInterface,
    test_fixture::ReadyTree,
};
use aegis_core::{
    h2_stream::H2Stream,
    secure_channel::{
        enrollment::protocol::ProofPurpose, grpc_io::GrpcIo, kx_floor::KxFloor, registry,
    },
};
use std::{sync::Arc, time::Duration};
use tokio_rustls::{
    rustls::{
        self,
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    },
    TlsAcceptor,
};

fn classic(tree: &ReadyTree) -> TlsAcceptor {
    let (cert, key) = tree.issuer_server_pem();
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            CertificateDer::pem_slice_iter(cert.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![super::ENROLLMENT_ALPN.to_vec()];
    config.send_tls13_tickets = 0;
    TlsAcceptor::from(Arc::new(config))
}

async fn peer(listener: tokio::net::TcpListener, outer: TlsAcceptor, inner: TlsAcceptor) {
    use tokio::io::AsyncReadExt;
    let (tcp, _) = listener.accept().await.unwrap();
    let tls = outer.accept(tcp).await.unwrap();
    let mut connection = h2::server::handshake(tls).await.unwrap();
    let (request, mut response) = connection.accept().await.unwrap().unwrap();
    let sender = response
        .send_response(
            http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap(),
            false,
        )
        .unwrap();
    let driver = tokio::spawn(async move { while let Some(Ok(_)) = connection.accept().await {} });
    let carrier = GrpcIo::new(H2Stream::new(sender, request.into_body()));
    let mut tls = match inner.accept(carrier).await {
        Ok(tls) => tls,
        Err(error) => {
            // Client-side refusal can reset H2 before the authority consumes
            // the final TLS flight. No application request is available then.
            assert!(matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ));
            driver.abort();
            return;
        }
    };
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name()),
        Some(rustls::NamedGroup::X25519)
    );
    // No challenge: a connector without the gate waits for it instead of
    // returning Rejected. Any request byte here is also a test failure.
    let mut byte = [0];
    assert!(!matches!(tls.read(&mut byte).await, Ok(n) if n != 0));
    driver.abort();
}

async fn refuses(host_enrollment: bool) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let now = registry::unix_now().unwrap();
    let tree = ReadyTree::renewable(
        "127.0.0.1:443".parse().unwrap(),
        listener.local_addr().unwrap(),
        now - 60,
        86400,
    );
    let (cert, key) = tree.outer_server_der();
    let outer = crate::test_relay::outer_acceptor(
        cert,
        rustls::pki_types::PrivatePkcs8KeyDer::from(key).into(),
    )
    .unwrap();
    let server = tokio::spawn(peer(listener, outer, classic(&tree)));
    let path = tree.root().join("floor.json");
    let floor = KxFloor::sign(
        tree.device_ca_pem().as_bytes(),
        tree.device_ca_key_pem().as_bytes(),
        1,
        1,
        now - 60,
        now + 3600,
        now,
    )
    .unwrap();
    std::fs::write(&path, serde_json::to_vec(&floor).unwrap()).unwrap();
    let mut inputs = CapturedRenewalInputs::capture_test_root(tree.root()).unwrap();
    let paths = aegis_core::secure_channel::kx_floor_paths::FloorPaths {
        document: path,
        state: inputs.identity_path().join("floor-state.json"),
    };
    aegis_core::secure_channel::enrollment::write_private_new(
        &inputs.identity_path().join("kx-floor-paths.json"),
        &serde_json::to_vec(&paths).unwrap(),
    )
    .unwrap();
    let authority = EnrollmentAuthority::from_held(
        inputs.public_payload().unwrap(),
        inputs.bridge_snapshot().unwrap(),
        inputs.bundle_path(),
        inputs.identity_path(),
    )
    .unwrap();
    let interface = RelayInterface::loopback_for_test();
    let result = tokio::time::timeout(Duration::from_secs(3), async {
        if host_enrollment {
            let journal =
                crate::enroll_journal::EnrollJournal::open(&tree.root().join("staged-identity"))
                    .unwrap();
            let mut material = None;
            let result = authority
                .redeem_attempt(
                    &interface,
                    &journal,
                    tree.profile_sha256(),
                    "unused-invitation",
                    &mut material,
                    ProofPurpose::Authorize,
                )
                .await;
            assert!(material.is_none());
            result
        } else {
            let journal = crate::renewal_journal::RenewalJournal::open(
                &tree.identity_dir(),
                tree.profile_sha256(),
            )
            .unwrap();
            let mut material = None;
            let mut unpark = false;
            let result = authority
                .attempt(
                    &interface,
                    &journal,
                    &mut material,
                    &mut unpark,
                    ProofPurpose::Authorize,
                    &Dials::default(),
                )
                .await;
            assert!(material.is_none());
            result
        }
    })
    .await
    .expect("gate must refuse before waiting for a challenge");
    assert!(matches!(
        result,
        Err(AttemptError::Transport(FailureClass::Rejected))
    ));
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn renewal_exchange_r2_renewal_rejects_classic_before_challenge_or_request() {
    refuses(false).await;
}

#[tokio::test]
async fn renewal_exchange_r2_host_enrollment_rejects_classic_before_challenge_or_request() {
    refuses(true).await;
}
