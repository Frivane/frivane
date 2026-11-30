//! Actual listener refusals must retain their safe phase without announcing ready.
#[path = "../tests/support/loopback_port.rs"]
mod loopback_port;

use crate::{config::ServerConfig, lifecycle::OwnedTask};
use std::time::Duration;
use tokio::sync::oneshot;

fn fixture(dir: &std::path::Path) -> ServerConfig {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_path = dir.join("private-cert-path.pem");
    let key_path = dir.join("private-key-path.pem");
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key_pair.serialize_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    ServerConfig {
        research: None,
        listen: "127.0.0.1:0".into(),
        cert: cert_path,
        key: key_path,
        auth_token: "7f0bfd1d31eade038cc6d5581467707af913a1a43e16d7cad86894b3e2a9721e".into(),
        legacy_auth_tokens: Vec::new(),
        process_alias: None,
        logging: Default::default(),
        fallback: "close".into(),
        limits: Default::default(),
        rate_limit: Default::default(),
        target_policy: Default::default(),
        transport: Default::default(),
        bundle_endpoint: Default::default(),
    }
}

#[tokio::test]
async fn owned_udp_socket_reaches_readiness_without_rebinding_its_port() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    // Below the ephemeral range so a parallel bind(:0) cannot take this port
    // between shutdown and the release check. The owned socket is still the
    // one the server must keep, without rebinding it.
    let socket = loopback_port::bind_udp_v4();
    let address = socket.local_addr().unwrap();
    let mut cfg = fixture(dir.path());
    cfg.transport.quic_listen = Some(address.to_string());
    let (tx, rx) = oneshot::channel();
    let (stop_tx, stop_rx) = oneshot::channel();
    let mut server = OwnedTask(tokio::spawn(
        super::run_server_with_udp_socket_and_shutdown(cfg, socket, tx, async move {
            let _ = stop_rx.await;
        }),
    ));
    // A port number is not a reservation: no second binder may steal the
    // address, including during startup before the readiness acknowledgement.
    assert_eq!(
        std::net::UdpSocket::bind(address).unwrap_err().kind(),
        std::io::ErrorKind::AddrInUse
    );
    let ready = tokio::time::timeout(Duration::from_secs(3), rx)
        .await
        .unwrap();
    if ready.is_err() {
        panic!(
            "owned UDP startup did not report ready: {:?}",
            (&mut server.0).await
        );
    }
    assert_eq!(
        std::net::UdpSocket::bind(address).unwrap_err().kind(),
        std::io::ErrorKind::AddrInUse
    );
    stop_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), &mut server.0)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    std::net::UdpSocket::bind(address).unwrap();
}

#[tokio::test]
async fn owned_udp_socket_refuses_missing_or_mismatched_config_before_readiness() {
    let dir = tempfile::tempdir().unwrap();
    for configured in [None, Some("127.0.0.1:0".to_owned())] {
        let socket = loopback_port::bind_udp_v4();
        let address = socket.local_addr().unwrap();
        let mut cfg = fixture(dir.path());
        cfg.transport.quic_listen = configured;
        let (tx, rx) = oneshot::channel();
        assert!(super::run_server_with_udp_socket_and_shutdown(
            cfg,
            socket,
            tx,
            std::future::pending(),
        )
        .await
        .is_err());
        assert!(rx.await.is_err());
        std::net::UdpSocket::bind(address).unwrap();
    }
}

#[tokio::test]
async fn required_quic_actual_startup_refusals_report_phase_and_never_report_ready() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    // Retain the real occupied socket throughout the entire refusal; no
    // released reservation, guessed unused port or repeated bind attempt.
    let occupied = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let occupied_address = occupied.local_addr().unwrap().to_string();
    for (case, expected) in [
        ("occupied", "phase=udp_bind io_kind=Some(AddrInUse)"),
        ("address", "phase=address io_kind=None"),
        ("transport", "phase=transport io_kind=None"),
    ] {
        let mut cfg = fixture(dir.path());
        let private_token = cfg.auth_token.clone();
        assert!(cfg.transport.quic_required);
        cfg.transport.quic_listen = Some(if case == "address" {
            "private-invalid-listener-input".into()
        } else {
            occupied_address.clone()
        });
        if case == "transport" {
            cfg.transport.quic_keep_alive_interval_ms = 2000;
            cfg.transport.quic_max_idle_timeout_ms = 1000;
        }
        let (tx, rx) = oneshot::channel();
        let mut server = OwnedTask(tokio::spawn(super::run_server_with_shutdown(
            cfg,
            Some(tx),
            std::future::pending(),
        )));
        assert!(tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .unwrap()
            .is_err());
        let error = tokio::time::timeout(Duration::from_secs(3), &mut server.0)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        let report = error.to_string();
        assert_eq!(
            report,
            format!("required QUIC ingress failed before readiness: {expected}")
        );
        for private in [
            private_token.as_str(),
            occupied_address.as_str(),
            "private-invalid-listener-input",
            "private-cert-path.pem",
            "private-key-path.pem",
        ] {
            assert!(!report.contains(private));
        }
    }
    drop(occupied);
}

#[tokio::test]
async fn optional_quic_actual_udp_refusal_keeps_tcp_ready_and_owned_shutdown() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let occupied = loopback_port::bind_udp_v4();
    let tcp_reservation = loopback_port::bind_tcp_v4();
    let mut cfg = fixture(dir.path());
    cfg.listen = tcp_reservation.local_addr().unwrap().to_string();
    drop(tcp_reservation);
    cfg.transport.quic_required = false;
    cfg.transport.quic_listen = Some(occupied.local_addr().unwrap().to_string());
    let (tx, rx) = oneshot::channel();
    let (stop_tx, stop_rx) = oneshot::channel();
    let mut server = OwnedTask(tokio::spawn(
        super::run_server_with_bound_ready_and_shutdown(cfg, tx, async move {
            let _ = stop_rx.await;
        }),
    ));
    let tcp = tokio::time::timeout(Duration::from_secs(3), rx)
        .await
        .unwrap()
        .unwrap();
    let peer = tokio::net::TcpStream::connect(tcp).await.unwrap();
    drop(peer);
    stop_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), &mut server.0)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let rebound = tokio::net::TcpListener::bind(tcp).await.unwrap();
    drop(rebound);
    drop(occupied);
}

/// The own-server QUIC profile as install-own-server.py writes it: enrolled
/// QUIC on a named public UDP socket, optional. A foreign socket holding that
/// UDP port (Caddy/HTTP3 first after a reboot) must not stop the relay: TCP
/// and TLS answer at once, and QUIC binds once the port is free again.
#[cfg(unix)]
#[tokio::test]
async fn own_server_quic_profile_serves_tcp_while_udp_is_taken_and_recovers_quic() {
    use aegis_core::secure_channel::registry::{publish_snapshot, DeviceRegistry};
    use rustls::pki_types::pem::PemObject;
    use std::time::{SystemTime, UNIX_EPOCH};

    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let base = fixture(dir.path());
    let registry = dir.path().join("registry.json");
    publish_snapshot(
        &registry,
        &DeviceRegistry::new(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            900,
        )
        .unwrap(),
    )
    .unwrap();
    // A foreign UDP socket holds the relay's QUIC port before the relay starts.
    // Both numbers sit below the ephemeral range so bind(:0) cannot steal the
    // TCP listener or the UDP port after this fixture releases TCP.
    let occupied = loopback_port::bind_udp_v4();
    let udp = occupied.local_addr().unwrap();
    let tcp_reservation = loopback_port::bind_tcp_v4();
    let tcp_listen = tcp_reservation.local_addr().unwrap();
    drop(tcp_reservation);
    let cfg: ServerConfig = toml::from_str(&format!(
        r#"
listen = "{tcp_listen}"
cert = {cert:?}
key = {key:?}
auth_token = ""
fallback = "close"
[target_policy]
profile = "full_vpn_egress"
allow_local_network = true
[transport]
quic_required = false
quic_listen = "{udp}"
secure_quic_authority = "device.aegis.invalid:443"
[transport.inner_tls]
cert = {cert:?}
key = {key:?}
client_ca = {cert:?}
device_registry = {registry:?}
"#,
        cert = base.cert,
        key = base.key,
    ))
    .unwrap();
    cfg.validate_auth_tokens()
        .expect("the installer's QUIC profile is a valid relay configuration");
    let trusted = std::fs::read(&base.cert).unwrap();

    let (tx, rx) = oneshot::channel();
    let (stop_tx, stop_rx) = oneshot::channel();
    let mut server = OwnedTask(tokio::spawn(
        super::run_server_with_bound_ready_and_shutdown(cfg, tx, async move {
            let _ = stop_rx.await;
        }),
    ));
    let tcp = match tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .unwrap()
    {
        Ok(address) => address,
        Err(_) => panic!(
            "relay stopped instead of serving TCP: {:?}",
            (&mut server.0).await
        ),
    };

    // TCP and the outer TLS answer while QUIC cannot bind.
    let mut roots = rustls::RootCertStore::empty();
    for certificate in rustls::pki_types::CertificateDer::pem_slice_iter(&trusted) {
        roots.add(certificate.unwrap()).unwrap();
    }
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls));
    let stream = tokio::net::TcpStream::connect(tcp).await.unwrap();
    let session = tokio::time::timeout(
        Duration::from_secs(5),
        connector.connect("localhost".try_into().unwrap(), stream),
    )
    .await
    .unwrap()
    .expect("the relay's TLS answers on TCP while UDP is taken");
    drop(session);
    assert!(!server.0.is_finished());
    assert_eq!(
        std::net::UdpSocket::bind(udp).unwrap_err().kind(),
        std::io::ErrorKind::AddrInUse,
        "the foreign socket still holds the port"
    );

    // The port is free again: the relay's next attempt binds it.
    drop(occupied);
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match std::net::UdpSocket::bind(udp) {
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => break,
                Err(error) => panic!("unexpected UDP probe error: {error}"),
                Ok(probe) => drop(probe),
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("QUIC bound the freed port within the bounded retry delay");
    assert!(!server.0.is_finished());

    stop_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), &mut server.0)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    std::net::UdpSocket::bind(udp).expect("the retried endpoint released UDP");
    tokio::net::TcpListener::bind(tcp)
        .await
        .expect("TCP released");
}
