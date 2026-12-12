//! Loopback contract: fixed upstream, encrypted payload and bounded resources.
use aegis_core::own_fleet::{Fleet, Manifest, Server, ServerRole, SignedManifest, Trust, SCHEMA};
use aegis_server::first_hop::{Forwarder, Limits};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};

fn now() -> u64 {
    aegis_core::secure_channel::registry::unix_now().unwrap()
}

fn fleet(target: SocketAddr) -> Fleet {
    let (trust, document) = signed_fleet(target, now() + 60);
    trust.verify(&document, now(), None).unwrap()
}

fn signed_fleet(target: SocketAddr, expiry: u64) -> (Trust, Vec<u8>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let trust = Trust {
        fleet_id: "ab".repeat(32),
        signing_key: key.public_key_raw().try_into().unwrap(),
        mldsa65_key: None,
        device_ca_sha256: "cd".repeat(32),
    };
    let exit = Server {
        id: "exit".into(),
        relay: target,
        enrollment: target,
        outer_server_name: "exit.example.invalid".into(),
        inner_server_name: "inner.example.invalid".into(),
        enrollment_server_name: "enroll.example.invalid".into(),
        outer_ca_sha256: "ef".repeat(32),
        inner_ca_sha256: "ef".repeat(32),
        device_ca_sha256: trust.device_ca_sha256.clone(),
        role: ServerRole::Direct,
        exit_country: None,
    };
    let mut entry = exit.clone();
    entry.id = "entry".into();
    entry.relay = "127.0.0.1:443".parse().unwrap();
    entry.role = ServerRole::FirstHop {
        next_server_id: "exit".into(),
    };
    let manifest = Manifest {
        schema: SCHEMA.into(),
        fleet_id: trust.fleet_id.clone(),
        revision: 1,
        issued_at_unix_secs: now() - 1,
        expires_at_unix_secs: expiry,
        servers: vec![entry, exit],
        home_exits: vec![],
    };
    let signer = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            key.serialize_der(),
        )))
        .unwrap()
        .choose_scheme(&[rustls::SignatureScheme::ED25519])
        .unwrap();
    let signature = hex::encode(signer.sign(&manifest.signing_bytes().unwrap()).unwrap());
    (
        trust,
        serde_json::to_vec(&SignedManifest {
            manifest,
            signature,
        })
        .unwrap(),
    )
}

async fn forwarder(
    target: SocketAddr,
    limits: Limits,
) -> (SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>) {
    let relay = Forwarder::bind(
        &fleet(target),
        "entry",
        "127.0.0.1:0".parse().unwrap(),
        limits,
        now(),
    )
    .await
    .unwrap();
    let address = relay.local_addr().unwrap();
    (address, tokio::spawn(relay.run(std::future::pending())))
}

#[tokio::test]
async fn first_hop_tcp_preserves_bytes_and_half_close() {
    let exit = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (entry, task) = forwarder(exit.local_addr().unwrap(), Limits::default()).await;
    let echo = tokio::spawn(async move {
        let (mut stream, _) = exit.accept().await.unwrap();
        let mut bytes = vec![];
        stream.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"opaque bytes");
        stream.write_all(b"reply after EOF").await.unwrap();
    });
    let mut client = TcpStream::connect(entry).await.unwrap();
    client.write_all(b"opaque bytes").await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = vec![];
    tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, b"reply after EOF");
    echo.await.unwrap();
    task.abort();
}

#[tokio::test]
async fn first_hop_udp_associations_are_bounded_isolated_and_expire() {
    let exit = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let limits = Limits {
        max_udp_associations: 1,
        idle_timeout_ms: 600,
        ..Limits::default()
    };
    let (entry, task) = forwarder(exit.local_addr().unwrap(), limits).await;
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buffer = [0; 65535];
    first.send_to(b"one", entry).await.unwrap();
    let (size, peer) = tokio::time::timeout(Duration::from_secs(2), exit.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"one");
    exit.send_to(b"answer", peer).await.unwrap();
    let size = first.recv(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..size], b"answer");
    // A full table replaces an association that never proved two-way traffic,
    // so the first client has to answer the reply to keep its slot.
    first.send_to(b"again", entry).await.unwrap();
    let (size, again) = exit.recv_from(&mut buffer).await.unwrap();
    assert_eq!((&buffer[..size], again), (&b"again"[..], peer));
    second.send_to(b"two", entry).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(60), exit.recv_from(&mut buffer))
            .await
            .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(30), second.recv(&mut buffer))
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_millis(700)).await;
    second.send_to(b"two", entry).await.unwrap();
    let (size, _) = tokio::time::timeout(Duration::from_secs(2), exit.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"two");
    task.abort();
}

#[tokio::test]
async fn first_hop_tcp_limit_and_idle_timeout_release_the_slot() {
    let exit = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let limits = Limits {
        max_tcp_connections: 1,
        idle_timeout_ms: 200,
        ..Limits::default()
    };
    let (entry, task) = forwarder(exit.local_addr().unwrap(), limits).await;
    let _first = TcpStream::connect(entry).await.unwrap();
    let (_upstream, _) = exit.accept().await.unwrap();
    let mut second = TcpStream::connect(entry).await.unwrap();
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), second.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(60), exit.accept())
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_millis(250)).await;
    let _third = TcpStream::connect(entry).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), exit.accept())
        .await
        .unwrap()
        .unwrap();
    task.abort();
}

fn tls_configs() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let cert = rcgen::generate_simple_self_signed(vec!["exit.example.invalid".into()]).unwrap();
    let provider = aegis_core::tls_provider::relay();
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der())),
        )
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (Arc::new(server), Arc::new(client))
}

#[tokio::test]
async fn first_hop_tls_authenticates_the_exit_and_rejects_ingress_identity() {
    let exit = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (server_config, client_config) = tls_configs();
    let (entry, task) = forwarder(exit.local_addr().unwrap(), Limits::default()).await;
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (socket, _) = exit.accept().await.unwrap();
            if let Ok(mut tls) = tokio_rustls::TlsAcceptor::from(server_config.clone())
                .accept(socket)
                .await
            {
                let mut bytes = [0; 6];
                tls.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"secret");
                tls.write_all(b"private reply").await.unwrap();
            }
        }
    });
    let connector = tokio_rustls::TlsConnector::from(client_config);
    let socket = TcpStream::connect(entry).await.unwrap();
    let mut tls = connector
        .connect("exit.example.invalid".try_into().unwrap(), socket)
        .await
        .unwrap();
    tls.write_all(b"secret").await.unwrap();
    let mut reply = [0; 13];
    tls.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"private reply");
    let socket = TcpStream::connect(entry).await.unwrap();
    assert!(connector
        .connect("entry.example.invalid".try_into().unwrap(), socket)
        .await
        .is_err());
    server.await.unwrap();
    task.abort();
}

#[tokio::test]
async fn first_hop_refuses_missing_configuration_and_direct_role() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_aegis-server"))
        .args(["first-hop", "--config", "/absent/first-hop.toml"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let fleet = fleet("127.0.0.1:9".parse().unwrap());
    for id in ["absent", "exit"] {
        assert!(Forwarder::bind(
            &fleet,
            id,
            "127.0.0.1:0".parse().unwrap(),
            Limits::default(),
            now()
        )
        .await
        .is_err());
    }
    let bad = Limits {
        max_tcp_connections: 0,
        ..Limits::default()
    };
    assert!(
        Forwarder::bind(&fleet, "entry", "127.0.0.1:0".parse().unwrap(), bad, now())
            .await
            .is_err()
    );
}

#[path = "first_hop/source_limits.rs"]
mod source_limits;
#[path = "first_hop/tls_integrity.rs"]
mod tls_integrity;

#[tokio::test]
async fn first_hop_udp_uses_distinct_upstream_sockets_and_ignores_other_sources() {
    let exit = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (entry, forward) = forwarder(exit.local_addr().unwrap(), Limits::default()).await;
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buffer = [0; 20];
    first.send_to(b"one", entry).await.unwrap();
    let (_, first_peer) = exit.recv_from(&mut buffer).await.unwrap();
    second.send_to(b"two", entry).await.unwrap();
    let (_, second_peer) = exit.recv_from(&mut buffer).await.unwrap();
    assert_ne!(first_peer, second_peer);
    stranger.send_to(b"forged", first_peer).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), first.recv(&mut buffer))
            .await
            .is_err()
    );
    exit.send_to(b"reply-one", first_peer).await.unwrap();
    exit.send_to(b"reply-two", second_peer).await.unwrap();
    let size = first.recv(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..size], b"reply-one");
    let size = second.recv(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..size], b"reply-two");
    forward.abort();
}

#[tokio::test]
async fn first_hop_signed_expiry_closes_existing_connections_and_listeners() {
    let exit = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (trust, document) = signed_fleet(exit.local_addr().unwrap(), now() + 2);
    let fleet = trust.verify(&document, now(), None).unwrap();
    let relay = Forwarder::bind(
        &fleet,
        "entry",
        "127.0.0.1:0".parse().unwrap(),
        Limits::default(),
        now(),
    )
    .await
    .unwrap();
    let entry = relay.local_addr().unwrap();
    let task = tokio::spawn(relay.run(std::future::pending()));
    let mut client = TcpStream::connect(entry).await.unwrap();
    let (_upstream, _) = exit.accept().await.unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(4), task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), client.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(TcpStream::connect(entry).await.is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn first_hop_configuration_requires_independent_trust_and_signed_target() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let (trust, document) = signed_fleet("127.0.0.1:9".parse().unwrap(), now() + 60);
    let manifest = directory.path().join("own-fleet.json");
    let config = directory.path().join("first-hop.toml");
    aegis_core::secret_file::write_private_new(&manifest, &document).unwrap();
    let text = format!("manifest = \"own-fleet.json\"\nfleet_id = \"{}\"\nsigning_key = \"{}\"\ndevice_ca_sha256 = \"{}\"\nserver_id = \"entry\"\nlisten = \"127.0.0.1:0\"\n", trust.fleet_id, hex::encode(trust.signing_key), trust.device_ca_sha256);
    aegis_core::secret_file::write_private_new(&config, text.as_bytes()).unwrap();
    let args = aegis_server::first_hop::Args {
        config: config.clone(),
    };
    // Valid configuration starts and waits for shutdown; it never exits early.
    assert!(tokio::time::timeout(
        Duration::from_millis(40),
        aegis_server::first_hop::run(&args)
    )
    .await
    .is_err());
    let invalid = text.replace(&hex::encode(trust.signing_key), &"00".repeat(32));
    std::fs::write(&config, invalid).unwrap();
    assert!(aegis_server::first_hop::run(&args).await.is_err());
    std::fs::write(&config, &text).unwrap();
    let mut changed: SignedManifest = serde_json::from_slice(&document).unwrap();
    changed.manifest.servers[1].relay = "127.0.0.1:10".parse().unwrap();
    std::fs::write(&manifest, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(aegis_server::first_hop::run(&args).await.is_err());
}
