use super::*;
use crate::group_devices::{
    sign_server_list, sync, GroupRuntime, GroupSettings, GroupState, SyncRole,
};
use crate::own_fleet::{Manifest, ServerRole, SCHEMA_V2};
use crate::owner_center::{GroupPolicy, OwnerCenter};
use tokio::net::TcpListener;

fn group_settings(f: &mut Fixture) -> (GroupSettings, OwnerCenter) {
    let owner = OwnerCenter::for_tests(GroupPolicy::default()).unwrap();
    let settings = GroupSettings {
        owner_record: f.dir.path().join("owner.json"),
        state_dir: f.dir.path().join("state"),
        server_id: "local".into(),
        server_key: f.server.key.clone(),
        ca_dir: None,
        sync_interval_secs: 60,
        startup_sync_secs: 5,
    };
    f.server.allowed_client_sha256.clear();
    std::fs::create_dir_all(settings.state_dir.join("incoming")).unwrap();
    std::fs::create_dir_all(settings.ca_dir()).unwrap();
    crate::secret_file::write_private_new(
        &settings.owner_record,
        &serde_json::to_vec(&owner.record().unwrap()).unwrap(),
    )
    .unwrap();
    (settings, owner)
}

#[tokio::test]
async fn startup_floor_reports_rollback_then_syncs_with_newer_policy() {
    let mut f = Fixture::new();
    let (settings, owner) = group_settings(&mut f);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let ca = certificates(&f.client.server_ca).unwrap();
    let pin = hex::encode(Sha256::digest(ca[0].as_ref()));
    std::fs::write(settings.ca_dir().join(format!("fleet-ca-{pin}.pem")), &f.ca).unwrap();
    let manifest = Manifest {
        schema: SCHEMA_V2.into(),
        fleet_id: owner.group_id().as_str().into(),
        revision: 1,
        issued_at_unix_secs: f.now - 60,
        expires_at_unix_secs: f.now + 3600,
        home_exits: vec![],
        servers: vec![crate::own_fleet::Server {
            id: "neighbor".into(),
            relay: address,
            enrollment: address,
            outer_server_name: "inner.test".into(),
            inner_server_name: "inner.test".into(),
            enrollment_server_name: "enroll.test".into(),
            outer_ca_sha256: pin.clone(),
            inner_ca_sha256: pin,
            device_ca_sha256: "11".repeat(32),
            role: ServerRole::Direct,
            exit_country: None,
        }],
    };
    std::fs::write(
        settings.state_dir.join("incoming/server-list.json"),
        sign_server_list(&owner, manifest).unwrap(),
    )
    .unwrap();
    let paths = kx_floor_paths::FloorPaths {
        document: f.floor(2, 1),
        state: f.dir.path().join("startup-state.json"),
    };
    kx_floor::store::minimum_at(&paths, f.ca.as_bytes(), f.now).unwrap();
    f.server.kx_floor = Some(paths);
    for (revision, reachable) in [(1, false), (3, true)] {
        f.floor(revision, 1);
        let runtime = GroupRuntime::load(&settings).unwrap();
        let server = Server::load_group(&f.server, runtime.clone()).unwrap();
        let log = tempfile::NamedTempFile::new().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(log.reopen().unwrap())
            .finish();
        let _scope = tracing::subscriber::set_default(subscriber);
        let _tasks = server.start_group().unwrap();
        let (_, public, _) = owner.record().unwrap().public().unwrap();
        let other = GroupState::new(public).shared();
        let peer = async {
            let (carrier, driver) = neighbor_carrier(&listener, classical_carrier(&f)).await;
            let mut config = (*f.server_config(true, provider())).clone();
            config.alpn_protocols.clear();
            // The refused dial may close H2 before the last TLS flight arrives.
            let exchanged = match TlsAcceptor::from(Arc::new(config)).accept(carrier).await {
                Ok(mut tls) => {
                    assert_eq!(
                        tests::group(tls.get_ref().1),
                        Some(rustls::NamedGroup::X25519MLKEM768)
                    );
                    let result = sync(&mut tls, &other, SyncRole::Responder, f.now).await;
                    if reachable {
                        result.as_ref().unwrap();
                    }
                    // Dropping the H2 stream can reset a buffered reply before
                    // the initiator sees it. Keep both halves alive until ready.
                    runtime.wait_ready().await;
                    result.is_ok()
                }
                Err(error) => {
                    assert!(!reachable, "{error}");
                    false
                }
            };
            runtime.wait_ready().await;
            driver.abort();
            exchanged
        };
        let exchanged = tokio::time::timeout(Duration::from_secs(10), peer)
            .await
            .unwrap();
        let output = std::fs::read_to_string(log.path()).unwrap();
        assert_eq!(
            output.contains("group: neighbor unreachable"),
            !reachable,
            "{output}"
        );
        assert_eq!(
            output.contains("group: neighbor sync"),
            reachable,
            "{output}"
        );
        assert_eq!(exchanged, reachable);
    }
}

#[tokio::test]
async fn startup_floor_group_matches_idle_and_malformed_close() {
    let mut f = Fixture::new();
    let (settings, _) = group_settings(&mut f);
    let runtime = GroupRuntime::load(&settings).unwrap();
    let server = Server::load_group(&f.server, runtime.clone()).unwrap();
    let _tasks = server.start_group().unwrap();
    runtime.wait_ready().await;
    let wait = runtime.conceal_wait(server.handshake_timeout());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for payload in [b"".as_slice(), b"GET / HTTP/1.1\r\nHost: invalid\r\n\r\n"] {
        let mut times = Vec::new();
        for (config, expected) in [
            (
                f.client_config(true, provider()),
                rustls::NamedGroup::X25519MLKEM768,
            ),
            (f.legacy_client(true), rustls::NamedGroup::X25519),
        ] {
            let c = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (s, _) = listener.accept().await.unwrap();
            let peer = async {
                let name = ServerName::try_from("inner.test").unwrap();
                let mut tls = TlsConnector::from(config).connect(name, c).await.unwrap();
                assert_eq!(tests::group(tls.get_ref().1), Some(expected));
                let started = tokio::time::Instant::now();
                tls.write_all(payload).await.unwrap();
                tls.flush().await.unwrap();
                // Require close_notify without claim bytes, then a TCP FIN.
                assert_eq!(tls.read(&mut [0]).await.unwrap(), 0);
                assert_eq!(tls.get_mut().0.read(&mut [0]).await.unwrap(), 0);
                started.elapsed()
            };
            let (elapsed, result) = tokio::join!(peer, server.accept(s));
            assert!(matches!(
                result
                    .unwrap_err()
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<GroupConnection>()),
                Some(GroupConnection::Concealed)
            ));
            times.push(elapsed);
        }
        let tolerance = Duration::from_millis(150);
        assert!(times[0].abs_diff(times[1]) < tolerance, "{times:?}");
        if payload.is_empty() {
            assert!(times[0] >= wait && times[1] >= wait);
            assert!(times[0] < wait + tolerance);
        } else {
            assert!(times[0] < tolerance && times[1] < tolerance, "{times:?}");
        }
    }
}
