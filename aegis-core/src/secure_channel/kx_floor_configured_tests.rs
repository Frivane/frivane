//! Settings must reach the gate through each production constructor.
use super::*;
use kx_floor_fixture::Fixture;

fn paths(f: &Fixture) -> kx_floor_paths::FloorPaths {
    kx_floor_paths::FloorPaths {
        document: f.floor(1, 1),
        state: f.dir.path().join("configured-state.json"),
    }
}

#[tokio::test]
async fn floor_settings_reach_loaded_and_captured_data_clients() {
    let mut f = Fixture::new();
    f.client.kx_floor = Some(paths(&f));
    let clients = [
        Client::load(&f.client).unwrap(),
        Client::from_captured_pem(
            &f.client,
            &std::fs::read(&f.client.server_ca).unwrap(),
            &std::fs::read(&f.client.cert).unwrap(),
            &credential(&f.client.key, true).unwrap(),
        )
        .unwrap(),
    ];
    for client in clients {
        let (c, s) = tokio::io::duplex(128 * 1024);
        let acceptor = TlsAcceptor::from(f.legacy_server(false));
        let (client, peer) = tokio::join!(client.connect(c), acceptor.accept(s));
        assert!(peer.is_ok());
        assert!(
            client.is_err(),
            "configured pair must precede application stream"
        );
    }
}

#[tokio::test]
async fn floor_settings_reach_both_relay_startup_constructors() {
    let mut f = Fixture::new();
    f.server.kx_floor = Some(paths(&f));
    for server in [
        Server::load(&f.server).unwrap(),
        Server::load_for_startup(&f.server).unwrap(),
    ] {
        let (c, s) = tokio::io::duplex(128 * 1024);
        let connector = TlsConnector::from(f.legacy_client(false));
        let (peer, accepted) = tokio::join!(
            connector.connect(ServerName::try_from("inner.test").unwrap(), c),
            server.accept_with_lease(s),
        );
        assert!(peer.is_ok());
        assert!(accepted.is_err(), "configured pair must precede lease");
        assert_eq!(server.established_sessions(), 0);
    }
}
