use crate::test_fixture::ReadyTree;
use aegis_core::secure_channel::{Client, ClientSettings, Server, ServerSettings};
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};

pub(super) struct Fixture {
    pub server: Server,
    pub client: Client,
    pub outer: tokio_rustls::TlsAcceptor,
    pub connector: tokio_rustls::TlsConnector,
    _tree: ReadyTree,
}

impl Fixture {
    pub fn new(allowed: bool) -> Self {
        let tree = ReadyTree::new("127.0.0.1:9".parse().unwrap());
        let (inner_cert, inner_key) = tree.inner_server_pem();
        let cert = tree.root().join("broker-inner.pem");
        let key = tree.root().join("broker-inner.key");
        let ca = tree.root().join("broker-device-ca.pem");
        for (path, bytes) in [
            (&cert, inner_cert.as_bytes()),
            (&key, inner_key.as_bytes()),
            (&ca, tree.device_ca_pem().as_bytes()),
        ] {
            fs::write(path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let server = Server::load(&ServerSettings {
            kx_floor: None,
            cert,
            key,
            client_ca: ca,
            device_registry: None,
            allowed_client_sha256: vec![if allowed {
                tree.online().certificate_sha256.clone()
            } else {
                "00".repeat(32)
            }],
            handshake_timeout_ms: 1_000,
            idle_timeout_ms: 1_000,
            admission: Default::default(),
        })
        .unwrap();
        let client = Client::from_captured_pem(
            &ClientSettings {
                kx_floor: None,
                server_name: "inner.test".into(),
                server_ca: PathBuf::new(),
                cert: PathBuf::new(),
                key: PathBuf::new(),
            },
            &fs::read(tree.root().join("Aegis/bundle/inner-ca.pem")).unwrap(),
            tree.certificate_pem().as_bytes(),
            &fs::read(tree.identity_dir().join("device.key")).unwrap(),
        )
        .unwrap();
        let (outer_cert, outer_key) = tree.outer_server_der();
        let outer = crate::test_relay::outer_acceptor(
            outer_cert,
            tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(outer_key).into(),
        )
        .unwrap();
        let (outer_pem, _) = tree.outer_server_pem();
        let connector = super::super::super::connector(outer_pem.as_bytes()).unwrap();
        Self {
            server,
            client,
            outer,
            connector,
            _tree: tree,
        }
    }
}
