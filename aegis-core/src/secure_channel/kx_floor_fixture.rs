use super::*;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};

pub(super) struct Fixture {
    pub now: u64,
    pub dir: tempfile::TempDir,
    pub ca: String,
    pub key: String,
    pub client: ClientSettings,
    pub server: ServerSettings,
}

impl Fixture {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = params.self_signed(&ca_key).unwrap();
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, ca.pem()).unwrap();
        let mut identities = Vec::new();
        for (name, usage) in [
            ("inner.test", ExtendedKeyUsagePurpose::ServerAuth),
            ("device.test", ExtendedKeyUsagePurpose::ClientAuth),
        ] {
            let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
            let mut params = CertificateParams::new(vec![name.into()]).unwrap();
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![usage];
            let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
            let cert_path = dir.path().join(format!("{name}.pem"));
            let key_path = dir.path().join(format!("{name}.key"));
            std::fs::write(&cert_path, cert.pem()).unwrap();
            #[cfg(windows)]
            crate::windows_file::write_private_new(
                &key_path,
                key.serialize_pem().as_bytes(),
                false,
            )
            .unwrap();
            #[cfg(not(windows))]
            std::fs::write(&key_path, key.serialize_pem()).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }
            identities.push((
                cert_path,
                key_path,
                hex::encode(Sha256::digest(cert.der().as_ref())),
            ));
        }
        Self {
            now: registry::unix_now().unwrap(),
            client: ClientSettings {
                kx_floor: None,
                server_name: "inner.test".into(),
                server_ca: ca_path.clone(),
                cert: identities[1].0.clone(),
                key: identities[1].1.clone(),
            },
            server: ServerSettings {
                kx_floor: None,
                cert: identities[0].0.clone(),
                key: identities[0].1.clone(),
                client_ca: ca_path,
                allowed_client_sha256: vec![identities[1].2.clone()],
                device_registry: None,
                handshake_timeout_ms: 1000,
                idle_timeout_ms: 1000,
                admission: Default::default(),
            },
            ca: ca.pem(),
            key: ca_key.serialize_pem(),
            dir,
        }
    }

    pub fn floor(&self, revision: u64, minimum: u8) -> PathBuf {
        let now = self.now;
        let floor = kx_floor::KxFloor::sign(
            self.ca.as_bytes(),
            self.key.as_bytes(),
            revision,
            minimum,
            now - 60,
            now + 3600,
            now,
        )
        .unwrap();
        let path = self.dir.path().join("floor.json");
        std::fs::write(&path, serde_json::to_vec(&floor).unwrap()).unwrap();
        path
    }

    pub fn legacy_client(&self, enrollment: bool) -> Arc<ClientConfig> {
        self.client_config(enrollment, tests::classic_inner_provider())
    }

    pub fn client_config(
        &self,
        enrollment: bool,
        crypto: Arc<rustls::crypto::CryptoProvider>,
    ) -> Arc<ClientConfig> {
        let builder = ClientConfig::builder_with_provider(crypto)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(load_trust_roots(&self.client.server_ca).unwrap());
        let mut config = if enrollment {
            builder.with_no_client_auth()
        } else {
            builder
                .with_client_auth_cert(
                    certificates(&self.client.cert).unwrap(),
                    key(&self.client.key).unwrap(),
                )
                .unwrap()
        };
        if enrollment {
            config.alpn_protocols = vec![b"aegis-enroll/1".to_vec()];
        }
        config.resumption = rustls::client::Resumption::disabled();
        Arc::new(config)
    }

    pub fn legacy_server(&self, enrollment: bool) -> Arc<ServerConfig> {
        self.server_config(enrollment, tests::classic_inner_provider())
    }

    pub fn server_config(
        &self,
        enrollment: bool,
        crypto: Arc<rustls::crypto::CryptoProvider>,
    ) -> Arc<ServerConfig> {
        let builder = ServerConfig::builder_with_provider(crypto)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap();
        let builder = if enrollment {
            builder.with_no_client_auth()
        } else {
            builder.with_client_cert_verifier(
                rustls::server::WebPkiClientVerifier::builder_with_provider(
                    Arc::new(load_trust_roots(&self.client.server_ca).unwrap()),
                    provider(),
                )
                .build()
                .unwrap(),
            )
        };
        let mut config = builder
            .with_single_cert(
                certificates(&self.server.cert).unwrap(),
                key(&self.server.key).unwrap(),
            )
            .unwrap();
        if enrollment {
            config.alpn_protocols = vec![b"aegis-enroll/1".to_vec()];
        }
        config.send_tls13_tickets = 0;
        Arc::new(config)
    }

    pub fn enrollment_client(&self) -> enrollment_tls::Client {
        enrollment_tls::Client::load(&enrollment_tls::ClientSettings {
            kx_floor: None,
            server_name: self.client.server_name.clone(),
            server_ca: self.client.server_ca.clone(),
        })
        .unwrap()
    }

    pub fn authority(&self) -> enrollment_tls::Authority {
        enrollment_tls::Authority::load(&enrollment_tls::AuthoritySettings {
            cert: self.server.cert.clone(),
            key: self.server.key.clone(),
        })
        .unwrap()
    }
}
