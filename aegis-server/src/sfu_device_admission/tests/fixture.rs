use aegis_core::secure_channel::{self, registry, Client, ClientSettings, Server, ServerSettings};
use aegis_webrtc::{AdmissionKey, BrokerLimits, OwnedBroker};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Copy)]
pub(crate) enum Device {
    Active,
    Revoked,
    Unlisted,
    Unavailable,
}

pub(crate) struct Fixture {
    pub _dir: tempfile::TempDir,
    pub device: Server,
    pub client: Client,
    pub outer: Arc<rustls::ServerConfig>,
    pub connector: tokio_rustls::TlsConnector,
    pub broker: Arc<OwnedBroker>,
    pub client_key: AdmissionKey,
    pub intermediary_key: AdmissionKey,
    pub _watcher: Option<registry::RegistryWatcher>,
}

fn write_identity(
    dir: &Path,
    name: &str,
    params: CertificateParams,
    ca: &Certificate,
    key: &KeyPair,
) -> (PathBuf, PathBuf, CertificateDer<'static>, KeyPair) {
    use std::os::unix::fs::PermissionsExt;
    let own = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = params.signed_by(&own, ca, key).unwrap();
    let cert_path = dir.join(format!("{name}.pem"));
    let key_path = dir.join(format!("{name}.key"));
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, own.serialize_pem()).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    (cert_path, key_path, cert.der().clone(), own)
}

fn pki(
    dir: &Path,
) -> (
    ServerSettings,
    ClientSettings,
    Arc<rustls::ServerConfig>,
    tokio_rustls::TlsConnector,
    String,
) {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut ca = CertificateParams::new(vec![]).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = ca.self_signed(&ca_key).unwrap();
    let ca_path = dir.join("ca.pem");
    std::fs::write(&ca_path, ca.pem()).unwrap();
    let mut server =
        CertificateParams::new(vec!["broker.test".into(), "inner.test".into()]).unwrap();
    server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let (sc, sk, sd, server_key) = write_identity(dir, "server", server, &ca, &ca_key);
    let mut client = CertificateParams::new(vec![]).unwrap();
    client.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let (cc, ck, cd, _) = write_identity(dir, "client", client, &ca, &ca_key);
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let outer = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![sd],
            PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
        )
        .unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(secure_channel::load_trust_roots(&ca_path).unwrap())
        .with_no_client_auth();
    (
        ServerSettings {
            kx_floor: None,
            cert: sc,
            key: sk,
            client_ca: ca_path.clone(),
            device_registry: Some(dir.join("registry.json")),
            allowed_client_sha256: vec![],
            handshake_timeout_ms: 1000,
            idle_timeout_ms: 1000,
            admission: Default::default(),
        },
        ClientSettings {
            kx_floor: None,
            server_name: "inner.test".into(),
            server_ca: ca_path,
            cert: cc,
            key: ck,
        },
        Arc::new(outer),
        tokio_rustls::TlsConnector::from(Arc::new(tls)),
        hex::encode(Sha256::digest(cd.as_ref())),
    )
}

impl Fixture {
    pub fn new(device: Device) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (settings, client, outer, connector, hash) = pki(dir.path());
        let now = registry::unix_now().unwrap();
        let mut snapshot = registry::DeviceRegistry::new(now, 900).unwrap();
        if !matches!(device, Device::Unlisted) {
            snapshot.devices.push(registry::DeviceRecord {
                device_id: "test-device".into(),
                certificate_sha256: hash,
                not_after_unix_secs: now + 3600,
                revoked: matches!(device, Device::Revoked),
            });
        }
        registry::publish_snapshot(settings.device_registry.as_ref().unwrap(), &snapshot).unwrap();
        let server = Server::load(&settings).unwrap();
        let watcher = (!matches!(device, Device::Unavailable))
            .then(|| server.start_registry_watcher().unwrap());
        let client_key = AdmissionKey::from_bytes([1; 32]).unwrap();
        let intermediary_key = AdmissionKey::from_bytes([2; 32]).unwrap();
        let broker = Arc::new(
            OwnedBroker::new(
                client_key.clone(),
                intermediary_key.clone(),
                BrokerLimits::default(),
            )
            .unwrap(),
        );
        Self {
            _dir: dir,
            device: server,
            client: Client::load(&client).unwrap(),
            outer,
            connector,
            broker,
            client_key,
            intermediary_key,
            _watcher: watcher,
        }
    }
}
