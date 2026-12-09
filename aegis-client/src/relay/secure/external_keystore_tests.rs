//! A keystore identity has no private-key file. TLS 1.3 and enrolled QUIC
//! against a local relay must both sign through the installed device signer.
//! The QUIC signature is offloaded off the runtime thread.

use super::open_with_endpoint;
use aegis_core::carrier_program::CarrierChannel;
use aegis_core::secure_channel::Transport;
use aegis_core::{RelaySettings, RelayTlsBackend, TunnelTransportFamily};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, MutexGuard};

const SIGNER_UNAVAILABLE: &str = "device keystore signer is not installed";

pub(super) async fn exclusive() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::const_new(());
    LOCK.lock().await
}

struct ClearSigner;
impl Drop for ClearSigner {
    fn drop(&mut self) {
        aegis_client::device_key_ops::clear();
    }
}

struct CountingKey {
    der: zeroize::Zeroizing<Vec<u8>>,
    point: [u8; 65],
    inline: Arc<AtomicUsize>,
    offloaded: Arc<AtomicUsize>,
    signing: Arc<AtomicBool>,
}

impl CountingKey {
    fn generate(
        inline: Arc<AtomicUsize>,
        offloaded: Arc<AtomicUsize>,
        signing: Arc<AtomicBool>,
    ) -> Self {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut point = [0u8; 65];
        point.copy_from_slice(key.public_key_raw());
        Self {
            der: zeroize::Zeroizing::new(key.serialize_der()),
            point,
            inline,
            offloaded,
            signing,
        }
    }
}

impl aegis_client::device_key_ops::DeviceKey for CountingKey {
    fn public_point(&self) -> std::io::Result<[u8; 65]> {
        Ok(self.point)
    }

    fn sign(&self, message: &[u8]) -> std::io::Result<Vec<u8>> {
        let offloaded = std::thread::current().name() == Some("aegis-external-sign");
        if offloaded {
            self.offloaded.fetch_add(1, Ordering::SeqCst);
            self.signing.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(150));
            self.signing.store(false, Ordering::SeqCst);
        } else {
            self.inline.fetch_add(1, Ordering::SeqCst);
        }
        let provider = aegis_core::tls_provider::inner();
        let loaded = provider
            .key_provider
            .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(
                PrivatePkcs8KeyDer::from(self.der.to_vec()),
            ))
            .map_err(|_| std::io::Error::other("p256 key refused"))?;
        loaded
            .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
            .ok_or_else(|| std::io::Error::other("p256 scheme refused"))?
            .sign(message)
            .map_err(|_| std::io::Error::other("p256 sign failed"))
    }

    fn delete(&self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Issued {
    directory: tempfile::TempDir,
    client: aegis_core::secure_channel::ClientSettings,
    outer_cert: PathBuf,
    outer_key: PathBuf,
    inner_cert: PathBuf,
    inner_key: PathBuf,
    inner_ca: PathBuf,
    digest: String,
}

impl Issued {
    fn new(key: &CountingKey) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let write = |name: &str, bytes: &[u8]| -> PathBuf {
            let path = directory.path().join(name);
            aegis_core::secret_file::write_private_new(&path, bytes).unwrap();
            path
        };
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let inner_ca = write("inner-ca.pem", ca.pem().as_bytes());

        let mut server_params = CertificateParams::new(vec!["inner.test".into()]).unwrap();
        server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let server = server_params.signed_by(&server_key, &ca, &ca_key).unwrap();
        let inner_cert = write("inner.pem", server.pem().as_bytes());
        let inner_key = write("inner.key", server_key.serialize_pem().as_bytes());

        let device_key = KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(key.der.as_slice()),
            &rcgen::PKCS_ECDSA_P256_SHA256,
        )
        .unwrap();
        let mut device_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        device_params
            .distinguished_name
            .push(DnType::CommonName, "device.test");
        device_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        device_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let device = device_params.signed_by(&device_key, &ca, &ca_key).unwrap();
        let _device_cert = write("device.pem", device.pem().as_bytes());
        std::fs::write(directory.path().join("keystore.alias"), b"aegis.device\n").unwrap();
        assert!(!directory.path().join("device.key").exists());

        let outer = rcgen::generate_simple_self_signed(vec!["site.test".into()]).unwrap();
        let outer_cert = write("outer.pem", outer.cert.pem().as_bytes());
        let outer_key = write("outer.key", outer.key_pair.serialize_pem().as_bytes());
        Self {
            client: aegis_core::secure_channel::ClientSettings {
                kx_floor: None,
                server_name: "inner.test".into(),
                server_ca: inner_ca.clone(),
                cert: directory.path().join("device.pem"),
                key: directory.path().join("device.key"),
            },
            directory,
            outer_cert,
            outer_key,
            inner_cert,
            inner_key,
            inner_ca,
            digest: hex::encode(Sha256::digest(device.der())),
        }
    }
}

fn quote(path: &Path) -> String {
    crate::carrier::local_auth_tests::toml_path(path)
}

#[tokio::test(flavor = "current_thread")]
async fn external_keystore_without_a_signer_refuses_to_start() {
    let _guard = exclusive().await;
    let _clear = ClearSigner;
    aegis_client::device_key_ops::clear();
    let key = CountingKey::generate(
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicBool::new(false)),
    );
    let issued = Issued::new(&key);
    let settings = RelaySettings {
        server: "127.0.0.1:9".into(),
        server_name: "site.test".into(),
        ca_cert: Some(issued.outer_cert.clone()),
        inner_tls: Some(issued.client.clone()),
        auth_token: String::new(),
        tls_backend: RelayTlsBackend::ChromeLikeExperimental,
        ..RelaySettings::default()
    };
    let authority = aegis_client::relay_endpoint_policy::transport_authority_for_host(
        &settings.server_name,
        "server_name",
    )
    .unwrap();
    let error = super::super::masque_crypto::enrolled_h3_client_config(&settings, &authority)
        .expect_err("a keystore identity without a signer must not start");
    let text = format!("{error:#}");
    assert!(
        text.contains(SIGNER_UNAVAILABLE),
        "expected a closed failure, got {text}"
    );
    assert!(!issued.directory.path().join("device.key").exists());
}

#[tokio::test(flavor = "current_thread")]
async fn external_keystore_quic_and_tls_sign_through_the_callback() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let _guard = exclusive().await;
    let _clear = ClearSigner;
    aegis_client::device_key_ops::clear();
    let inline = Arc::new(AtomicUsize::new(0));
    let offloaded = Arc::new(AtomicUsize::new(0));
    let signing = Arc::new(AtomicBool::new(false));
    let key = CountingKey::generate(inline.clone(), offloaded.clone(), signing.clone());
    let issued = Issued::new(&key);
    aegis_client::device_key_ops::install(Arc::new(key));
    assert!(!issued.directory.path().join("device.key").exists());

    let config = format!(
        "listen = '127.0.0.1:0'\ncert = {}\nkey = {}\nfallback = 'close'\n[limits]\nread_timeout_ms = 5000\nwrite_timeout_ms = 2000\nshutdown_grace_ms = 2000\n[target_policy]\nprofile = 'full_vpn_egress'\nallow_local_network = true\n[rate_limit]\nenabled = false\n[transport]\nsecure_quic_authority = 'device.aegis.invalid:443'\n[transport.inner_tls]\ncert = {}\nkey = {}\nclient_ca = {}\nallowed_client_sha256 = ['{}']\n",
        quote(&issued.outer_cert),
        quote(&issued.outer_key),
        quote(&issued.inner_cert),
        quote(&issued.inner_key),
        quote(&issued.inner_ca),
        issued.digest,
    );
    let cfg: aegis_server::config::ServerConfig = toml::from_str(&config).unwrap();
    cfg.validate_auth_tokens().unwrap();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(aegis_server::run_server_with_bound_ready_and_shutdown(
        cfg,
        ready_tx,
        async move {
            let _ = stop_rx.await;
        },
    ));
    let address = tokio::time::timeout(Duration::from_secs(8), ready_rx)
        .await
        .expect("relay ready")
        .expect("relay address");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut marker = [0u8; 17];
        stream.read_exact(&mut marker).await.unwrap();
        assert_eq!(&marker, b"local-auth-uplink");
        stream.write_all(b"local-auth-downlink").await.unwrap();
        let _ = stream.shutdown().await;
    });
    let relay = RelaySettings {
        server: address.to_string(),
        server_name: "site.test".into(),
        ca_cert: Some(issued.outer_cert.clone()),
        inner_tls: Some(issued.client.clone()),
        auth_token: String::new(),
        tls_backend: RelayTlsBackend::ChromeLikeExperimental,
        connect_timeout_ms: 8_000,
        transport_priority: vec![TunnelTransportFamily::GrpcStream],
        udp_transport_priority: Some(Vec::new()),
        ..RelaySettings::default()
    };
    relay
        .validate_inner_tls_transport()
        .expect("relay settings");
    let progressed = Arc::new(AtomicBool::new(false));
    let watch = signing.clone();
    let flag = progressed.clone();
    let observer = tokio::spawn(async move {
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if watch.load(Ordering::SeqCst) {
                flag.store(true, Ordering::SeqCst);
                return;
            }
        }
    });
    let opened = tokio::time::timeout(
        Duration::from_secs(12),
        open_with_endpoint(
            &relay,
            target.ip().to_string(),
            target.port(),
            Transport::Tcp,
            None,
            Some(CarrierChannel::MasqueQuic),
        ),
    )
    .await;
    let _ = observer.await;
    let (mut stream, driver) = opened
        .expect("handshake deadline")
        .expect("keystore QUIC and inner TLS did not start");
    assert!(
        offloaded.load(Ordering::SeqCst) >= 1,
        "QUIC did not sign through the external callback"
    );
    assert!(
        inline.load(Ordering::SeqCst) >= 1,
        "inner TLS 1.3 did not sign through the device signer"
    );
    assert!(
        progressed.load(Ordering::SeqCst),
        "the keystore signature blocked the runtime"
    );
    assert!(!issued.directory.path().join("device.key").exists());
    stream.write_all(b"local-auth-uplink").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, b"local-auth-downlink");
    drop(stream);
    drop(driver);
    let _ = stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}

#[tokio::test(flavor = "current_thread")]
async fn external_keystore_chrome_tls_signs_without_blocking_the_runtime() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let _guard = exclusive().await;
    let _clear = ClearSigner;
    aegis_client::device_key_ops::clear();
    let inline = Arc::new(AtomicUsize::new(0));
    let offloaded = Arc::new(AtomicUsize::new(0));
    let signing = Arc::new(AtomicBool::new(false));
    let key = CountingKey::generate(inline.clone(), offloaded.clone(), signing.clone());
    let issued = Issued::new(&key);
    aegis_client::device_key_ops::install(Arc::new(key));

    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let server_cert = CertificateDer::from_pem_file(&issued.outer_cert).unwrap();
    let server_key = PrivateKeyDer::from_pem_file(&issued.outer_key).unwrap();
    let device_cert = CertificateDer::from_pem_file(&issued.client.cert).unwrap();
    let client_ca = CertificateDer::from_pem_file(&issued.inner_ca).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_roots = rustls::RootCertStore::empty();
    client_roots.add(client_ca).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let mut server = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![server_cert.clone()], server_key)
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let accepted = tokio::spawn(async move {
        let mut stream = acceptor.accept(server_io).await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        stream.write_all(b"pong").await.unwrap();
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(server_cert).unwrap();
    let signer = aegis_client::device_key_ops::external_signer().unwrap();
    let connector = aegis_client::chrome_outer_tls::ChromeOuterConnector::with_external_identity(
        roots,
        &[b"h2".to_vec()],
        None,
        &[device_cert],
        signer,
        None,
    )
    .unwrap();
    let progressed = Arc::new(AtomicBool::new(false));
    let watch = signing.clone();
    let flag = progressed.clone();
    let observer = tokio::spawn(async move {
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if watch.load(Ordering::SeqCst) {
                flag.store(true, Ordering::SeqCst);
                return;
            }
        }
    });
    let name = rustls::pki_types::ServerName::try_from("site.test").unwrap();
    let mut stream =
        tokio::time::timeout(Duration::from_secs(5), connector.connect(name, client_io))
            .await
            .expect("chrome tls deadline")
            .expect("chrome tls handshake");
    let _ = observer.await;
    assert!(
        offloaded.load(Ordering::SeqCst) >= 1,
        "chrome TLS did not sign on aegis-external-sign"
    );
    assert_eq!(
        inline.load(Ordering::SeqCst),
        0,
        "chrome TLS signed on the runtime thread"
    );
    assert!(
        progressed.load(Ordering::SeqCst),
        "the keystore signature blocked the runtime"
    );
    stream.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong");
    drop(stream);
    accepted.await.unwrap();
}
