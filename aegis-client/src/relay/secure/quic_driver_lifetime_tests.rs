//! Dropping the caller's Tokio runtime must not abort the process while a
//! keystore QUIC connection is still open. The driver thread has to finish
//! with no panic. Product deadlines are unchanged; the bounds below belong
//! only to this regression.

use super::external_keystore_tests::exclusive;
use aegis_core::secure_channel::ClientSettings;
use aegis_core::{RelaySettings, RelayTlsBackend};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CYCLES: usize = 50;
const DIAL_BOUND: Duration = Duration::from_secs(8);
const THREAD_BOUND: Duration = Duration::from_secs(8);

#[derive(Clone, Copy)]
enum Flavor {
    CurrentThread,
    MultiThread,
}

type PanicHook = dyn Fn(&std::panic::PanicHookInfo<'_>) + Send + Sync;

struct PanicWatch {
    restore: Option<Arc<PanicHook>>,
    count: Arc<AtomicUsize>,
}

struct ClearSigner;

impl Drop for ClearSigner {
    fn drop(&mut self) {
        aegis_client::device_key_ops::clear();
    }
}

struct FastKey {
    der: zeroize::Zeroizing<Vec<u8>>,
    point: [u8; 65],
}

struct Issued {
    directory: tempfile::TempDir,
    client: ClientSettings,
    outer_cert: PathBuf,
    outer_key: PathBuf,
    inner_cert: PathBuf,
    inner_key: PathBuf,
    inner_ca: PathBuf,
    digest: String,
}

struct Relay {
    runtime: tokio::runtime::Runtime,
    settings: RelaySettings,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    server: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
}

struct Live {
    _carrier: super::TrafficCarrier,
    _driver: super::CarrierDriver,
}

#[test]
fn keystore_runtime_drop_finishes_the_quic_driver() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let lock_runtime = build_runtime(Flavor::CurrentThread);
    let _guard = lock_runtime.block_on(exclusive());
    let _clear = ClearSigner;
    aegis_client::device_key_ops::clear();
    let key = FastKey::generate();
    let issued = Issued::new(&key);
    assert!(aegis_client::device_key_ops::marker_in(
        issued.directory.path()
    ));
    assert!(!issued.directory.path().join("device.key").exists());
    aegis_client::device_key_ops::install(Arc::new(key));
    let watch = PanicWatch::install();
    let relay = Relay::start(&issued);
    for cycle in 0..CYCLES {
        for flavor in [Flavor::CurrentThread, Flavor::MultiThread] {
            run_tunnel(cycle, flavor, &relay.settings, &watch);
            run_enrollment(cycle, flavor, &relay.settings, &watch);
        }
    }
    assert_eq!(watch.count(), 0);
    assert_eq!(named_threads(b"aegis-quic-driv"), 0);
}

fn run_tunnel(cycle: usize, flavor: Flavor, settings: &RelaySettings, watch: &PanicWatch) {
    let case = case_name(cycle, flavor, "tunnel");
    let runtime = build_runtime(flavor);
    let settings = settings.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    runtime.spawn(async move {
        let opened = match open_live(&settings).await {
            Ok(opened) => opened,
            Err(error) => {
                let _ = tx.send(Err(format!("{error:#}")));
                return;
            }
        };
        let _ = tx.send(Ok(()));
        hold_open(opened).await;
    });
    runtime
        .block_on(async { tokio::time::timeout(DIAL_BOUND, rx).await })
        .unwrap_or_else(|_| panic!("{case}: dial deadline"))
        .unwrap_or_else(|error| panic!("{case}: dial dropped: {error}"))
        .unwrap_or_else(|error| panic!("{case}: {error}"));
    assert!(
        named_threads(b"aegis-quic-driv") >= 1,
        "{case}: driver not running"
    );
    drop(runtime);
    assert_eq!(watch.count(), 0, "{case}: driver panicked");
    wait_for_driver_exit(&case, watch);
}

fn run_enrollment(cycle: usize, flavor: Flavor, settings: &RelaySettings, watch: &PanicWatch) {
    let case = case_name(cycle, flavor, "enrollment");
    let runtime = build_runtime(flavor);
    let opened = runtime
        .block_on(open_live(settings))
        .unwrap_or_else(|error| panic!("{case}: {error:#}"));
    assert!(
        named_threads(b"aegis-quic-driv") >= 1,
        "{case}: driver not running"
    );
    drop(runtime);
    assert_eq!(watch.count(), 0, "{case}: driver panicked");
    assert!(
        named_threads(b"aegis-quic-driv") >= 1,
        "{case}: driver ended with the caller runtime"
    );
    drop(opened);
    wait_for_driver_exit(&case, watch);
}

fn wait_for_driver_exit(case: &str, watch: &PanicWatch) {
    let started = Instant::now();
    loop {
        assert_eq!(watch.count(), 0, "{case}: driver panicked");
        let drivers = named_threads(b"aegis-quic-driv");
        let owned = named_threads(b"aegis-quic-runt") + named_threads(b"aegis-quic-time");
        if drivers == 0 && owned == 0 {
            return;
        }
        assert!(
            started.elapsed() < THREAD_BOUND,
            "{case}: driver still running drivers={drivers} owned={owned}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

async fn hold_open(opened: Live) {
    let _opened = opened;
    std::future::pending::<()>().await;
}

async fn open_live(settings: &RelaySettings) -> anyhow::Result<Live> {
    let watch = Arc::new(super::QuicWatch {
        udp_rx: Arc::new(AtomicU64::new(0)),
        conn: Mutex::new(None),
    });
    let established = AtomicBool::new(false);
    let dial = super::dial_enrolled_quic(settings, &established, watch);
    let (carrier, driver) = tokio::time::timeout(DIAL_BOUND, dial)
        .await
        .map_err(|_| anyhow::anyhow!("keystore QUIC dial timed out"))??;
    Ok(Live {
        _carrier: carrier,
        _driver: driver,
    })
}

fn build_runtime(flavor: Flavor) -> tokio::runtime::Runtime {
    match flavor {
        Flavor::CurrentThread => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current_thread runtime"),
        Flavor::MultiThread => tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("multi_thread runtime"),
    }
}

fn case_name(cycle: usize, flavor: Flavor, path: &str) -> String {
    let flavor = match flavor {
        Flavor::CurrentThread => "current_thread",
        Flavor::MultiThread => "multi_thread",
    };
    format!("cycle {cycle} {flavor} {path}")
}

impl PanicWatch {
    fn install() -> Self {
        let count = Arc::new(AtomicUsize::new(0));
        let previous: Arc<PanicHook> = Arc::from(std::panic::take_hook());
        let seen = Arc::clone(&count);
        let chain = Arc::clone(&previous);
        std::panic::set_hook(Box::new(move |info| {
            if std::thread::current().name() == Some("aegis-quic-driver") {
                seen.fetch_add(1, Ordering::SeqCst);
            }
            chain(info);
        }));
        Self {
            restore: Some(previous),
            count,
        }
    }

    fn count(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }
}

impl Drop for PanicWatch {
    fn drop(&mut self) {
        let Some(previous) = self.restore.take() else {
            return;
        };
        std::panic::set_hook(Box::new(move |info| previous(info)));
    }
}

impl FastKey {
    fn generate() -> Self {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("p256 key");
        let mut point = [0u8; 65];
        point.copy_from_slice(key.public_key_raw());
        Self {
            der: zeroize::Zeroizing::new(key.serialize_der()),
            point,
        }
    }
}

impl aegis_client::device_key_ops::DeviceKey for FastKey {
    fn public_point(&self) -> std::io::Result<[u8; 65]> {
        Ok(self.point)
    }

    fn sign(&self, message: &[u8]) -> std::io::Result<Vec<u8>> {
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

impl Issued {
    fn new(key: &FastKey) -> Self {
        let directory = tempfile::tempdir().expect("identity directory");
        let write = |name: &str, bytes: &[u8]| -> PathBuf {
            let path = directory.path().join(name);
            aegis_core::secret_file::write_private_new(&path, bytes).expect("identity file");
            path
        };
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("ca key");
        let ca = ca_params.self_signed(&ca_key).expect("ca cert");
        let inner_ca = write("inner-ca.pem", ca.pem().as_bytes());
        let mut server_params =
            CertificateParams::new(vec!["inner.test".into()]).expect("server params");
        server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("server key");
        let server = server_params
            .signed_by(&server_key, &ca, &ca_key)
            .expect("server cert");
        let inner_cert = write("inner.pem", server.pem().as_bytes());
        let inner_key = write("inner.key", server_key.serialize_pem().as_bytes());
        let device_key = KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(key.der.as_slice()),
            &rcgen::PKCS_ECDSA_P256_SHA256,
        )
        .expect("device key");
        let mut device_params =
            CertificateParams::new(Vec::<String>::new()).expect("device params");
        device_params
            .distinguished_name
            .push(DnType::CommonName, "device.test");
        device_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        device_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let device = device_params
            .signed_by(&device_key, &ca, &ca_key)
            .expect("device cert");
        let _device_cert = write("device.pem", device.pem().as_bytes());
        std::fs::write(
            directory.path().join(aegis_client::device_key_ops::MARKER),
            aegis_client::device_key_ops::ALIAS_FILE,
        )
        .expect("keystore marker");
        let outer = rcgen::generate_simple_self_signed(vec!["site.test".into()]).expect("outer");
        let outer_cert = write("outer.pem", outer.cert.pem().as_bytes());
        let outer_key = write("outer.key", outer.key_pair.serialize_pem().as_bytes());
        Self {
            client: ClientSettings {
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

impl Relay {
    fn start(issued: &Issued) -> Self {
        let runtime = build_runtime(Flavor::MultiThread);
        let config = server_config(issued);
        let cfg: aegis_server::config::ServerConfig =
            toml::from_str(&config).expect("server config");
        cfg.validate_auth_tokens().expect("server tokens");
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let server = runtime.spawn(aegis_server::run_server_with_bound_ready_and_shutdown(
            cfg,
            ready_tx,
            async move {
                let _ = stop_rx.await;
            },
        ));
        let address = runtime
            .block_on(async { tokio::time::timeout(DIAL_BOUND, ready_rx).await })
            .expect("relay deadline")
            .expect("relay address");
        Self {
            runtime,
            settings: client_settings(issued, address),
            stop: Some(stop_tx),
            server: Some(server),
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let Some(server) = self.server.take() else {
            return;
        };
        let _ = self
            .runtime
            .block_on(async { tokio::time::timeout(Duration::from_secs(5), server).await });
    }
}

fn client_settings(issued: &Issued, address: SocketAddr) -> RelaySettings {
    RelaySettings {
        server: address.to_string(),
        server_name: "site.test".into(),
        ca_cert: Some(issued.outer_cert.clone()),
        inner_tls: Some(issued.client.clone()),
        auth_token: String::new(),
        tls_backend: RelayTlsBackend::ChromeLikeExperimental,
        connect_timeout_ms: 8_000,
        ..RelaySettings::default()
    }
}

fn server_config(issued: &Issued) -> String {
    format!(
        "listen = '127.0.0.1:0'\ncert = {}\nkey = {}\nfallback = 'close'\n[limits]\nread_timeout_ms = 5000\nwrite_timeout_ms = 2000\nshutdown_grace_ms = 2000\n[target_policy]\nprofile = 'full_vpn_egress'\nallow_local_network = true\n[rate_limit]\nenabled = false\n[transport]\nsecure_quic_authority = 'device.aegis.invalid:443'\n[transport.inner_tls]\ncert = {}\nkey = {}\nclient_ca = {}\nallowed_client_sha256 = ['{}']\n",
        quote(&issued.outer_cert),
        quote(&issued.outer_key),
        quote(&issued.inner_cert),
        quote(&issued.inner_key),
        quote(&issued.inner_ca),
        issued.digest,
    )
}

fn quote(path: &Path) -> String {
    crate::carrier::local_auth_tests::toml_path(path)
}

fn named_threads(prefix: &[u8]) -> usize {
    let found = count_named(prefix);
    assert!(found != usize::MAX, "thread list failed");
    found
}

#[cfg(target_os = "linux")]
fn count_named(prefix: &[u8]) -> usize {
    let entries = match std::fs::read_dir("/proc/self/task") {
        Ok(entries) => entries,
        Err(_) => return usize::MAX,
    };
    let mut found = 0usize;
    for entry in entries.flatten() {
        let mut comm = match std::fs::read(entry.path().join("comm")) {
            Ok(comm) => comm,
            Err(_) => continue,
        };
        if comm.last() == Some(&b'\n') {
            comm.pop();
        }
        if comm.starts_with(prefix) {
            found += 1;
        }
    }
    found
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    static mach_task_self_: libc::mach_port_t;
    fn mach_port_deallocate(
        task: libc::mach_port_t,
        name: libc::mach_port_t,
    ) -> libc::kern_return_t;
}

#[cfg(target_os = "macos")]
fn count_named(prefix: &[u8]) -> usize {
    unsafe { macos_named(prefix) }
}

#[cfg(target_os = "macos")]
unsafe fn macos_named(prefix: &[u8]) -> usize {
    let mut threads: libc::thread_act_array_t = std::ptr::null_mut();
    let mut count: libc::mach_msg_type_number_t = 0;
    let task = mach_task_self_;
    if libc::task_threads(task, &mut threads, &mut count) != libc::KERN_SUCCESS {
        return usize::MAX;
    }
    let mut found = 0usize;
    for index in 0..count as usize {
        let port = *threads.add(index);
        let pthread = libc::pthread_from_mach_thread_np(port);
        if pthread != 0 && pthread_has_prefix(pthread, prefix) {
            found += 1;
        }
        mach_port_deallocate(task, port);
    }
    if !threads.is_null() {
        let bytes = (count as usize).saturating_mul(std::mem::size_of::<libc::thread_act_t>());
        libc::vm_deallocate(task, threads as usize, bytes);
    }
    found
}

#[cfg(target_os = "macos")]
unsafe fn pthread_has_prefix(pthread: libc::pthread_t, prefix: &[u8]) -> bool {
    let mut name = [0u8; 64];
    if libc::pthread_getname_np(pthread, name.as_mut_ptr().cast(), name.len()) != 0 {
        return false;
    }
    let end = name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name.len());
    name[..end].starts_with(prefix)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn count_named(_prefix: &[u8]) -> usize {
    usize::MAX
}
