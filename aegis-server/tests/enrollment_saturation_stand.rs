//! Loopback saturation stand for security-audit finding 32.
//!
//! The real enrollment authority (`enrollment_service::run_with_shutdown`)
//! and the real CDN-fronted relay with its variant-B enrollment forwarder run
//! on loopback with generated laboratory keys. An anonymous client holds
//! enrollment capacity with completed handshakes while an honest device keeps
//! trying to redeem its invitation; the stand prints what the device saw and
//! when. It asserts nothing about the outcome, so the same file measures the
//! historical and the repaired source.
//!
//! Ignored by default: each scenario holds sockets for tens of seconds, and
//! the direct-authority scenarios need IPv4 and IPv6 loopback on one
//! dual-stack listener so that the attacker (127.0.0.1) and the device (::1)
//! are distinct network sources. Run explicitly:
//!
//! `cargo test -p aegis-server --test enrollment_saturation_stand -- --ignored --nocapture --test-threads=1`

use aegis_core::h2_stream::H2Stream;
use aegis_core::secure_channel::{
    enrollment, enrollment::protocol, enrollment_tls, enrollment_wire as wire, grpc_io::GrpcIo,
    registry,
};
use bytes::Bytes;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::time::Instant;

const AUTHORITY: &str = "enroll.stand.test";
const EDGE: &str = "relay.stand.test";
const INNER: &str = "inner.stand.test";
const ORIGIN_KEY: [u8; 64] = [b'7'; 64];
const BRIDGE_PATH: &str = "/private/enroll";

struct Owned<T>(tokio::task::JoinHandle<T>);
impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Ca {
    cert: Certificate,
    key: KeyPair,
}

fn ca(name: &str) -> Ca {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params.distinguished_name.push(DnType::CommonName, name);
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = params.self_signed(&key).unwrap();
    Ca { cert, key }
}

fn leaf(ca: &Ca, names: &[&str], usage: ExtendedKeyUsagePurpose) -> (String, String) {
    let mut params =
        CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).unwrap();
    params.extended_key_usages = vec![usage];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = params.signed_by(&key, &ca.cert, &ca.key).unwrap();
    (cert.pem(), key.serialize_pem())
}

fn private(path: &Path, bytes: &[u8]) -> PathBuf {
    enrollment::write_private_new(path, bytes).unwrap();
    path.to_owned()
}

struct Lab {
    dir: tempfile::TempDir,
    authority_ca: String,
    config: aegis_server::enrollment_service::AuthorityConfig,
    enroll_client: enrollment_tls::ClientSettings,
    invitation: PathBuf,
    identity: enrollment::DeviceCsr,
}

fn lab(listen: SocketAddr) -> Lab {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let authority_ca = ca("stand authority CA");
    let issuer = ca("stand device issuer CA");
    let (pem, key) = leaf(
        &authority_ca,
        &[AUTHORITY],
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let cert = private(&d.join("authority.pem"), pem.as_bytes());
    let key = private(&d.join("authority.key"), key.as_bytes());
    let authority_ca_path = private(
        &d.join("authority-ca.pem"),
        authority_ca.cert.pem().as_bytes(),
    );
    let issuer_ca = private(&d.join("issuer-ca.pem"), issuer.cert.pem().as_bytes());
    let issuer_key = private(&d.join("issuer.key"), issuer.key.serialize_pem().as_bytes());
    let registry_path = d.join("registry.json");
    aegis_server::devices::initialize(&registry_path).unwrap();
    let invitation = d.join("invitation");
    aegis_server::devices::invite(
        &registry_path,
        "device-a",
        &invitation,
        3600,
        registry::unix_now().unwrap(),
    )
    .unwrap();
    let config = aegis_server::enrollment_service::AuthorityConfig {
        kx_floor: None,
        https_bridge: None,
        listen,
        first_hop_peers: Vec::new(),
        outer_cert: cert.clone(),
        outer_key: key.clone(),
        inner_tls: enrollment_tls::AuthoritySettings { cert, key },
        issuer: serde_json::from_value(serde_json::json!({
            "registry": registry_path, "ca_cert": issuer_ca, "ca_key": issuer_key,
            "profile_sha256": "02".repeat(32), "lifetime_secs": 3600, "max_receipts": 16,
            "max_receipt_bytes_total": 1048576, "receipt_grace_secs": 60
        }))
        .unwrap(),
    };
    Lab {
        authority_ca: authority_ca.cert.pem(),
        config,
        enroll_client: enrollment_tls::ClientSettings {
            kx_floor: None,
            server_name: AUTHORITY.into(),
            server_ca: authority_ca_path,
        },
        invitation,
        identity: enrollment::generate_csr("device-a").unwrap(),
        dir,
    }
}

#[cfg(unix)]
fn bridge(lab: &mut Lab) -> http::HeaderValue {
    use std::os::unix::fs::PermissionsExt;
    let credential_file = lab.dir.path().join("bridge-key");
    std::fs::write(&credential_file, "ab".repeat(32)).unwrap();
    std::fs::set_permissions(&credential_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let carrier = aegis_core::https_bridge::ClientSettings {
        authority: AUTHORITY.into(),
        path: "/private/stream".into(),
        enrollment_path: BRIDGE_PATH.into(),
        credential_file,
    };
    let key = carrier.load_credential().unwrap().header_value();
    lab.config.https_bridge = Some(aegis_core::https_bridge::ServerSettings {
        carrier,
        site_html: "<!doctype html><title>Stand site</title>".into(),
    });
    key
}

fn reserve(address: &str) -> SocketAddr {
    let reservation = std::net::TcpListener::bind(address).unwrap();
    let address = reservation.local_addr().unwrap();
    drop(reservation);
    address
}

async fn start_authority(
    config: aegis_server::enrollment_service::AuthorityConfig,
) -> (u16, Owned<anyhow::Result<()>>) {
    let (ready, address) = tokio::sync::oneshot::channel();
    let task = Owned(tokio::spawn(
        aegis_server::enrollment_service::run_with_shutdown(
            config,
            Some(ready),
            std::future::pending(),
        ),
    ));
    let address = tokio::time::timeout(Duration::from_secs(10), address)
        .await
        .unwrap()
        .expect("authority ready");
    (address.port(), task)
}

fn client_tls(ca_pem: &str, alpn: &[u8]) -> Arc<rustls::ClientConfig> {
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    tls.resumption = rustls::client::Resumption::disabled();
    Arc::new(tls)
}

type Tls = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;
type Sender = h2::client::SendRequest<Bytes>;

async fn outer(
    address: SocketAddr,
    tls: &Arc<rustls::ClientConfig>,
    name: &str,
) -> anyhow::Result<Tls> {
    let tcp = tokio::net::TcpStream::connect(address).await?;
    let server_name = rustls::pki_types::ServerName::try_from(name.to_owned())?;
    Ok(tokio_rustls::TlsConnector::from(tls.clone())
        .connect(server_name, tcp)
        .await?)
}

async fn h2_over(tls: Tls) -> anyhow::Result<(Sender, Owned<()>)> {
    let (sender, connection) = h2::client::handshake(tls).await?;
    let driver = Owned(tokio::spawn(async move {
        let _ = connection.await;
    }));
    Ok((sender.ready().await?, driver))
}

async fn enrollment_stream(
    sender: &mut Sender,
    uri: &str,
    headers: &[(&'static str, http::HeaderValue)],
) -> anyhow::Result<GrpcIo<H2Stream>> {
    let mut request = http::Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())?;
    for (name, value) in headers {
        request.headers_mut().insert(*name, value.clone());
    }
    let (response, send) = sender.send_request(request, false)?;
    let response = response.await?;
    anyhow::ensure!(
        response.status() == http::StatusCode::OK,
        "HTTP status {}",
        response.status().as_u16()
    );
    Ok(GrpcIo::new(H2Stream::new(send, response.into_body())))
}

/// What one target needs from a client, direct or through the relay.
#[derive(Clone)]
struct Route {
    address: SocketAddr,
    tls: Arc<rustls::ClientConfig>,
    name: &'static str,
    uri: String,
    headers: Vec<(&'static str, http::HeaderValue)>,
}

struct Held {
    session: enrollment_tls::Session<tokio_rustls::client::TlsStream<GrpcIo<H2Stream>>>,
    _sender: Sender,
    _driver: Owned<()>,
}

/// Completed outer TLS, HTTP/2, enrollment route and inner enrollment TLS,
/// then silence: the anonymous client never sends an exchange request.
async fn hold_inner_silent(route: &Route, client: &enrollment_tls::Client) -> anyhow::Result<Held> {
    let tls = outer(route.address, &route.tls, route.name).await?;
    let (mut sender, driver) = h2_over(tls).await?;
    let carrier = enrollment_stream(&mut sender, &route.uri, &route.headers).await?;
    let mut session = client.connect(carrier).await?;
    wire::read_challenge(&mut session).await?;
    Ok(Held {
        session,
        _sender: sender,
        _driver: driver,
    })
}

#[derive(Default)]
struct AttackStats {
    attempts: usize,
    established: usize,
    refused: usize,
    held_now: usize,
    max_held: usize,
    hold_ms: Vec<u128>,
    refusals: std::collections::BTreeMap<String, usize>,
}

#[derive(Clone, Copy)]
enum Attack {
    /// Inner enrollment TLS completed, then silence until the server closes.
    InnerSilent,
    /// No credential: outer TLS, a late HTTP/2 preface, then no request.
    /// Only the Unix bridge stand constructs this variant.
    #[cfg(unix)]
    OuterSlow,
}

fn short(error: &anyhow::Error) -> String {
    let text = format!("{:#}", error);
    text.chars().take(120).collect()
}

/// `workers` concurrent anonymous connections spread over `routes` (one per
/// attacking source), each reopened as soon as the server ends it (a refused
/// attempt waits 200 ms first).
fn attack(
    routes: Vec<Route>,
    client: enrollment_tls::Client,
    workers: usize,
    mode: Attack,
    stop: Arc<AtomicBool>,
    stats: Arc<Mutex<AttackStats>>,
) -> Vec<Owned<()>> {
    (0..workers)
        .map(|worker| {
            let (route, client, stop, stats) = (
                routes[worker % routes.len()].clone(),
                client.clone(),
                stop.clone(),
                stats.clone(),
            );
            Owned(tokio::spawn(async move {
                while !stop.load(Ordering::SeqCst) {
                    stats.lock().unwrap().attempts += 1;
                    let started = Instant::now();
                    let held = Arc::new(AtomicBool::new(false));
                    let mark = || {
                        held.store(true, Ordering::SeqCst);
                        let mut s = stats.lock().unwrap();
                        s.established += 1;
                        s.held_now += 1;
                        s.max_held = s.max_held.max(s.held_now);
                    };
                    let result = match mode {
                        Attack::InnerSilent => match hold_inner_silent(&route, &client).await {
                            Ok(mut connection) => {
                                mark();
                                // Silent until the server ends the session.
                                let mut byte = [0u8; 1];
                                let _ = connection.session.read(&mut byte).await;
                                Ok(())
                            }
                            Err(error) => Err(error),
                        },
                        #[cfg(unix)]
                        Attack::OuterSlow => {
                            async {
                                let tls = outer(route.address, &route.tls, route.name).await?;
                                mark();
                                tokio::time::sleep(Duration::from_millis(4_500)).await;
                                let (_sender, connection) = h2::client::handshake(tls).await?;
                                // No request; wait for the server to end it.
                                let _ =
                                    tokio::time::timeout(Duration::from_secs(60), connection).await;
                                anyhow::Ok(())
                            }
                            .await
                        }
                    };
                    // A connection that was established and then ended by the
                    // server is a completed hold, not a refusal.
                    let result = if held.load(Ordering::SeqCst) {
                        Ok(())
                    } else {
                        result
                    };
                    let refused = {
                        let mut s = stats.lock().unwrap();
                        match result {
                            Ok(()) => {
                                s.held_now -= 1;
                                s.hold_ms.push(started.elapsed().as_millis());
                                false
                            }
                            Err(error) => {
                                s.refused += 1;
                                *s.refusals.entry(short(&error)).or_default() += 1;
                                true
                            }
                        }
                    };
                    if refused {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }))
        })
        .collect()
}

/// One honest redemption attempt (fixed request, fresh challenge).
async fn redeem(lab: &Lab, route: &Route) -> anyhow::Result<wire::ExchangeResponse> {
    let tls = outer(route.address, &route.tls, route.name).await?;
    let (mut sender, _driver) = h2_over(tls).await?;
    let carrier = enrollment_stream(&mut sender, &route.uri, &route.headers).await?;
    let mut session = enrollment_tls::Client::load(&lab.enroll_client)?
        .connect(carrier)
        .await?;
    let challenge = wire::read_challenge(&mut session).await?;
    let binding = protocol::RequestBinding {
        operation: protocol::Operation::Redeem,
        request_id: "01".repeat(32),
        profile_sha256: "02".repeat(32),
        csr_sha256: hex::encode(Sha256::digest(lab.identity.csr_pem.as_bytes())),
        predecessor_sha256: None,
    };
    let signature = protocol::sign_proof(
        lab.identity.private_key_pem.as_bytes(),
        &challenge,
        &binding,
        protocol::ProofPurpose::Authorize,
        registry::unix_now()?,
    )?;
    wire::write_request(
        &mut session,
        &wire::ExchangeRequest {
            binding,
            purpose: protocol::ProofPurpose::Authorize,
            csr_pem: lab.identity.csr_pem.clone(),
            predecessor_certificate_pem: None,
            invitation: Some(std::fs::read_to_string(&lab.invitation)?),
            signature: hex::encode(signature),
            predecessor_signature: None,
        },
    )
    .await?;
    Ok(wire::read_response(&mut session).await?)
}

/// Honest attempts once per second until issuance or `window` elapses.
/// Returns seconds from `origin` to issuance, if any.
async fn honest(
    lab: &Lab,
    route: &Route,
    label: &str,
    origin: Instant,
    window: Duration,
) -> Option<f64> {
    let until = Instant::now() + window;
    let mut attempt = 0;
    let mut outcomes = std::collections::BTreeMap::<String, usize>::new();
    while Instant::now() < until {
        attempt += 1;
        let started = Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(12), redeem(lab, route)).await;
        let elapsed = started.elapsed().as_millis();
        let at = origin.elapsed().as_secs_f64();
        match result {
            Ok(Ok(wire::ExchangeResponse::Issued { .. })) => {
                println!(
                    "STAND {label} honest attempt={attempt} t={at:.1}s took={elapsed}ms ISSUED"
                );
                for (outcome, count) in &outcomes {
                    println!("STAND {label} honest earlier failures {count}x: {outcome}");
                }
                return Some(at);
            }
            Ok(Ok(other)) => {
                let text = match other {
                    wire::ExchangeResponse::Failed { code } => format!("failed {:?}", code),
                    _ => "unexpected response".into(),
                };
                println!("STAND {label} honest attempt={attempt} t={at:.1}s took={elapsed}ms response={text}");
                *outcomes.entry(text).or_default() += 1;
            }
            Ok(Err(error)) => {
                let text = short(&error);
                if attempt <= 3 || attempt % 10 == 0 {
                    println!("STAND {label} honest attempt={attempt} t={at:.1}s took={elapsed}ms error={text}");
                }
                *outcomes.entry(text).or_default() += 1;
            }
            Err(_) => {
                println!("STAND {label} honest attempt={attempt} t={at:.1}s timed out after 12 s");
                *outcomes
                    .entry("attempt timed out (12 s)".into())
                    .or_default() += 1;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    for (outcome, count) in &outcomes {
        println!("STAND {label} honest failures {count}x: {outcome}");
    }
    println!(
        "STAND {label} honest NOT ISSUED within {:.0}s ({attempt} attempts)",
        window.as_secs_f64()
    );
    None
}

fn report(label: &str, stats: &Mutex<AttackStats>, elapsed: Duration) {
    let s = stats.lock().unwrap();
    let mut holds = s.hold_ms.clone();
    holds.sort_unstable();
    let median = holds.get(holds.len() / 2).copied().unwrap_or(0);
    println!(
        "STAND {label} attacker attempts={} established={} refused={} max_concurrent_held={} \
         completed_holds={} median_hold_ms={} max_hold_ms={} attempts_per_s={:.2}",
        s.attempts,
        s.established,
        s.refused,
        s.max_held,
        holds.len(),
        median,
        holds.last().copied().unwrap_or(0),
        s.attempts as f64 / elapsed.as_secs_f64()
    );
    for (reason, count) in &s.refusals {
        println!("STAND {label} attacker refused {count}x: {reason}");
    }
}

/// Until every worker has either been admitted or refused at least once.
async fn wait_settled(stats: &Mutex<AttackStats>, workers: usize, limit: Duration) {
    let until = Instant::now() + limit;
    while Instant::now() < until && {
        let s = stats.lock().unwrap();
        s.held_now < workers && s.established + s.refused < workers
    } {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
}

/// Direct authority: anonymous attacker from 127.0.0.1, device from ::1.
async fn direct(label: &str, with_bridge: bool, mode: Attack, workers: usize) {
    let listen = reserve("[::]:0");
    // Bridge setup mutates the lab, and that setup is Unix-only.
    #[cfg(unix)]
    let mut lab = lab(listen);
    #[cfg(not(unix))]
    let lab = lab(listen);
    #[cfg(unix)]
    let key = with_bridge.then(|| bridge(&mut lab));
    #[cfg(not(unix))]
    let key: Option<http::HeaderValue> = None;
    let (port, _authority) = start_authority(lab.config.clone()).await;
    let tls = client_tls(&lab.authority_ca, b"h2");
    let path = if with_bridge {
        BRIDGE_PATH
    } else {
        enrollment_tls::GRPC_PATH
    };
    let uri = format!("https://{AUTHORITY}{path}");
    let attacker = Route {
        address: SocketAddr::from(([127, 0, 0, 1], port)),
        tls: tls.clone(),
        name: AUTHORITY,
        uri: uri.clone(),
        headers: Vec::new(),
    };
    let device = Route {
        address: SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
        tls,
        name: AUTHORITY,
        uri,
        headers: key
            .map(|key| vec![(aegis_core::https_bridge::KEY_HEADER, key)])
            .unwrap_or_default(),
    };
    run(label, &lab, vec![attacker], device, mode, workers).await;
}

async fn run(
    label: &str,
    lab: &Lab,
    attackers: Vec<Route>,
    device: Route,
    mode: Attack,
    workers: usize,
) {
    let client = enrollment_tls::Client::load(&lab.enroll_client).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(Mutex::new(AttackStats::default()));
    let origin = Instant::now();
    let tasks = attack(
        attackers,
        client,
        workers,
        mode,
        stop.clone(),
        stats.clone(),
    );
    wait_settled(&stats, workers, Duration::from_secs(8)).await;
    println!(
        "STAND {label} attacker holding={} of {workers} workers at t={:.1}s",
        stats.lock().unwrap().held_now,
        origin.elapsed().as_secs_f64()
    );
    let during = honest(
        lab,
        &device,
        &format!("{label} under-attack"),
        origin,
        Duration::from_secs(45),
    )
    .await;
    report(label, &stats, origin.elapsed());
    stop.store(true, Ordering::SeqCst);
    drop(tasks);
    let stopped = Instant::now();
    if during.is_none() {
        if let Some(at) = honest(
            lab,
            &device,
            &format!("{label} after-stop"),
            stopped,
            Duration::from_secs(50),
        )
        .await
        {
            println!("STAND {label} recovery: issued {at:.1}s after the attacker stopped");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "loopback stand; run explicitly with --ignored --nocapture"]
async fn stand_a_direct_authority_without_bridge() {
    direct("A-direct", false, Attack::InnerSilent, 32).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "loopback stand; run explicitly with --ignored --nocapture"]
async fn stand_b_direct_authority_with_bridge_admission() {
    direct("B-bridge", true, Attack::OuterSlow, 32).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "loopback stand; run explicitly with --ignored --nocapture"]
async fn stand_c_relay_variant_b_forwarder() {
    variant_b("C-variant-b", &["198.51.100.66"], 8).await;
}

/// Four end clients together fill the forwarder (two streams each); a
/// device from a fifth client waits at most for the displacement grace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "loopback stand; run explicitly with --ignored --nocapture"]
async fn stand_d_relay_variant_b_four_clients() {
    variant_b(
        "D-variant-b-4",
        &[
            "198.51.100.1",
            "198.51.100.2",
            "198.51.100.3",
            "198.51.100.4",
        ],
        8,
    )
    .await;
}

async fn variant_b(label: &str, attackers: &[&'static str], workers: usize) {
    let listen = reserve("127.0.0.1:0");
    let lab = lab(listen);
    let (authority_port, _authority) = start_authority(lab.config.clone()).await;
    let d = lab.dir.path();
    let origin_ca = ca("stand origin CA");
    let inner_ca = ca("stand inner relay CA");
    let (origin_pem, origin_key) = leaf(&origin_ca, &[EDGE], ExtendedKeyUsagePurpose::ServerAuth);
    let (inner_pem, inner_key) = leaf(&inner_ca, &[INNER], ExtendedKeyUsagePurpose::ServerAuth);
    let config = format!(
        r#"
listen = '127.0.0.1:0'
cert = '{origin_cert}'
key = '{origin_key}'
fallback = 'close'
[limits]
read_timeout_ms = 5000
[rate_limit]
trusted_proxy_cidrs = ['127.0.0.1/32']
[target_policy]
profile = 'full_vpn_egress'
allow_local_network = true
[transport]
quic_required = false
[transport.inner_tls]
cert = '{inner_cert}'
key = '{inner_key}'
client_ca = '{inner_ca}'
allowed_client_sha256 = ['{device_sha}']
handshake_timeout_ms = 3000
idle_timeout_ms = 3000
[transport.fronted_origin]
authority = '{EDGE}'
credential_file = '{origin_pull}'
[transport.fronted_origin.enrollment_forward]
authority_address = '127.0.0.1:{authority_port}'
server_name = '{AUTHORITY}'
ca = '{authority_ca}'
max_concurrent = 8
"#,
        origin_cert = private(&d.join("origin.pem"), origin_pem.as_bytes()).display(),
        origin_key = private(&d.join("origin.key"), origin_key.as_bytes()).display(),
        inner_cert = private(&d.join("inner.pem"), inner_pem.as_bytes()).display(),
        inner_key = private(&d.join("inner.key"), inner_key.as_bytes()).display(),
        inner_ca = private(&d.join("inner-ca.pem"), inner_ca.cert.pem().as_bytes()).display(),
        device_sha = "ab".repeat(32),
        origin_pull = private(&d.join("origin-pull.key"), &ORIGIN_KEY).display(),
        authority_ca = lab.enroll_client.server_ca.display(),
    );
    let server_config: aegis_server::config::ServerConfig = toml::from_str(&config).unwrap();
    server_config.validate_auth_tokens().unwrap();
    let (ready, address) = tokio::sync::oneshot::channel();
    let _relay = Owned(tokio::spawn(
        aegis_server::run_server_with_bound_ready_and_shutdown(
            server_config,
            ready,
            std::future::pending(),
        ),
    ));
    let relay = tokio::time::timeout(Duration::from_secs(10), address)
        .await
        .unwrap()
        .unwrap();
    // The stand plays the CDN: it injects the origin key for every client and
    // states the end-client address the way the edge would.
    let via_cdn = |client: &'static str| Route {
        address: relay,
        tls: client_tls(&origin_ca.cert.pem(), b"h2"),
        name: EDGE,
        uri: format!("https://{EDGE}{}", enrollment_tls::GRPC_PATH),
        headers: vec![
            (
                "x-aegis-origin-key",
                http::HeaderValue::from_bytes(&ORIGIN_KEY).unwrap(),
            ),
            ("cf-connecting-ip", http::HeaderValue::from_static(client)),
        ],
    };
    run(
        label,
        &lab,
        attackers.iter().map(|client| via_cdn(client)).collect(),
        via_cdn("203.0.113.7"),
        Attack::InnerSilent,
        workers,
    )
    .await;
}
