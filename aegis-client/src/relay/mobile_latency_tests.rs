//! Mobile latency stand (12 November). Runs the Android per-flow entry
//! (`run_relay_tunnel`, `run_relay_udp_datagram_once`) against an in-process
//! relay, beside the same requests made without the tunnel.
//!
//! The stand shapes nothing itself. A lab guest puts netem on its loopback
//! for the relay address and the direct-target address only, so the phone
//! leg (client to relay) and the no-tunnel leg (client to target) see the
//! same delay, jitter, loss and rate, and the relay-to-target leg does not.
//! That is the CDN case: the site is near the relay.
//!
//! Every line printed starts with `mobile_latency` and is one metric.
//! Times are milliseconds. Nothing here runs in the normal suite.

use crate::carrier::local_auth_tests::{toml_path, IdentityFixture};
use aegis_core::carrier_program::{
    CarrierChannel, CarrierProgramSettings, CarrierRoute, SECURE_QUIC_AUTHORITY,
};
use aegis_core::{RelayEndpointSettings, RelaySettings, RelayTlsBackend, TunnelTransportFamily};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const TARGET_PORT: u16 = 19443;
const DNS_PORT: u16 = 5353;
/// The refused resolver target. The live relay refuses 127.0.0.1:9, the
/// address Android used when the bundle carried no top-level resolver.
const REFUSED_PORT: u16 = 9;
const PAGE_OBJECT: usize = 20_000;
const SMALL_OBJECT: usize = 1_000;

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

fn env_num(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn ms(duration: Duration) -> String {
    format!("{:.1}", duration.as_secs_f64() * 1000.0)
}

fn report(profile: &str, metric: &str, samples: &[Option<Duration>]) {
    let values: Vec<String> = samples
        .iter()
        .map(|sample| sample.map(ms).unwrap_or_else(|| "err".into()))
        .collect();
    println!(
        "mobile_latency profile={profile} metric={metric} n={} ms={}",
        samples.len(),
        values.join(",")
    );
}

struct Owned(tokio::task::JoinHandle<()>);
impl Drop for Owned {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Live admission stays 30 s. Inner idle matches the Android flow idle
/// (five minutes). Only the target ports and the loopback egress profile are lab.
fn relay_config(fixture: &IdentityFixture, listen: &str) -> String {
    format!(
        "listen = '{listen}:0'\ncert = {}\nkey = {}\nfallback = 'close'\n\
         [limits]\nread_timeout_ms = 30000\nwrite_timeout_ms = 30000\nshutdown_grace_ms = 2000\n\
         post_auth_idle_ms = 150000\n\
         [target_policy]\nprofile = 'full_vpn_egress'\nallowed_ports = [{TARGET_PORT}, {DNS_PORT}]\n\
         [rate_limit]\nenabled = false\n\
         [transport]\nquic_required = false\n[transport.inner_tls]\ncert = {}\nkey = {}\n\
         client_ca = {}\nallowed_client_sha256 = ['{}']\nhandshake_timeout_ms = 5000\n\
         idle_timeout_ms = 300000\n",
        toml_path(&fixture.outer_ca),
        toml_path(&fixture.outer_key),
        toml_path(&fixture.directory.path().join("inner.test.pem")),
        toml_path(&fixture.directory.path().join("inner.test.key")),
        toml_path(&fixture.directory.path().join("inner-ca.pem")),
        fixture.client_digest,
    )
}

async fn start_relay(fixture: &IdentityFixture, listen: &str, quic: bool) -> (SocketAddr, Owned) {
    let mut config: aegis_server::config::ServerConfig =
        toml::from_str(&relay_config(fixture, listen)).unwrap();
    config.auth_token.clear();
    if quic {
        // The enrolled QUIC carrier the Android QUIC setting selects.
        config.transport.quic_required = true;
        config.transport.secure_quic_authority = Some(SECURE_QUIC_AUTHORITY.into());
    }
    config.validate_auth_tokens().unwrap();
    let (ready, address) = tokio::sync::oneshot::channel();
    let task = Owned(tokio::spawn(async move {
        let _ = aegis_server::run_server_with_bound_ready_and_shutdown(
            config,
            ready,
            std::future::pending(),
        )
        .await;
    }));
    let address = tokio::time::timeout(Duration::from_secs(10), address)
        .await
        .expect("relay ready")
        .expect("relay bound");
    (address, task)
}

/// The Android session's settings shape: one endpoint, the gRPC stream and
/// datagram, no failover policy, the live 5 s connect timeout.
fn android_settings(fixture: &IdentityFixture, relay: SocketAddr) -> RelaySettings {
    let mut settings = RelaySettings {
        server: relay.to_string(),
        server_name: "site.test".into(),
        auth_token: String::new(),
        ca_cert: Some(fixture.outer_ca.clone()),
        transport_priority: vec![TunnelTransportFamily::GrpcStream],
        udp_transport_priority: Some(vec![TunnelTransportFamily::GrpcDatagram]),
        tls_backend: RelayTlsBackend::Rustls,
        connect_timeout_ms: env_num("AEGIS_LAT_CONNECT_MS", 5_000),
        inner_tls: Some(fixture.client.clone()),
        ..RelaySettings::default()
    };
    settings.auth_token.clear();
    settings.carrier_idle_ms = Some(120_000);
    settings
}

fn endpoint(address: SocketAddr) -> RelayEndpointSettings {
    RelayEndpointSettings {
        server: address.to_string(),
        server_name: "site.test".into(),
        masque_server: None,
        masque_server_name: None,
    }
}

/// Android's QUIC choice sends every dial to the enrolled QUIC channel. A
/// host build reaches it through a signed route; QUIC may not be the only
/// route, so a refused H2 endpoint on the unshaped address comes first and
/// fails in well under a millisecond.
async fn quic_settings(settings: &mut RelaySettings, relay: SocketAddr) {
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let refused = closed.local_addr().unwrap();
    drop(closed);
    settings.endpoints = vec![endpoint(refused), endpoint(relay)];
    settings.carrier_program = Some(CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
            CarrierRoute {
                channel: CarrierChannel::MasqueQuic,
                endpoint_index: 1,
            },
        ],
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    });
}

struct Site {
    connector: tokio_rustls::TlsConnector,
    _tasks: Vec<Owned>,
}

/// One HTTPS origin on two addresses: `direct` is shaped, `far` is the
/// relay's unshaped side. `GET /<n>` returns n bytes and closes.
async fn start_site(direct: &str, far: &str) -> Site {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["target.test".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let cert_der = cert.der().clone();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
    let server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der.into())
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut tasks = Vec::new();
    for ip in [direct, far] {
        let listener = TcpListener::bind((ip, TARGET_PORT)).await.unwrap();
        let acceptor = acceptor.clone();
        tasks.push(Owned(tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = socket.set_nodelay(true);
                    let Ok(mut tls) = acceptor.accept(socket).await else {
                        return;
                    };
                    let mut buf = [0u8; 1024];
                    loop {
                    let mut request = Vec::new();
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buf[..n]),
                        }
                    }
                    let text = String::from_utf8_lossy(&request).into_owned();
                    let mut words = text.split_whitespace();
                    let method = words.next().unwrap_or_default().to_owned();
                    let path = words.next().unwrap_or_default().to_owned();
                    if path == "/hold" {
                        // Keep this app TCP open so a later request measures
                        // the flow idle, not a new handshake.
                        if tls
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\nhold",
                            )
                            .await
                            .is_err()
                        {
                            return;
                        }
                        request.clear();
                        continue;
                    }
                    let size: usize = path
                        .trim_start_matches('/')
                        .parse()
                        .unwrap_or(SMALL_OBJECT);
                    if method == "PUT" {
                        // Upload: read `size` body bytes, then a bodiless 200.
                        let header_end = request
                            .windows(4)
                            .position(|w| w == b"\r\n\r\n")
                            .map_or(request.len(), |at| at + 4);
                        let mut got = request.len() - header_end;
                        let mut sink = vec![0u8; 64 * 1024];
                        while got < size {
                            match tls.read(&mut sink).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => got += n,
                            }
                        }
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        let _ = tls.shutdown().await;
                        return;
                    }
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n"
                    );
                    if tls.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    let chunk = vec![0x61u8; 64 * 1024];
                    let mut left = size;
                    while left > 0 {
                        let n = left.min(chunk.len());
                        if tls.write_all(&chunk[..n]).await.is_err() {
                            return;
                        }
                        left -= n;
                    }
                    let _ = tls.shutdown().await;
                    return;
                    }
                });
            }
        })));
    }
    for ip in [direct, far] {
        let socket = UdpSocket::bind((ip, DNS_PORT)).await.unwrap();
        tasks.push(Owned(tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                if n < 12 {
                    continue;
                }
                // NODATA for the question, which is what an AAAA lookup of a
                // v4-only name returns.
                let mut reply = buf[..n].to_vec();
                reply[2] = 0x81;
                reply[3] = 0x80;
                reply[6..12].fill(0);
                let _ = socket.send_to(&reply, from).await;
            }
        })));
    }
    Site {
        connector: tokio_rustls::TlsConnector::from(Arc::new(client)),
        _tasks: tasks,
    }
}

/// TLS, one GET, the whole body. Returns (first response byte, last byte),
/// both from `started`.
async fn fetch(
    site: &Site,
    stream: TcpStream,
    size: usize,
    started: Instant,
) -> anyhow::Result<(Duration, Duration)> {
    let name = rustls::pki_types::ServerName::try_from("target.test")?;
    let mut tls = site.connector.connect(name, stream).await?;
    tls.write_all(format!("GET /{size} HTTP/1.1\r\nHost: target.test\r\n\r\n").as_bytes())
        .await?;
    let mut buf = vec![0u8; 64 * 1024];
    let n = tls.read(&mut buf).await?;
    anyhow::ensure!(n > 0, "closed before the response");
    let first = started.elapsed();
    let mut total = n;
    loop {
        match tls.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => total += n,
            // The origin closes without close_notify after the body.
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(error.into()),
        }
    }
    anyhow::ensure!(total >= size, "short body {total} < {size}");
    Ok((first, started.elapsed()))
}

async fn direct_fetch(site: &Site, ip: &str, size: usize) -> anyhow::Result<(Duration, Duration)> {
    let started = Instant::now();
    let stream = TcpStream::connect((ip, TARGET_PORT)).await?;
    stream.set_nodelay(true)?;
    fetch(site, stream, size, started).await
}

/// The Android path: the app's TCP ends locally (smoltcp there, a loopback
/// pair here) and `run_relay_tunnel` carries it with production pooling.
async fn tunnel_fetch(
    site: &Site,
    settings: &RelaySettings,
    far: &str,
    size: usize,
) -> anyhow::Result<(Duration, Duration)> {
    let started = Instant::now();
    let pair = TcpListener::bind("127.0.0.1:0").await?;
    let app = TcpStream::connect(pair.local_addr()?).await?;
    app.set_nodelay(true)?;
    let (local, _) = pair.accept().await?;
    let settings = settings.clone();
    let host = far.to_owned();
    let session = tokio::spawn(super::secure::reuse_outer_scope(async move {
        super::run_relay_tunnel(local, &settings, host, TARGET_PORT, None, None, None).await
    }));
    let result = fetch(site, app, size, started).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), session).await;
    result
}

async fn timed<F>(future: F) -> Option<(Duration, Duration)>
where
    F: std::future::Future<Output = anyhow::Result<(Duration, Duration)>>,
{
    match tokio::time::timeout(Duration::from_secs(120), future).await {
        Ok(Ok(value)) => Some(value),
        Ok(Err(error)) => {
            println!("mobile_latency error={error:#}");
            None
        }
        Err(_) => {
            println!("mobile_latency error=timeout");
            None
        }
    }
}

fn dns_query(id: u16, kind: u16) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    q.extend_from_slice(&[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
    ]);
    q.extend_from_slice(&kind.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

async fn direct_dns(ip: &str) -> Option<Duration> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.ok()?;
    let started = Instant::now();
    socket
        .send_to(&dns_query(7, 28), (ip, DNS_PORT))
        .await
        .ok()?;
    let mut buf = [0u8; 512];
    tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    Some(started.elapsed())
}

/// One relayed question, as `Dns::answer` sends a non-local type. `Ok` and
/// a refusal both count: the refusal is the SERVFAIL the live relay gave.
async fn relayed_dns(settings: &RelaySettings, host: &str, port: u16) -> (Option<Duration>, bool) {
    let started = Instant::now();
    let settings = settings.clone();
    let target = crate::socks5::ConnectTarget {
        host: host.to_owned(),
        port,
    };
    let query = dns_query(9, 28);
    let result = tokio::time::timeout(
        Duration::from_secs(60),
        super::secure::reuse_outer_scope(async move {
            super::run_relay_udp_datagram_once(&settings, target, &query).await
        }),
    )
    .await;
    match result {
        Ok(Ok(_)) => (Some(started.elapsed()), true),
        Ok(Err(_)) => (Some(started.elapsed()), false),
        Err(_) => (None, false),
    }
}

/// Wall time until every flow has finished (completed or failed), and how
/// many failed. A failed flow is a reset the browser would have to retry.
async fn page(
    site: &Arc<Site>,
    settings: Option<&RelaySettings>,
    direct: &str,
    far: &str,
    flows: usize,
) -> (Duration, usize) {
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..flows {
        let site = site.clone();
        let settings = settings.cloned();
        let direct = direct.to_owned();
        let far = far.to_owned();
        tasks.push(tokio::spawn(async move {
            match settings {
                Some(settings) => timed(tunnel_fetch(&site, &settings, &far, PAGE_OBJECT)).await,
                None => timed(direct_fetch(&site, &direct, PAGE_OBJECT)).await,
            }
        }));
    }
    let mut failed = 0;
    for task in tasks {
        if !matches!(task.await, Ok(Some(_))) {
            failed += 1;
        }
    }
    (started.elapsed(), failed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "mobile latency stand; needs a shaped lab loopback"]
async fn mobile_latency_stand() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let profile = env_or("AEGIS_LAT_PROFILE", "unshaped");
    let relay_ip = env_or("AEGIS_LAT_RELAY_IP", "127.0.0.2");
    let direct = env_or("AEGIS_LAT_DIRECT_IP", "127.0.0.3");
    let far = env_or("AEGIS_LAT_FAR_IP", "127.0.0.4");
    let seq = env_num("AEGIS_LAT_SEQ", 20) as usize;
    let flows = env_num("AEGIS_LAT_PAR", 20) as usize;
    let idle = Duration::from_secs(env_num("AEGIS_LAT_IDLE_SECS", 16));
    let bulk = env_num("AEGIS_LAT_BULK_MIB", 8) as usize * 1024 * 1024;
    let fixture = IdentityFixture::with_timeouts(5_000, 60_000).unwrap();
    let quic = env_or("AEGIS_LAT_CARRIER", "h2") == "quic";
    let (relay, _relay_task) = start_relay(&fixture, &relay_ip, quic).await;
    let mut settings = android_settings(&fixture, relay);
    if quic {
        quic_settings(&mut settings, relay).await;
    }
    let site = Arc::new(start_site(&direct, &far).await);
    println!(
        "mobile_latency profile={profile} carrier={} relay={relay} direct={direct} far={far} idle_s={}",
        if quic { "quic" } else { "h2" },
        idle.as_secs()
    );

    // 1. Twenty sequential new HTTPS connections. The tunnel's first one
    //    dials the outer carrier; the rest reuse it.
    let mut tunnel_ttfb = Vec::new();
    for _ in 0..seq {
        tunnel_ttfb.push(
            timed(tunnel_fetch(&site, &settings, &far, SMALL_OBJECT))
                .await
                .map(|v| v.0),
        );
    }
    let mut direct_ttfb = Vec::new();
    for _ in 0..seq {
        direct_ttfb.push(
            timed(direct_fetch(&site, &direct, SMALL_OBJECT))
                .await
                .map(|v| v.0),
        );
    }
    report(&profile, "seq_ttfb_tunnel", &tunnel_ttfb);
    report(&profile, "seq_ttfb_direct", &direct_ttfb);

    // 2. DNS, ten lookups each, carrier warm.
    let mut direct_lookup = Vec::new();
    for _ in 0..10 {
        direct_lookup.push(direct_dns(&direct).await);
    }
    report(&profile, "dns_direct", &direct_lookup);
    let mut refused = Vec::new();
    let mut refused_ok = 0;
    for _ in 0..10 {
        let (sample, ok) = relayed_dns(&settings, "127.0.0.1", REFUSED_PORT).await;
        refused_ok += usize::from(ok);
        refused.push(sample);
    }
    report(&profile, "dns_aaaa_relayed_refused_resolver", &refused);
    println!("mobile_latency profile={profile} metric=dns_refused_answers_ok value={refused_ok}");
    let mut resolved = Vec::new();
    let mut resolved_ok = 0;
    for _ in 0..10 {
        let (sample, ok) = relayed_dns(&settings, &far, DNS_PORT).await;
        resolved_ok += usize::from(ok);
        resolved.push(sample);
    }
    report(&profile, "dns_relayed_signed_resolver", &resolved);
    println!("mobile_latency profile={profile} metric=dns_resolved_answers_ok value={resolved_ok}");

    // 3. A page: twenty parallel connections of 20 kB each.
    let direct_page = page(&site, None, &direct, &far, flows).await;
    tokio::time::sleep(idle).await;
    let cold_page = page(&site, Some(&settings), &direct, &far, flows).await;
    let warm_page = page(&site, Some(&settings), &direct, &far, flows).await;
    for (metric, (elapsed, failed)) in [
        ("page_direct", direct_page),
        ("page_tunnel_after_idle", cold_page),
        ("page_tunnel_warm", warm_page),
    ] {
        println!(
            "mobile_latency profile={profile} metric={metric} flows={flows} failed={failed} ms={}",
            ms(elapsed)
        );
    }

    // 4. The first request after a pause: past the 15 s pool reuse window,
    //    and inside it.
    let mut after_idle = Vec::new();
    for _ in 0..3 {
        tokio::time::sleep(idle).await;
        after_idle.push(
            timed(tunnel_fetch(&site, &settings, &far, SMALL_OBJECT))
                .await
                .map(|v| v.0),
        );
    }
    report(&profile, "ttfb_tunnel_after_idle", &after_idle);
    let mut short_pause = Vec::new();
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(8)).await;
        short_pause.push(
            timed(tunnel_fetch(&site, &settings, &far, SMALL_OBJECT))
                .await
                .map(|v| v.0),
        );
    }
    report(&profile, "ttfb_tunnel_after_8s", &short_pause);
    let mut direct_after_idle = Vec::new();
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(8)).await;
        direct_after_idle.push(
            timed(direct_fetch(&site, &direct, SMALL_OBJECT))
                .await
                .map(|v| v.0),
        );
    }
    report(&profile, "ttfb_direct_after_8s", &direct_after_idle);

    // 5. Bulk download, one connection each.
    for (metric, sample) in [
        (
            "bulk_direct",
            timed(direct_fetch(&site, &direct, bulk)).await,
        ),
        (
            "bulk_tunnel",
            timed(tunnel_fetch(&site, &settings, &far, bulk)).await,
        ),
    ] {
        let line = match sample {
            Some((_, total)) => format!(
                "{} mbit_s={:.2}",
                ms(total),
                bulk as f64 * 8.0 / total.as_secs_f64() / 1e6
            ),
            None => "err".into(),
        };
        println!("mobile_latency profile={profile} metric={metric} bytes={bulk} ms={line}");
    }
    if std::env::var_os("AEGIS_LAT_APP_IDLE").is_some() {
        let pause = Duration::from_secs(env_num("AEGIS_LAT_APP_IDLE_SECS", 70));
        let carrier = app_idle_again(&site, &settings, &far, pause).await;
        println!(
            "mobile_latency profile={profile} metric=app_idle_carrier pause_s={} result={carrier}",
            pause.as_secs()
        );
        if std::env::var_os("AEGIS_LAT_ENGINE").is_some() {
            let _engine = engine_path::start(settings.clone(), &far).expect("tun engine");
            let engine = app_idle_engine(&site, pause).await;
            println!(
                "mobile_latency profile={profile} metric=app_idle_engine pause_s={} result={engine}",
                pause.as_secs()
            );
        }
    }
    drop(fixture);
}

/// One carried app TCP, one request, a pause, then a second request on that
/// same TCP. `closed` means the flow or the inner channel died during the pause.
async fn app_idle_again(
    site: &Site,
    settings: &RelaySettings,
    far: &str,
    pause: Duration,
) -> &'static str {
    let pair = match TcpListener::bind("127.0.0.1:0").await {
        Ok(pair) => pair,
        Err(_) => return "closed",
    };
    let app = match TcpStream::connect(pair.local_addr().unwrap()).await {
        Ok(app) => app,
        Err(_) => return "closed",
    };
    if app.set_nodelay(true).is_err() {
        return "closed";
    }
    let Ok((local, _)) = pair.accept().await else {
        return "closed";
    };
    let settings = settings.clone();
    let host = far.to_owned();
    let session = tokio::spawn(super::secure::reuse_outer_scope(async move {
        super::run_relay_tunnel(local, &settings, host, TARGET_PORT, None, None, None).await
    }));
    let result = second_request_after(site, app, pause).await;
    session.abort();
    result
}

async fn app_idle_engine(site: &Site, pause: Duration) -> &'static str {
    let app = match TcpStream::connect((engine_path::TARGET, TARGET_PORT)).await {
        Ok(app) => app,
        Err(_) => return "closed",
    };
    if app.set_nodelay(true).is_err() {
        return "closed";
    }
    second_request_after(site, app, pause).await
}

async fn second_request_after(site: &Site, app: TcpStream, pause: Duration) -> &'static str {
    let exchange = async {
        let name = rustls::pki_types::ServerName::try_from("target.test")?;
        let mut tls = site.connector.connect(name, app).await?;
        hold_once(&mut tls).await?;
        tokio::time::sleep(pause).await;
        hold_once(&mut tls).await?;
        anyhow::Ok(())
    };
    match tokio::time::timeout(pause + Duration::from_secs(20), exchange).await {
        Ok(Ok(())) => "ok",
        _ => "closed",
    }
}

async fn hold_once(tls: &mut tokio_rustls::client::TlsStream<TcpStream>) -> anyhow::Result<()> {
    tls.write_all(b"GET /hold HTTP/1.1\r\nHost: target.test\r\n\r\n")
        .await?;
    let mut buf = [0u8; 128];
    let n = tls.read(&mut buf).await?;
    anyhow::ensure!(n >= 4 && buf[..n].windows(4).any(|word| word == b"hold"));
    Ok(())
}

/// TLS, then `size` bytes uploaded with one PUT. Returns the time from the
/// first body byte to the response, so connection setup is not in it.
async fn put(site: &Site, stream: TcpStream, size: usize) -> anyhow::Result<Duration> {
    let name = rustls::pki_types::ServerName::try_from("target.test")?;
    let mut tls = site.connector.connect(name, stream).await?;
    tls.write_all(
        format!("PUT /{size} HTTP/1.1\r\nHost: target.test\r\nContent-Length: {size}\r\n\r\n")
            .as_bytes(),
    )
    .await?;
    let started = Instant::now();
    let chunk = vec![0x62u8; 64 * 1024];
    let mut left = size;
    while left > 0 {
        let n = left.min(chunk.len());
        tls.write_all(&chunk[..n]).await?;
        left -= n;
    }
    tls.flush().await?;
    let mut buf = [0u8; 256];
    let n = tls.read(&mut buf).await?;
    anyhow::ensure!(n > 0, "closed before the upload response");
    Ok(started.elapsed())
}

/// One connection's download rate after its first response byte, and its
/// upload rate after the request line. Setup is excluded from both.
fn rate(bytes: usize, elapsed: Duration) -> f64 {
    bytes as f64 * 8.0 / elapsed.as_secs_f64().max(1e-6) / 1e6
}

include!("mobile_throughput_tests.rs");
