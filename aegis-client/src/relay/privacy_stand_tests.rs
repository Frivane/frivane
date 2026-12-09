//! Private-namespace capture roles for the privacy stand.
//!
//! The product relay is unchanged. This module only runs when the ignored
//! test is started with `AEGIS_PRIVACY_STAND_ROLE`. Without that variable it
//! does not bind. The server role binds `10.0.0.1` and refuses to run when
//! that address is not local, so a host-network process cannot capture.

use super::super::research_profiles as inventory;
use super::{
    bench_failover, direct_config, endpoint, enrolled_quic_config, inspect, set_test_network,
    start_server, Fault, FaultProxy, IdentityFixture,
};
use aegis_core::brain::carrier_failover::NetworkKey;
use aegis_core::carrier_program::{
    CarrierChannel, CarrierProgramSettings, CarrierRoute, WebResponseDeclaration,
};
use aegis_core::carrier_runtime::PrivacySettings;
use aegis_core::web_response_profile::WebResponseSettings;
use aegis_core::RelaySettings;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

const BIND: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
const CLIENT_BIND: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
/// DNS name Chrome opens in the stand. Keep equal to
/// `tools/measure` `privacy_stand::CHROME_REFERENCE_HOST`.
const CHROME_REFERENCE_HOST: &str = "relay.lab.invalid";
const WEBRTC_REFERENCE_REFUSAL: &str =
    "webrtc-sfu refused: no Chrome WebRTC reference (broker, ICE/DTLS/SRTP media path) is implemented; a Chrome H2/H3 fetch is not a WebRTC reference";
pub(super) const TRAIN_TRIALS: usize = 16;
pub(super) const SHORT_LEN: usize = 32;
pub(super) const BULK_LEN: usize = 65_536;
pub(super) const IDLE_MS: u64 = 1_500;

fn opaque_names() -> Vec<&'static str> {
    inventory::profiles()
        .into_iter()
        .filter(|(_, profile)| profile.validate_opaque().is_ok())
        .map(|(name, _)| name)
        .collect()
}

fn all_names() -> Vec<&'static str> {
    inventory::profiles()
        .into_iter()
        .map(|(name, _)| name)
        .collect()
}

/// Cargo features actually compiled into this trial binary. Alphabetical.
/// The stand receipt copies this list; an operator flag is not provenance.
fn compiled_feature_names() -> Vec<&'static str> {
    let mut names = Vec::new();
    if cfg!(feature = "chrome-like-quic") {
        names.push("chrome-like-quic");
    }
    if cfg!(feature = "chrome-like-tls") {
        names.push("chrome-like-tls");
    }
    names
}

fn profile_by_name(name: &str) -> Result<Option<PrivacySettings>, String> {
    if name == "none" {
        return Ok(None);
    }
    inventory::profiles()
        .into_iter()
        .find(|(candidate, _)| *candidate == name)
        .map(|(_, profile)| Some(profile))
        .ok_or_else(|| format!("unknown research profile {name}"))
}

fn admits(carrier: &str, profile: &PrivacySettings) -> bool {
    match carrier {
        "secure-h2" => profile.validate().is_ok(),
        "web-response" | "enrolled-quic" => profile.validate_opaque().is_ok(),
        _ => false,
    }
}

fn require_admitted(
    carrier: &str,
    name: &str,
    profile: &Option<PrivacySettings>,
) -> Result<(), String> {
    if carrier == "webrtc-sfu" {
        return Err(WEBRTC_REFERENCE_REFUSAL.into());
    }
    let Some(profile) = profile else {
        return Ok(());
    };
    if admits(carrier, profile) {
        Ok(())
    } else {
        Err(format!("{carrier} does not admit profile {name}"))
    }
}

#[test]
fn privacy_stand_sfu_is_an_explicit_reference_refusal() {
    let probe = probe_document();
    let sfu = probe["carriers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|carrier| carrier["id"] == "webrtc-sfu")
        .unwrap();
    assert_eq!(sfu["status"], "refused");
    assert!(sfu["reason"]
        .as_str()
        .unwrap()
        .contains("Chrome WebRTC reference"));
    assert!(require_admitted("webrtc-sfu", "none", &None)
        .unwrap_err()
        .contains("Chrome WebRTC reference"));
}

#[test]
fn chrome_lab_certificate_names_the_dns_reference() {
    use base64::Engine;
    assert_eq!(CHROME_REFERENCE_HOST, "relay.lab.invalid");
    assert!(CHROME_REFERENCE_HOST.parse::<IpAddr>().is_err());
    let certified = chrome_lab_certificate(CHROME_REFERENCE_HOST).expect("lab cert");
    let der = certified.cert.der();
    let host = CHROME_REFERENCE_HOST.as_bytes();
    assert!(
        der.as_ref()
            .windows(host.len())
            .any(|window| window == host),
        "certificate DER has no {CHROME_REFERENCE_HOST} SAN"
    );
    assert!(chrome_lab_sans("10.0.0.1").is_err());
    assert!(chrome_lab_sans("relay.lab.invalid.").is_err());
    assert!(chrome_lab_sans("not a host").is_err());
    let page = chrome_fetch_page();
    assert!(page.contains("fetch('/'+w"));
    assert!(!page.contains("10.0.0.1"));
    assert_eq!(accept_chrome_host(None).unwrap(), CHROME_REFERENCE_HOST);
    assert_eq!(
        accept_chrome_host(Some(CHROME_REFERENCE_HOST)).unwrap(),
        CHROME_REFERENCE_HOST
    );
    assert!(accept_chrome_host(Some("other.lab.invalid")).is_err());
    assert!(accept_chrome_host(Some("10.0.0.1")).is_err());
    let certified = chrome_lab_certificate(CHROME_REFERENCE_HOST).unwrap();
    let pin = chrome_lab_spki_sha256_b64(&certified).unwrap();
    assert_eq!(pin.len(), 44);
    assert!(pin.ends_with('='));
    let raw = base64::engine::general_purpose::STANDARD
        .decode(pin.as_bytes())
        .unwrap();
    let spki = certificate_spki_der(certified.cert.der().as_ref()).unwrap();
    assert!(certified
        .cert
        .der()
        .as_ref()
        .windows(spki.len())
        .any(|window| window == spki.as_slice()));
    assert_eq!(raw.as_slice(), Sha256::digest(&spki).as_slice());
    assert_eq!(spki, certified.key_pair.public_key_der());
}

#[tokio::test]
async fn privacy_stand_h3_serves_navigation_and_counts_only_a_finished_fetch_post() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let dir = tempfile::tempdir().unwrap();
        let certified = chrome_lab_certificate(CHROME_REFERENCE_HOST).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certified.cert.der().clone()).unwrap();
        let tls = chrome_h3_server_tls(certified).unwrap();
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let server = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let server_endpoint = server.clone();
        let log_dir = dir.path().to_path_buf();
        let serving = tokio::spawn(async move {
            let incoming = server_endpoint.accept().await.unwrap();
            let dcid = incoming.orig_dst_cid().to_string();
            let connection = incoming.await.unwrap();
            chrome_h3_connection(connection, &log_dir, &dcid).await
        });
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let peer_port = client.local_addr().unwrap().port();
        let connection = client
            .connect(server.local_addr().unwrap(), CHROME_REFERENCE_HOST)
            .unwrap()
            .await
            .unwrap();
        let (mut owner, mut requests) = h3::client::builder()
            .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(connection))
            .await
            .unwrap();
        let driver =
            tokio::spawn(async move { std::future::poll_fn(|cx| owner.poll_close(cx)).await });
        for (method, path, expected, count) in [
            ("GET", "/page", 200, 0),
            ("GET", "/short", 404, 0),
            ("POST", "/short", 200, 1),
        ] {
            let request = http::Request::builder()
                .method(method)
                .uri(format!("https://{CHROME_REFERENCE_HOST}{path}"))
                .body(())
                .unwrap();
            let mut stream = requests.send_request(request).await.unwrap();
            if method == "POST" {
                stream
                    .send_data(bytes::Bytes::from_static(&[0x11; SHORT_LEN]))
                    .await
                    .unwrap();
            }
            stream.finish().await.unwrap();
            assert_eq!(
                stream.recv_response().await.unwrap().status().as_u16(),
                expected
            );
            let mut body = Vec::new();
            use bytes::Buf;
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            if path == "/page" {
                assert_eq!(body, chrome_fetch_page().as_bytes());
            }
            if method == "POST" {
                assert_eq!(body, vec![0x11; SHORT_LEN]);
                let log = wait_h3_fetch_log(dir.path(), peer_port).await;
                let value: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(log).unwrap()).unwrap();
                assert_eq!(value["alpn"], "h3");
                assert_eq!(value["method"], "POST");
                assert_eq!(value["request_bytes"], SHORT_LEN);
                assert_eq!(value["response_finished"], true);
            }
            if count > 0 {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
                while stand_test_response_count(dir.path()) < count
                    && tokio::time::Instant::now() < deadline
                {
                    tokio::task::yield_now().await;
                }
            }
            assert_eq!(stand_test_response_count(dir.path()), count);
        }
        client.close(quinn::VarInt::from_u32(0), b"test done");
        server.close(quinn::VarInt::from_u32(0), b"test done");
        driver.abort();
        serving.abort();
    })
    .await
    .expect("H3 reference deadline");
}

async fn wait_h3_fetch_log(dir: &Path, peer_port: u16) -> PathBuf {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    loop {
        if let Some(path) = h3_fetch_log(dir, peer_port) {
            return path;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("missing h3 fetch log for port {peer_port}");
        }
        tokio::task::yield_now().await;
    }
}

fn h3_fetch_log(dir: &Path, peer_port: u16) -> Option<PathBuf> {
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let name = entry.file_name();
        let name = name.to_str()?;
        if !name.starts_with("h3-")
            || !name.ends_with(".json")
            || name.starts_with("h3-navigation-")
            || name.starts_with("h3-connection")
            || name.starts_with("h3-accept")
        {
            continue;
        }
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(entry.path()).ok()?).ok()?;
        let dcid = value["dcid"].as_str()?;
        if value["peer_port"].as_u64() == Some(u64::from(peer_port))
            && value["method"] == "POST"
            && name == format!("h3-{dcid}.json")
            && !dcid.is_empty()
        {
            return Some(entry.path());
        }
    }
    None
}

#[test]
fn chrome_h3_lab_server_issues_no_session_ticket() {
    let certified = chrome_lab_certificate(CHROME_REFERENCE_HOST).unwrap();
    let tls = chrome_h3_server_tls(certified).unwrap();
    assert_eq!(tls.send_tls13_tickets, 0);
    assert_eq!(tls.max_early_data_size, 0);
}

fn stand_test_response_count(dir: &Path) -> usize {
    std::fs::read_to_string(dir.join("responses.count"))
        .map(|text| text.lines().count())
        .unwrap_or(0)
}

#[test]
fn privacy_stand_profile_matrix_matches_admission() {
    let opaque = opaque_names();
    let all = all_names();
    assert!(all.len() >= opaque.len() && opaque.len() >= 2);
    let probe = probe_document();
    let per_split = probe["trials_per_split"]
        .as_u64()
        .expect("trials_per_split");
    let per_class = probe["trials_per_class"]
        .as_u64()
        .expect("trials_per_class");
    assert!(per_split >= 15, "{per_split}");
    assert_eq!(per_class, per_split.saturating_mul(2));
    assert!(per_class >= 30, "{per_class}");
    assert_eq!(SHORT_LEN, 32);
    assert_eq!(BULK_LEN, 65_536);
    assert_eq!(IDLE_MS, 1_500);
    let features: Vec<&str> = probe["compiled_features"]
        .as_array()
        .expect("compiled_features")
        .iter()
        .map(|name| name.as_str().expect("feature name"))
        .collect();
    assert_eq!(features, compiled_feature_names());
    assert!(features.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(probe["tls_backend"], stand_outer_tls_backend());
    assert_eq!(probe["outer_hello_stack"], stand_outer_hello_stack());
    if aegis_client::prepared_outer_tls::chrome_outer_tls_compiled_in() {
        assert_eq!(probe["outer_hello_stack"], "chrome_outer_tls_aws_lc");
    } else {
        assert_eq!(probe["outer_hello_stack"], "explicit_outer_tls_rustls");
    }
    assert_eq!(probe["product_path_changed"], false);
    for (name, profile) in inventory::profiles() {
        profile.validate().expect(name);
        assert!(all.contains(&name), "{name}");
        assert_eq!(
            profile.validate_opaque().is_ok(),
            opaque.contains(&name),
            "{name}"
        );
        assert!(admits("secure-h2", &profile), "{name}");
        if opaque.contains(&name) {
            assert!(admits("web-response", &profile), "{name}");
            assert!(admits("enrolled-quic", &profile), "{name}");
        } else {
            assert!(!admits("web-response", &profile), "{name}");
            assert!(!admits("enrolled-quic", &profile), "{name}");
        }
    }
}

#[tokio::test]
#[ignore = "namespace capture role; does nothing unless AEGIS_PRIVACY_STAND_ROLE is set"]
async fn privacy_stand_trial() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    if let Err(error) = dispatch_role().await {
        panic!("privacy stand role failed: {error}");
    }
}

async fn dispatch_role() -> Result<(), String> {
    let role = std::env::var("AEGIS_PRIVACY_STAND_ROLE").unwrap_or_default();
    if role.is_empty() {
        return Ok(());
    }
    let dir = std::env::var("AEGIS_PRIVACY_STAND_DIR")
        .map(PathBuf::from)
        .map_err(|_| "AEGIS_PRIVACY_STAND_DIR is required".to_string())?;
    match role.as_str() {
        "probe" => write_probe(&dir),
        "server" => server_role(&dir).await,
        "client" => client_role(&dir).await,
        other => Err(format!("unknown privacy stand role {other}")),
    }
}

/// The outer TLS stack this trial binary actually uses for enrolled carriers
/// (`prepared_outer_tls::enrolled_outer_connector` with the stand's
/// `ChromeLikeExperimental` preference): the Chrome-class AWS-LC stack when
/// `chrome-like-tls` is compiled in, rustls otherwise.
fn stand_outer_tls_backend() -> &'static str {
    if aegis_client::prepared_outer_tls::chrome_outer_tls_compiled_in() {
        "chrome-like-aws-lc"
    } else {
        "rustls"
    }
}

fn stand_outer_hello_stack() -> &'static str {
    if aegis_client::prepared_outer_tls::chrome_outer_tls_compiled_in() {
        "chrome_outer_tls_aws_lc"
    } else {
        "explicit_outer_tls_rustls"
    }
}

fn probe_document() -> serde_json::Value {
    serde_json::json!({
        "schema": "aegis_privacy_stand_probe_v1",
        "trials_per_split": TRAIN_TRIALS,
        "trials_per_class": TRAIN_TRIALS * 2,
        "short_bytes": SHORT_LEN,
        "bulk_bytes": BULK_LEN,
        "idle_ms": IDLE_MS,
        "workloads": ["short", "bulk", "idle"],
        "carriers": [
            {"id": "secure-h2", "opaque_only": false, "profiles": all_names()},
            {"id": "web-response", "opaque_only": true, "profiles": opaque_names()},
            {"id": "enrolled-quic", "opaque_only": true, "profiles": opaque_names()},
            {
                "id": "webrtc-sfu",
                "built": cfg!(feature = "sfu-media-vp8"),
                "profiles": [],
                "status": "refused",
                "reference_kind": "chrome-webrtc",
                "reason": WEBRTC_REFERENCE_REFUSAL
            }
        ],
        "compiled_features": compiled_feature_names(),
        "tls_backend": stand_outer_tls_backend(),
        "outer_hello_stack": stand_outer_hello_stack(),
        "real_network_claim": false,
        "product_path_changed": false
    })
}

fn write_probe(dir: &Path) -> Result<(), String> {
    write_json(&dir.join("probe.json"), &probe_document())
}

fn env_required(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is required"))
}

async fn server_role(dir: &Path) -> Result<(), String> {
    let carrier = env_required("AEGIS_PRIVACY_STAND_CARRIER")?;
    if carrier == "enrolled-quic" {
        candidate_h3_keylog_request_from_env()?;
    }
    bind_server_namespace().await?;
    let profile_name = env_required("AEGIS_PRIVACY_STAND_PROFILE")?;
    let profile = profile_by_name(&profile_name)?;
    if carrier != "chrome-h2" && carrier != "chrome-h3" {
        require_admitted(&carrier, &profile_name, &profile)?;
    }
    let canon = match &profile {
        None => "none".to_string(),
        Some(profile) => serde_json::to_string(profile).map_err(|error| error.to_string())?,
    };
    if carrier == "chrome-h2" {
        return chrome_server(dir).await;
    }
    if carrier == "chrome-h3" {
        return chrome_h3_server(dir).await;
    }
    let fixture =
        IdentityFixture::with_timeouts(20_000, 60_000).map_err(|error| error.to_string())?;
    let target_port = echo_server().await?;
    let mut h2_hold = None;
    let mut splice_hold = None;
    let mut web_hold = None;
    let (relay_port, protocol) = match carrier.as_str() {
        "secure-h2" => {
            // The product server stays on loopback with its own TLS. The
            // splice is stand-only: it terminates the client, logs the HTTP/2
            // preface, and copies those bytes to the product.
            let (upstream, hold) = start_h2(&fixture, profile.clone()).await?;
            let connector = lab_upstream_connector(&fixture.outer_ca)?;
            let (port, task) = spawn_plaintext_splice(
                SocketAddr::new(BIND, 0),
                fixture.outer.clone(),
                upstream,
                connector,
                dir.to_path_buf(),
            )
            .await?;
            h2_hold = Some(hold);
            splice_hold = Some(task);
            (port, "tcp")
        }
        "enrolled-quic" => {
            let (port, protocol, hold) = start_quic(&fixture, profile.clone()).await?;
            h2_hold = Some(hold);
            (port, protocol)
        }
        "web-response" => {
            let (port, protocol, hold, splice) =
                start_web(&fixture, profile.clone(), BIND, dir).await?;
            web_hold = Some(hold);
            splice_hold = splice;
            (port, protocol)
        }
        other => return Err(format!("server carrier {other} is not runnable")),
    };
    write_json(
        &dir.join("server.json"),
        &serde_json::json!({
            "relay_ip": BIND.to_string(),
            "relay_port": relay_port,
            "target_port": target_port,
            "protocol": protocol,
            "outer_ca": fixture.outer_ca,
            "client_cert": fixture.client.cert,
            "client_key": fixture.client.key,
            "client_ca": fixture.client.server_ca,
            "admission_file": fixture.admission_file,
            "profile_name": profile_name,
            "profile_canon": canon,
        }),
    )?;
    wait_stop(dir).await;
    if let Some(task) = splice_hold.take() {
        task.abort();
    }
    drop(h2_hold);
    drop(web_hold);
    drop(fixture);
    Ok(())
}

async fn bind_server_namespace() -> Result<(), String> {
    TcpListener::bind(SocketAddr::new(BIND, 0))
        .await
        .map(|_| ())
        .map_err(|_| "refusing: 10.0.0.1 is not local to this network namespace".to_string())
}

async fn echo_server() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let port = listener
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut received = Vec::new();
                let _ = socket.read_to_end(&mut received).await;
                let _ = socket.write_all(&received).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    Ok(port)
}

async fn start_h2(
    fixture: &IdentityFixture,
    profile: Option<PrivacySettings>,
) -> Result<(SocketAddr, super::Owned), String> {
    let mut cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(fixture)).map_err(|error| error.to_string())?;
    cfg.auth_token.clear();
    widen(&mut cfg, profile);
    cfg.listen = "127.0.0.1:0".into();
    let (address, hold) = start_server(cfg).await;
    Ok((address, hold))
}

async fn start_quic(
    fixture: &IdentityFixture,
    profile: Option<PrivacySettings>,
) -> Result<(u16, &'static str, super::Owned), String> {
    candidate_h3_keylog_request_from_env()?;
    let mut cfg = enrolled_quic_config(fixture);
    widen(&mut cfg, profile);
    let (address, hold) = start_server(cfg).await;
    Ok((address.port(), "udp", hold))
}

fn candidate_h3_keylog_request_from_env() -> Result<(), String> {
    let request = match std::env::var("AEGIS_PRIVACY_STAND_CANDIDATE_H3_PRIVATE_KEYLOG") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("candidate H3 keylog opt-in is not Unicode".into())
        }
    };
    candidate_h3_keylog_request(request.as_deref())
}

fn candidate_h3_keylog_request(value: Option<&str>) -> Result<(), String> {
    match value {
        None => Ok(()),
        Some("enable") => Err(
            "candidate H3 keylog refused: exact process/endpoint/pcap custody is not implemented"
                .into(),
        ),
        Some(_) => Err("candidate H3 keylog opt-in value refused".into()),
    }
}

#[test]
fn candidate_h3_keylog_stays_refused_until_custody_is_bound() {
    assert!(candidate_h3_keylog_request(None).is_ok());
    assert!(candidate_h3_keylog_request(Some("enable"))
        .unwrap_err()
        .contains("process/endpoint/pcap custody"));
    assert!(candidate_h3_keylog_request(Some("wrong")).is_err());
}

fn widen(cfg: &mut aegis_server::config::ServerConfig, profile: Option<PrivacySettings>) {
    cfg.listen = format!("{BIND}:0");
    cfg.limits.read_timeout_ms = 30_000;
    cfg.limits.write_timeout_ms = 30_000;
    if let Some(inner) = cfg.transport.inner_tls.as_mut() {
        inner.handshake_timeout_ms = 20_000;
        inner.idle_timeout_ms = 60_000;
    }
    cfg.transport.authenticated_shaping = profile;
}

async fn start_web(
    fixture: &IdentityFixture,
    profile: Option<PrivacySettings>,
    bind: IpAddr,
    dir: &Path,
) -> Result<
    (
        u16,
        &'static str,
        super::Harness,
        Option<tokio::task::JoinHandle<()>>,
    ),
    String,
> {
    // Both discovery and the descriptor's ingress use this stand-only splice.
    // The unchanged carrier server and its ingress counter stay on loopback.
    let listener = TcpListener::bind(SocketAddr::new(bind, 0))
        .await
        .map_err(|error| error.to_string())?;
    let ingress = listener.local_addr().map_err(|error| error.to_string())?;
    let harness = super::Harness::new_at_ingress(
        fixture,
        8_000,
        Ipv4Addr::LOCALHOST.into(),
        profile,
        Some(ingress),
    )
    .await
    .map_err(|error| error.to_string())?;
    let (port, task) = spawn_plaintext_splice_on(
        listener,
        fixture.outer.clone(),
        harness.bootstrap(),
        lab_upstream_connector(&fixture.outer_ca)?,
        dir.to_path_buf(),
    )
    .await?;
    Ok((port, "tcp", harness, Some(task)))
}

fn dns_name(host: &str) -> bool {
    (1..=253).contains(&host.len())
        && host.contains('.')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-'
        })
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len()) && !label.starts_with('-') && !label.ends_with('-')
        })
}

fn accept_chrome_host(supplied: Option<&str>) -> Result<&'static str, String> {
    match supplied {
        None => Ok(CHROME_REFERENCE_HOST),
        Some(value) if value == CHROME_REFERENCE_HOST => Ok(CHROME_REFERENCE_HOST),
        Some(value) => Err(format!(
            "AEGIS_PRIVACY_STAND_CHROME_HOST {value} is not {CHROME_REFERENCE_HOST}"
        )),
    }
}

fn chrome_reference_host() -> Result<&'static str, String> {
    match std::env::var("AEGIS_PRIVACY_STAND_CHROME_HOST") {
        Err(std::env::VarError::NotPresent) => accept_chrome_host(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("AEGIS_PRIVACY_STAND_CHROME_HOST is not utf-8".into())
        }
        Ok(value) => accept_chrome_host(Some(&value)),
    }
}

/// Lab certificate names. The DNS name is a SAN so Chrome's SNI matches the
/// certificate; the veth address stays so an IP dial still names the listener.
fn chrome_lab_sans(host: &str) -> Result<Vec<String>, String> {
    if host.parse::<IpAddr>().is_ok() || !dns_name(host) {
        return Err(format!("chrome lab host {host} is not a DNS name"));
    }
    Ok(vec!["10.0.0.1".into(), host.to_string()])
}

fn chrome_lab_spki_sha256_b64(certified: &rcgen::CertifiedKey) -> Result<String, String> {
    use base64::Engine;
    let spki = certificate_spki_der(certified.cert.der().as_ref())?;
    let digest = Sha256::digest(spki);
    Ok(base64::engine::general_purpose::STANDARD.encode(digest))
}

/// SubjectPublicKeyInfo bytes from a certificate, not from the key object
/// that was used to sign it. The Chrome SPKI pin is the hash of this field.
fn certificate_spki_der(der: &[u8]) -> Result<Vec<u8>, String> {
    let (cert, rest) = der_tlv(der)?;
    if cert.0 != 0x30 || !rest.is_empty() {
        return Err("certificate is not one SEQUENCE".into());
    }
    let (tbs, after_tbs) = der_tlv(cert.1)?;
    if tbs.0 != 0x30 {
        return Err("certificate is missing the TBS sequence".into());
    }
    let (sig_alg, after_sig) = der_tlv(after_tbs)?;
    if sig_alg.0 != 0x30 {
        return Err("certificate signature algorithm is missing".into());
    }
    let (signature, trailing) = der_tlv(after_sig)?;
    if signature.0 != 0x03 || !trailing.is_empty() {
        return Err("certificate signature is missing".into());
    }
    let mut body = tbs.1;
    if body.first() == Some(&0xa0) {
        body = der_tlv(body)?.1;
    }
    let (serial, next) = der_tlv(body)?;
    if serial.0 != 0x02 {
        return Err(format!("certificate serial tag is {:02x}", serial.0));
    }
    body = next;
    for _ in 0..4 {
        let (field, next) = der_tlv(body)?;
        if field.0 != 0x30 {
            return Err(format!("certificate TBS field tag is {:02x}", field.0));
        }
        body = next;
    }
    while body.first().is_some_and(|tag| *tag == 0xa1 || *tag == 0xa2) {
        body = der_tlv(body)?.1;
    }
    let (spki, _) = der_raw(body)?;
    if spki.first() != Some(&0x30) {
        return Err("certificate SPKI is missing".into());
    }
    Ok(spki.to_vec())
}

fn der_len(input: &[u8]) -> Result<(usize, usize), String> {
    if input.is_empty() {
        return Err("certificate DER is truncated".into());
    }
    if input[0] < 0x80 {
        return Ok((usize::from(input[0]), 1));
    }
    let octets = usize::from(input[0] & 0x7f);
    if octets == 0 || octets > 3 || input.len() < 1 + octets {
        return Err("certificate DER length is invalid".into());
    }
    let mut length = 0usize;
    for byte in &input[1..1 + octets] {
        length = (length << 8) | usize::from(*byte);
    }
    Ok((length, 1 + octets))
}

/// `((tag, value), remainder after this TLV)`.
type DerTlv<'a> = ((u8, &'a [u8]), &'a [u8]);

fn der_tlv(input: &[u8]) -> Result<DerTlv<'_>, String> {
    if input.is_empty() {
        return Err("certificate DER is truncated".into());
    }
    let (length, header) = der_len(&input[1..])?;
    let value_at = 1 + header;
    if input.len() < value_at + length {
        return Err("certificate DER length overruns".into());
    }
    Ok((
        (input[0], &input[value_at..value_at + length]),
        &input[value_at + length..],
    ))
}

fn der_raw(input: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let (_, rest) = der_tlv(input)?;
    Ok((&input[..input.len() - rest.len()], rest))
}

/// Full handshake only. A session ticket would let Chrome resume the fetch
/// POST and send extension 41, which enrolled-quic's first flight does not.
fn chrome_h3_server_tls(certified: rcgen::CertifiedKey) -> Result<rustls::ServerConfig, String> {
    let mut tls = chrome_lab_tls_with_certificate(certified, b"h3")?;
    tls.send_tls13_tickets = 0;
    tls.max_early_data_size = 0;
    tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(tls)
}

/// Only the ignored, namespace-bound stand server can construct this writer.
/// Production client and server binaries never compile this test module.
#[cfg(target_os = "linux")]
#[derive(Debug)]
struct PrivateH3KeyLog {
    state: Mutex<(std::fs::File, usize)>,
}

#[cfg(target_os = "linux")]
impl PrivateH3KeyLog {
    const MAX_BYTES: usize = 64 * 1024;

    fn allowed_label(label: &str) -> bool {
        matches!(
            label,
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
                | "SERVER_HANDSHAKE_TRAFFIC_SECRET"
                | "CLIENT_TRAFFIC_SECRET_0"
                | "SERVER_TRAFFIC_SECRET_0"
        )
    }

    fn write_entry(&self, label: &str, client_random: &[u8], secret: &[u8]) -> Result<(), String> {
        use std::io::Write;
        if !Self::allowed_label(label)
            || client_random.len() != 32
            || !matches!(secret.len(), 32 | 48)
        {
            return Err("H3 lab keylog entry shape refused".into());
        }
        let random_hex = zeroize::Zeroizing::new(hex::encode(client_random));
        let secret_hex = zeroize::Zeroizing::new(hex::encode(secret));
        let line = zeroize::Zeroizing::new(format!(
            "{label} {} {}\n",
            random_hex.as_str(),
            secret_hex.as_str()
        ));
        let mut state = self
            .state
            .lock()
            .map_err(|_| "H3 lab keylog lock poisoned")?;
        let next = state
            .1
            .checked_add(line.len())
            .ok_or("H3 lab keylog length overflow")?;
        if next > Self::MAX_BYTES {
            return Err("H3 lab keylog byte limit reached".into());
        }
        state
            .0
            .write_all(line.as_bytes())
            .map_err(|_| "H3 lab keylog write failed")?;
        state
            .0
            .sync_data()
            .map_err(|_| "H3 lab keylog sync failed")?;
        state.1 = next;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl rustls::KeyLog for PrivateH3KeyLog {
    fn will_log(&self, label: &str) -> bool {
        Self::allowed_label(label)
    }

    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        if self.write_entry(label, client_random, secret).is_err() {
            // KeyLog cannot return an error. Stop this ignored stand role
            // before it can report a completed POST without decryptable keys.
            std::process::exit(74);
        }
    }
}

#[cfg(target_os = "linux")]
fn maybe_h3_lab_keylog(dir: &Path, enabled: bool) -> Result<Option<Arc<PrivateH3KeyLog>>, String> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;

    if !enabled {
        return Ok(None);
    }
    if !dir.is_absolute() {
        return Err("H3 lab keylog directory must be absolute".into());
    }
    let mut held = std::fs::File::open("/").map_err(|_| "H3 lab keylog root unavailable")?;
    let mut components = dir.components().peekable();
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            if matches!(component, Component::RootDir) {
                continue;
            }
            return Err("H3 lab keylog directory has unsafe component".into());
        };
        let name = CString::new(name.as_bytes()).map_err(|_| "H3 lab keylog path has NUL")?;
        // The root-owned attempt directory is intentionally execute-only for
        // the server UID. O_PATH permits a bounded ancestry walk without
        // granting directory read access; the final owned directory needs a
        // readable FD so its new keylog entry can be synced below.
        let access = if components.peek().is_some() {
            libc::O_PATH
        } else {
            libc::O_RDONLY
        };
        let fd = unsafe {
            libc::openat(
                held.as_raw_fd(),
                name.as_ptr(),
                access | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err("H3 lab keylog directory ancestry refused".into());
        }
        let next = unsafe { std::fs::File::from_raw_fd(fd) };
        let mut opened: libc::stat = unsafe { std::mem::zeroed() };
        let mut named: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(next.as_raw_fd(), &mut opened) } != 0
            || unsafe {
                libc::fstatat(
                    held.as_raw_fd(),
                    name.as_ptr(),
                    &mut named,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            || opened.st_mode & libc::S_IFMT != libc::S_IFDIR
            || named.st_mode & libc::S_IFMT != libc::S_IFDIR
            || opened.st_uid != named.st_uid
            || opened.st_gid != named.st_gid
            || opened.st_mode != named.st_mode
            || opened.st_dev != named.st_dev
            || opened.st_ino != named.st_ino
        {
            return Err("H3 lab keylog directory ancestry identity refused".into());
        }
        held = next;
    }
    let dir_meta = held
        .metadata()
        .map_err(|_| "H3 lab keylog directory metadata failed")?;
    if !dir_meta.is_dir()
        || dir_meta.uid() != unsafe { libc::geteuid() }
        || dir_meta.mode() & 0o777 != 0o700
    {
        return Err(format!(
            "H3 lab keylog directory is not owner-private: mode={:03o} owner_match={}",
            dir_meta.mode() & 0o777,
            dir_meta.uid() == unsafe { libc::geteuid() }
        ));
    }
    let filename = c"h3-keys.log";
    let fd = unsafe {
        libc::openat(
            held.as_raw_fd(),
            filename.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err("H3 lab keylog exclusive file creation refused".into());
    }
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let metadata = file
        .metadata()
        .map_err(|_| "H3 lab keylog file metadata failed")?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
        || metadata.nlink() != 1
        || metadata.len() != 0
    {
        return Err("H3 lab keylog file is not new and owner-private".into());
    }
    held.sync_all()
        .map_err(|_| "H3 lab keylog directory sync failed")?;
    Ok(Some(Arc::new(PrivateH3KeyLog {
        state: Mutex::new((file, 0)),
    })))
}

/// macOS ACLs and volumes with ignored ownership make BSD mode/UID alone
/// insufficient custody for this secret-bearing fixture.
#[cfg(all(unix, not(target_os = "linux")))]
fn maybe_h3_lab_keylog(dir: &Path, enabled: bool) -> Result<Option<()>, String> {
    let _ = dir;
    if enabled {
        Err("H3 lab keylog requires Linux private-file custody".into())
    } else {
        Ok(None)
    }
}

#[cfg(target_os = "linux")]
fn attach_h3_lab_keylog(
    tls: &mut rustls::ServerConfig,
    dir: &Path,
    enabled: bool,
) -> Result<(), String> {
    if let Some(log) = maybe_h3_lab_keylog(dir, enabled)? {
        tls.key_log = log;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn h3_lab_keylog_opt_in_is_private_bounded_and_refuses_links() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let dir = root.path().canonicalize().unwrap();
    let dir_meta = std::fs::metadata(&dir).unwrap();
    assert_eq!(dir_meta.uid(), unsafe { libc::geteuid() });
    assert_eq!(dir_meta.mode() & 0o777, 0o700);
    assert!(maybe_h3_lab_keylog(&dir, false).unwrap().is_none());
    assert!(std::fs::read_dir(&dir).unwrap().next().is_none());

    let log = maybe_h3_lab_keylog(&dir, true).unwrap().unwrap();
    let path = dir.join("h3-keys.log");
    let metadata = std::fs::symlink_metadata(&path).unwrap();
    assert_eq!(metadata.mode() & 0o777, 0o600);
    assert_eq!(metadata.nlink(), 1);
    log.write_entry("CLIENT_TRAFFIC_SECRET_0", &[0x11; 32], &[0x22; 32])
        .unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len(), 154);
    assert!(bytes.starts_with(b"CLIENT_TRAFFIC_SECRET_0 "));
    assert!(log
        .write_entry("EXPORTER_SECRET", &[0x11; 32], &[0x22; 32])
        .is_err());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert!(maybe_h3_lab_keylog(&dir, true).is_err());

    let mut limit_refused = false;
    for _ in 0..1_000 {
        if log
            .write_entry("CLIENT_TRAFFIC_SECRET_0", &[0x11; 32], &[0x22; 32])
            .is_err()
        {
            limit_refused = true;
            break;
        }
    }
    assert!(limit_refused);
    assert!(std::fs::metadata(&path).unwrap().len() <= PrivateH3KeyLog::MAX_BYTES as u64);

    let linked_target = tempfile::tempdir().unwrap();
    std::fs::set_permissions(linked_target.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let linked_target = linked_target.path().canonicalize().unwrap();
    let other = tempfile::tempdir().unwrap();
    let linked = other.path().canonicalize().unwrap().join("linked");
    std::os::unix::fs::symlink(&linked_target, &linked).unwrap();
    assert!(maybe_h3_lab_keylog(&linked, true).is_err());
    assert!(std::fs::read_dir(&linked_target).unwrap().next().is_none());
    let open_dir = tempfile::tempdir().unwrap();
    let open_dir = open_dir.path().canonicalize().unwrap();
    std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(maybe_h3_lab_keylog(&open_dir, true).is_err());
    assert!(std::fs::read_dir(&open_dir).unwrap().next().is_none());

    let attached_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(attached_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let attached_dir = attached_dir.path().canonicalize().unwrap();
    let certified = chrome_lab_certificate(CHROME_REFERENCE_HOST).unwrap();
    let mut tls = chrome_h3_server_tls(certified).unwrap();
    attach_h3_lab_keylog(&mut tls, &attached_dir, true).unwrap();
    assert!(tls.key_log.will_log("CLIENT_TRAFFIC_SECRET_0"));
    assert!(!tls.key_log.will_log("EXPORTER_SECRET"));
    tls.key_log
        .log("CLIENT_TRAFFIC_SECRET_0", &[0x11; 32], &[0x22; 32]);
    assert_eq!(
        std::fs::read(attached_dir.join("h3-keys.log")).unwrap(),
        bytes
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires root to create an execute-only ancestor and drop to the server UID"]
fn h3_lab_keylog_cross_uid_execute_only_ancestor() {
    use std::os::unix::fs::{chown, PermissionsExt};
    use std::os::unix::process::CommandExt;

    const SERVER_UID: u32 = 61061;
    const SERVER_GID: u32 = 61061;
    const CHILD_ENV: &str = "AEGIS_H3_KEYLOG_ANCESTOR_CHILD";
    if let Some(dir) = std::env::var_os(CHILD_ENV) {
        let dir = Path::new(&dir);
        assert_eq!(unsafe { libc::geteuid() }, SERVER_UID);
        assert!(maybe_h3_lab_keylog(dir, true).unwrap().is_some());
        assert!(dir.join("h3-keys.log").exists());
        return;
    }
    assert_eq!(unsafe { libc::geteuid() }, 0, "root fixture required");
    let root = tempfile::Builder::new()
        .prefix("aegis-h3-keylog-ancestor-")
        .tempdir_in("/dev/shm")
        .unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let attempt = root.path().join("attempt");
    let server = attempt.join("server");
    std::fs::create_dir(&attempt).unwrap();
    std::fs::set_permissions(&attempt, std::fs::Permissions::from_mode(0o711)).unwrap();
    std::fs::create_dir(&server).unwrap();
    chown(&server, Some(SERVER_UID), Some(SERVER_GID)).unwrap();
    std::fs::set_permissions(&server, std::fs::Permissions::from_mode(0o700)).unwrap();

    // Cargo's private target directory is not traversable by the dropped
    // UID. Give the child only this test executable under the fixture root.
    let fixture_exe = root.path().join("fixture-test-bin");
    std::fs::copy(std::env::current_exe().unwrap(), &fixture_exe).unwrap();
    std::fs::set_permissions(&fixture_exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    let status = std::process::Command::new(&fixture_exe)
        .arg("--exact")
        .arg("relay::carrier_loop_tests::privacy_stand::h3_lab_keylog_cross_uid_execute_only_ancestor")
        .arg("--ignored")
        .env(CHILD_ENV, &server)
        .gid(SERVER_GID)
        .uid(SERVER_UID)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "server UID could not create private keylog"
    );
    let metadata = std::fs::symlink_metadata(server.join("h3-keys.log")).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_h3_lab_keylog_explicit_opt_in_refuses_without_artifact() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = directory.path().canonicalize().unwrap();
    assert!(maybe_h3_lab_keylog(&path, false).unwrap().is_none());
    assert!(std::fs::read_dir(&path).unwrap().next().is_none());
    assert!(maybe_h3_lab_keylog(&path, true).is_err());
    assert!(std::fs::read_dir(&path).unwrap().next().is_none());
}

fn chrome_lab_certificate(host: &str) -> Result<rcgen::CertifiedKey, String> {
    let names = chrome_lab_sans(host)?;
    let params = rcgen::CertificateParams::new(names.clone()).map_err(|error| error.to_string())?;
    let named = params.subject_alt_names.iter().any(|san| match san {
        rcgen::SanType::DnsName(name) => name.as_str() == host,
        _ => false,
    });
    if !named {
        return Err(format!("lab certificate is missing SAN {host}"));
    }
    rcgen::generate_simple_self_signed(names).map_err(|error| error.to_string())
}

async fn chrome_server(dir: &Path) -> Result<(), String> {
    let host = chrome_reference_host()?;
    let tls = chrome_lab_tls(host, b"h2")?;
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(tls));
    let listener = TcpListener::bind(SocketAddr::new(BIND, 0))
        .await
        .map_err(|error| error.to_string())?;
    let port = listener
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    write_json(
        &dir.join("server.json"),
        &serde_json::json!({
            "relay_ip": BIND.to_string(),
            "relay_port": port,
            "target_port": 0,
            "protocol": "tcp",
            "profile_name": "chrome-h2",
            "profile_canon": "chrome-h2-lab-cert",
            "reference_host": host,
            "certificate_san": host,
        }),
    )?;
    chrome_h2_accept_loop(dir, listener, acceptor).await
}

fn chrome_lab_tls(host: &str, alpn: &[u8]) -> Result<rustls::ServerConfig, String> {
    chrome_lab_tls_with_certificate(chrome_lab_certificate(host)?, alpn)
}

fn chrome_lab_tls_with_certificate(
    certified: rcgen::CertifiedKey,
    alpn: &[u8],
) -> Result<rustls::ServerConfig, String> {
    let rcgen::CertifiedKey { cert, key_pair } = certified;
    let mut tls = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|error| error.to_string())?
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into(),
    )
    .map_err(|error| error.to_string())?;
    tls.alpn_protocols = vec![alpn.to_vec()];
    Ok(tls)
}

async fn chrome_h2_accept_loop(
    dir: &Path,
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
) -> Result<(), String> {
    loop {
        if dir.join("stop").exists() {
            break;
        }
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue; };
                let acceptor = acceptor.clone();
                let plain_dir = dir.to_path_buf();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(stream).await else { return };
                    let log = Arc::new(Mutex::new(Vec::new()));
                    let logged = LogIo { inner: tls, log: Arc::clone(&log) };
                    let Ok(mut connection) = h2::server::handshake(logged).await else {
                        return;
                    };
                    // Navigation and the page's fetch POST share this connection.
                    // The compared HEADERS priority is the POST. The navigation
                    // HEADERS stays in its own fields and is not that value.
                    let roles = Arc::new(Mutex::new(ChromeRequestRoles::default()));
                    let mut accepted = 0usize;
                    while let Some(next) = connection.accept().await {
                        let Ok((request, mut respond)) = next else { break };
                        let (parts, mut recv) = request.into_parts();
                        let path = parts.uri.path().to_string();
                        let method = parts.method.as_str().to_string();
                        let index = accepted;
                        accepted += 1;
                        if let Ok(mut roles) = roles.lock() {
                            if method == "GET" && path == "/page" {
                                roles.navigation = Some(index);
                            }
                            if chrome_response_counts(&method, &path) {
                                roles.fetch_post = Some(index);
                            }
                        }
                        let count_dir = plain_dir.clone();
                        let log = Arc::clone(&log);
                        let roles = Arc::clone(&roles);
                        tokio::spawn(async move {
                            while let Some(chunk) = recv.data().await {
                                let Ok(chunk) = chunk else { return };
                                let n = chunk.len();
                                if recv.flow_control().release_capacity(n).is_err() {
                                    return;
                                }
                            }
                            if path == "/idle" {
                                tokio::time::sleep(Duration::from_millis(IDLE_MS)).await;
                            }
                            let known = path == "/page" || chrome_response_counts("POST", &path);
                            let body = chrome_response_body(&path);
                            let status = if known { 200 } else { 404 };
                            let mut builder = http::Response::builder().status(status);
                            if path == "/page" {
                                builder = builder.header("content-type", "text/html; charset=utf-8");
                            }
                            let response = builder.body(()).unwrap();
                            let end = body.is_empty();
                            let Ok(mut send) = respond.send_response(response, end) else { return };
                            if !end {
                                let mut rest = bytes::Bytes::from(body);
                                while !rest.is_empty() {
                                    let chunk = rest.split_to(rest.len().min(16_384));
                                    let end = rest.is_empty();
                                    if send.send_data(chunk, end).is_err() {
                                        return;
                                    }
                                }
                            }
                            if chrome_response_counts(&method, &path) {
                                write_chrome_fetch_h2(&count_dir, &log, &roles);
                                note_chrome_response(&count_dir);
                            }
                        });
                    }
                });
            }
            _ = tokio::time::sleep(Duration::from_millis(200)) => {}
        }
    }
    Ok(())
}

async fn chrome_h3_server(dir: &Path) -> Result<(), String> {
    let host = chrome_reference_host()?;
    let certified = chrome_lab_certificate(host)?;
    let spki = chrome_lab_spki_sha256_b64(&certified)?;
    let tls = chrome_h3_server_tls(certified)?;
    #[cfg(target_os = "linux")]
    let mut tls = tls;
    let keylog_enabled = match std::env::var("AEGIS_PRIVACY_STAND_H3_PRIVATE_KEYLOG") {
        Err(std::env::VarError::NotPresent) => false,
        Ok(value) if value == "enable" => true,
        _ => return Err("H3 lab keylog opt-in value refused".into()),
    };
    #[cfg(target_os = "linux")]
    attach_h3_lab_keylog(&mut tls, dir, keylog_enabled)?;
    #[cfg(not(target_os = "linux"))]
    if keylog_enabled {
        return Err("H3 lab keylog requires Linux private-file custody".into());
    }
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|error| error.to_string())?;
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        SocketAddr::new(BIND, 0),
    )
    .map_err(|error| error.to_string())?;
    write_json(
        &dir.join("server.json"),
        &serde_json::json!({
            "relay_ip": BIND.to_string(),
            "relay_port": endpoint.local_addr().map_err(|error| error.to_string())?.port(),
            "protocol": "udp",
            "profile_name": "chrome-h3",
            "profile_canon": "chrome-h3-lab-cert",
            "reference_host": host,
            "certificate_san": host,
            "certificate_spki_sha256": spki,
        }),
    )?;
    loop {
        tokio::select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let dcid = incoming.orig_dst_cid().to_string();
                let dir = dir.to_path_buf();
                tokio::spawn(async move {
                    match incoming.await {
                        Ok(connection) => {
                            if let Err(error) = chrome_h3_connection(connection, &dir, &dcid).await {
                                let _ = write_json(
                                    &dir.join("h3-connection-error.json"),
                                    &serde_json::json!({
                                        "error": error,
                                        "observed_at": "lab_h3_terminator",
                                    }),
                                );
                            }
                        }
                        Err(error) => {
                            let _ = write_json(
                                &dir.join("h3-accept-error.json"),
                                &serde_json::json!({
                                    "error": error.to_string(),
                                    "observed_at": "lab_h3_terminator",
                                }),
                            );
                        }
                    }
                });
            }
            () = wait_stop(dir) => break,
        }
    }
    endpoint.close(quinn::VarInt::from_u32(0), b"stand stopped");
    Ok(())
}

async fn chrome_h3_connection(
    connection: quinn::Connection,
    dir: &Path,
    dcid: &str,
) -> Result<(), String> {
    let peer_port = connection.remote_address().port();
    let negotiated_h3 = connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .is_some_and(|data| data.protocol.as_deref() == Some(b"h3"));
    if !negotiated_h3 {
        return Err("Chrome reference did not negotiate h3".into());
    }
    let mut h3 = h3::server::builder()
        .build::<_, bytes::Bytes>(h3_quinn::Connection::new(connection))
        .await
        .map_err(|error| error.to_string())?;
    while let Some(resolver) = h3.accept().await.map_err(|error| error.to_string())? {
        let (request, mut stream) = resolver
            .resolve_request()
            .await
            .map_err(|error| error.to_string())?;
        let dir = dir.to_path_buf();
        let dcid = dcid.to_string();
        tokio::spawn(async move {
            let path = request.uri().path();
            let method = request.method().as_str();
            // Bound the lab request as well as the response. No tunnel or
            // product data is accepted by this reference-only endpoint.
            use bytes::Buf;
            let mut received = 0usize;
            loop {
                match stream.recv_data().await {
                    Ok(Some(chunk)) => {
                        received = received.saturating_add(chunk.remaining());
                        if received > BULK_LEN {
                            return;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => return,
                }
            }
            if path == "/idle" {
                tokio::time::sleep(Duration::from_millis(IDLE_MS)).await;
            }
            let fetch = chrome_response_counts(method, path);
            let known = (method == "GET" && path == "/page") || fetch;
            let mut response = http::Response::builder().status(if known { 200 } else { 404 });
            if path == "/page" {
                response = response.header("content-type", "text/html; charset=utf-8");
            }
            let Ok(response) = response.body(()) else {
                return;
            };
            if stream.send_response(response).await.is_err() {
                return;
            }
            let body = if known {
                chrome_response_body(path)
            } else {
                Vec::new()
            };
            if !body.is_empty() && stream.send_data(bytes::Bytes::from(body)).await.is_err() {
                return;
            }
            if stream.finish().await.is_err() {
                return;
            }
            if fetch || (method == "GET" && path == "/page") {
                // The DCID binds this log to the QUIC connection that carried
                // the request. A later trial can reuse the peer port.
                if dcid.is_empty()
                    || dcid.len() > 40
                    || !dcid.bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    return;
                }
                let log = serde_json::json!({
                    "alpn": "h3", "method": method, "path": path,
                    "peer_port": peer_port, "dcid": dcid, "request_bytes": received,
                    "response_finished": true, "observed_at": "lab_h3_terminator",
                    "real_network_claim": false, "full_chrome_parity": false,
                });
                let name = if fetch {
                    format!("h3-{dcid}.json")
                } else {
                    format!("h3-navigation-{dcid}.json")
                };
                if write_json(&dir.join(name), &log).is_ok() && fetch {
                    note_chrome_response(&dir);
                }
            }
        });
    }
    Ok(())
}

async fn wait_stop(dir: &Path) {
    while !dir.join("stop").exists() {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn client_role(dir: &Path) -> Result<(), String> {
    TcpListener::bind(SocketAddr::new(CLIENT_BIND, 0))
        .await
        .map(|_| ())
        .map_err(|_| "refusing: client role is not in the stand client namespace".to_string())?;
    if TcpListener::bind(SocketAddr::new(BIND, 0)).await.is_ok() {
        return Err("refusing: client role can bind the server address".into());
    }
    let server = wait_json(&dir.join("server.json"), Duration::from_secs(30)).await?;
    let carrier = env_required("AEGIS_PRIVACY_STAND_CARRIER")?;
    let profile_name = env_required("AEGIS_PRIVACY_STAND_PROFILE")?;
    let workload = env_required("AEGIS_PRIVACY_STAND_WORKLOAD")?;
    let repeat: usize = env_required("AEGIS_PRIVACY_STAND_REPEAT")?
        .parse()
        .map_err(|_| "repeat is not an integer".to_string())?;
    if !(1..=64).contains(&repeat) {
        return Err("repeat must be 1..=64".into());
    }
    if server["profile_name"].as_str() != Some(profile_name.as_str()) {
        return Err("server profile does not match the client role".into());
    }
    let profile = profile_by_name(&profile_name)?;
    require_admitted(&carrier, &profile_name, &profile)?;
    let relay_port = json_u16(&server, "relay_port")?;
    let target_port = json_u16(&server, "target_port")?;
    let relay_addr = SocketAddr::new(BIND, relay_port);
    let mut relay = client_from_files(&server, profile)?;
    let _proxy = match carrier.as_str() {
        "secure-h2" => {
            relay.endpoints = vec![endpoint(relay_addr)];
            relay.carrier_program = Some(direct_program());
            relay.carrier_failover = None;
            None
        }
        "web-response" => {
            let proxy = fault_proxy().await?;
            relay.web_response = Some(web_settings(&server, relay_addr.ip())?);
            relay.endpoints = vec![endpoint(proxy.address()), endpoint(relay_addr)];
            relay.carrier_program = Some(web_program(relay_addr.ip()));
            relay.carrier_failover = Some(bench_failover());
            set_test_network(&relay, NetworkKey::UNKNOWN);
            Some(proxy)
        }
        "enrolled-quic" => {
            let proxy = fault_proxy().await?;
            relay.endpoints = vec![endpoint(proxy.address()), endpoint(relay_addr)];
            relay.carrier_program = Some(quic_program());
            relay.carrier_failover = Some(bench_failover());
            set_test_network(&relay, NetworkKey::UNKNOWN);
            Some(proxy)
        }
        other => return Err(format!("client carrier {other} is not runnable")),
    };
    if carrier != "secure-h2" {
        one_transfer(&relay, target_port, &[0x11; SHORT_LEN], false)
            .await
            .map_err(|error| format!("prime failed: {error}"))?;
        let active = inspect(&relay, |controller| controller.active(NetworkKey::UNKNOWN));
        if active != Some(1) {
            return Err(format!(
                "prime did not select the fallback carrier: {active:?}"
            ));
        }
    }
    write_json(&dir.join("primed"), &serde_json::json!({"ok": true}))?;
    if !wait_file(&dir.join("capture-go"), Duration::from_secs(60)).await {
        return Err("timed out waiting for the capture to start".into());
    }
    let mut trials = Vec::with_capacity(repeat);
    for index in 0..repeat {
        let started = unix_us();
        let idle = workload == "idle";
        let payload = match workload.as_str() {
            "short" => vec![0x11u8; SHORT_LEN],
            "bulk" => vec![0x5Au8; BULK_LEN],
            "idle" => Vec::new(),
            other => return Err(format!("unknown workload {other}")),
        };
        let outcome = match one_transfer(&relay, target_port, &payload, idle).await {
            Ok(()) => 1,
            Err(error) if error.contains("timed out") => 3,
            Err(_) => 2,
        };
        let finished = unix_us();
        trials.push(serde_json::json!({
            "index": index,
            "outcome": outcome,
            "started_unix_us": started,
            "finished_unix_us": finished,
        }));
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let label = if profile_name == "none" { 0 } else { 1 };
    write_json(
        &dir.join("trials.json"),
        &serde_json::json!({
            "carrier": carrier,
            "workload": workload,
            "profile_name": profile_name,
            "label": label,
            "short_bytes": SHORT_LEN,
            "bulk_bytes": BULK_LEN,
            "idle_ms": IDLE_MS,
            "trials": trials,
        }),
    )
}

fn path_field(server: &serde_json::Value, name: &str) -> Result<PathBuf, String> {
    server[name]
        .as_str()
        .map(PathBuf::from)
        .ok_or_else(|| format!("server.json missing {name}"))
}

fn json_u16(server: &serde_json::Value, name: &str) -> Result<u16, String> {
    server[name]
        .as_u64()
        .and_then(|value| u16::try_from(value).ok())
        .ok_or_else(|| format!("server.json missing {name}"))
}

fn web_settings(
    server: &serde_json::Value,
    ingress: IpAddr,
) -> Result<WebResponseSettings, String> {
    Ok(WebResponseSettings {
        tcp_rotation: Default::default(),
        authority: "site.test".into(),
        descriptor_path: "/private/descriptor".into(),
        allowed_ingress_ips: vec![ingress],
        credential_file: path_field(server, "admission_file")?,
    })
}

fn direct_program() -> CarrierProgramSettings {
    CarrierProgramSettings {
        routes: vec![CarrierRoute {
            channel: CarrierChannel::DirectH2,
            endpoint_index: 0,
        }],
        bridge: None,
        web_response: None,
        ech_scope: None,
        fronted_ech_authority: None,
    }
}

fn web_program(ingress: IpAddr) -> CarrierProgramSettings {
    CarrierProgramSettings {
        routes: vec![
            CarrierRoute {
                channel: CarrierChannel::DirectH2,
                endpoint_index: 0,
            },
            CarrierRoute {
                channel: CarrierChannel::WebResponse,
                endpoint_index: 1,
            },
        ],
        bridge: None,
        web_response: Some(WebResponseDeclaration {
            fetch_post: None,
            authority: "site.test".into(),
            descriptor_path: "/private/descriptor".into(),
            allowed_ingress_ips: vec![ingress],
        }),
        ech_scope: None,
        fronted_ech_authority: None,
    }
}

fn quic_program() -> CarrierProgramSettings {
    CarrierProgramSettings {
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
    }
}

async fn fault_proxy() -> Result<FaultProxy, String> {
    let parked = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let proxy = FaultProxy::start(parked.local_addr().map_err(|error| error.to_string())?).await;
    proxy.set(Fault::ResetAfterClientHello).await;
    Ok(proxy)
}

fn client_from_files(
    server: &serde_json::Value,
    profile: Option<PrivacySettings>,
) -> Result<RelaySettings, String> {
    let inner = aegis_core::secure_channel::ClientSettings {
        kx_floor: None,
        server_name: "inner.test".into(),
        server_ca: path_field(server, "client_ca")?,
        cert: path_field(server, "client_cert")?,
        key: path_field(server, "client_key")?,
    };
    let mut relay = RelaySettings {
        server: "10.0.0.1:9".into(),
        server_name: "site.test".into(),
        auth_token: String::new(),
        ca_cert: Some(path_field(server, "outer_ca")?),
        transport_priority: vec![aegis_core::TunnelTransportFamily::GrpcStream],
        udp_transport_priority: Some(vec![aegis_core::TunnelTransportFamily::GrpcDatagram]),
        // What `device_bundle_profile` renders: the stand measures the outer
        // ClientHello a device sends, not an explicit rustls opt-out.
        tls_backend: aegis_core::RelayTlsBackend::ChromeLikeExperimental,
        connect_timeout_ms: 10_000,
        inner_tls: Some(inner),
        authenticated_shaping: profile,
        ..RelaySettings::default()
    };
    relay.auth_token.clear();
    Ok(relay)
}

async fn one_transfer(
    relay: &RelaySettings,
    target_port: u16,
    payload: &[u8],
    idle: bool,
) -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    let app = TcpStream::connect(address)
        .await
        .map_err(|error| error.to_string())?;
    let (local, _) = listener.accept().await.map_err(|error| error.to_string())?;
    let settings = relay.clone();
    let session = tokio::spawn(async move {
        crate::relay::run_relay_tunnel(
            local,
            &settings,
            "127.0.0.1".into(),
            target_port,
            None,
            None,
            None,
        )
        .await
    });
    let _ = app.set_nodelay(true);
    let mut app = app;
    let transfer = tokio::time::timeout(Duration::from_secs(40), async {
        if idle {
            tokio::time::sleep(Duration::from_millis(IDLE_MS)).await;
            app.shutdown().await.map_err(|error| error.to_string())?;
        } else {
            app.write_all(payload)
                .await
                .map_err(|error| error.to_string())?;
            app.shutdown().await.map_err(|error| error.to_string())?;
            let mut received = Vec::new();
            app.read_to_end(&mut received)
                .await
                .map_err(|error| error.to_string())?;
            if received != payload {
                return Err(format!(
                    "echo length {} != {}",
                    received.len(),
                    payload.len()
                ));
            }
        }
        Ok::<(), String>(())
    })
    .await;
    let joined = tokio::time::timeout(Duration::from_secs(10), session).await;
    match (transfer, joined) {
        (Ok(Ok(())), Ok(Ok(Ok(())))) => Ok(()),
        (Err(_), _) => Err("trial timed out".into()),
        (Ok(Err(error)), _) => Err(error),
        (_, Ok(Ok(Err(error)))) => Err(format!("{error:#}")),
        (_, Ok(Err(error))) => Err(format!("session join {error}")),
        (_, Err(_)) => Err("session hung".into()),
    }
}

fn unix_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_micros() as u64)
        .unwrap_or(0)
}

fn write_json(path: &Path, value: &serde_json::Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let body = serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?;
    std::fs::write(path, body).map_err(|error| error.to_string())
}

async fn wait_file(path: &Path, budget: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + budget;
    while tokio::time::Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    path.exists()
}

struct LogIo<T> {
    inner: T,
    log: Arc<Mutex<Vec<u8>>>,
}

impl<T: AsyncRead + Unpin> AsyncRead for LogIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let filled = buf.filled();
            if let Ok(mut log) = this.log.lock() {
                log.extend_from_slice(&filled[before..]);
            }
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for LogIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

fn flush_h2_plaintext(dir: &Path, log: &Mutex<Vec<u8>>) {
    let bytes = log.lock().map(|guard| guard.clone()).unwrap_or_default();
    write_h2_plaintext(dir, &bytes);
}

fn write_h2_plaintext(dir: &Path, bytes: &[u8]) {
    let path = dir.join("plaintext.json");
    let Some(seen) = observe_h2(bytes) else {
        return;
    };
    let _ = write_json(
        &path,
        &serde_json::json!({
            "h2_preface_sha256": seen.preface,
            "h2_settings_sha256": seen.settings,
            "h2_window_update_increment": seen.window_update_increment,
            "headers_priority_weight": seen.headers_priority_weight,
            "h2_headers_priority_exclusive": seen.headers_priority_exclusive,
            "h2_headers_priority_dependency": seen.headers_priority_dependency,
            "h2_client_pings": seen.client_pings,
            "h2_headers_role": "sole_client_headers",
            "observed_at": "lab_tls_terminator",
            "real_network_claim": false,
            "full_chrome_parity": false,
        }),
    );
}

#[derive(Default, Clone, Copy)]
struct ChromeRequestRoles {
    navigation: Option<usize>,
    fetch_post: Option<usize>,
}

struct H2HeadersPriority {
    weight: Option<u16>,
    exclusive: bool,
    dependency: u32,
}

fn h2_headers_priorities(bytes: &[u8]) -> Vec<H2HeadersPriority> {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if bytes.len() < PREFACE.len() || &bytes[..PREFACE.len()] != PREFACE {
        return Vec::new();
    }
    let mut offset = PREFACE.len();
    let mut out = Vec::new();
    while offset + 9 <= bytes.len() {
        let length =
            u32::from_be_bytes([0, bytes[offset], bytes[offset + 1], bytes[offset + 2]]) as usize;
        let kind = bytes[offset + 3];
        let flags = bytes[offset + 4];
        if offset + 9 + length > bytes.len() {
            break;
        }
        let payload = &bytes[offset + 9..offset + 9 + length];
        if kind == 0x1 {
            let mut weight = None;
            let mut exclusive = false;
            let mut dependency = 0_u32;
            if flags & 0x20 != 0 && payload.len() >= 5 {
                exclusive = payload[0] & 0x80 != 0;
                dependency = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                    & 0x7fff_ffff;
                weight = Some(u16::from(payload[4]));
            }
            out.push(H2HeadersPriority {
                weight,
                exclusive,
                dependency,
            });
        }
        offset += 9 + length;
    }
    out
}

fn chrome_fetch_page() -> &'static str {
    concat!(
        "<!doctype html><meta charset=utf-8><title>lab</title><script>",
        "const w=new URLSearchParams(location.search).get('workload');",
        "if(w!=='short'&&w!=='bulk'&&w!=='idle')throw new Error('workload');",
        "const n=w==='bulk'?65536:(w==='idle'?0:32);",
        "fetch('/'+w,{method:'POST',body:new Uint8Array(n),",
        "headers:{'content-type':'application/octet-stream'}});",
        "</script>"
    )
}

fn chrome_response_body(path: &str) -> Vec<u8> {
    match path {
        "/page" => chrome_fetch_page().as_bytes().to_vec(),
        "/bulk" => vec![0x5Au8; BULK_LEN],
        "/short" => vec![0x11u8; SHORT_LEN],
        _ => Vec::new(),
    }
}

fn write_chrome_fetch_h2(dir: &Path, log: &Mutex<Vec<u8>>, roles: &Mutex<ChromeRequestRoles>) {
    let bytes = log.lock().map(|guard| guard.clone()).unwrap_or_default();
    let roles = roles.lock().map(|guard| *guard).unwrap_or_default();
    let Some(fetch_index) = roles.fetch_post else {
        return;
    };
    let Some(seen) = observe_h2(&bytes) else {
        return;
    };
    let frames = h2_headers_priorities(&bytes);
    let Some(fetch) = frames.get(fetch_index) else {
        return;
    };
    let Some(weight) = fetch.weight else {
        let _ = write_json(
            &dir.join("plaintext.json"),
            &serde_json::json!({
                "h2_headers_role": "fetch_post_without_priority_flag",
                "fetch_headers_index": fetch_index,
                "navigation_recorded_separately": true,
                "real_network_claim": false,
                "full_chrome_parity": false,
            }),
        );
        return;
    };
    let navigation = roles.navigation.and_then(|index| frames.get(index));
    let _ = write_json(
        &dir.join("plaintext.json"),
        &serde_json::json!({
            "h2_preface_sha256": seen.preface,
            "h2_settings_sha256": seen.settings,
            "h2_window_update_increment": seen.window_update_increment,
            "settings_scope": "connection",
            "window_update_scope": "connection",
            "headers_priority_weight": weight,
            "h2_headers_priority_exclusive": fetch.exclusive,
            "h2_headers_priority_dependency": fetch.dependency,
            "h2_headers_role": "fetch_post",
            "fetch_headers_index": fetch_index,
            "navigation_headers_priority_weight": navigation.and_then(|frame| frame.weight),
            "navigation_headers_priority_exclusive": navigation.map(|frame| frame.exclusive),
            "navigation_headers_priority_dependency": navigation.map(|frame| frame.dependency),
            "navigation_headers_index": roles.navigation,
            "navigation_recorded_separately": true,
            "h2_client_pings": seen.client_pings,
            "observed_at": "lab_tls_terminator",
            "real_network_claim": false,
            "full_chrome_parity": false,
        }),
    );
}

struct ObservedH2 {
    preface: String,
    settings: String,
    window_update_increment: u32,
    headers_priority_weight: u16,
    headers_priority_exclusive: bool,
    headers_priority_dependency: u32,
    client_pings: u16,
}

fn observe_h2(bytes: &[u8]) -> Option<ObservedH2> {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if bytes.len() < PREFACE.len() || &bytes[..PREFACE.len()] != PREFACE {
        return None;
    }
    let preface = format!("{:x}", Sha256::digest(PREFACE));
    let mut offset = PREFACE.len();
    let mut settings = None;
    let mut window = None;
    let mut weight = None;
    let mut exclusive = false;
    let mut dependency = 0_u32;
    let mut pings = 0_u16;
    while offset + 9 <= bytes.len() {
        let length =
            u32::from_be_bytes([0, bytes[offset], bytes[offset + 1], bytes[offset + 2]]) as usize;
        let kind = bytes[offset + 3];
        let flags = bytes[offset + 4];
        let stream = u32::from_be_bytes([
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
            bytes[offset + 8],
        ]) & 0x7fff_ffff;
        if offset + 9 + length > bytes.len() {
            break;
        }
        let payload = &bytes[offset + 9..offset + 9 + length];
        if kind == 0x4 && settings.is_none() && stream == 0 {
            settings = Some(format!("{:x}", Sha256::digest(payload)));
        }
        if kind == 0x8 && window.is_none() && stream == 0 && payload.len() == 4 {
            window = Some(
                u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff,
            );
        }
        if kind == 0x1 && weight.is_none() && flags & 0x20 != 0 && payload.len() >= 5 {
            exclusive = payload[0] & 0x80 != 0;
            dependency =
                u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff;
            weight = Some(u16::from(payload[4]));
        }
        if kind == 0x6 && flags & 0x1 == 0 && stream == 0 {
            pings = pings.saturating_add(1);
        }
        offset += 9 + length;
    }
    Some(ObservedH2 {
        preface,
        settings: settings?,
        window_update_increment: window.unwrap_or(0),
        headers_priority_weight: weight.unwrap_or(0),
        headers_priority_exclusive: exclusive,
        headers_priority_dependency: dependency,
        client_pings: pings,
    })
}

fn lab_upstream_connector(ca_path: &Path) -> Result<tokio_rustls::TlsConnector, String> {
    let pem = std::fs::read(ca_path).map_err(|error| error.to_string())?;
    use rustls::pki_types::pem::PemObject;
    let cert = rustls::pki_types::CertificateDer::from_pem_slice(&pem)
        .map_err(|error| error.to_string())?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).map_err(|error| error.to_string())?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| error.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"h2".to_vec()];
    Ok(tokio_rustls::TlsConnector::from(Arc::new(client)))
}

async fn spawn_plaintext_splice(
    bind: SocketAddr,
    acceptor: tokio_rustls::TlsAcceptor,
    upstream: SocketAddr,
    connector: tokio_rustls::TlsConnector,
    dir: PathBuf,
) -> Result<(u16, tokio::task::JoinHandle<()>), String> {
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|error| error.to_string())?;
    spawn_plaintext_splice_on(listener, acceptor, upstream, connector, dir).await
}

async fn spawn_plaintext_splice_on(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    upstream: SocketAddr,
    connector: tokio_rustls::TlsConnector,
    dir: PathBuf,
) -> Result<(u16, tokio::task::JoinHandle<()>), String> {
    let port = listener
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    let task = tokio::spawn(async move {
        loop {
            if dir.join("stop").exists() {
                break;
            }
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let acceptor = acceptor.clone();
                    let connector = connector.clone();
                    let plain_dir = dir.clone();
                    tokio::spawn(async move {
                        let _ = splice_one(acceptor, connector, upstream, stream, &plain_dir).await;
                    });
                }
                _ = tokio::time::sleep(Duration::from_millis(200)) => {}
            }
        }
    });
    Ok((port, task))
}

async fn splice_one(
    acceptor: tokio_rustls::TlsAcceptor,
    connector: tokio_rustls::TlsConnector,
    upstream: SocketAddr,
    stream: TcpStream,
    dir: &Path,
) -> Result<(), String> {
    let client = acceptor
        .accept(stream)
        .await
        .map_err(|error| error.to_string())?;
    let tcp = TcpStream::connect(upstream)
        .await
        .map_err(|error| error.to_string())?;
    let name =
        rustls::pki_types::ServerName::try_from("site.test").map_err(|error| error.to_string())?;
    let upstream_tls = connector
        .connect(name, tcp)
        .await
        .map_err(|error| error.to_string())?;
    let log = Arc::new(Mutex::new(Vec::new()));
    let logged = LogIo {
        inner: client,
        log: Arc::clone(&log),
    };
    let (mut client_read, mut client_write) = tokio::io::split(logged);
    let (mut up_read, mut up_write) = tokio::io::split(upstream_tls);
    let forward = async {
        let mut buf = vec![0u8; 16_384];
        loop {
            let n = match client_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if up_write.write_all(&buf[..n]).await.is_err() {
                break;
            }
            let _ = up_write.flush().await;
            flush_h2_plaintext(dir, &log);
        }
        let _ = up_write.shutdown().await;
    };
    let back = async {
        let _ = tokio::io::copy(&mut up_read, &mut client_write).await;
        let _ = client_write.shutdown().await;
    };
    tokio::join!(forward, back);
    flush_h2_plaintext(dir, &log);
    Ok(())
}

async fn wait_json(path: &Path, budget: Duration) -> Result<serde_json::Value, String> {
    if !wait_file(path, budget).await {
        return Err(format!("timed out waiting for {}", path.display()));
    }
    let bytes = std::fs::read(path).map_err(|error| error.to_string())?;
    serde_json::from_slice(&bytes).map_err(|error| error.to_string())
}

fn chrome_response_counts(method: &str, path: &str) -> bool {
    method == "POST" && matches!(path, "/short" | "/bulk" | "/idle")
}

fn note_chrome_response(dir: &Path) {
    use std::io::Write;
    let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("responses.count"))
    else {
        return;
    };
    let _ = file.write_all(b"1\n");
}

fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + payload.len());
    let len = payload.len() as u32;
    out.extend_from_slice(&len.to_be_bytes()[1..]);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn sample_h2_prefix() -> Vec<u8> {
    let mut payload = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    payload.extend(h2_frame(0x4, 0, 0, &[0, 3, 0, 0, 0, 100]));
    payload.extend(h2_frame(0x8, 0, 0, &15_663_105u32.to_be_bytes()));
    payload.extend(h2_frame(0x1, 0x20, 1, &[0x80, 0, 0, 0, 219]));
    payload.extend(h2_frame(0x6, 0, 0, &[1, 2, 3, 4, 5, 6, 7, 8]));
    payload.extend(h2_frame(0x6, 0x1, 0, &[1, 2, 3, 4, 5, 6, 7, 8]));
    payload
}

#[test]
fn chrome_response_count_ignores_extra_requests_and_appends_one_line() {
    assert!(chrome_response_counts("POST", "/short"));
    assert!(chrome_response_counts("POST", "/bulk"));
    assert!(chrome_response_counts("POST", "/idle"));
    assert!(!chrome_response_counts("GET", "/short"));
    assert!(!chrome_response_counts("GET", "/page"));
    assert!(!chrome_response_counts("POST", "/page"));
    assert!(!chrome_response_counts("GET", "/favicon.ico"));
    let dir = tempfile::tempdir().unwrap();
    note_chrome_response(dir.path());
    note_chrome_response(dir.path());
    let text = std::fs::read_to_string(dir.path().join("responses.count")).unwrap();
    assert_eq!(text.lines().filter(|line| !line.is_empty()).count(), 2);
}

#[test]
fn observe_h2_keeps_the_first_priority_and_ignores_ping_acks() {
    let mut payload = sample_h2_prefix();
    let seen = observe_h2(&payload).unwrap();
    assert_eq!(seen.window_update_increment, 15_663_105);
    assert_eq!(seen.headers_priority_weight, 219);
    assert!(seen.headers_priority_exclusive);
    assert_eq!(seen.headers_priority_dependency, 0);
    assert_eq!(seen.client_pings, 1);
    payload.extend(h2_frame(0x8, 0, 0, &1u32.to_be_bytes()));
    payload.extend(h2_frame(0x1, 0x20, 3, &[0, 0, 0, 7, 255]));
    let again = observe_h2(&payload).unwrap();
    assert_eq!(again.window_update_increment, 15_663_105);
    assert_eq!(again.headers_priority_weight, 219);
    assert_eq!(again.headers_priority_dependency, 0);
    assert_eq!(again.client_pings, 1);
    let frames = h2_headers_priorities(&payload);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].weight, Some(219));
    assert_eq!(frames[1].weight, Some(255));
}

#[test]
fn chrome_fetch_post_priority_stays_apart_from_navigation() {
    let mut payload = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    payload.extend(h2_frame(0x4, 0, 0, &[0, 3, 0, 0, 0, 100]));
    payload.extend(h2_frame(0x8, 0, 0, &15_663_105u32.to_be_bytes()));
    payload.extend(h2_frame(0x1, 0x24, 1, &[0x80, 0, 0, 0, 255]));
    payload.extend(h2_frame(0x1, 0x24, 3, &[0x80, 0, 0, 0, 219]));
    let page = chrome_fetch_page();
    assert!(page.contains("method:'POST'"));
    assert!(page.contains("workload"));
    assert!(!page.contains("/page"));
    let dir = tempfile::tempdir().unwrap();
    let log = Mutex::new(payload);
    let roles = Mutex::new(ChromeRequestRoles {
        navigation: Some(0),
        fetch_post: Some(1),
    });
    write_chrome_fetch_h2(dir.path(), &log, &roles);
    let recorded: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("plaintext.json")).unwrap()).unwrap();
    assert_eq!(recorded["headers_priority_weight"], 219);
    assert_eq!(recorded["h2_headers_priority_exclusive"], true);
    assert_eq!(recorded["h2_headers_priority_dependency"], 0);
    assert_eq!(recorded["h2_headers_role"], "fetch_post");
    assert_eq!(recorded["navigation_headers_priority_weight"], 255);
    assert_eq!(recorded["navigation_recorded_separately"], true);
    assert_eq!(recorded["settings_scope"], "connection");
    assert_eq!(recorded["window_update_scope"], "connection");
    assert_eq!(recorded["h2_window_update_increment"], 15_663_105);
    assert_eq!(chrome_response_body("/page"), page.as_bytes());
    assert_eq!(chrome_response_body("/short").len(), SHORT_LEN);
    assert!(chrome_response_body("/idle").is_empty());
}

#[tokio::test]
async fn privacy_stand_web_response_records_measured_outer_h2() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = IdentityFixture::with_timeouts(20_000, 60_000).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let (port, _, harness, splice) = start_web(&fixture, None, ip, dir.path()).await.unwrap();
    let server = serde_json::json!({
        "outer_ca": fixture.outer_ca,
        "client_cert": fixture.client.cert,
        "client_key": fixture.client.key,
        "client_ca": fixture.client.server_ca,
        "admission_file": fixture.admission_file,
    });
    let mut relay = client_from_files(&server, None).unwrap();
    let proxy = fault_proxy().await.unwrap();
    relay.web_response = Some(web_settings(&server, ip).unwrap());
    relay.endpoints = vec![
        endpoint(proxy.address()),
        endpoint(SocketAddr::new(ip, port)),
    ];
    relay.carrier_program = Some(web_program(ip));
    relay.carrier_failover = Some(bench_failover());
    set_test_network(&relay, NetworkKey::UNKNOWN);
    let target = echo_server().await.unwrap();
    one_transfer(&relay, target, &[0x11; SHORT_LEN], false)
        .await
        .unwrap();
    assert_eq!(
        inspect(&relay, |controller| controller.active(NetworkKey::UNKNOWN)),
        Some(1)
    );
    let path = dir.path().join("plaintext.json");
    assert!(
        wait_file(&path, Duration::from_secs(2)).await,
        "web-response leaves aegis-outer-h2-not-decrypted-in-this-stand instead of measured frames"
    );
    let recorded: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(
        recorded["h2_preface_sha256"],
        format!("{:x}", Sha256::digest(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
    );
    let settings: Vec<u8> = aegis_chrome_profile::chrome_stable()
        .http2
        .settings
        .iter()
        .flat_map(|setting| {
            setting
                .id
                .to_be_bytes()
                .into_iter()
                .chain(setting.value.to_be_bytes())
        })
        .collect();
    assert_eq!(
        recorded["h2_settings_sha256"],
        format!("{:x}", Sha256::digest(settings))
    );
    assert_eq!(recorded["h2_window_update_increment"], 15_663_105);
    assert_eq!(recorded["headers_priority_weight"], 219);
    assert_eq!(recorded["h2_headers_priority_exclusive"], true);
    assert_eq!(recorded["h2_headers_priority_dependency"], 0);
    assert_eq!(recorded["h2_client_pings"], 0);
    assert_eq!(recorded["real_network_claim"], false);
    assert_eq!(recorded["full_chrome_parity"], false);
    if let Some(splice) = splice {
        splice.abort();
    }
    drop(harness);
}

#[tokio::test]
async fn lab_splice_records_the_client_h2_prefix_without_touching_the_product() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let certified = rcgen::generate_simple_self_signed(vec!["site.test".into()]).unwrap();
    let cert = certified.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key.into())
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_acceptor = acceptor.clone();
    let upstream = tokio::spawn(async move {
        let (tcp, _) = upstream_listener.accept().await.unwrap();
        let mut tls = upstream_acceptor.accept(tcp).await.unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 2048];
        loop {
            match tokio::time::timeout(Duration::from_secs(2), tls.read(&mut buf)).await {
                Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
            }
        }
        got
    });
    let dir = tempfile::tempdir().unwrap();
    let (port, task) = spawn_plaintext_splice(
        "127.0.0.1:0".parse().unwrap(),
        acceptor,
        upstream_addr,
        connector.clone(),
        dir.path().to_path_buf(),
    )
    .await
    .unwrap();
    let payload = sample_h2_prefix();
    let tcp = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .await
        .unwrap();
    let name = rustls::pki_types::ServerName::try_from("site.test").unwrap();
    let mut tls = connector.connect(name, tcp).await.unwrap();
    tls.write_all(&payload).await.unwrap();
    tls.flush().await.unwrap();
    let path = dir.path().join("plaintext.json");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !path.exists() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let recorded: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let seen = observe_h2(&payload).unwrap();
    assert_eq!(recorded["h2_preface_sha256"], seen.preface);
    assert_eq!(recorded["h2_settings_sha256"], seen.settings);
    assert_eq!(
        recorded["h2_window_update_increment"],
        seen.window_update_increment
    );
    assert_eq!(
        recorded["headers_priority_weight"],
        seen.headers_priority_weight
    );
    assert_eq!(
        recorded["h2_headers_priority_exclusive"],
        seen.headers_priority_exclusive
    );
    assert_eq!(recorded["h2_client_pings"], seen.client_pings);
    assert_eq!(recorded["full_chrome_parity"], false);
    tls.shutdown().await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(3), upstream)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, payload);
    task.abort();
}

#[derive(Debug)]
struct LoopbackOutcome {
    echo_received: Option<usize>,
    app_error: Option<String>,
    session_error: Option<String>,
}

async fn loopback_profile_error(name: &str, payload: &[u8]) -> LoopbackOutcome {
    let fixture = IdentityFixture::with_timeouts(20_000, 60_000).expect("fixture");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
    let target = listener.local_addr().expect("echo addr").port();
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            let _ = seen_tx.send(None);
            return;
        };
        let mut received = Vec::new();
        let _ = socket.read_to_end(&mut received).await;
        let n = received.len();
        let _ = socket.write_all(&received).await;
        let _ = socket.shutdown().await;
        let _ = seen_tx.send(Some(n));
    });
    let profile = profile_by_name(name).expect("profile").expect("named");
    let mut cfg: aegis_server::config::ServerConfig =
        toml::from_str(&direct_config(&fixture)).expect("config");
    cfg.auth_token.clear();
    cfg.listen = "127.0.0.1:0".into();
    cfg.limits.read_timeout_ms = 30_000;
    cfg.limits.write_timeout_ms = 30_000;
    if let Some(inner) = cfg.transport.inner_tls.as_mut() {
        inner.handshake_timeout_ms = 20_000;
        inner.idle_timeout_ms = 60_000;
    }
    cfg.transport.authenticated_shaping = Some(profile.clone());
    let (address, hold) = start_server(cfg).await;
    let server = serde_json::json!({
        "outer_ca": fixture.outer_ca,
        "client_cert": fixture.client.cert,
        "client_key": fixture.client.key,
        "client_ca": fixture.client.server_ca,
    });
    let mut relay = client_from_files(&server, Some(profile)).expect("client");
    relay.endpoints = vec![endpoint(address)];
    relay.carrier_program = Some(direct_program());
    relay.carrier_failover = None;
    relay.connect_timeout_ms = 10_000;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("app");
    let address = listener.local_addr().expect("addr");
    let app = TcpStream::connect(address).await.expect("connect");
    let (local, _) = listener.accept().await.expect("accept");
    let settings = relay.clone();
    let session = tokio::spawn(async move {
        crate::relay::run_relay_tunnel(
            local,
            &settings,
            "127.0.0.1".into(),
            target,
            None,
            None,
            None,
        )
        .await
    });
    let mut app = app;
    let transfer = tokio::time::timeout(Duration::from_secs(40), async {
        app.write_all(payload)
            .await
            .map_err(|error| error.to_string())?;
        app.shutdown().await.map_err(|error| error.to_string())?;
        let mut received = Vec::new();
        app.read_to_end(&mut received)
            .await
            .map_err(|error| error.to_string())?;
        if received != payload {
            return Err(format!(
                "echo length {} != {}",
                received.len(),
                payload.len()
            ));
        }
        Ok::<(), String>(())
    })
    .await;
    let joined = tokio::time::timeout(Duration::from_secs(10), session).await;
    drop(hold);
    let echo_received = seen_rx.await.ok().flatten();
    let app_error = match transfer {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(error),
        Err(_) => Some("trial timed out".to_string()),
    };
    let session_error = match joined {
        Ok(Ok(Ok(()))) => None,
        Ok(Ok(Err(error))) => Some(format!("{error:#}")),
        Ok(Err(error)) => Some(format!("session join {error}")),
        Err(_) => Some("session hung".to_string()),
    };
    LoopbackOutcome {
        echo_received,
        app_error,
        session_error,
    }
}

#[tokio::test]
async fn stand_outcome_two_cells_follow_the_published_profile_contract() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let short = vec![0x11u8; SHORT_LEN];
    let bulk = vec![0x5Au8; BULK_LEN];

    let net = profile_by_name("netshaper").unwrap().unwrap();
    assert!(net.net_shaper.unwrap().epoch_stream.is_none());
    let net_short = loopback_profile_error("netshaper", &short).await;
    assert_eq!(net_short.echo_received, Some(SHORT_LEN), "{net_short:?}");
    assert!(net_short.session_error.is_none(), "{net_short:?}");
    assert_eq!(
        net_short.app_error.as_deref(),
        Some("echo length 0 != 32"),
        "{net_short:?}"
    );
    let net_bulk = loopback_profile_error("netshaper", &bulk).await;
    assert!(net_bulk.echo_received.unwrap_or(BULK_LEN) < BULK_LEN);
    assert!(
        net_bulk
            .session_error
            .as_deref()
            .unwrap_or("")
            .contains("unserved tail"),
        "{net_bulk:?}"
    );

    let bit = profile_by_name("bit-traps").unwrap().unwrap();
    assert!(bit.bit_traps.unwrap().epoch_stream.is_none());
    let bit_short = loopback_profile_error("bit-traps", &short).await;
    assert_eq!(bit_short.echo_received, Some(SHORT_LEN), "{bit_short:?}");
    assert!(bit_short.session_error.is_none(), "{bit_short:?}");
    assert_eq!(bit_short.app_error.as_deref(), Some("echo length 0 != 32"));
    let bit_bulk = loopback_profile_error("bit-traps", &bulk).await;
    assert!(bit_bulk.echo_received.unwrap_or(BULK_LEN) < BULK_LEN);
    assert!(
        bit_bulk
            .session_error
            .as_deref()
            .unwrap_or("")
            .contains("BIT-TRAPS"),
        "{bit_bulk:?}"
    );

    let nc = profile_by_name("nc-guard").unwrap().unwrap();
    let envelope = nc.arrival_envelope.unwrap();
    assert_eq!(envelope.burst_bytes, 4096);
    assert_eq!(envelope.arrival_rate_bytes_per_second, 0);
    assert!(BULK_LEN as u64 > envelope.burst_bytes);
    let nc_bulk = loopback_profile_error("nc-guard", &bulk).await;
    assert!(
        nc_bulk
            .session_error
            .as_deref()
            .unwrap_or("")
            .contains("arrival exceeds exact token balance"),
        "{nc_bulk:?}"
    );

    for name in ["cover-memoryless", "cover-conditional"] {
        let cover = profile_by_name(name).unwrap().unwrap();
        let stream = cover.cover_stream.unwrap();
        assert!(BULK_LEN > stream.payload_bytes() * stream.max_records as usize);
        let outcome = loopback_profile_error(name, &bulk).await;
        assert!(
            outcome
                .session_error
                .as_deref()
                .unwrap_or("")
                .contains("record allowance exhausted before END"),
            "{name} {outcome:?}"
        );
    }

    let liu = profile_by_name("liu").unwrap().unwrap();
    let model = liu.liu_channel.unwrap();
    assert_eq!(model.payload_bytes(), 2);
    assert_eq!(model.max_wire_bytes, 100_000);
    let liu_bulk = loopback_profile_error("liu", &bulk).await;
    assert!(
        liu_bulk
            .session_error
            .as_deref()
            .unwrap_or("")
            .contains("Liu sender failed"),
        "{liu_bulk:?}"
    );
}
