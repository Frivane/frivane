//! Real loopback ClientHellos from the legacy production dispatch, not mocks.
use super::*;
use aegis_core::RelayTlsBackend;
#[path = "tls_legacy_reference.rs"]
mod legacy_reference;
#[path = "tls_legacy_raw_r3_tests.rs"]
mod raw_r3;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

// The one compiled copy lives with the Chrome family tests (clippy::duplicate_mod).
use super::secure::chrome_family_tests::chrome_157_canonical as canonical;

#[derive(Clone, Copy)]
enum Path {
    Raw,
    WebSocket,
    Grpc,
}

async fn local_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, server) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    (client.unwrap(), server.unwrap().0)
}

async fn read_record(listener: &TcpListener) -> Option<Vec<u8>> {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut header = [0; 5];
    if socket.read(&mut header[..1]).await.unwrap() == 0 {
        return None;
    }
    socket.read_exact(&mut header[1..]).await.unwrap();
    let n = usize::from(u16::from_be_bytes([header[3], header[4]]));
    assert!(n <= 16384);
    let mut record = header.to_vec();
    record.resize(5 + n, 0);
    socket.read_exact(&mut record[5..]).await.unwrap();
    Some(record)
}

async fn flight(path: Path, name: &str, backend: RelayTlsBackend) -> Option<Vec<u8>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let cert =
        rcgen::generate_simple_self_signed(vec!["relay.test".into(), "127.0.0.1".into()]).unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, cert.cert.pem()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let settings = RelaySettings {
        server: address.to_string(),
        server_name: name.into(),
        ca_cert: Some(ca),
        tls_backend: backend,
        connect_timeout_ms: 3000,
        ..Default::default()
    };
    let profile = policy::build_session_profile(&settings, Some(("127.0.0.1", 9))).unwrap();
    tokio::time::timeout(Duration::from_secs(8), async {
        let capture = read_record(&listener);
        let client = async {
            let (mut local, _peer) = local_pair().await;
            let counters = RelaySessionCounters::for_attempt(std::time::Instant::now());
            let result = match path {
                Path::Raw => {
                    let tcp = TcpStream::connect(address).await.unwrap();
                    tls_backend::connect_tls(
                        &settings,
                        tcp,
                        ServerName::try_from(name.to_owned()).unwrap(),
                        name,
                        None,
                        name.parse::<std::net::IpAddr>().is_err(),
                    )
                    .await
                    .map(|_| ())
                }
                Path::WebSocket => {
                    websocket::run_websocket_tunnel(
                        &mut local,
                        &settings,
                        &profile,
                        "127.0.0.1".into(),
                        9,
                        None,
                        &counters,
                    )
                    .await
                }
                Path::Grpc => {
                    grpc::run_grpc_tunnel(
                        &mut local,
                        &settings,
                        &profile,
                        "127.0.0.1".into(),
                        9,
                        None,
                        &counters,
                    )
                    .await
                }
            };
            assert!(
                result.is_err(),
                "a silent first-flight sink cannot complete TLS"
            );
        };
        let (record, ()) = tokio::join!(capture, client);
        record
    })
    .await
    .expect("legacy first-flight deadline")
}

async fn same(path: Path, name: &str) {
    let record = flight(path, name, RelayTlsBackend::ChromeLikeExperimental)
        .await
        .expect("actual ClientHello");
    let hello = aegis_quic_boring::fingerprint::clienthello::parse(&record[5..]).unwrap();
    assert!(
        !hello.has_extension(0xca34),
        "legacy trust-anchor hint must remain absent"
    );
    let references = canonical::captures_for(name)
        .into_iter()
        .map(legacy_reference::without_anchor_hint)
        .collect::<Vec<_>>();
    canonical::assert_canonical_chrome_157(&record, &references);
}

#[tokio::test]
async fn tls_seam_https_ip_is_explicit_legacy_subset() {
    same(Path::WebSocket, "127.0.0.1").await;
}
#[tokio::test]
async fn tls_seam_https_dns_is_explicit_legacy_subset() {
    same(Path::WebSocket, "relay.test").await;
}
#[tokio::test]
async fn tls_seam_grpc_ip_is_explicit_legacy_subset() {
    same(Path::Grpc, "127.0.0.1").await;
}
#[tokio::test]
async fn tls_seam_grpc_dns_is_explicit_legacy_subset() {
    same(Path::Grpc, "relay.test").await;
}

#[test]
fn tls_seam_raw_identity_refuses_but_unsigned_backend_is_preserved() {
    let mut settings = RelaySettings::default();
    assert!(
        tls_backend::chrome_offer::admit_family(&settings, TunnelTransportFamily::LegacyTls)
            .is_ok()
    );
    settings.browser_profile_id = Some(aegis_chrome_profile::active_browser_profile_id().into());
    assert!(
        tls_backend::chrome_offer::admit_family(&settings, TunnelTransportFamily::LegacyTls)
            .is_err()
    );
}

#[tokio::test]
async fn tls_seam_raw_unsigned_chrome_factory_keeps_no_alpn() {
    let record = flight(
        Path::Raw,
        "127.0.0.1",
        RelayTlsBackend::ChromeLikeExperimental,
    )
    .await
    .expect("unsigned raw adapter retains its actual TLS flight");
    let hello = aegis_quic_boring::fingerprint::clienthello::parse(&record[5..]).unwrap();
    assert!(hello.alpn.is_empty());
    assert!(!hello.has_extension(0xca34));
}

#[tokio::test]
async fn tls_seam_rustls_opt_out_keeps_the_raw_factory() {
    let record = flight(Path::Raw, "127.0.0.1", RelayTlsBackend::Rustls)
        .await
        .expect("actual rustls flight");
    let hello = aegis_quic_boring::fingerprint::clienthello::parse(&record[5..]).unwrap();
    assert!(!hello.uses_grease());
    assert!(!hello.has_extension(0x12e0) && !hello.has_extension(0xca34));
    assert!(check_browser_profile_attempt(
        &RelaySettings {
            tls_backend: RelayTlsBackend::Rustls,
            ..Default::default()
        },
        TunnelTransportFamily::LegacyTls
    )
    .is_ok());
}
