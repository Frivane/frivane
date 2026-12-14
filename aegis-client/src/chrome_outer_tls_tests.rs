//! Chrome-class enrolled outer TLS: the emitted ClientHello against the live
//! Chrome 157 capture, and every outer refusal against real rustls servers.
//! Loopback only; nothing here completes a handshake with a public host.

use super::*;
use aegis_core::outer_tls_refusal::RelayOuterKeyNotChromeCompatible;
#[cfg(unix)]
use rustls::pki_types::CertificateDer;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use std::collections::{BTreeSet, HashSet};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The privacy stand's normalization (tools/measure), reused byte for byte so
/// this test and the live gate cannot disagree about what "Chrome family" is.
#[allow(dead_code)]
#[path = "../../tools/measure/src/client_hello_family.rs"]
pub(crate) mod client_hello_family;

use client_hello_family::{ClientHelloFamily, Transport};

/// Canonical ClientHello against the literal Chrome 157 captures, shared with
/// the binary's `relay::secure::chrome_family_tests`.
#[path = "chrome_157_canonical.rs"]
mod chrome_157_canonical;

/// M0 golden for the browser-profile move.
#[path = "chrome_outer_tls_m0_tests.rs"]
mod m0_golden;

/// Chrome with AES on a CPU without hardware AES.
#[path = "chrome_outer_tls_no_aes_tests.rs"]
mod no_aes_tests;

use chrome_157_canonical::{assert_canonical_chrome_157, canonical_hello, captures_for};

const CHROME_157: &str =
    include_str!("../../aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos.hex");
const CHROME_157_SNI: &str =
    include_str!("../../aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos-sni.hex");

fn hex(line: &str) -> Vec<u8> {
    (0..line.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&line[at..at + 2], 16).unwrap())
        .collect()
}

fn records(text: &str) -> Vec<Vec<u8>> {
    text.lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| hex(line.trim()))
        .collect()
}

/// The stand capture: Chrome 157 dialing an IP, so no SNI.
pub(crate) fn chrome_157_records() -> Vec<Vec<u8>> {
    records(CHROME_157)
}

fn one_family(records: &[Vec<u8>]) -> ClientHelloFamily {
    let mut families = records
        .iter()
        .map(|record| ClientHelloFamily::from_handshake(record, Transport::Tcp).unwrap())
        .collect::<Vec<_>>();
    let first = families.remove(0);
    for other in &families {
        assert!(first.diff(other).is_empty(), "the capture is one family");
    }
    first
}

/// The live Chrome 157 family for a hello that carries a DNS SNI: the direct
/// DNS-name capture. JA4 counts SNI but hashes neither SNI nor ALPN, so the IP
/// capture with SNI added (`d`, one more extension) must be the same family.
pub(crate) fn chrome_157_family_with_sni() -> ClientHelloFamily {
    let from_ip = one_family(&chrome_157_records());
    assert_eq!(from_ip.ja4, "t13i1517h2_8daaf6152771_4980c97edce0");
    assert!(!from_ip.sni_present);
    let mut derived = from_ip;
    derived.sni_present = true;
    derived.extensions.push(0);
    derived.extensions.sort_unstable();
    derived.ja4 = derived.ja4.replacen("t13i1517", "t13d1518", 1);
    let with_sni = one_family(&records(CHROME_157_SNI));
    assert_eq!(with_sni.diff(&derived), Vec::<&str>::new());
    with_sni
}

/// Extension types of one record in wire order, GREASE kept.
pub(crate) fn wire_extensions(record: &[u8]) -> Vec<u16> {
    let body = &record[5 + 4..];
    let mut at = 2 + 32;
    at += 1 + body[at] as usize;
    at += 2 + u16::from_be_bytes([body[at], body[at + 1]]) as usize;
    at += 1 + body[at] as usize;
    let end = at + 2 + u16::from_be_bytes([body[at], body[at + 1]]) as usize;
    at += 2;
    let mut out = Vec::new();
    while at < end {
        out.push(u16::from_be_bytes([body[at], body[at + 1]]));
        at += 4 + u16::from_be_bytes([body[at + 2], body[at + 3]]) as usize;
    }
    out
}

fn grease(value: u16) -> bool {
    let [hi, lo] = value.to_be_bytes();
    hi == lo && hi & 0x0f == 0x0a
}

struct Server {
    cert: rcgen::CertifiedKey,
}

impl Server {
    fn new(names: &[&str]) -> Self {
        let names = names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>();
        Self {
            cert: rcgen::generate_simple_self_signed(names).unwrap(),
        }
    }

    fn roots(&self) -> rustls::RootCertStore {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.cert.der().clone()).unwrap();
        roots
    }

    fn config(
        &self,
        versions: &[&'static rustls::SupportedProtocolVersion],
        alpn: &[&str],
    ) -> Arc<rustls::ServerConfig> {
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![self.cert.cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.cert.key_pair.serialize_der())),
        )
        .unwrap();
        config.alpn_protocols = alpn.iter().map(|proto| proto.as_bytes().to_vec()).collect();
        Arc::new(config)
    }
}

fn chrome(roots: rustls::RootCertStore) -> ChromeOuterConnector {
    ChromeOuterConnector::new(
        roots,
        &crate::prepared_outer_tls::chrome_enrolled_alpn(),
        None,
    )
    .unwrap()
}

/// The first TLS record the production connector writes. The loopback peer
/// then closes, so the handshake fails; only the first flight is evidence.
pub(crate) async fn first_record(
    connect: impl FnOnce(TcpStream) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool>>>,
) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let capture = async {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut header = [0u8; 5];
            tcp.read_exact(&mut header).await.unwrap();
            assert_eq!(header[0], 22, "a handshake record comes first");
            let length = u16::from_be_bytes([header[3], header[4]]) as usize;
            let mut record = header.to_vec();
            record.resize(5 + length, 0);
            tcp.read_exact(&mut record[5..]).await.unwrap();
            record
        };
        let tcp = TcpStream::connect(address).await.unwrap();
        let (record, connected) = tokio::join!(capture, connect(tcp));
        assert!(!connected, "the capture peer never completes TLS");
        record
    })
    .await
    .expect("first-flight capture deadline")
}

async fn chrome_first_record(connector: &ChromeOuterConnector, name: &'static str) -> Vec<u8> {
    let connector = connector.clone();
    first_record(move |tcp| {
        Box::pin(async move {
            connector
                .connect(ServerName::try_from(name).unwrap(), tcp)
                .await
                .is_ok()
        })
    })
    .await
}

#[tokio::test]
async fn first_flight_is_the_live_chrome_157_family_for_a_dns_relay() {
    let server = Server::new(&["relay.test"]);
    let record = chrome_first_record(&chrome(server.roots()), "relay.test").await;
    let family = ClientHelloFamily::from_handshake(&record, Transport::Tcp).unwrap();
    let chrome = chrome_157_family_with_sni();
    assert_eq!(
        family.diff(&chrome),
        Vec::<&str>::new(),
        "\nAEGIS  {family:?}\nChrome {chrome:?}"
    );
    assert_eq!(family.ja4, "t13d1518h2_8daaf6152771_4980c97edce0");
}

/// The SFU signaling WebSocket offers only `http/1.1`. Chrome's captured
/// WebSocket ClientHello did the same; the enrolled h2 list would be a
/// different ALPN.
#[tokio::test]
async fn sfu_websocket_first_flight_offers_http11_only() {
    let server = Server::new(&["sfu.local.test"]);
    let connector = ChromeOuterConnector::new(server.roots(), &[b"http/1.1".to_vec()], None)
        .expect("http/1.1 connector");
    let record = chrome_first_record(&connector, "sfu.local.test").await;
    let family = ClientHelloFamily::from_handshake(&record, Transport::Tcp).unwrap();
    assert_eq!(family.alpn, vec!["http/1.1".to_string()]);
    assert!(family.application_settings.is_empty(), "no ALPS without h2");
    // Cipher hash matches Chrome 157. Seventeen non-GREASE extensions and
    // `h1` match the captured WebSocket hello: SNI is present and ALPS is not.
    assert_eq!(family.ja4, "t13d1517h1_8daaf6152771_2295c334e001");
    assert_eq!(
        family.diff(&chrome_157_family_with_sni()),
        vec!["ja4", "extensions", "alpn", "application_settings"],
        "{family:?}"
    );
}

/// Field values Chrome 157 sends that the family normalizes away: GREASE in
/// ciphers, groups, versions and key shares, and a GREASE extension first and
/// last. Their absence would be a byte-level tell even with the same JA4.
#[tokio::test]
async fn first_flight_greases_where_chrome_157_does() {
    let server = Server::new(&["relay.test"]);
    let record = chrome_first_record(&chrome(server.roots()), "relay.test").await;
    let hello = aegis_quic_boring::fingerprint::clienthello::parse(&record[5..]).unwrap();
    assert!(grease(hello.cipher_suites[0]), "GREASE cipher first");
    assert!(grease(hello.supported_groups[0]), "GREASE group first");
    let extensions = wire_extensions(&record);
    assert!(grease(extensions[0]) && grease(*extensions.last().unwrap()));
    for live in chrome_157_records() {
        let chrome = wire_extensions(&live);
        assert!(grease(chrome[0]) && grease(*chrome.last().unwrap()));
        assert_eq!(chrome.len(), extensions.len() - 1, "AEGIS adds only SNI");
    }
    assert!(hello.uses_grease());
}

/// The first flight against the literal Chrome 157 captures, byte for byte
/// and by position ([`canonical_hello`]), for a DNS name and for an IP. This
/// pins what JA4 and the family check drop: GREASE in place in every list,
/// including the leading scheme of `signature_algorithms`; the record,
/// handshake and session-id lengths; and every extension body, the opaque
/// `0x12e0` and `0xca34` ones included.
#[tokio::test]
async fn first_flight_is_the_chrome_157_capture_byte_for_byte() {
    // Each capture file is one canonical hello; otherwise the form would be
    // normalising something Chrome keeps.
    for captures in [captures_for("relay.test"), captures_for("127.0.0.1")] {
        for capture in &captures {
            assert_canonical_chrome_157(capture, &captures);
        }
    }
    // Signature GREASE is TCP-only: the Chrome 157 DTLS capture has nine
    // schemes, no GREASE, no 0x0904 and the trailing 0x0201.
    let dtls = include_bytes!("../../aegis-webrtc/fixtures/chrome-157-dtls-clienthello.bin");
    const DTLS_SIGNATURES: &[u8] = &[
        0x00, 0x0d, 0x00, 0x14, 0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08,
        0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02, 0x01,
    ];
    assert_eq!(
        dtls.windows(DTLS_SIGNATURES.len())
            .filter(|window| *window == DTLS_SIGNATURES)
            .count(),
        1,
        "the DTLS capture keeps its nine schemes"
    );
    assert!(!dtls.windows(2).any(|pair| pair == [0x09, 0x04]));

    for name in ["relay.test", "127.0.0.1"] {
        let server = Server::new(&[name]);
        let connector = chrome(server.roots());
        for _ in 0..8 {
            let record = chrome_first_record(&connector, name).await;
            assert_canonical_chrome_157(&record, &captures_for(name));
        }
    }
}

/// Chrome 157 permutes `0x12e0` and `0xca34` together with the built-in
/// extensions; the captures hold them at many positions. Stock AWS-LC 0.44
/// wrote them after its permuted built-ins, always the last pair before the
/// trailing GREASE. Over 24 flights each must take at least four positions,
/// reach the first half, and the pair must leave the tail, be apart, and come
/// in both orders. With 18 uniformly permuted extensions a false failure is
/// below one in a million.
#[tokio::test]
async fn opaque_extensions_take_chrome_157_positions() {
    let server = Server::new(&["relay.test"]);
    let connector = chrome(server.roots());
    let opaque = [0x12e0_u16, 0xca34];
    let mut orders = HashSet::new();
    let mut positions = [BTreeSet::new(), BTreeSet::new()];
    let mut first_half = [false; 2];
    let (mut saw_non_tail, mut saw_gap) = (false, false);
    let mut relative = BTreeSet::new();
    for _ in 0..24 {
        let record = chrome_first_record(&connector, "relay.test").await;
        let middle = canonical_hello(&record).middle;
        let at = opaque.map(|id| {
            middle
                .iter()
                .position(|kind| *kind == id)
                .expect("opaque extension")
        });
        for (slot, position) in at.iter().enumerate() {
            positions[slot].insert(*position);
            first_half[slot] |= *position < middle.len() / 2;
        }
        saw_non_tail |= at.iter().any(|position| *position < middle.len() - 2);
        saw_gap |= at[0].abs_diff(at[1]) != 1;
        relative.insert(at[0] < at[1]);
        orders.insert(middle);
    }
    assert!(orders.len() > 1, "extension order is permuted");
    assert!(
        saw_non_tail,
        "0x12e0 and 0xca34 were always the last pair: {positions:?}"
    );
    assert!(saw_gap, "0x12e0 and 0xca34 were always adjacent");
    assert_eq!(relative.len(), 2, "both opaque orders occur");
    for (slot, id) in opaque.iter().enumerate() {
        assert!(
            positions[slot].len() >= 4,
            "{id:#06x} took only positions {:?}",
            positions[slot]
        );
        assert!(
            first_half[slot],
            "{id:#06x} never reached the first half: {:?}",
            positions[slot]
        );
    }
}

#[tokio::test]
async fn ip_relay_omits_sni_like_chrome_and_still_verifies_the_ip() {
    let server = Server::new(&["127.0.0.1"]);
    let record = chrome_first_record(&chrome(server.roots()), "127.0.0.1").await;
    let family = ClientHelloFamily::from_handshake(&record, Transport::Tcp).unwrap();
    let live = ClientHelloFamily::from_handshake(&chrome_157_records()[0], Transport::Tcp).unwrap();
    assert_eq!(family.diff(&live), Vec::<&str>::new());

    // The IP is still the verified identity.
    let (address, _task) = serve(server.config(&[&rustls::version::TLS13], &["h2"]), None).await;
    let tcp = TcpStream::connect(address).await.unwrap();
    let mut tls = chrome(server.roots())
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    round_trip(&mut tls).await;
    let other = Server::new(&["127.0.0.2"]);
    let (address, _task) = serve(other.config(&[&rustls::version::TLS13], &["h2"]), None).await;
    let tcp = TcpStream::connect(address).await.unwrap();
    let error = chrome(other.roots())
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .err()
        .expect("certificate for another IP");
    assert_certificate_refusal(&error, |e| {
        matches!(
            e,
            rustls::CertificateError::NotValidForName
                | rustls::CertificateError::NotValidForNameContext { .. }
        )
    });
}

/// A rustls server task. `seen` counts application bytes it read, so a
/// refusal can be shown to have happened before any were sent.
async fn serve(
    config: Arc<rustls::ServerConfig>,
    seen: Option<Arc<std::sync::atomic::AtomicUsize>>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let seen = seen.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut bytes = [0u8; 4];
                if tls.read_exact(&mut bytes).await.is_ok() {
                    if let Some(seen) = &seen {
                        seen.fetch_add(4, std::sync::atomic::Ordering::SeqCst);
                    }
                    let _ = tls.write_all(b"pong").await;
                    let _ = tls.flush().await;
                }
            });
        }
    });
    (address, task)
}

async fn round_trip(tls: &mut ChromeTlsStream<TcpStream>) {
    tls.write_all(b"ping").await.unwrap();
    tls.flush().await.unwrap();
    let mut bytes = [0u8; 4];
    tls.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"pong");
}

fn assert_certificate_refusal(error: &io::Error, kind: impl Fn(&rustls::CertificateError) -> bool) {
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    let inner = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .unwrap_or_else(|| panic!("not a rustls error: {error}"));
    match inner {
        rustls::Error::InvalidCertificate(certificate) => {
            assert!(kind(certificate), "{certificate:?}")
        }
        other => panic!("not a certificate refusal: {other:?}"),
    }
}

#[tokio::test]
async fn pinned_root_handshake_selects_h2_without_ech_and_carries_data() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = Server::new(&["relay.test"]);
    let (address, _task) = serve(server.config(&[&rustls::version::TLS13], &["h2"]), None).await;
    let tcp = TcpStream::connect(address).await.unwrap();
    let mut tls = chrome(server.roots())
        .connect(ServerName::try_from("relay.test").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.alpn_protocol(), Some(b"h2".as_slice()));
    assert_eq!(tls.ech_status(), rustls::client::EchStatus::Grease);
    round_trip(&mut tls).await;
}

/// Only the explicit roots authenticate. A relay whose certificate chains to
/// anything else (here: its own self-signed root) is an `InvalidData` TLS
/// refusal, so the carrier pool stops, and no application byte is written.
#[tokio::test]
async fn certificate_outside_the_explicit_roots_is_refused_before_application_data() {
    let server = Server::new(&["relay.test"]);
    let pinned = Server::new(&["relay.test"]);
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (address, _task) = serve(
        server.config(&[&rustls::version::TLS13], &["h2"]),
        Some(seen.clone()),
    )
    .await;
    let tcp = TcpStream::connect(address).await.unwrap();
    let error = chrome(pinned.roots())
        .connect(ServerName::try_from("relay.test").unwrap(), tcp)
        .await
        .err()
        .expect("unpinned relay certificate");
    // Both fixtures share rcgen's default subject, so WebPKI tries the
    // pinned root and the signature fails; a distinct subject is UnknownIssuer.
    assert_certificate_refusal(&error, |e| {
        matches!(
            e,
            rustls::CertificateError::UnknownIssuer | rustls::CertificateError::BadSignature
        )
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn certificate_for_another_name_is_refused() {
    let server = Server::new(&["other.test"]);
    let (address, _task) = serve(server.config(&[&rustls::version::TLS13], &["h2"]), None).await;
    let tcp = TcpStream::connect(address).await.unwrap();
    let error = chrome(server.roots())
        .connect(ServerName::try_from("relay.test").unwrap(), tcp)
        .await
        .err()
        .expect("certificate for another name");
    assert_certificate_refusal(&error, |e| {
        matches!(
            e,
            rustls::CertificateError::NotValidForName
                | rustls::CertificateError::NotValidForNameContext { .. }
        )
    });
}

/// TLS 1.2 is offered because Chrome offers it, never negotiated: the
/// certificate callback refuses it, before the client key exchange.
#[tokio::test]
async fn tls12_relay_is_refused_inside_the_certificate_callback() {
    let server = Server::new(&["relay.test"]);
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (address, _task) = serve(
        server.config(&[&rustls::version::TLS12], &["h2"]),
        Some(seen.clone()),
    )
    .await;
    let tcp = TcpStream::connect(address).await.unwrap();
    let error = chrome(server.roots())
        .connect(ServerName::try_from("relay.test").unwrap(), tcp)
        .await
        .err()
        .expect("TLS 1.2 relay");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(matches!(
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig
        ))
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// The stack reports the relay's ALPN choice and leaves the h2 requirement to
/// the carrier, which refuses http/1.1 (see the secure carrier tests).
#[tokio::test]
async fn relay_alpn_choice_is_reported_unchanged() {
    let server = Server::new(&["relay.test"]);
    let (address, _task) = serve(
        server.config(&[&rustls::version::TLS13], &["http/1.1"]),
        None,
    )
    .await;
    let tcp = TcpStream::connect(address).await.unwrap();
    let tls = chrome(server.roots())
        .connect(ServerName::try_from("relay.test").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.alpn_protocol(), Some(b"http/1.1".as_slice()));
}

/// A cut connection during the handshake keeps its transport kind, as
/// tokio-rustls does, so the carrier policy can still treat it as an outage.
#[tokio::test]
async fn transport_eof_during_handshake_is_not_a_tls_refusal() {
    let server = Server::new(&["relay.test"]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut header = [0u8; 5];
        tcp.read_exact(&mut header).await.unwrap();
        drop(tcp);
    });
    let tcp = TcpStream::connect(address).await.unwrap();
    let error = chrome(server.roots())
        .connect(ServerName::try_from("relay.test").unwrap(), tcp)
        .await
        .err()
        .expect("peer closed");
    peer.await.unwrap();
    assert!(
        matches!(
            error.kind(),
            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
        ),
        "{error:?}"
    );
}

#[test]
fn setup_refuses_missing_roots_alpn_and_malformed_ech_before_io() {
    let server = Server::new(&["relay.test"]);
    let alpn = crate::prepared_outer_tls::chrome_enrolled_alpn();
    assert!(ChromeOuterConnector::new(rustls::RootCertStore::empty(), &alpn, None).is_err());
    assert!(ChromeOuterConnector::new(server.roots(), &[], None).is_err());
    assert!(ChromeOuterConnector::new(server.roots(), &[Vec::new()], None).is_err());
    assert!(ChromeOuterConnector::new(server.roots(), &alpn, Some(Vec::new())).is_err());
    assert!(
        ChromeOuterConnector::new(server.roots(), &alpn, Some(b"not an ECH list".to_vec()))
            .is_err()
    );
}

#[tokio::test]
async fn required_ech_needs_a_dns_name_and_sends_nothing_for_an_ip() {
    let server = Server::new(&["relay.test"]);
    let list = ech_fixture_list();
    let connector = ChromeOuterConnector::new(
        server.roots(),
        &crate::prepared_outer_tls::chrome_enrolled_alpn(),
        Some(list),
    )
    .unwrap();
    assert!(connector.ech_required());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let tcp = TcpStream::connect(address).await.unwrap();
    let (mut accepted, _) = listener.accept().await.unwrap();
    assert!(connector
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .is_err());
    let mut first = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_millis(200), accepted.read(&mut first)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Err(_)),
        "no ClientHello byte reached the wire"
    );
}

/// The real-ECH first flight: an ECH outer extension, the ECH public name as
/// the outer SNI, and otherwise the same Chrome family fields.
#[tokio::test]
async fn real_ech_first_flight_uses_the_public_name_and_keeps_the_family() {
    let server = Server::new(&["relay.test"]);
    let connector = ChromeOuterConnector::new(
        server.roots(),
        &crate::prepared_outer_tls::chrome_enrolled_alpn(),
        Some(ech_fixture_list()),
    )
    .unwrap();
    let record = chrome_first_record(&connector, "relay.test").await;
    let hello = aegis_quic_boring::fingerprint::clienthello::parse(&record[5..]).unwrap();
    assert_eq!(hello.server_name.as_deref(), Some("cover.example"));
    let family = ClientHelloFamily::from_handshake(&record, Transport::Tcp).unwrap();
    let chrome = chrome_157_family_with_sni();
    assert_eq!(family.diff(&chrome), Vec::<&str>::new());
}

/// One DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM config whose
/// public name is `cover.example`. Public bytes only; no private key exists.
fn ech_fixture_list() -> Vec<u8> {
    // The X25519 base point as the public key.
    let mut contents = vec![1, 0, 0x20, 0, 32, 9];
    contents.extend([0u8; 31]);
    contents.extend([0, 4, 0, 1, 0, 1, 0, 13]);
    contents.extend(b"cover.example");
    contents.extend([0, 0]);
    let mut config = vec![0xfe, 0x0d];
    config.extend((contents.len() as u16).to_be_bytes());
    config.extend(contents);
    let mut list = (config.len() as u16).to_be_bytes().to_vec();
    list.extend(config);
    list
}

/// A rustls server presenting `leaf` (signed by an Ed25519 CA); the client
/// pins only that CA. Returns the client's handshake result.
async fn handshake_under_ed25519_ca(
    leaf_algorithm: &'static rcgen::SignatureAlgorithm,
) -> io::Result<ChromeTlsStream<TcpStream>> {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
    let _ = rustls::crypto::ring::default_provider().install_default();
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = ca.self_signed(&ca_key).unwrap();
    let leaf_key = KeyPair::generate_for(leaf_algorithm).unwrap();
    let leaf = CertificateParams::new(vec!["relay.test".to_string()])
        .unwrap()
        .signed_by(&leaf_key, &ca, &ca_key)
        .unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let (address, _task) = serve(Arc::new(config), None).await;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let tcp = TcpStream::connect(address).await.unwrap();
    chrome(roots)
        .connect(ServerName::try_from("relay.test").unwrap(), tcp)
        .await
}

/// AWS-LC does not judge the chain's Ed25519 signatures: the rustls WebPKI
/// verifier in the certificate callback does, against the pinned Ed25519
/// root. AWS-LC verifies only the leaf's ECDSA CertificateVerify.
#[tokio::test]
async fn ecdsa_leaf_under_a_pinned_ed25519_ca_completes_and_carries_data() {
    let mut tls = handshake_under_ed25519_ca(&rcgen::PKCS_ECDSA_P256_SHA256)
        .await
        .unwrap();
    assert_eq!(tls.alpn_protocol(), Some(b"h2".as_slice()));
    round_trip(&mut tls).await;
}

/// An Ed25519 leaf: rustls refuses the Chrome-class ClientHello with
/// handshake_failure before any certificate. The refusal is typed and is a
/// TLS refusal (`InvalidData`), so the carrier pool stops.
#[tokio::test]
async fn ed25519_leaf_is_a_typed_terminal_refusal() {
    let error = handshake_under_ed25519_ca(&rcgen::PKCS_ED25519)
        .await
        .err()
        .expect("an Ed25519 relay cannot finish a Chrome-class handshake");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        aegis_core::outer_tls_refusal::find(&error),
        Some(RelayOuterKeyNotChromeCompatible::HandshakeFailureBeforeCertificate)
    );
}

/// The relay's own outer TLS files: a self-signed `relay.test` leaf with
/// `algorithm`, its key owner-only, as `aegis_server::tls` requires.
#[cfg(unix)]
struct RelayFiles {
    _dir: tempfile::TempDir,
    cert: std::path::PathBuf,
    key: std::path::PathBuf,
    der: CertificateDer<'static>,
    pkcs8: Vec<u8>,
}

#[cfg(unix)]
impl RelayFiles {
    fn new(algorithm: &'static rcgen::SignatureAlgorithm) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["relay.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (cert_path, key_path) = (dir.path().join("relay.pem"), dir.path().join("relay.key"));
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        Self {
            _dir: dir,
            cert: cert_path,
            key: key_path,
            der: cert.der().clone(),
            pkcs8: key.serialize_der(),
        }
    }

    fn roots(&self) -> rustls::RootCertStore {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.der.clone()).unwrap();
        roots
    }

    /// One relay connection, loaded exactly as the relay loads its outer TLS,
    /// reporting the group and handshake kind it negotiated.
    async fn serve_once(
        &self,
    ) -> (
        std::net::SocketAddr,
        tokio::task::JoinHandle<
            Option<(Option<rustls::NamedGroup>, Option<rustls::HandshakeKind>)>,
        >,
    ) {
        let acceptor = tokio_rustls::TlsAcceptor::from(
            aegis_server::tls::load_server_config(&self.cert, &self.key).unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.ok()?;
            let state = tls.get_ref().1;
            let observed = (
                state.negotiated_key_exchange_group().map(|g| g.name()),
                state.handshake_kind(),
            );
            let mut bytes = [0u8; 4];
            tls.read_exact(&mut bytes).await.ok()?;
            tls.write_all(b"pong").await.ok()?;
            tls.flush().await.ok()?;
            Some(observed)
        });
        (address, task)
    }
}

/// The relay answers the Chrome-class ClientHello with X25519MLKEM768 in one
/// round trip, as Google and Cloudflare answer Chrome 157. The relay process
/// used to install ring as its default; the relay's config must not use it.
#[cfg(unix)]
#[tokio::test]
async fn relay_answers_the_chrome_class_hello_with_x25519mlkem768() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let relay = RelayFiles::new(&rcgen::PKCS_ECDSA_P256_SHA256);
    let (address, observed) = relay.serve_once().await;
    let tcp = TcpStream::connect(address).await.unwrap();
    let mut tls = chrome(relay.roots())
        .connect(ServerName::try_from("relay.test").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.alpn_protocol(), Some(b"h2".as_slice()));
    round_trip(&mut tls).await;
    assert_eq!(
        observed.await.unwrap(),
        Some((
            Some(rustls::NamedGroup::X25519MLKEM768),
            Some(rustls::HandshakeKind::Full)
        ))
    );
}

/// The relay's own config with an Ed25519 outer leaf: the Chrome-class
/// refusal is still the typed terminal one, before any certificate.
#[cfg(unix)]
#[tokio::test]
async fn relay_with_an_ed25519_leaf_is_still_a_typed_terminal_refusal() {
    let relay = RelayFiles::new(&rcgen::PKCS_ED25519);
    let (address, observed) = relay.serve_once().await;
    let tcp = TcpStream::connect(address).await.unwrap();
    let error = chrome(relay.roots())
        .connect(ServerName::try_from("relay.test").unwrap(), tcp)
        .await
        .err()
        .expect("an Ed25519 relay cannot finish a Chrome-class handshake");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        aegis_core::outer_tls_refusal::find(&error),
        Some(RelayOuterKeyNotChromeCompatible::HandshakeFailureBeforeCertificate)
    );
    assert_eq!(observed.await.unwrap(), None);
}

/// Task 39 capture stand role. Ignored: `scripts/qa/b08-hybrid-kx-stand-r1.sh`
/// runs it inside its own network namespaces (veth 10.0.39.1/10.0.39.2),
/// with tcpdump on the relay side and live Chrome for Testing 157 as a
/// third client. `AEGIS_KX_STAND_ROLE`:
///
/// - `relay` serves two outer TLS relays on 10.0.39.1 with one ECDSA P-256
///   leaf: `:8443` is the relay's outer config before task 39, rebuilt
///   exactly (base `load_server_config` called `ServerConfig::builder()`
///   after the relay's main installed ring as process default); `:9443` is
///   `aegis_server::tls::load_server_config` now. One JSON line per accepted
///   connection: port, negotiated group, handshake kind, server µs from TCP
///   accept to handshake done.
/// - `client` dials both, interleaved, with the Chrome-class AWS-LC
///   connector and the product rustls outer client (`client_config_with_roots`)
///   and records client µs from TCP connected to handshake done.
///
/// Binding 10.0.39.1 fails outside the stand namespace, so the role cannot
/// listen on the host network.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "capture stand role; run by scripts/qa/b08-hybrid-kx-stand-r1.sh"]
async fn hybrid_kx_stand_role() {
    let Ok(role) = std::env::var("AEGIS_KX_STAND_ROLE") else {
        return;
    };
    let dir = std::path::PathBuf::from(std::env::var("AEGIS_KX_STAND_DIR").unwrap());
    match role.as_str() {
        "relay" => stand_relay(&dir).await,
        "client" => stand_client(&dir).await,
        other => panic!("unknown stand role {other}"),
    }
}

/// Wall-clock µs, to tell the stand client's connections from live Chrome's
/// when the kernel reuses a client port.
#[cfg(unix)]
fn stand_unix_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64
}

#[cfg(unix)]
const STAND_RELAY: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 0, 39, 1);
#[cfg(unix)]
const STAND_PORTS: [(u16, &str); 2] = [(8443, "before"), (9443, "after")];

#[cfg(unix)]
async fn stand_relay(dir: &std::path::Path) {
    use std::io::Write;
    let relay = RelayFiles::new(&rcgen::PKCS_ECDSA_P256_SHA256);
    let mut before = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![relay.der.clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(relay.pkcs8.clone())),
    )
    .unwrap();
    before.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let after = aegis_server::tls::load_server_config(&relay.cert, &relay.key).unwrap();
    let log = Arc::new(std::sync::Mutex::new(
        std::fs::File::create(dir.join("relay.jsonl")).unwrap(),
    ));
    let mut tasks = Vec::new();
    for ((port, arm), config) in STAND_PORTS.into_iter().zip([Arc::new(before), after]) {
        let listener = TcpListener::bind((STAND_RELAY, port))
            .await
            .expect("10.0.39.1 exists only inside the stand namespace");
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        let log = log.clone();
        tasks.push(tokio::spawn(async move {
            while let Ok((tcp, peer)) = listener.accept().await {
                let (acceptor, log) = (acceptor.clone(), log.clone());
                tokio::spawn(async move {
                    let started = std::time::Instant::now();
                    let accepted =
                        tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await;
                    let server_us = started.elapsed().as_micros() as u64;
                    let mut tls = accepted.ok().and_then(Result::ok);
                    let (group, kind) = tls.as_ref().map_or((None, None), |tls| {
                        let state = tls.get_ref().1;
                        (
                            state
                                .negotiated_key_exchange_group()
                                .map(|g| format!("{:?}", g.name())),
                            state.handshake_kind().map(|k| format!("{k:?}")),
                        )
                    });
                    let line = serde_json::json!({
                        "at_us": stand_unix_us(),
                        "arm": arm,
                        "port": port,
                        "peer_port": peer.port(),
                        "ok": tls.is_some(),
                        "group": group,
                        "kind": kind,
                        "server_us": server_us,
                    });
                    writeln!(log.lock().unwrap(), "{line}").unwrap();
                    if let Some(tls) = tls.as_mut() {
                        let mut bytes = [0u8; 4];
                        if tokio::time::timeout(Duration::from_secs(2), tls.read_exact(&mut bytes))
                            .await
                            .is_ok_and(|read| read.is_ok())
                        {
                            let _ = tls.write_all(b"pong").await;
                            let _ = tls.flush().await;
                        }
                    }
                });
            }
        }));
    }
    std::fs::write(dir.join("relay-root.der"), relay.der.as_ref()).unwrap();
    std::fs::write(dir.join("relay-ready"), b"ready").unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(900);
    while !dir.join("stop").exists() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for task in tasks {
        task.abort();
    }
}

#[cfg(unix)]
async fn stand_client(dir: &std::path::Path) {
    use std::io::Write;
    let trials: usize = std::env::var("AEGIS_KX_STAND_TRIALS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(100);
    let root = CertificateDer::from(std::fs::read(dir.join("relay-root.der")).unwrap());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root).unwrap();
    let chrome_class = chrome(roots.clone());
    let rustls_client = tokio_rustls::TlsConnector::from(Arc::new(
        crate::prepared_outer_tls::client_config_with_roots(
            &aegis_core::RelaySettings::default(),
            &[b"h2".to_vec()],
            true,
            true,
            roots,
        )
        .unwrap(),
    ));
    let mut log = std::fs::File::create(dir.join("client.jsonl")).unwrap();
    let name = ServerName::try_from("relay.test").unwrap();
    for trial in 0..trials {
        for (port, arm) in STAND_PORTS {
            for client in ["chrome-class-aws-lc", "rustls"] {
                let tcp = TcpStream::connect((STAND_RELAY, port)).await.unwrap();
                tcp.set_nodelay(true).unwrap();
                let local_port = tcp.local_addr().unwrap().port();
                let started = std::time::Instant::now();
                let (ok, client_us) = if client == "rustls" {
                    let tls = rustls_client.connect(name.clone(), tcp).await;
                    let client_us = started.elapsed().as_micros() as u64;
                    let ok = match tls {
                        Ok(mut tls) => {
                            tls.write_all(b"ping").await.unwrap();
                            tls.flush().await.unwrap();
                            let mut bytes = [0u8; 4];
                            tls.read_exact(&mut bytes).await.is_ok()
                        }
                        Err(_) => false,
                    };
                    (ok, client_us)
                } else {
                    let tls = chrome_class.connect(name.clone(), tcp).await;
                    let client_us = started.elapsed().as_micros() as u64;
                    let ok = match tls {
                        Ok(mut tls) => {
                            tls.write_all(b"ping").await.unwrap();
                            tls.flush().await.unwrap();
                            let mut bytes = [0u8; 4];
                            tls.read_exact(&mut bytes).await.is_ok()
                        }
                        Err(_) => false,
                    };
                    (ok, client_us)
                };
                let line = serde_json::json!({
                    "at_us": stand_unix_us(),
                    "trial": trial,
                    "arm": arm,
                    "port": port,
                    "client": client,
                    "local_port": local_port,
                    "ok": ok,
                    "client_us": client_us,
                });
                writeln!(log, "{line}").unwrap();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
    std::fs::write(dir.join("client-done"), b"done").unwrap();
}
