//! The enrolled carriers' outer ClientHello against the live Chrome 157
//! capture, through the production seam (`explicit_outer_tls`) with the
//! backend a device profile renders. Before the Chrome-class enrolled stack,
//! this seam always built rustls and this test failed on JA4 and 13 fields.

use super::explicit_outer_tls;
use super::tests::configs;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

/// The privacy stand's normalization (tools/measure), reused byte for byte.
#[allow(dead_code)]
#[path = "../../../../tools/measure/src/client_hello_family.rs"]
mod client_hello_family;

use client_hello_family::{ClientHelloFamily, Transport};

#[path = "../../no_aes_test_support.rs"]
mod no_aes;

/// The canonical byte comparison of `chrome_outer_tls_tests`, the same file.
#[allow(dead_code)]
#[path = "../../chrome_157_canonical.rs"]
pub(in crate::relay) mod chrome_157_canonical;

const CHROME_157_IP: &str =
    include_str!("../../../../aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos.hex");
const CHROME_157_SNI: &str =
    include_str!("../../../../aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos-sni.hex");

/// One family for every record of a capture file.
fn capture_family(text: &str) -> ClientHelloFamily {
    let records = text
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| {
            let line = line.trim();
            (0..line.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&line[at..at + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        })
        .collect::<Vec<_>>();
    let family = ClientHelloFamily::from_handshake(&records[0], Transport::Tcp).unwrap();
    for record in &records[1..] {
        let other = ClientHelloFamily::from_handshake(record, Transport::Tcp).unwrap();
        assert!(family.diff(&other).is_empty(), "the capture is one family");
    }
    family
}

/// Chrome 157 dialing a DNS name. The stand capture dialed an IP; JA4 counts
/// SNI but hashes neither SNI nor ALPN, so that capture with SNI added must
/// be exactly the DNS-name capture.
fn chrome_157_with_sni() -> ClientHelloFamily {
    let mut from_ip = capture_family(CHROME_157_IP);
    assert_eq!(from_ip.ja4, "t13i1517h2_8daaf6152771_4980c97edce0");
    from_ip.sni_present = true;
    from_ip.extensions.push(0);
    from_ip.extensions.sort_unstable();
    from_ip.ja4 = from_ip.ja4.replacen("t13i1517", "t13d1518", 1);
    let with_sni = capture_family(CHROME_157_SNI);
    assert_eq!(with_sni.diff(&from_ip), Vec::<&str>::new());
    with_sni
}

async fn enrolled_first_record(settings: &aegis_core::RelaySettings) -> Vec<u8> {
    let connector = explicit_outer_tls(settings).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let capture = async {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut header = [0u8; 5];
            tcp.read_exact(&mut header).await.unwrap();
            let length = u16::from_be_bytes([header[3], header[4]]) as usize;
            let mut record = header.to_vec();
            record.resize(5 + length, 0);
            tcp.read_exact(&mut record[5..]).await.unwrap();
            record
        };
        let client = async {
            let tcp = TcpStream::connect(address).await.unwrap();
            let name =
                rustls::pki_types::ServerName::try_from(settings.server_name.clone()).unwrap();
            connector.connect(name, tcp).await.is_ok()
        };
        let (record, connected) = tokio::join!(capture, client);
        assert!(!connected, "the capture peer never completes TLS");
        record
    })
    .await
    .expect("first-flight capture deadline")
}

/// The M2 contract compares the same hello outside Rust: it names a file that
/// does not exist yet, and only then is the record written.
fn export_for_m2_contract(record: &[u8]) {
    let Some(path) = std::env::var_os("AEGIS_M2_ENROLLED_HELLO") else {
        return;
    };
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    std::io::Write::write_all(&mut file, record).unwrap();
}

#[tokio::test]
async fn enrolled_outer_clienthello_is_the_live_chrome_157_family() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (mut settings, _server) = configs(dir.path(), "127.0.0.1:9");
    // What `device_bundle_profile` renders for every enrolled profile.
    settings.relay.tls_backend = aegis_core::RelayTlsBackend::ChromeLikeExperimental;
    let record = enrolled_first_record(&settings.relay).await;
    let family = ClientHelloFamily::from_handshake(&record, Transport::Tcp).unwrap();
    let chrome = chrome_157_with_sni();
    assert_eq!(
        family.diff(&chrome),
        Vec::<&str>::new(),
        "\nAEGIS  {family:?}\nChrome {chrome:?}"
    );
    assert_eq!(family.ja4, "t13d1518h2_8daaf6152771_4980c97edce0");

    // The family drops GREASE and sorts ids, so it cannot see the leading
    // signature GREASE or the opaque bodies. Through the same seam, dialing
    // the name of the SNI capture, the hello is that capture byte for byte
    // and by position (positions over many flights:
    // `opaque_extensions_take_chrome_157_positions` in `chrome_outer_tls_tests.rs`).
    let mut named = settings.relay.clone();
    named.server_name = "relay.test".into();
    let record = enrolled_first_record(&named).await;
    export_for_m2_contract(&record);
    chrome_157_canonical::assert_canonical_chrome_157(
        &record,
        &chrome_157_canonical::captures_for("relay.test"),
    );
}

/// An explicit `tls_backend = "rustls"` still means rustls: the operator's
/// opt-out keeps its old ClientHello and is not reported as Chrome.
#[tokio::test]
async fn explicit_rustls_keeps_the_rustls_outer_clienthello() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (mut settings, _server) = configs(dir.path(), "127.0.0.1:9");
    settings.relay.tls_backend = aegis_core::RelayTlsBackend::Rustls;
    let record = enrolled_first_record(&settings.relay).await;
    let family = ClientHelloFamily::from_handshake(&record, Transport::Tcp).unwrap();
    assert_eq!(family.ja4, "t13d0910h2_f91f431d341e_6a7d638fc319");
    assert!(family.diff(&chrome_157_with_sni()).contains(&"ja4"));
}

/// On a CPU without hardware AES the enrolled hello must still be Chrome with
/// AES: the same cipher list and GREASE ECH AEAD 0x0001 as the Chrome 157
/// capture. Before `chrome_aes_hardware` the child sent AEAD 0x0003 here.
#[tokio::test]
async fn enrolled_outer_hello_keeps_the_aes_pair_without_aes_hardware() {
    let name = no_aes::harness_name(
        module_path!(),
        "enrolled_outer_hello_keeps_the_aes_pair_without_aes_hardware",
    );
    if !no_aes::rerun_without_aes(&name) {
        return;
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (mut settings, _server) = configs(dir.path(), "127.0.0.1:9");
    settings.relay.tls_backend = aegis_core::RelayTlsBackend::ChromeLikeExperimental;
    let record = enrolled_first_record(&settings.relay).await;
    let chrome = CHROME_157_SNI
        .lines()
        .find(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| {
            let line = line.trim();
            (0..line.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&line[at..at + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        })
        .unwrap();
    let (ours, ours_aead) = no_aes::ciphers_and_ech_aead(&record);
    let (theirs, theirs_aead) = no_aes::ciphers_and_ech_aead(&chrome);
    assert_eq!(
        theirs_aead,
        Some(0x0001),
        "Chrome 157 capture GREASE ECH AEAD"
    );
    assert_eq!(
        ours_aead,
        Some(0x0001),
        "GREASE ECH AEAD without hardware AES"
    );
    assert_eq!(ours, theirs, "cipher list without hardware AES");
}
