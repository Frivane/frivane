//! QA-only claim guard. Existing unsigned downgrade policy is not changed.
use aegis_core::{RelaySettings, RelayTlsBackend};
use rustls::pki_types::ServerName;
use std::time::Duration;
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
};

fn be16(raw: &[u8], at: usize) -> Option<usize> {
    let pair = raw.get(at..at.checked_add(2)?)?;
    Some(usize::from(u16::from_be_bytes([pair[0], pair[1]])))
}

fn chrome_record(raw: &[u8]) -> bool {
    (|| -> Option<bool> {
        if raw.get(..3)? != [22, 3, 1] || be16(raw, 3)? + 5 != raw.len() || *raw.get(5)? != 1 {
            return Some(false);
        }
        let body = raw.get(9..)?;
        let mut at = 34;
        at += 1 + usize::from(*body.get(at)?);
        let cipher_len = be16(body, at)?;
        at += 2;
        let first = be16(body, at)?;
        let grease = first & 0x0f0f == 0x0a0a && first >> 8 == first & 255;
        at += cipher_len;
        at += 1 + usize::from(*body.get(at)?);
        let end = at + 2 + be16(body, at)?;
        at += 2;
        let mut ids = Vec::new();
        while at < end {
            let id = be16(body, at)?;
            let len = be16(body, at + 2)?;
            body.get(at + 4..at + 4 + len)?;
            ids.push(id);
            at += 4 + len;
        }
        Some(
            end == body.len()
                && at == end
                && grease
                && ids.contains(&0x12e0)
                && ids.contains(&0xca34),
        )
    })()
    .unwrap_or(false)
}

fn check_claim(
    chrome_claim: bool,
    actual: RelayTlsBackend,
    record: &[u8],
) -> Result<(), &'static str> {
    if chrome_claim && (actual != RelayTlsBackend::ChromeLikeExperimental || !chrome_record(record))
    {
        Err("Chrome claim paired with a non-Chrome ClientHello")
    } else {
        Ok(())
    }
}

async fn flight(backend: RelayTlsBackend) -> (RelayTlsBackend, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let settings = RelaySettings {
        tls_backend: backend,
        ..Default::default()
    };
    let (connector, _) =
        crate::prepared_outer_tls::enrolled_outer_connector(&settings, roots, false).unwrap();
    let actual = connector.backend();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let raw = tokio::time::timeout(Duration::from_secs(8), async {
        let peer = async {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut header = [0; 5];
            tcp.read_exact(&mut header).await.unwrap();
            let n = usize::from(u16::from_be_bytes([header[3], header[4]]));
            assert!(n <= 16384);
            let mut raw = header.to_vec();
            raw.resize(5 + n, 0);
            tcp.read_exact(&mut raw[5..]).await.unwrap();
            raw
        };
        let client = async {
            let tcp = TcpStream::connect(addr).await.unwrap();
            assert!(connector
                .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
                .await
                .is_err());
        };
        let (raw, ()) = tokio::join!(peer, client);
        raw
    })
    .await
    .expect("claim guard first-flight deadline");
    (actual, raw)
}

#[tokio::test]
async fn tls_claim_guard_rejects_an_actual_rustls_hello_under_a_chrome_claim() {
    let (actual, raw) = flight(RelayTlsBackend::Rustls).await;
    assert!(check_claim(true, actual, &raw).is_err());
    assert!(
        check_claim(false, actual, &raw).is_ok(),
        "explicit non-browser policy remains allowed"
    );
    assert!(!RelayTlsBackend::Rustls.browser_identical_claimed());
}

#[test]
fn tls_claim_signed_id_cannot_construct_rustls() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let settings = RelaySettings {
        tls_backend: RelayTlsBackend::Rustls,
        browser_profile_id: Some(aegis_chrome_profile::active_browser_profile_id().into()),
        ..Default::default()
    };
    assert!(crate::prepared_outer_tls::enrolled_outer_connector(&settings, roots, false).is_err());
}

#[cfg(feature = "chrome-like-tls")]
#[tokio::test]
async fn tls_claim_compiled_chrome_is_supported_by_actual_wire() {
    let (actual, raw) = flight(RelayTlsBackend::ChromeLikeExperimental).await;
    check_claim(true, actual, &raw).expect("Chrome request needs Chrome bytes");
}

#[tokio::test]
#[ignore = "owner decision pending: unsigned Chrome request may downgrade in a feature-off build"]
async fn tls_claim_requested_chrome_qualification_gate() {
    // Deliberately RED with features off until owner resolves the old policy.
    // Not silently counted as covered by the normal default-feature suite.
    let (actual, raw) = flight(RelayTlsBackend::ChromeLikeExperimental).await;
    check_claim(true, actual, &raw).expect("requested Chrome must not be rustls");
}

#[test]
fn tls_claim_guard_rejects_truncation_without_parser_panics() {
    for n in 0..100 {
        assert!(check_claim(true, RelayTlsBackend::ChromeLikeExperimental, &vec![0; n]).is_err());
    }
}
