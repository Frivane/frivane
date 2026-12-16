//! What enrolled QUIC tells each kind of visitor, and how fast.
//!
//! Only a device with a certificate of the relay's own client CA that is not
//! on the device list may learn that it is refused (a 403 marked
//! `aegis-device-refusal`). A visitor without a certificate or with one of
//! another CA must see the relay exactly as before that refusal existed: the
//! same answer and the same time to it. The test prints each case's answer
//! and median; the same file runs on the tree before the change with
//! `AEGIS_PROBE_BEFORE=1`, so the two runs can be compared. Before it, the
//! relay closed the unlisted device's connection (H3_NO_ERROR) before its
//! prober page could leave: no answer, no reason.
use crate::carrier::local_auth_tests::{toml_path, IdentityFixture, Tasks};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::time::{Duration, Instant};

const ATTEMPTS: usize = 25;
/// Literal on purpose: the tree before the change has no constant for it.
const REFUSAL_HEADER: &str = "aegis-device-refusal";

#[derive(Clone, Debug, PartialEq, Eq)]
enum Answer {
    /// The QUIC handshake or connection ended before any HTTP answer.
    Closed(String),
    /// An HTTP answer: status and whether it carries the refusal mark.
    Http(u16, bool),
}

fn client_config(
    server_ca: &std::path::Path,
    device: Option<&aegis_core::secure_channel::ClientSettings>,
) -> quinn::ClientConfig {
    let roots = aegis_core::secure_channel::load_trust_roots(server_ca).unwrap();
    let builder = rustls::ClientConfig::builder().with_root_certificates(roots);
    let mut tls = match device {
        None => builder.with_no_client_auth(),
        Some(device) => builder
            .with_client_auth_cert(
                CertificateDer::pem_file_iter(&device.cert)
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap(),
                PrivateKeyDer::from_pem_file(&device.key).unwrap(),
            )
            .unwrap(),
    };
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    quinn::ClientConfig::new(std::sync::Arc::new(crypto))
}

/// The close that ended `conn`, waited for briefly: which call noticed it
/// first differs from attempt to attempt, the close itself does not.
async fn closed(conn: &quinn::Connection) -> Answer {
    let reason = tokio::time::timeout(Duration::from_secs(1), conn.closed())
        .await
        .ok();
    Answer::Closed(match reason {
        Some(quinn::ConnectionError::ConnectionClosed(close)) => {
            format!("transport close {}", u64::from(close.error_code))
        }
        Some(quinn::ConnectionError::ApplicationClosed(close)) => {
            format!("application close {}", u64::from(close.error_code))
        }
        Some(other) => format!("{other}"),
        None => "open, no answer".into(),
    })
}

async fn ask(address: std::net::SocketAddr, config: &quinn::ClientConfig) -> (Answer, Duration) {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config.clone());
    let started = Instant::now();
    let answer = tokio::time::timeout(Duration::from_secs(5), async {
        let conn = match endpoint.connect(address, "site.test").unwrap().await {
            Ok(conn) => conn,
            Err(error) => return Answer::Closed(format!("handshake: {error}")),
        };
        let quic = h3_quinn::Connection::new(conn.clone());
        let (_owner, mut requests) = match h3::client::builder()
            .build::<_, _, bytes::Bytes>(quic)
            .await
        {
            Ok(built) => built,
            Err(_) => return closed(&conn).await,
        };
        let request = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(format!(
                "https://{}",
                aegis_core::carrier_program::SECURE_QUIC_AUTHORITY
            ))
            .body(())
            .unwrap();
        let mut stream = match requests.send_request(request).await {
            Ok(stream) => stream,
            Err(_) => return closed(&conn).await,
        };
        match stream.recv_response().await {
            Ok(response) => Answer::Http(
                response.status().as_u16(),
                response
                    .headers()
                    .get(REFUSAL_HEADER)
                    .is_some_and(|value| value == "rejected"),
            ),
            Err(_) => closed(&conn).await,
        }
    })
    .await
    .unwrap_or_else(|_| Answer::Closed("no answer in 5 s".into()));
    let took = started.elapsed();
    endpoint.close(quinn::VarInt::from_u32(0), b"probe done");
    (answer, took)
}

fn median(mut times: Vec<Duration>) -> Duration {
    times.sort();
    times[times.len() / 2]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_device_of_our_ca_learns_it_is_refused_over_enrolled_quic() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let before = std::env::var_os("AEGIS_PROBE_BEFORE").is_some();
    let fixture = IdentityFixture::new().unwrap();
    let foreign = IdentityFixture::new().unwrap();
    let mut targets = Tasks::default();
    let (_target, opens) = fixture.target(&mut targets).await.unwrap();
    let config = format!(
        "listen = '127.0.0.1:0'\ncert = {}\nkey = {}\nfallback = 'close'\n[limits]\nread_timeout_ms = 5000\nwrite_timeout_ms = 2000\nshutdown_grace_ms = 2000\n[target_policy]\nprofile = 'full_vpn_egress'\nallow_local_network = true\n[rate_limit]\nenabled = false\n[transport]\nsecure_quic_authority = 'device.aegis.invalid:443'\n[transport.inner_tls]\ncert = {}\nkey = {}\nclient_ca = {}\nallowed_client_sha256 = ['{}']\n",
        toml_path(&fixture.outer_ca),
        toml_path(&fixture.outer_key),
        toml_path(&fixture.directory.path().join("inner.test.pem")),
        toml_path(&fixture.directory.path().join("inner.test.key")),
        toml_path(&fixture.directory.path().join("inner-ca.pem")),
        fixture.client_digest,
    );
    let mut cfg: aegis_server::config::ServerConfig = toml::from_str(&config).unwrap();
    cfg.validate_auth_tokens().unwrap();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    cfg.transport.quic_listen = Some(address.to_string());
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(aegis_server::run_server_with_udp_socket_and_shutdown(
        cfg,
        socket,
        ready_tx,
        async move {
            let _ = stop_rx.await;
        },
    ));
    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("relay ready")
        .expect("relay ready");

    let cases = [
        ("no certificate", client_config(&fixture.outer_ca, None)),
        (
            "certificate of another CA",
            client_config(&fixture.outer_ca, Some(&foreign.client)),
        ),
        (
            "unlisted device of our CA",
            client_config(&fixture.outer_ca, Some(&fixture.unlisted_client)),
        ),
        (
            "listed device",
            client_config(&fixture.outer_ca, Some(&fixture.client)),
        ),
    ];
    let mut answers = Vec::new();
    // Interleaved rounds, so a slow moment of the machine hits every case.
    let mut seen: Vec<(Vec<Answer>, Vec<Duration>)> = vec![Default::default(); cases.len()];
    for _ in 0..ATTEMPTS {
        for (index, (_, config)) in cases.iter().enumerate() {
            let (answer, took) = ask(address, config).await;
            seen[index].0.push(answer);
            seen[index].1.push(took);
        }
    }
    for ((name, _), (got, times)) in cases.iter().zip(seen) {
        let first = got[0].clone();
        assert!(
            got.iter().all(|answer| *answer == first),
            "{name}: one visitor got different answers: {got:?}"
        );
        let mid = median(times.clone());
        let slowest = times.iter().max().copied().unwrap_or_default();
        println!(
            "probe-answer: {}{name}: {first:?}, median {mid:?}, slowest {slowest:?}, {ATTEMPTS} attempts",
            if before { "before " } else { "" }
        );
        answers.push(first);
    }
    let _ = stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;

    // Nobody without a certificate of our CA reaches HTTP at all, so no
    // 403, no page and no mark: the handshake ends as it always has.
    for (index, name) in [(0, "no certificate"), (1, "another CA")] {
        assert!(
            matches!(answers[index], Answer::Closed(_)),
            "{name}: {:?}",
            answers[index]
        );
    }
    if before {
        assert!(
            matches!(answers[2], Answer::Closed(_) | Answer::Http(_, false))
                && answers[2] != Answer::Http(200, false),
            "before: the unlisted device learnt nothing: {:?}",
            answers[2]
        );
    } else {
        assert_eq!(answers[2], Answer::Http(403, true));
    }
    assert_eq!(answers[3], Answer::Http(200, false));
    // The listed device asked nothing beyond CONNECT.
    assert_eq!(opens.load(std::sync::atomic::Ordering::SeqCst), 0);
}
