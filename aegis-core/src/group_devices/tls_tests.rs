use super::test_support::*;
use super::{
    conclude, conclude_saving, self_signed_identity, spki_sha256, sync, write_claim, ClaimReply,
    ConcealTiming, GroupVerifier, Outcome, SharedState, SyncRole,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    AlertDescription, ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme,
};
use sha2::Digest as _;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const WAIT: Duration = Duration::from_millis(800);

fn timing() -> ConcealTiming {
    ConcealTiming {
        started: tokio::time::Instant::now(),
        wait: WAIT,
    }
}

#[derive(Debug)]
struct AnyServer(rustls::crypto::WebPkiSupportedAlgorithms);

impl ServerCertVerifier for AnyServer {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("tls12".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

/// Все байты, которые сервер записал в поток.
struct Recorder {
    inner: DuplexStream,
    log: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for Recorder {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Recorder {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = &poll {
            self.log.lock().unwrap().extend_from_slice(&buf[..*written]);
        }
        poll
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    crate::tls_provider::inner()
}

fn server_config(state: &SharedState) -> Arc<ServerConfig> {
    // Ed25519: подпись сервера постоянной длины, записи сравнимы байт в байт.
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["inner.test".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(GroupVerifier::new(state.clone()))
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    config.send_tls13_tickets = 0;
    Arc::new(config)
}

struct Identity {
    key: rcgen::KeyPair,
    cert: CertificateDer<'static>,
}

impl Identity {
    fn new(algorithm: &'static rcgen::SignatureAlgorithm, id: &str) -> Self {
        let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
        let cert = self_signed_identity(&key, id).unwrap();
        Self { key, cert }
    }
    fn spki(&self) -> [u8; 32] {
        spki_sha256(&self.cert).unwrap()
    }
}

fn client_config(identity: Option<&Identity>) -> Arc<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServer(
            provider().signature_verification_algorithms,
        )));
    Arc::new(match identity {
        Some(identity) => builder
            .with_client_auth_cert(
                vec![identity.cert.clone()],
                PrivateKeyDer::Pkcs8(identity.key.serialize_der().into()),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    })
}

#[derive(Debug, PartialEq, Eq)]
enum Seen {
    Device(String),
    PeerServer(String),
    Claimed(String),
    Concealed,
    HandshakeFailed,
}

/// Одно соединение: что решил сервер, что записал, что увидел клиент и
/// сколько прошло от первого сообщения клиента до конца ответа.
struct Run {
    seen: Seen,
    written: Vec<u8>,
    plain: Vec<u8>,
    client: std::io::Result<()>,
    elapsed: Duration,
}

async fn run(
    state: &SharedState,
    server: &Arc<ServerConfig>,
    client: Arc<ClientConfig>,
    first: &[u8],
) -> Run {
    let (near, far) = tokio::io::duplex(256 * 1024);
    let log = Arc::new(Mutex::new(Vec::new()));
    let recorder = Recorder {
        inner: far,
        log: log.clone(),
    };
    let (state_for_server, acceptor) = (state.clone(), TlsAcceptor::from(server.clone()));
    let server_task = tokio::spawn(async move {
        let timing = timing();
        let Ok(tls) = acceptor.accept(recorder).await else {
            return Seen::HandshakeFailed;
        };
        match conclude(tls, &state_for_server, timing, NOW).await.unwrap() {
            Outcome::Device { device_id, .. } => Seen::Device(device_id),
            Outcome::PeerServer { device_id, .. } => Seen::PeerServer(device_id),
            Outcome::Claimed { device_id } => Seen::Claimed(device_id),
            Outcome::Concealed => Seen::Concealed,
        }
    });
    let mut plain = Vec::new();
    let mut elapsed = Duration::ZERO;
    // Как видит проверяющий: от начала рукопожатия до закрытия.
    let client = async {
        let started = tokio::time::Instant::now();
        let mut tls = TlsConnector::from(client)
            .connect(ServerName::try_from("inner.test").unwrap(), near)
            .await?;
        tls.write_all(first).await?;
        tls.flush().await?;
        let read = tls.read_to_end(&mut plain).await;
        elapsed = started.elapsed();
        read.map(|_| ())
    }
    .await;
    let seen = server_task.await.unwrap();
    let written = log.lock().unwrap().clone();
    Run {
        seen,
        written,
        plain,
        client,
        elapsed,
    }
}

/// (тип, длина) каждой записи TLS, которую написал сервер.
fn records(bytes: &[u8]) -> Vec<(u8, usize)> {
    let mut out = Vec::new();
    let mut rest = bytes;
    while rest.len() >= 5 {
        let length = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
        out.push((rest[0], length));
        rest = &rest[(5 + length).min(rest.len())..];
    }
    out
}

fn alert(result: &std::io::Result<()>) -> Option<AlertDescription> {
    let error = result.as_ref().err()?;
    match error.get_ref()?.downcast_ref::<rustls::Error>()? {
        rustls::Error::AlertReceived(alert) => Some(*alert),
        _ => None,
    }
}

const PROBE: &[u8] = b"GET / HTTP/1.1\r\nHost: inner.test\r\n\r\n";

fn group(devices: &[(&str, [u8; 32], bool)]) -> (crate::owner_center::OwnerCenter, SharedState) {
    let center = owner();
    let mut list = basic(&center, 1);
    for (id, key, revoked) in devices {
        let mut entry = device(id, 0);
        entry.spki_sha256 = hex::encode(key);
        entry.revoked = *revoked;
        list.devices.push(entry);
    }
    let shared = state(&center, &list).shared();
    (center, shared)
}

#[tokio::test]
async fn a_listed_key_is_admitted_and_only_a_listed_revoked_key_hears_revoked() {
    let laptop = Identity::new(&rcgen::PKCS_ECDSA_P256_SHA256, "laptop");
    let old = Identity::new(&rcgen::PKCS_ED25519, "old-phone");
    let (_, state) = group(&[
        ("laptop", laptop.spki(), false),
        ("old-phone", old.spki(), true),
    ]);
    let server = server_config(&state);
    let admitted = run(&state, &server, client_config(Some(&laptop)), PROBE).await;
    assert_eq!(admitted.seen, Seen::Device("laptop".into()));
    let revoked = run(&state, &server, client_config(Some(&old)), PROBE).await;
    assert_eq!(revoked.seen, Seen::HandshakeFailed);
    assert_eq!(
        alert(&revoked.client),
        Some(AlertDescription::CertificateRevoked)
    );
}

#[tokio::test]
async fn unknown_self_signed_keys_and_no_certificate_get_the_same_bytes() {
    let (_, state) = group(&[]);
    let server = server_config(&state);
    let none = run(&state, &server, client_config(None), PROBE).await;
    assert_eq!(none.seen, Seen::Concealed);
    assert!(none.client.is_ok(), "{:?}", none.client);
    assert!(none.plain.is_empty());
    for algorithm in [&rcgen::PKCS_ED25519, &rcgen::PKCS_ECDSA_P256_SHA256] {
        let stranger = Identity::new(algorithm, "phone");
        let unknown = run(&state, &server, client_config(Some(&stranger)), PROBE).await;
        assert_eq!(unknown.seen, Seen::Concealed);
        assert!(unknown.client.is_ok(), "{:?}", unknown.client);
        assert!(unknown.plain.is_empty());
        assert_eq!(records(&unknown.written), records(&none.written));
        assert_eq!(unknown.written.len(), none.written.len());
    }
}

fn median(values: &mut [Duration]) -> Duration {
    values.sort_unstable();
    values[values.len() / 2]
}

/// Распределения задержки на одном сервере, попеременно, а не одно измерение.
/// Время — от начала рукопожатия до закрытия, как его видит проверяющий.
/// Run alone: next to other tests the medians move with the load (2 of 8 full
/// core runs failed on arm64), so CI runs it as its own step with `--ignored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "timing: run alone"]
async fn unknown_key_and_no_certificate_take_the_same_time() {
    const ROUNDS: usize = 120;
    let (_, state) = group(&[]);
    let server = server_config(&state);
    let without = client_config(None);
    for (name, algorithm) in [
        ("p256", &rcgen::PKCS_ECDSA_P256_SHA256),
        ("ed25519", &rcgen::PKCS_ED25519),
    ] {
        let stranger = Identity::new(algorithm, "phone");
        let with_key = client_config(Some(&stranger));
        let (mut unknown, mut none) = (Vec::new(), Vec::new());
        for round in 0..ROUNDS + 10 {
            let a = run(&state, &server, with_key.clone(), PROBE).await;
            let b = run(&state, &server, without.clone(), PROBE).await;
            assert_eq!((a.seen, b.seen), (Seen::Concealed, Seen::Concealed));
            if round >= 10 {
                unknown.push(a.elapsed);
                none.push(b.elapsed);
            }
        }
        let slower = unknown.iter().zip(&none).filter(|(a, b)| a > b).count();
        let faster = unknown.iter().zip(&none).filter(|(a, b)| a < b).count();
        let (unknown, none) = (median(&mut unknown), median(&mut none));
        let difference = unknown.abs_diff(none);
        eprintln!(
            "group_devices timing: key={name} rounds={ROUNDS} median_unknown={unknown:?} \
             median_none={none:?} difference={difference:?} unknown_slower={slower} \
             unknown_faster={faster}"
        );
        assert!(difference <= Duration::from_millis(1));
        assert!(slower * 4 <= ROUNDS * 3 && faster * 4 <= ROUNDS * 3);
    }
}

#[tokio::test]
async fn a_slot_claim_binds_the_key_and_the_next_connection_is_admitted() {
    let (_, state) = group(&[]);
    let server = server_config(&state);
    let tablet = Identity::new(&rcgen::PKCS_ED25519, "tablet");
    let mut wrong = super::CLAIM_MAGIC.to_vec();
    wrong.push(6);
    wrong.extend_from_slice(b"tablet");
    wrong.extend_from_slice(&code(9));
    let refused = run(&state, &server, client_config(Some(&tablet)), &wrong).await;
    assert_eq!(refused.seen, Seen::Concealed);
    assert!(refused.plain.is_empty());

    let mut right = super::CLAIM_MAGIC.to_vec();
    right.push(6);
    right.extend_from_slice(b"tablet");
    right.extend_from_slice(&code(2));
    let claimed = run(&state, &server, client_config(Some(&tablet)), &right).await;
    assert_eq!(claimed.seen, Seen::Claimed("tablet".into()));
    assert_eq!(claimed.plain, [1]);
    let again = run(&state, &server, client_config(Some(&tablet)), PROBE).await;
    assert_eq!(again.seen, Seen::Device("tablet".into()));
    // Без сертификата заявка невозможна даже с верным кодом.
    let anonymous = run(&state, &server, client_config(None), &right).await;
    assert_eq!(anonymous.seen, Seen::Concealed);
}

#[tokio::test]
async fn write_claim_reports_the_server_answer() {
    let (_, state) = group(&[]);
    let server = server_config(&state);
    let tablet = Identity::new(&rcgen::PKCS_ECDSA_P256_SHA256, "tablet");
    for (slot_code, expected) in [
        (code(9), ClaimReply::NotBound),
        (code(2), ClaimReply::Bound),
    ] {
        let (near, far) = tokio::io::duplex(64 * 1024);
        let (shared, acceptor) = (state.clone(), TlsAcceptor::from(server.clone()));
        let server_task = tokio::spawn(async move {
            let tls = acceptor.accept(far).await.unwrap();
            conclude(tls, &shared, timing(), NOW).await.unwrap();
        });
        let mut tls = TlsConnector::from(client_config(Some(&tablet)))
            .connect(ServerName::try_from("inner.test").unwrap(), near)
            .await
            .unwrap();
        assert_eq!(
            write_claim(&mut tls, "tablet", &slot_code).await.unwrap(),
            expected
        );
        server_task.await.unwrap();
    }
}

/// Review SC-7: a slot binding the server could not save is not confirmed.
#[tokio::test]
async fn claim_is_confirmed_only_after_it_is_saved() {
    let tablet = Identity::new(&rcgen::PKCS_ECDSA_P256_SHA256, "tablet");
    for (saved, expected) in [(false, ClaimReply::NotBound), (true, ClaimReply::Bound)] {
        // A fresh group each time: the unsaved binding stays in memory (the
        // runtime keeps admission closed until it is saved), so a second
        // claim on the same state would be admitted, not answered.
        let (_, state) = group(&[]);
        let server = server_config(&state);
        let (near, far) = tokio::io::duplex(64 * 1024);
        let (shared, acceptor) = (state.clone(), TlsAcceptor::from(server));
        let server_task = tokio::spawn(async move {
            let tls = acceptor.accept(far).await.unwrap();
            match conclude_saving(tls, &shared, timing(), NOW, || saved)
                .await
                .unwrap()
            {
                Outcome::Claimed { .. } => true,
                Outcome::Concealed => false,
                other => panic!("unexpected outcome {other:?}"),
            }
        });
        let mut tls = TlsConnector::from(client_config(Some(&tablet)))
            .connect(ServerName::try_from("inner.test").unwrap(), near)
            .await
            .unwrap();
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            write_claim(&mut tls, "tablet", &code(2)),
        )
        .await
        .expect("the server answers or closes")
        .unwrap();
        assert_eq!(reply, expected);
        assert_eq!(server_task.await.unwrap(), saved);
    }
}

/// One claim on `state` with `save`; the reply must come within 5 s.
async fn claim_once(
    state: &SharedState,
    tablet: &Identity,
    saved: bool,
) -> (ClaimReply, tokio::task::JoinHandle<&'static str>) {
    let (near, far) = tokio::io::duplex(64 * 1024);
    let (shared, acceptor) = (state.clone(), TlsAcceptor::from(server_config(state)));
    let server_task = tokio::spawn(async move {
        let tls = acceptor.accept(far).await.unwrap();
        match conclude_saving(tls, &shared, timing(), NOW, || saved)
            .await
            .unwrap()
        {
            Outcome::Claimed { .. } => "claimed",
            Outcome::Concealed => "concealed",
            Outcome::Device { stream, .. } => {
                // An admitted device: the stream goes to the tunnel, which
                // holds it open and never answers the claim frame.
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                drop(stream);
                "device"
            }
            other => panic!("unexpected outcome {other:?}"),
        }
    });
    let mut tls = TlsConnector::from(client_config(Some(tablet)))
        .connect(ServerName::try_from("inner.test").unwrap(), near)
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let reply = tokio::time::timeout(
        std::time::Duration::from_secs(8),
        write_claim(&mut tls, "tablet", &code(2)),
    )
    .await
    .expect("the claim is answered or given up")
    .unwrap();
    assert!(started.elapsed() <= std::time::Duration::from_millis(5_500));
    (reply, server_task)
}

/// Review SC-7, same state: a claim whose binding could not be saved is
/// refused and taken back, so the same device's repeat is answered (bound),
/// not admitted as tunnel traffic.
#[tokio::test]
async fn a_repeated_claim_after_a_failed_save_is_answered() {
    let (_, state) = group(&[]);
    let tablet = Identity::new(&rcgen::PKCS_ECDSA_P256_SHA256, "tablet");
    let (first, task) = claim_once(&state, &tablet, false).await;
    assert_eq!(first, ClaimReply::NotBound);
    assert_eq!(task.await.unwrap(), "concealed");
    assert!(
        state.read().unwrap().slots().bindings().is_empty(),
        "the unsaved binding is taken back"
    );
    let (again, task) = claim_once(&state, &tablet, true).await;
    assert_eq!(again, ClaimReply::Bound);
    assert_eq!(task.await.unwrap(), "claimed");
}

/// A device whose key is already admitted (its confirmation was lost) and that
/// claims again gets no answer from the tunnel; it gives up within the claim
/// reply wait instead of waiting for ever.
#[tokio::test]
async fn a_claim_from_an_admitted_key_ends_within_the_reply_wait() {
    let (_, state) = group(&[]);
    let tablet = Identity::new(&rcgen::PKCS_ECDSA_P256_SHA256, "tablet");
    let (first, task) = claim_once(&state, &tablet, true).await;
    assert_eq!(first, ClaimReply::Bound);
    assert_eq!(task.await.unwrap(), "claimed");
    let (again, task) = claim_once(&state, &tablet, true).await;
    assert_eq!(again, ClaimReply::NotBound);
    task.abort();
}

#[tokio::test]
async fn neighbor_server_syncs_over_inner_tls_with_its_listed_key() {
    let relay_b = Identity::new(&rcgen::PKCS_ED25519, "relay-b");
    let center = owner();
    let mut list = basic(&center, 1);
    list.devices.push(server("relay-b", &relay_b.spki()));
    let a = state(&center, &list).shared();
    let mut newer = list.clone();
    newer.revision = 2;
    newer.devices[0].revoked = true;
    let b = state(&center, &newer).shared();
    let server = server_config(&a);
    let (near, far) = tokio::io::duplex(256 * 1024);
    let (shared, acceptor) = (a.clone(), TlsAcceptor::from(server));
    let responder = tokio::spawn(async move {
        let tls = acceptor.accept(far).await.unwrap();
        match conclude(tls, &shared, timing(), NOW).await.unwrap() {
            Outcome::PeerServer {
                device_id,
                mut stream,
            } => {
                assert_eq!(device_id, "relay-b");
                sync(&mut stream, &shared, SyncRole::Responder, NOW)
                    .await
                    .unwrap()
            }
            other => panic!("expected a peer server, got {other:?}"),
        }
    });
    let mut tls = TlsConnector::from(client_config(Some(&relay_b)))
        .connect(ServerName::try_from("inner.test").unwrap(), near)
        .await
        .unwrap();
    let initiator = sync(&mut tls, &b, SyncRole::Initiator, NOW).await.unwrap();
    let responder = responder.await.unwrap();
    assert!(responder.adopted);
    assert_eq!(initiator.peer_revision, Some(1));
    assert_eq!(a.read().unwrap().revision(), 2);
    assert_eq!(
        a.read().unwrap().decide(Some(&spki(1)), NOW),
        super::Decision::Revoked
    );
}

#[test]
fn self_signed_identity_keeps_the_device_algorithm_and_size() {
    for algorithm in [&rcgen::PKCS_ED25519, &rcgen::PKCS_ECDSA_P256_SHA256] {
        let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
        let own = self_signed_identity(&key, "phone-0123456789abcdef").unwrap();
        assert_eq!(
            spki_sha256(&own).unwrap(),
            <[u8; 32]>::from(sha2::Sha256::digest(key.public_key_der()))
        );
        // Сертификат той же формы от центра устройств, как выдаёт служба выдачи.
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "Aegis device CA");
        let ca = ca.self_signed(&ca_key).unwrap();
        let mut leaf = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        leaf.distinguished_name = rcgen::DistinguishedName::new();
        leaf.distinguished_name
            .push(rcgen::DnType::CommonName, "phone-0123456789abcdef");
        leaf.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let issued = leaf.signed_by(&key, &ca, &ca_key).unwrap();
        let (own, issued) = (own.len() as i64, issued.der().len() as i64);
        assert!(
            (own - issued).abs() * 100 <= issued * 15,
            "{own} vs {issued}"
        );
    }
}
