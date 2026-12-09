#![cfg(unix)]
//! Независимые проверки. Только синтетические имена и локальный TCP.
use base64::Engine;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const INNER: &str = "inner.private.test";
const PUBLIC: &str = "cover.test";

#[derive(Debug)]
struct Capture {
    verifier: Arc<dyn ServerCertVerifier>,
    exposed: Arc<AtomicBool>,
    public_seen: Arc<AtomicBool>,
    expected: CertificateDer<'static>,
}
impl ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity == &self.expected {
            self.public_seen.store(true, Ordering::SeqCst);
        }
        if std::iter::once(end_entity)
            .chain(intermediates)
            .any(|cert| {
                cert.windows(INNER.len())
                    .any(|part| part == INNER.as_bytes())
            })
        {
            self.exposed.store(true, Ordering::SeqCst);
        }
        self.verifier
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier
            .verify_tls12_signature(message, cert, signature)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier
            .verify_tls13_signature(message, cert, signature)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}

fn ech(pin: &str) -> rustls::client::EchConfig {
    rustls::client::EchConfig::new(
        rustls::pki_types::EchConfigListBytes::from(
            base64::engine::general_purpose::STANDARD
                .decode(pin)
                .unwrap(),
        ),
        rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
    )
    .unwrap()
}

async fn rejected_probe(stale: bool) {
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec![INNER.into(), PUBLIC.into()]).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("cert.key");
    let ring = dir.path().join("ech.json");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    aegis_core::secret_file::write_private_new(&key_path, cert.key_pair.serialize_pem().as_bytes())
        .unwrap();
    let pin = aegis_ech_server::issue(&ring, PUBLIC).unwrap();
    if stale {
        aegis_ech_server::rotate(&ring, 3600).unwrap();
        let mut stored: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&ring).unwrap()).unwrap();
        stored["previous"]["not_after"] = 1.into();
        std::fs::write(&ring, serde_json::to_vec(&stored).unwrap()).unwrap();
    }
    let public = public_certificate();
    let public_cert = dir.path().join("public.pem");
    let public_key = dir.path().join("public.key");
    std::fs::write(&public_cert, public.cert.pem()).unwrap();
    aegis_core::secret_file::write_private_new(
        &public_key,
        public.key_pair.serialize_pem().as_bytes(),
    )
    .unwrap();
    let acceptor = aegis_ech_server::Acceptor::new(
        &cert_path,
        &key_path,
        &public_cert,
        &public_key,
        &ring,
        PUBLIC,
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        assert!(
            acceptor.accept(socket).await.is_err(),
            "Отказ должен закрыть прикладной доступ"
        );
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    roots.add(public.cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let exposed = Arc::new(AtomicBool::new(false));
    let public_seen = Arc::new(AtomicBool::new(false));
    let builder = rustls::ClientConfig::builder_with_provider(provider);
    let builder = if stale {
        builder
            .with_ech(rustls::client::EchMode::Enable(ech(&pin)))
            .unwrap()
    } else {
        builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
    };
    let config = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Capture {
            verifier,
            exposed: exposed.clone(),
            public_seen: public_seen.clone(),
            expected: public.cert.der().clone(),
        }))
        .with_no_client_auth();
    let socket = tokio::net::TcpStream::connect(address).await.unwrap();
    let result = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            if stale { INNER } else { PUBLIC }.try_into().unwrap(),
            socket,
        )
        .await;
    if stale {
        assert!(result.is_err(), "Устаревший ECH не должен быть принят");
    } else {
        assert!(
            result.is_ok(),
            "Внешний TLS должен заверяться публичным сертификатом"
        );
    }
    drop(result);
    server.await.unwrap();
    println!(
        "Проба: устаревший ECH={stale}; внутреннее имя в сертификате внешнего handshake={}",
        exposed.load(Ordering::SeqCst)
    );
    assert!(
        public_seen.load(Ordering::SeqCst),
        "Handshake должен предъявить отдельный публичный сертификат"
    );
    assert!(
        !exposed.load(Ordering::SeqCst),
        "Внешний handshake раскрыл внутреннее имя в SAN сертификата"
    );
}

#[tokio::test]
async fn rejected_stale_ech_must_not_expose_inner_name() {
    tokio::time::timeout(std::time::Duration::from_secs(10), rejected_probe(true))
        .await
        .unwrap();
}
#[tokio::test]
async fn no_ech_probe_must_not_expose_inner_name() {
    tokio::time::timeout(std::time::Duration::from_secs(10), rejected_probe(false))
        .await
        .unwrap();
}
#[test]
fn failed_issue_must_not_publish_unusable_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ech.json");
    assert!(aegis_ech_server::issue(&path, "cover.123").is_err());
    println!(
        "Проба: issue вернул ошибку; конечный файл существует={}",
        path.exists()
    );
    assert!(
        !path.exists(),
        "Неудачный issue опубликовал непригодный файл и блокирует повторный issue"
    );
}
#[test]
fn public_config_fields_and_outer_client_hello() {
    let dir = tempfile::tempdir().unwrap();
    let pin = aegis_ech_server::issue(&dir.path().join("ech.json"), PUBLIC).unwrap();
    let list = base64::engine::general_purpose::STANDARD
        .decode(&pin)
        .unwrap();
    assert_eq!(
        u16::from_be_bytes([list[0], list[1]]) as usize,
        list.len() - 2
    );
    assert_eq!(&list[2..4], &[0xfe, 0x0d]);
    assert_eq!(
        u16::from_be_bytes([list[4], list[5]]) as usize,
        list.len() - 6
    );
    assert_eq!(&list[7..11], &[0, 0x20, 0, 32]);
    assert_eq!(&list[43..53], &[0, 8, 0, 1, 0, 1, 0, 1, 0, 3]);
    assert_eq!(list[53], 64);
    assert_eq!(list[54] as usize, PUBLIC.len());
    assert_eq!(&list[55..55 + PUBLIC.len()], PUBLIC.as_bytes());
    assert_eq!(&list[55 + PUBLIC.len()..], &[0, 0]);
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_ech(rustls::client::EchMode::Enable(ech(&pin)))
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let mut connection =
        rustls::ClientConnection::new(Arc::new(config), INNER.try_into().unwrap()).unwrap();
    let mut wire = Vec::new();
    connection.write_tls(&mut wire).unwrap();
    assert!(wire
        .windows(PUBLIC.len())
        .any(|part| part == PUBLIC.as_bytes()));
    assert!(!wire
        .windows(INNER.len())
        .any(|part| part == INNER.as_bytes()));
    assert!(!wire
        .windows(5)
        .any(|part| part.eq_ignore_ascii_case(b"aegis")));
    println!("Публичный список: версия fe0d, KEM 0020, KDF 0001, AEAD 0001/0003, max_name_length 64; outer содержит только cover.test");
}

#[test]
fn issue_write_failure_child() {
    let Some(path) = std::env::var_os("REVIEW_ECH_ISSUE_PATH") else {
        return;
    };
    // Ограничение относится только к этому дочернему тестовому процессу.
    unsafe {
        assert_ne!(libc::signal(libc::SIGXFSZ, libc::SIG_IGN), libc::SIG_ERR);
        let limit = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
    }
    assert!(aegis_ech_server::issue(std::path::Path::new(&path), PUBLIC).is_err());
}

#[test]
fn interrupted_issue_must_not_leave_partial_final_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ech.json");
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "issue_write_failure_child", "--nocapture"])
        .env("REVIEW_ECH_ISSUE_PATH", &path)
        .status()
        .unwrap();
    assert!(status.success());
    println!(
        "Проба: ошибка записи; конечный файл существует={}, длина={}",
        path.exists(),
        std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0)
    );
    assert!(
        !path.exists(),
        "Ошибка записи оставила частичный конечный файл"
    );
}

fn public_certificate() -> rcgen::CertifiedKey {
    let mut params = rcgen::CertificateParams::new(vec!["cover.test".into()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    rcgen::CertifiedKey { cert, key_pair }
}
