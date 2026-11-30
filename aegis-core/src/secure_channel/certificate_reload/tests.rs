use super::*;
use crate::secure_channel::leaf_renewal::{renew, Mode};
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use std::io::{Read, Write};

fn key(seed: u8) -> KeyPair {
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&[seed; 32]);
    KeyPair::from_pkcs8_der_and_sign_algo(&PrivatePkcs8KeyDer::from(der), &rcgen::PKCS_ED25519)
        .unwrap()
}

fn private(key: &KeyPair) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(key.serialize_der()).into()
}

#[derive(Debug)]
struct FixedTime(u64);
impl rustls::time_provider::TimeProvider for FixedTime {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(std::time::Duration::from_secs(
            self.0,
        )))
    }
}

fn exchange(client: &mut rustls::ClientConnection, server: &mut rustls::ServerConnection) {
    for _ in 0..32 {
        let mut bytes = Vec::new();
        client.write_tls(&mut bytes).unwrap();
        if !bytes.is_empty() {
            server.read_tls(&mut &bytes[..]).unwrap();
            server.process_new_packets().unwrap();
        }
        let mut bytes = Vec::new();
        server.write_tls(&mut bytes).unwrap();
        if !bytes.is_empty() {
            client.read_tls(&mut &bytes[..]).unwrap();
            client.process_new_packets().unwrap();
        }
        if !client.wants_write() && !server.wants_write() {
            assert!(!client.is_handshaking() && !server.is_handshaking());
            return;
        }
    }
    panic!("bounded in-memory TLS exchange did not finish");
}

struct Fixture {
    resolver: Arc<ReloadingCertificate>,
    client: Arc<rustls::ClientConfig>,
    server: Arc<rustls::ServerConfig>,
    old: rustls::pki_types::CertificateDer<'static>,
    next: Vec<u8>,
    now: u64,
}

fn fixture() -> Fixture {
    fixture_at_day(60)
}

fn fixture_at_day(day: u64) -> Fixture {
    let ca_key = key(1);
    let mut ca = CertificateParams::new(vec![]).unwrap();
    ca.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca.not_before = rcgen::date_time_ymd(2026, 1, 1);
    ca.not_after = rcgen::date_time_ymd(2028, 1, 1);
    let start = ca.not_before.unix_timestamp() as u64;
    let now = start + day * 86400;
    let ca = ca.self_signed(&ca_key).unwrap();
    let server_key = key(2);
    let mut leaf = CertificateParams::new(vec!["192.0.2.9".into()]).unwrap();
    leaf.not_before = rcgen::date_time_ymd(2026, 1, 1);
    leaf.not_after = rcgen::date_time_ymd(2026, 4, 1);
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = leaf.signed_by(&server_key, &ca, &ca_key).unwrap();
    let next = renew(
        ca.pem().as_bytes(),
        &ca_key.serialize_pem(),
        leaf.pem().as_bytes(),
        now,
        [3; 20],
        if day >= 90 {
            Mode::RecoverExpired
        } else {
            Mode::Scheduled
        },
    )
    .unwrap()
    .unwrap();
    let provider = crate::tls_provider::relay();
    let resolver =
        ReloadingCertificate::new(vec![leaf.der().clone()], private(&server_key), &provider)
            .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let time = Arc::new(FixedTime(now));
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots.clone()),
        provider.clone(),
    )
    .build()
    .unwrap();
    let mut server_cfg = rustls::ServerConfig::builder_with_details(provider.clone(), time.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(resolver.clone());
    server_cfg.send_tls13_tickets = 0;
    let client_key = key(4);
    let mut client_cert = CertificateParams::new(vec![]).unwrap();
    client_cert.not_before = rcgen::date_time_ymd(2026, 1, 1);
    client_cert.not_after = rcgen::date_time_ymd(2028, 1, 1);
    client_cert.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client_cert = client_cert.signed_by(&client_key, &ca, &ca_key).unwrap();
    let mut client_cfg = rustls::ClientConfig::builder_with_details(provider, time)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![client_cert.der().clone()], private(&client_key))
        .unwrap();
    client_cfg.resumption = rustls::client::Resumption::disabled();
    Fixture {
        resolver,
        client: Arc::new(client_cfg),
        server: Arc::new(server_cfg),
        old: leaf.der().clone(),
        next,
        now,
    }
}

#[test]
fn ownserver_rotation_reload_new_handshake_and_existing_mtls_stream() {
    let f = fixture();
    let connect = || {
        (
            rustls::ClientConnection::new(
                f.client.clone(),
                ServerName::try_from("192.0.2.9").unwrap(),
            )
            .unwrap(),
            rustls::ServerConnection::new(f.server.clone()).unwrap(),
        )
    };
    let (mut client, mut server) = connect();
    exchange(&mut client, &mut server);
    assert_eq!(client.peer_certificates().unwrap()[0], f.old);
    assert!(f.resolver.replace(&f.next, f.now).unwrap());
    assert!(!f.resolver.replace(&f.next, f.now).unwrap());
    client.writer().write_all(b"alive").unwrap();
    exchange(&mut client, &mut server);
    let mut received = [0; 5];
    server.reader().read_exact(&mut received).unwrap();
    assert_eq!(&received, b"alive");
    let (mut client2, mut server2) = connect();
    exchange(&mut client2, &mut server2);
    assert_ne!(client2.peer_certificates().unwrap()[0], f.old);
    assert!(f.resolver.replace(b"bad PEM", f.now).is_err());
}

#[test]
fn ownserver_rotation_reload_refusal_keeps_cached_key_and_chain() {
    let f = fixture();
    let original = f.resolver.current.read().unwrap().clone();
    assert!(f.resolver.replace(&f.next, f.now - 1).is_err());
    assert!(f.resolver.replace(&f.next, f.now + 90 * 86400).is_err());
    assert!(f.resolver.replace(b"unparseable", f.now).is_err());
    assert!(Arc::ptr_eq(&original, &f.resolver.current.read().unwrap()));
    assert!(f.resolver.replace(&f.next, f.now).unwrap());
    let updated = f.resolver.current.read().unwrap().clone();
    assert!(Arc::ptr_eq(&original.key, &updated.key));
    assert_ne!(original.cert, updated.cert);
}

#[test]
fn ownserver_rotation_recovery_reload_does_not_require_an_old_tls_handshake() {
    let f = fixture_at_day(90);
    assert!(f.resolver.replace(&f.next, f.now).unwrap());
    let mut client =
        rustls::ClientConnection::new(f.client, ServerName::try_from("192.0.2.9").unwrap())
            .unwrap();
    let mut server = rustls::ServerConnection::new(f.server).unwrap();
    exchange(&mut client, &mut server);
    assert_ne!(client.peer_certificates().unwrap()[0], f.old);
}
