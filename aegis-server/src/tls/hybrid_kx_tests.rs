//! Hybrid post-quantum key exchange on the relay's own TLS endpoints.
//!
//! A client that lists X25519MLKEM768 first, as Chrome 157 and the
//! Chrome-class outer TLS and enrolled QUIC do, must get that group from the
//! relay; a client without ML-KEM, as every shipped rustls client is, must
//! still get X25519 in one round trip. Shared by the relay, QUIC, authority
//! and SFU bootstrap tests.

use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, CommonState, HandshakeKind, NamedGroup, RootCertStore, ServerConfig};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Chrome 157's supported_groups without GREASE, hybrid first. Like Chrome, a
/// rustls client with this list sends X25519MLKEM768 and X25519 key shares.
pub(crate) fn chrome_order_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
        aws_lc_rs::kx_group::SECP384R1,
    ];
    Arc::new(provider)
}

/// The shipped rustls clients' provider: ring, X25519, P-256, P-384, no ML-KEM.
pub(crate) fn classic_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// One CA, a relay leaf for `name` and a device leaf, all ECDSA P-256 (a
/// Chrome-class client refuses an Ed25519 relay leaf by design).
pub(crate) struct Pki {
    pub(crate) _dir: tempfile::TempDir,
    pub(crate) roots: RootCertStore,
    pub(crate) ca: PathBuf,
    pub(crate) relay_cert: PathBuf,
    pub(crate) relay_key: PathBuf,
    pub(crate) relay_chain: Vec<CertificateDer<'static>>,
    relay_pkcs8: Vec<u8>,
    device_chain: Vec<CertificateDer<'static>>,
    device_pkcs8: Vec<u8>,
}

impl Pki {
    pub(crate) fn device_identity(&self) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        (
            self.device_chain[0].clone(),
            PrivateKeyDer::Pkcs8(self.device_pkcs8.clone().into()),
        )
    }

    pub(crate) fn relay_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.relay_pkcs8.clone()))
    }
}

pub(crate) fn pki(name: &str) -> Pki {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    let dir = tempfile::tempdir().unwrap();
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = ca.self_signed(&ca_key).unwrap();
    let leaf = |names: Vec<String>, usage| {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(names).unwrap();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![usage];
        let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
        (cert, key)
    };
    let (relay, relay_key) = leaf(vec![name.to_owned()], ExtendedKeyUsagePurpose::ServerAuth);
    let (device, device_key) = leaf(Vec::new(), ExtendedKeyUsagePurpose::ClientAuth);
    let ca_path = dir.path().join("ca.pem");
    let relay_cert = dir.path().join("relay.pem");
    let relay_key_path = dir.path().join("relay.key");
    std::fs::write(&ca_path, ca.pem()).unwrap();
    std::fs::write(&relay_cert, relay.pem()).unwrap();
    std::fs::write(&relay_key_path, relay_key.serialize_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&relay_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    Pki {
        _dir: dir,
        roots,
        ca: ca_path,
        relay_cert,
        relay_key: relay_key_path,
        relay_chain: vec![relay.der().clone()],
        relay_pkcs8: relay_key.serialize_der(),
        device_chain: vec![device.der().clone()],
        device_pkcs8: device_key.serialize_der(),
    }
}

/// A client with `provider`, trusting the PKI's CA; with the device identity
/// when `device` is set. TLS 1.3 and 1.2, as rustls offers by default.
pub(crate) fn client(
    provider: Arc<CryptoProvider>,
    pki: &Pki,
    alpn: &[&[u8]],
    device: bool,
) -> ClientConfig {
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(pki.roots.clone());
    let mut config = if device {
        builder
            .with_client_auth_cert(
                pki.device_chain.clone(),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.device_pkcs8.clone())),
            )
            .unwrap()
    } else {
        builder.with_no_client_auth()
    };
    config.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
    config.resumption = rustls::client::Resumption::disabled();
    config
}

/// What each side of one completed handshake negotiated.
#[derive(Debug, PartialEq)]
pub(crate) struct Negotiated {
    pub(crate) client: Option<NamedGroup>,
    pub(crate) server: Option<NamedGroup>,
    pub(crate) kind: Option<HandshakeKind>,
}

impl Negotiated {
    fn of(client: &CommonState, server: &CommonState) -> Self {
        assert_eq!(client.handshake_kind(), server.handshake_kind());
        Self {
            client: client.negotiated_key_exchange_group().map(|g| g.name()),
            server: server.negotiated_key_exchange_group().map(|g| g.name()),
            kind: server.handshake_kind(),
        }
    }

    /// Both sides agree on `group`, in one round trip (no HelloRetryRequest).
    pub(crate) fn full(group: NamedGroup) -> Self {
        Self {
            client: Some(group),
            server: Some(group),
            kind: Some(HandshakeKind::Full),
        }
    }
}

pub(crate) async fn tcp_handshake(
    server: Arc<ServerConfig>,
    client: ClientConfig,
    name: &'static str,
) -> Negotiated {
    let (c, s) = tokio::io::duplex(64 * 1024);
    let acceptor = tokio_rustls::TlsAcceptor::from(server);
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
    let (client, server) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            connector.connect(ServerName::try_from(name).unwrap(), c),
            acceptor.accept(s)
        )
    })
    .await
    .expect("TLS handshake deadline");
    let (client, server) = (client.unwrap(), server.unwrap());
    Negotiated::of(client.get_ref().1, server.get_ref().1)
}

/// A complete QUIC-TLS handshake in memory, through rustls's QUIC interface
/// (the one quinn drives), between `server` and `client`.
pub(crate) fn quic_handshake(
    server: Arc<ServerConfig>,
    client: ClientConfig,
    name: &'static str,
) -> Negotiated {
    try_quic_handshake(server, client, name).unwrap()
}

/// [`quic_handshake`], returning the first error either side reports.
pub(crate) fn try_quic_handshake(
    server: Arc<ServerConfig>,
    client: ClientConfig,
    name: &'static str,
) -> Result<Negotiated, rustls::Error> {
    use rustls::quic::{ClientConnection, Connection, ServerConnection, Version};
    let mut client = Connection::Client(ClientConnection::new(
        Arc::new(client),
        Version::V1,
        ServerName::try_from(name).unwrap(),
        b"client transport parameters".to_vec(),
    )?);
    let mut server = Connection::Server(ServerConnection::new(
        server,
        Version::V1,
        b"server transport parameters".to_vec(),
    )?);
    // Like the QUIC layer, carry each side's handshake bytes up to its next
    // key change, then turn to the peer.
    fn flight(send: &mut Connection, recv: &mut Connection) -> Result<bool, rustls::Error> {
        let mut bytes = Vec::new();
        let changed = loop {
            let before = bytes.len();
            if send.write_hs(&mut bytes).is_some() {
                break true;
            }
            if bytes.len() == before {
                break false;
            }
        };
        if !bytes.is_empty() {
            recv.read_hs(&bytes)?;
        }
        Ok(changed || !bytes.is_empty())
    }
    for _ in 0..32 {
        let moved = flight(&mut client, &mut server)? | flight(&mut server, &mut client)?;
        if !moved {
            break;
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    Ok(Negotiated::of(&client, &server))
}

/// The relay's outer TLS as the relay loads it. The old relay installed ring
/// as its process default first; the config must not depend on that.
#[tokio::test]
async fn relay_outer_tls_answers_chrome_order_with_x25519mlkem768() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let pki = pki("relay.test");
    let server = super::load_server_config(&pki.relay_cert, &pki.relay_key).unwrap();
    for alpn in [b"h2".as_slice(), b"http/1.1"] {
        let client = client(chrome_order_provider(), &pki, &[alpn], false);
        assert_eq!(
            tcp_handshake(server.clone(), client, "relay.test").await,
            Negotiated::full(NamedGroup::X25519MLKEM768),
            "{}",
            String::from_utf8_lossy(alpn)
        );
    }
}

#[tokio::test]
async fn relay_outer_tls_keeps_x25519_for_a_classic_rustls_client() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let pki = pki("relay.test");
    let server = super::load_server_config(&pki.relay_cert, &pki.relay_key).unwrap();
    let client = client(classic_provider(), &pki, &[b"h2"], false);
    assert_eq!(
        tcp_handshake(server, client, "relay.test").await,
        Negotiated::full(NamedGroup::X25519)
    );
}

/// A TLS 1.2-only client of the relay (no hybrid group exists in TLS 1.2)
/// still gets an ECDHE group it offered.
#[tokio::test]
async fn relay_outer_tls12_client_still_gets_x25519() {
    let pki = pki("relay.test");
    let server = super::load_server_config(&pki.relay_cert, &pki.relay_key).unwrap();
    let mut client = ClientConfig::builder_with_provider(chrome_order_provider())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(pki.roots.clone())
        .with_no_client_auth();
    client.alpn_protocols = vec![b"h2".to_vec()];
    assert_eq!(
        tcp_handshake(server, client, "relay.test").await,
        Negotiated::full(NamedGroup::X25519)
    );
}

/// The process default must be the relay's provider: the same provider
/// passes, ring (the old default) or the stock aws-lc-rs provider (P-521 and
/// ML-DSA signatures) is refused. Only the comparison runs here; installing a
/// default would change the other tests in this process.
#[test]
fn process_default_must_be_the_relay_provider() {
    let relay = aegis_core::tls_provider::relay();
    super::ensure_same_provider(&relay, &relay).unwrap();
    super::ensure_same_provider(&relay.as_ref().clone(), &relay).unwrap();
    for other in [
        rustls::crypto::ring::default_provider(),
        aws_lc_rs::default_provider(),
    ] {
        let error = super::ensure_same_provider(&other, &relay).unwrap_err();
        assert!(
            error.to_string().contains("another rustls process default"),
            "{error}"
        );
    }
}
