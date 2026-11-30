//! Relay outer keys and the Chrome-class enrolled outer TLS.
//!
//! Chrome offers no Ed25519 server signature. A relay whose outer CA is
//! Ed25519 still works if its outer leaf key is ECDSA P-256: the client's
//! rustls WebPKI verifier checks the Ed25519-signed chain against the pinned
//! Ed25519 root, and AWS-LC only verifies the leaf's ECDSA CertificateVerify.
//! An Ed25519 leaf is a named, terminal refusal on the Chrome-class stack and
//! keeps working on rustls.

use super::tests::{configs, write_key};
use aegis_core::outer_tls_refusal::{
    RelayOuterKeyNotChromeCompatible, RELAY_OUTER_KEY_NOT_CHROME_COMPATIBLE,
};
use aegis_core::{secure_channel, RelayTlsBackend};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Clone, Copy, Debug)]
pub(crate) enum OuterChain {
    EcdsaLeafUnderEd25519Ca,
    Ed25519LeafUnderEd25519Ca,
}

/// An Ed25519 outer CA, as on the live relay, and one leaf under it. Returns
/// (pinned CA, leaf certificate, leaf key) paths.
pub(crate) fn outer_chain(
    dir: &Path,
    names: &[&str],
    chain: OuterChain,
) -> (PathBuf, PathBuf, PathBuf) {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = ca.self_signed(&ca_key).unwrap();
    let leaf_key = KeyPair::generate_for(match chain {
        OuterChain::EcdsaLeafUnderEd25519Ca => &rcgen::PKCS_ECDSA_P256_SHA256,
        OuterChain::Ed25519LeafUnderEd25519Ca => &rcgen::PKCS_ED25519,
    })
    .unwrap();
    let mut leaf =
        CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).unwrap();
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = leaf.signed_by(&leaf_key, &ca, &ca_key).unwrap();
    let tag = format!("{chain:?}").to_lowercase();
    let ca_path = dir.join(format!("{tag}-ca.pem"));
    let leaf_path = dir.join(format!("{tag}-leaf.pem"));
    let key_path = dir.join(format!("{tag}-leaf.key"));
    std::fs::write(&ca_path, ca.pem()).unwrap();
    std::fs::write(&leaf_path, leaf.pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [&ca_path, &leaf_path] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
    }
    write_key(&key_path, &leaf_key);
    (ca_path, leaf_path, key_path)
}

struct Relay {
    settings: aegis_core::RelaySettings,
    _server: super::Driver,
    _dir: tempfile::TempDir,
}

/// The real aegis-server (rustls) with `chain` as its outer certificate and
/// the client pinned to the chain's Ed25519 CA.
async fn relay(chain: OuterChain, backend: RelayTlsBackend) -> Relay {
    let _ = rustls::crypto::ring::default_provider().install_default();
    #[cfg(target_os = "linux")]
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    #[cfg(not(target_os = "linux"))]
    let dir = tempfile::tempdir().unwrap();
    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = reservation.local_addr().unwrap().to_string();
    let (mut settings, mut server) = configs(dir.path(), &address);
    let (ca, leaf, key) = outer_chain(dir.path(), &["localhost"], chain);
    server.cert = leaf;
    server.key = key;
    settings.relay.ca_cert = Some(ca);
    settings.relay.tls_backend = backend;
    drop(reservation);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let task = super::Driver(tokio::spawn(async move {
        aegis_server::run_server_with_shutdown(server, Some(ready_tx), std::future::pending())
            .await
            .unwrap();
    }));
    tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .unwrap()
        .unwrap();
    Relay {
        settings: settings.relay,
        _server: task,
        _dir: dir,
    }
}

async fn echo_target() -> (std::net::SocketAddr, super::Driver) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = super::Driver(tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                while let Ok(n) = socket.read(&mut buffer).await {
                    if n == 0 || socket.write_all(&buffer[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    }));
    (address, task)
}

async fn round_trip(relay: &aegis_core::RelaySettings) -> anyhow::Result<()> {
    let (target, _target) = echo_target().await;
    let (mut inner, _driver) = tokio::time::timeout(
        Duration::from_secs(10),
        super::open(
            relay,
            target.ip().to_string(),
            target.port(),
            secure_channel::Transport::Tcp,
        ),
    )
    .await??;
    inner.write_all(b"ecdsa leaf, ed25519 root").await?;
    inner.flush().await?;
    let mut echoed = [0u8; 24];
    inner.read_exact(&mut echoed).await?;
    anyhow::ensure!(&echoed == b"ecdsa leaf, ed25519 root");
    Ok(())
}

/// The live relay's CA can stay: an ECDSA P-256 leaf under the Ed25519 CA
/// opens secure-h2 on the Chrome-class stack and on rustls, with the pinned
/// Ed25519 root as the only trust anchor.
#[tokio::test]
async fn ecdsa_outer_leaf_under_an_ed25519_ca_opens_on_both_stacks() {
    for backend in [
        RelayTlsBackend::Rustls,
        RelayTlsBackend::ChromeLikeExperimental,
    ] {
        let relay = relay(OuterChain::EcdsaLeafUnderEd25519Ca, backend).await;
        round_trip(&relay.settings)
            .await
            .unwrap_or_else(|error| panic!("{backend:?}: {error:#}"));
    }
}

/// An Ed25519 outer leaf: the rustls relay answers the Chrome-class
/// ClientHello with handshake_failure. The client reports the typed,
/// operator-facing code, does not fail over and does not retry with rustls.
/// An explicit rustls client (an old install) still opens.
#[tokio::test]
async fn ed25519_outer_leaf_is_a_named_terminal_refusal_for_chrome_class_tls() {
    let relay = relay(
        OuterChain::Ed25519LeafUnderEd25519Ca,
        RelayTlsBackend::ChromeLikeExperimental,
    )
    .await;
    let result = round_trip(&relay.settings).await;
    if !aegis_client::prepared_outer_tls::chrome_outer_tls_compiled_in() {
        // The build without the Chrome-class stack uses rustls and opens.
        result.unwrap();
        return;
    }
    let error = result.expect_err("an Ed25519 relay cannot finish a Chrome-class handshake");
    let refusal = error
        .chain()
        .find_map(aegis_core::outer_tls_refusal::find)
        .unwrap_or_else(|| panic!("untyped refusal: {error:#}"));
    assert_eq!(
        refusal,
        RelayOuterKeyNotChromeCompatible::HandshakeFailureBeforeCertificate
    );
    assert_eq!(
        aegis_client::runtime_errors::anyhow_error_kind_code(&error),
        Some(RELAY_OUTER_KEY_NOT_CHROME_COMPATIBLE)
    );
    assert!(format!("{error:#}").contains(RELAY_OUTER_KEY_NOT_CHROME_COMPATIBLE));
    assert!(
        !super::retryable_pre_auth_failure(&error),
        "the relay's key is not a path outage: {error:#}"
    );

    let mut rustls = relay.settings.clone();
    rustls.tls_backend = RelayTlsBackend::Rustls;
    round_trip(&rustls).await.unwrap();
}
