//! The relay's QUIC TLS negotiates X25519MLKEM768 with a client that lists it
//! first (the enrolled Chrome-class QUIC does) and X25519 with the rustls
//! MASQUE clients, which have no ML-KEM. The handshake runs through rustls's
//! QUIC interface, the one quinn drives, on the exact config quinn receives.

use super::quic_tls_config;
use crate::tls::hybrid_kx_tests::{
    chrome_order_provider, classic_provider, client, pki, quic_handshake, try_quic_handshake,
    Negotiated, Pki,
};
use rustls::NamedGroup;
use std::sync::Arc;

pub(super) fn enrolled_identity(pki: &Pki) -> aegis_core::secure_channel::ServerSettings {
    aegis_core::secure_channel::ServerSettings {
        kx_floor: None,
        cert: pki.relay_cert.clone(),
        key: pki.relay_key.clone(),
        client_ca: pki.ca.clone(),
        allowed_client_sha256: Vec::new(),
        device_registry: None,
        handshake_timeout_ms: 1000,
        idle_timeout_ms: 1000,
        admission: Default::default(),
    }
}

#[test]
fn relay_quic_answers_chrome_order_with_x25519mlkem768() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let pki = pki("relay.test");
    let identity = enrolled_identity(&pki);
    for (enrolled, device) in [(None, false), (Some(&identity), true)] {
        let server = Arc::new(
            quic_tls_config(
                pki.relay_chain.clone(),
                pki.relay_key_der(),
                enrolled,
                crate::QuicKeyLog::default(),
            )
            .unwrap(),
        );
        assert!(!server.key_log.will_log("CLIENT_TRAFFIC_SECRET_0"));
        let client = client(chrome_order_provider(), &pki, &[b"h3"], device);
        assert_eq!(
            quic_handshake(server, client, "relay.test"),
            Negotiated::full(NamedGroup::X25519MLKEM768),
            "enrolled: {device}"
        );
    }
}

#[cfg(all(target_os = "linux", feature = "privacy-stand-h3-keylog"))]
#[test]
fn quic_keylog_requires_explicit_linux_lab_capability() {
    #[derive(Debug)]
    struct Marker;
    impl rustls::KeyLog for Marker {
        fn will_log(&self, label: &str) -> bool {
            label == "CLIENT_TRAFFIC_SECRET_0"
        }
        fn log(&self, _: &str, _: &[u8], _: &[u8]) {}
    }
    let pki = pki("relay.test");
    let explicit = quic_tls_config(
        pki.relay_chain.clone(),
        pki.relay_key_der(),
        None,
        crate::QuicKeyLog {
            writer: Some(Arc::new(Marker)),
        },
    )
    .unwrap();
    assert!(explicit.key_log.will_log("CLIENT_TRAFFIC_SECRET_0"));
    let ordinary = quic_tls_config(
        pki.relay_chain.clone(),
        pki.relay_key_der(),
        None,
        crate::QuicKeyLog::default(),
    )
    .unwrap();
    assert!(!ordinary.key_log.will_log("CLIENT_TRAFFIC_SECRET_0"));
}

#[test]
fn relay_quic_keeps_x25519_for_a_classic_rustls_client() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let pki = pki("relay.test");
    let identity = enrolled_identity(&pki);
    for (enrolled, device) in [(None, false), (Some(&identity), true)] {
        let server = Arc::new(
            quic_tls_config(
                pki.relay_chain.clone(),
                pki.relay_key_der(),
                enrolled,
                crate::QuicKeyLog::default(),
            )
            .unwrap(),
        );
        let client = client(classic_provider(), &pki, &[b"h3"], device);
        assert_eq!(
            quic_handshake(server, client, "relay.test"),
            Negotiated::full(NamedGroup::X25519),
            "enrolled: {device}"
        );
    }
}

/// The enrolled QUIC relay still refuses a client without a device
/// certificate, whatever the key exchange.
#[test]
fn enrolled_relay_quic_still_requires_a_device_certificate() {
    let pki = pki("relay.test");
    let identity = enrolled_identity(&pki);
    for provider in [chrome_order_provider(), classic_provider()] {
        let server = Arc::new(
            quic_tls_config(
                pki.relay_chain.clone(),
                pki.relay_key_der(),
                Some(&identity),
                crate::QuicKeyLog::default(),
            )
            .unwrap(),
        );
        let anonymous = client(provider, &pki, &[b"h3"], false);
        assert_eq!(
            try_quic_handshake(server, anonymous, "relay.test").unwrap_err(),
            rustls::Error::NoCertificatesPresented
        );
    }
}
