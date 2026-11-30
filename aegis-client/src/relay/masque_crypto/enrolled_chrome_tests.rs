//! The enrolled QUIC first flight per backend: the Chrome QUIC profile from
//! aegis-quic-boring for the enrolled default, the rustls hello for an
//! explicit `rustls`. The Initial is decrypted from a local UDP socket with
//! the RFC 9001 Initial keys; nothing answers it.

use super::enrolled_h3_client_config;
use aegis_core::{RelaySettings, RelayTlsBackend};
use aegis_quic_boring::fingerprint::clienthello::{parse, ClientHello};
use aegis_quic_boring::fingerprint::initial_packet::{decode_client_initial, CryptoStream};
use aegis_quic_boring::fingerprint::ja4::{compute, Transport};
use std::time::Duration;

fn enrolled(
    backend: RelayTlsBackend,
    fixture: &crate::carrier::local_auth_tests::IdentityFixture,
) -> RelaySettings {
    RelaySettings {
        server: "127.0.0.1:9".into(),
        server_name: "site.test".into(),
        ca_cert: Some(fixture.outer_ca.clone()),
        inner_tls: Some(fixture.client.clone()),
        auth_token: String::new(),
        tls_backend: backend,
        ..Default::default()
    }
}

fn site_authority() -> super::RelayTransportAuthority {
    aegis_client::relay_endpoint_policy::transport_authority_for_host("site.test", "server_name")
        .unwrap()
}

/// The endpoint `dial_enrolled_quic` builds for every enrolled backend.
fn enrolled_endpoint_config(settings: &RelaySettings) -> quinn::EndpointConfig {
    aegis_client::prepared_enrolled_quic::enrolled_quic_endpoint_config_for_selection(
        settings.browser_profile_id.as_deref(),
    )
    .unwrap()
}

/// The endpoint `masque_client_endpoint` builds for these MASQUE settings.
fn masque_endpoint_config(settings: &RelaySettings) -> quinn::EndpointConfig {
    super::super::masque::masque_endpoint_config_for_settings(settings)
        .unwrap()
        .unwrap_or_default()
}

async fn first_hello(settings: &RelaySettings) -> ClientHello {
    let authority = site_authority();
    first_hello_with(
        enrolled_h3_client_config(settings, &authority).unwrap(),
        enrolled_endpoint_config(settings),
    )
    .await
}

/// Capture over the production endpoint recipe: the Chrome QUIC transport
/// rewrite refuses a source CID that contradicts its profile, so Quinn's
/// default endpoint is not a stand-in for a Chrome hello.
async fn first_hello_with(
    config: quinn::ClientConfig,
    endpoint_config: quinn::EndpointConfig,
) -> ClientHello {
    let authority = site_authority();
    let capture = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = capture.local_addr().unwrap();
    let client_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    client_socket.set_nonblocking(true).unwrap();
    let mut endpoint = quinn::Endpoint::new(
        endpoint_config,
        None,
        client_socket,
        std::sync::Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    endpoint.set_default_client_config(config);
    let connecting = endpoint
        .connect(address, &authority.authority_host)
        .unwrap();
    let hello = tokio::time::timeout(Duration::from_secs(10), async {
        let mut stream = CryptoStream::new();
        let mut buf = vec![0u8; 2048];
        loop {
            let (len, _) = capture.recv_from(&mut buf).await.unwrap();
            let Ok(packet) = decode_client_initial(&buf[..len]) else {
                continue;
            };
            stream.push_packet(&packet);
            if let Some(message) = stream.complete_message() {
                return parse(message).unwrap();
            }
        }
    })
    .await
    .expect("enrolled QUIC Initial capture deadline");
    drop(connecting);
    endpoint.close(quinn::VarInt::from_u32(0), b"capture done");
    hello
}

#[tokio::test]
async fn enrolled_quic_first_flight_is_the_chrome_quic_profile() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fixture = crate::carrier::local_auth_tests::IdentityFixture::new().unwrap();
    let chrome = first_hello(&enrolled(RelayTlsBackend::ChromeLikeExperimental, &fixture)).await;
    // The independent Chrome QUIC capture of 2026-11-06 that the MASQUE
    // provider test pins: these are wire values, not the profile read back.
    assert_eq!(chrome.max_version(), 0x0304);
    assert_eq!(chrome.real_cipher_suites(), [0x1301, 0x1302, 0x1303]);
    assert_eq!(chrome.supported_groups, [0x11ec, 0x001d, 0x0017, 0x0018]);
    assert_eq!(
        chrome.signature_algorithms,
        [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201]
    );
    assert!(!chrome.uses_grease(), "Chrome QUIC sends no GREASE");
    assert_eq!(chrome.alpn, vec![b"h3".to_vec()]);
    assert_eq!(chrome.server_name.as_deref(), Some("site.test"));
    let chrome_ja4 = compute(&chrome, Transport::Quic);
    assert!(chrome_ja4.a.starts_with("q13d") && chrome_ja4.a.ends_with("h3"));

    // The same JA4 as the MASQUE Chrome QUIC config, the provider's
    // reference for Chrome-class QUIC. A client certificate does not change
    // the ClientHello.
    let masque_settings = RelaySettings {
        ca_cert: Some(fixture.outer_ca.clone()),
        tls_backend: RelayTlsBackend::ChromeLikeExperimental,
        ..Default::default()
    };
    let masque = first_hello_with(
        super::masque_quic_client_config(&masque_settings, &site_authority()).unwrap(),
        masque_endpoint_config(&masque_settings),
    )
    .await;
    assert_eq!(
        chrome_ja4.to_string(),
        compute(&masque, Transport::Quic).to_string()
    );

    // An explicit rustls stays rustls, and is distinguishable.
    let rustls = first_hello(&enrolled(RelayTlsBackend::Rustls, &fixture)).await;
    assert_ne!(
        compute(&rustls, Transport::Quic).to_string(),
        chrome_ja4.to_string()
    );
}
