//! Which inner logins ban an address. A client without our certificate is
//! banned on its third attempt; the answer names no reason either way.
use super::*;

/// The inner TLS of `f` with no device certificate at all.
async fn without_a_certificate(server_ca: std::path::PathBuf, carrier: GrpcIo<H2Stream>) {
    let config = rustls::ClientConfig::builder_with_provider(aegis_core::tls_provider::relay())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(secure_channel::load_trust_roots(&server_ca).unwrap())
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    let name = "inner.test".try_into().unwrap();
    // The client half of TLS 1.3 may finish before the server's check.
    if let Ok(mut inner) = connector.connect(name, carrier).await {
        assert!(inner.read_u8().await.is_err());
    }
}

#[tokio::test]
async fn a_login_without_our_certificate_bans_on_the_third_failure() {
    let peer = "192.0.2.12".parse().unwrap();
    for foreign_ca in [false, true] {
        let mut f = fixture(true);
        let server_ca = f.server_settings.client_ca.clone();
        if foreign_ca {
            // The client still trusts this server, which trusts another CA.
            let foreign = fixture(true);
            f.server_settings.client_ca = foreign.server_settings.client_ca.clone();
            f.server = Server::load(&f.server_settings).unwrap();
        }
        let limiter = RateLimiter::new(3, 300, true);
        for attempt in 1..=3 {
            let (client, server_ca) = (f.client.clone(), server_ca.clone());
            let refused = exchange(
                context(&f, &limiter, "192.0.2.12:443"),
                None,
                |carrier| async move {
                    if foreign_ca {
                        await_rejection(client, carrier).await;
                    } else {
                        without_a_certificate(server_ca, carrier).await;
                    }
                },
            )
            .await;
            assert!(refused.is_err(), "foreign_ca={foreign_ca}");
            assert_eq!(
                limiter.is_banned(peer).await,
                attempt == 3,
                "foreign_ca={foreign_ca} attempt={attempt}"
            );
        }
    }
}
