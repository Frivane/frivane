//! Authenticated RFC 8449 exchanges through the real Firefox TLS driver.
use super::super::*;
use super::rsl_peer::{read_record, Flight, Identity};
use aegis_browser_profile::{FamilyRules, Transport};
use aegis_family_firefox::{
    apply::AppliedTls, bindings::set_record_size_limit, FirefoxRules, FIREFOX_160_TOML,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

type Client = ChromeTlsStream<DuplexStream>;

fn client(identity: &Identity, offered: u16) -> (Client, DuplexStream) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(identity.cert.clone()).unwrap();
    let verifier = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .unwrap();
    let p = aegis_browser_profile::parse_profile(FIREFOX_160_TOML).unwrap();
    let config = Config {
        #[cfg(feature = "external-identity")]
        external: None,
        firefox: Some(AppliedTls::new(FirefoxRules::tls_plan(&p, Transport::Tcp)).unwrap()),
        verifier,
        alpn: vec![b"h2".to_vec()],
        ech_config_list: None,
        profile: aegis_chrome_profile::chrome_stable(),
    };
    let mut session =
        Session::new(&config, &ServerName::try_from("outer.invalid").unwrap()).unwrap();
    if offered != 16385 {
        // SAFETY: this test exclusively owns the live session, before CH.
        // Use the existing safe bindings setter to probe smaller limits and
        // disabled RSL; the measured production plan remains unchanged.
        set_record_size_limit(unsafe { session.ssl.0.as_mut() }, offered).unwrap();
    }
    let (io, peer) = tokio::io::duplex(128 * 1024);
    (
        ChromeTlsStream {
            session,
            io,
            pending: Vec::new(),
            offset: 0,
            eof: false,
            shutdown_sent: false,
            alpn: None,
            ech_status: rustls::client::EchStatus::NotOffered,
        },
        peer,
    )
}

async fn exchange(
    offered: u16,
    response: Option<&[u8]>,
    first: usize,
    coalesce: bool,
) -> (Client, DuplexStream, Flight, io::Result<()>) {
    let identity = Identity::new();
    let (mut client, mut peer) = client(&identity, offered);
    let handshake = std::future::poll_fn(|cx| client.poll_handshake(cx));
    let server = async {
        let flight = Flight::new(&mut peer, &identity, response, offered, first, coalesce).await;
        flight.send(&mut peer).await;
        flight
    };
    let (result, flight) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(handshake, server)
    })
    .await
    .expect("bounded TLS exchange");
    (client, peer, flight, result)
}

async fn accepted(
    offered: u16,
    response: Option<&[u8]>,
    first: usize,
    coalesce: bool,
) -> (Client, DuplexStream, Flight) {
    let (client, mut peer, mut flight, result) = exchange(offered, response, first, coalesce).await;
    result.unwrap();
    assert_eq!(client.alpn_protocol(), Some(b"h2".as_slice()));
    assert!(client.session.verify.certificate_seen.get());
    flight.verify_client_finished(&mut peer).await;
    (client, peer, flight)
}

async fn received(
    client: &mut Client,
    peer: &mut DuplexStream,
    flight: &mut Flight,
    content: &[u8],
    size: usize,
) -> io::Result<()> {
    peer.write_all(&flight.server_application.seal(23, content, size))
        .await
        .unwrap();
    let mut output = vec![0; content.len()];
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.read_exact(&mut output),
    )
    .await
    .expect("bounded client record read")?;
    assert_eq!(output, content);
    Ok(())
}

#[tokio::test]
async fn firefox_rsl_valid_peer_boundaries_and_outgoing_inner_plaintext() {
    for peer_limit in [64u16, 16385] {
        let (mut client, mut peer, mut flight) =
            accepted(64, Some(&peer_limit.to_be_bytes()), 64, false).await;
        received(&mut client, &mut peer, &mut flight, &[0x61; 63], 64)
            .await
            .unwrap();
        let payload = vec![0x62; 200];
        client.write_all(&payload).await.unwrap();
        client.flush().await.unwrap();
        let mut received = Vec::new();
        let mut sizes = Vec::new();
        while received.len() < payload.len() {
            let wire = read_record(&mut peer).await;
            let (kind, fragment, inner_size) = flight.client_application.open(&wire);
            assert_eq!(kind, 23);
            assert_eq!(inner_size, fragment.len() + 1);
            assert!(inner_size <= usize::from(peer_limit));
            sizes.push(inner_size);
            received.extend(fragment);
        }
        assert_eq!(received, payload);
        assert_eq!(
            sizes,
            if peer_limit == 64 {
                vec![64, 64, 64, 12]
            } else {
                vec![201]
            }
        );
    }
}

#[tokio::test]
async fn firefox_rsl_rejects_bad_response_values_and_lengths_with_exact_alert() {
    for (response, alert) in [
        (vec![0, 63], 47),
        (16386u16.to_be_bytes().to_vec(), 47),
        (vec![], 50),
        (vec![64], 50),
        (vec![0, 64, 0], 50),
    ] {
        let (client, mut peer, mut flight, result) =
            exchange(16385, Some(&response), 1024, true).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(!client.session.verify.certificate_seen.get());
        assert_eq!(
            flight.handshake_alert(&mut peer).await,
            alert,
            "response {response:?}"
        );
    }
}

#[tokio::test]
async fn firefox_rsl_first_ee_and_coalesced_certificate_record_boundaries() {
    // Small limits exercise the remembered pre-negotiation record size,
    // independently of the ordinary TLS 1.3 maximum of 16385.
    for (offered, coalesce) in [(64u16, false), (1024, true), (16385, true)] {
        let response = 16385u16.to_be_bytes();
        accepted(offered, Some(&response), usize::from(offered), coalesce).await;
        let (client, mut peer, mut flight, result) =
            exchange(offered, Some(&response), usize::from(offered) + 1, coalesce).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(!client.session.verify.certificate_seen.get());
        assert_eq!(flight.handshake_alert(&mut peer).await, 22);
    }
}

#[tokio::test]
async fn firefox_rsl_later_application_record_counts_type_and_padding() {
    for offered in [64u16, 16385] {
        let (mut client, mut peer, mut flight) = accepted(offered, Some(&[0, 64]), 64, false).await;
        // Both a full payload and a padded one end exactly at the limit.
        let full = vec![0x63; usize::from(offered) - 1];
        received(
            &mut client,
            &mut peer,
            &mut flight,
            &full,
            usize::from(offered),
        )
        .await
        .unwrap();
        received(
            &mut client,
            &mut peer,
            &mut flight,
            b"padded",
            usize::from(offered),
        )
        .await
        .unwrap();
        // One extra padding byte must fail before any plaintext is returned.
        let error = received(
            &mut client,
            &mut peer,
            &mut flight,
            b"padded",
            usize::from(offered) + 1,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}

#[tokio::test]
async fn firefox_rsl_without_response_keeps_previous_record_behavior() {
    for offered in [0u16, 64, 16385] {
        // No RSL response: even a first record larger than the offered 64
        // remains legal under the ordinary TLS 1.3 record limit.
        let (mut client, mut peer, mut flight) = accepted(offered, None, 1024, true).await;
        received(&mut client, &mut peer, &mut flight, &[0x64; 16384], 16385)
            .await
            .unwrap();
        client.write_all(&[0x65; 200]).await.unwrap();
        client.flush().await.unwrap();
        let (kind, data, size) = flight
            .client_application
            .open(&read_record(&mut peer).await);
        assert_eq!((kind, data.len(), size), (23, 200, 201));
    }
}

#[tokio::test]
async fn firefox_rsl_unsolicited_response_refuses() {
    let (_, mut peer, mut flight, result) = exchange(0, Some(&[0, 64]), 1024, true).await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert_eq!(flight.handshake_alert(&mut peer).await, 110);
}
