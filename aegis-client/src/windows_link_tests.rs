use super::*;
use aegis_core::{RelaySettings, RelayTlsBackend};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn io_alert(alert: rustls::AlertDescription) -> anyhow::Error {
    std::io::Error::other(rustls::Error::AlertReceived(alert)).into()
}

#[test]
fn a_refused_site_is_an_answer_and_a_lost_relay_is_not_a_refusal() {
    let refused = crate::relay::target_refusal::admit_open("secure", 1).unwrap_err();
    assert_eq!(outcome::<()>(&Err(refused.into())), Outcome::Served);
    let lost = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
    assert_eq!(outcome::<()>(&Err(lost.into())), Outcome::Failed);
    let revoked = io_alert(rustls::AlertDescription::AccessDenied);
    assert_eq!(
        outcome::<()>(&Err(revoked.context("inner TLS authentication"))),
        Outcome::Rejected
    );
}

#[test]
fn a_failed_start_names_its_reason() {
    use crate::device_renewal::{session_stop_error, RelayUnconfirmed, CERTIFICATE_EXPIRED};
    let silent = || anyhow::anyhow!("timed out").context(RelayUnconfirmed);
    assert_eq!(startup_reason(&silent(), true), Some(Link::ServerSilent));
    assert_eq!(startup_reason(&silent(), false), Some(Link::NoNetwork));
    let revoked = io_alert(rustls::AlertDescription::AccessDenied).context(RelayUnconfirmed);
    assert_eq!(startup_reason(&revoked, true), Some(Link::DeviceRejected));
    let expired = session_stop_error(CERTIFICATE_EXPIRED);
    assert_eq!(
        startup_reason(&expired, true),
        Some(Link::CertificateExpired)
    );
    // A broken file on this PC is not blamed on the server.
    assert_eq!(startup_reason(&anyhow::anyhow!("bad profile"), true), None);
}

/// Anyone on the path can write this alert before TLS has keys. It must not
/// read as the relay's word about the device.
#[tokio::test]
async fn a_forged_outer_alert_is_not_a_device_refusal() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for backend in [
        RelayTlsBackend::Rustls,
        RelaySettings::default().tls_backend,
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = hits.clone();
        let forger = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                seen.fetch_add(1, Ordering::SeqCst);
                let mut hello = [0u8; 4096];
                let _ = socket.read(&mut hello).await;
                // A fatal access_denied record.
                let _ = socket.write_all(&[21, 3, 3, 0, 2, 2, 49]).await;
            }
        });
        let fixture = crate::carrier::local_auth_tests::IdentityFixture::new().unwrap();
        let settings = RelaySettings {
            server: address.to_string(),
            server_name: "site.test".into(),
            auth_token: String::new(),
            ca_cert: Some(fixture.outer_ca.clone()),
            transport_priority: vec![aegis_core::TunnelTransportFamily::GrpcStream],
            udp_transport_priority: Some(vec![aegis_core::TunnelTransportFamily::GrpcDatagram]),
            tls_backend: backend,
            connect_timeout_ms: 2_500,
            inner_tls: Some(fixture.client.clone()),
            ..RelaySettings::default()
        };
        let pair = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = TcpStream::connect(pair.local_addr().unwrap());
        let mut app = app.await.unwrap();
        app.write_all(b"hello").await.unwrap();
        let (local, _) = pair.accept().await.unwrap();
        let result = ClientRelayServices
            .tcp(local, &settings, "127.0.0.1".into(), 9)
            .await;
        forger.abort();
        assert!(
            hits.load(Ordering::SeqCst) > 0,
            "the alert was never sent: {result:?}"
        );
        assert_eq!(outcome(&result), Outcome::Failed, "{backend:?}: {result:?}");
    }
}

#[tokio::test]
async fn a_failed_flow_is_settled_by_one_question_and_the_link_comes_back() {
    let watch = Watch::confirmed();
    let questions = AtomicUsize::new(0);
    let shown = Mutex::new(Vec::new());
    let run = watch.run(
        || {
            let first = questions.fetch_add(1, Ordering::SeqCst) == 0;
            async move {
                anyhow::ensure!(!first, "no answer");
                Ok(())
            }
        },
        |link| shown.lock().unwrap().push(link),
    );
    let user = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(questions.load(Ordering::SeqCst), 0, "idle: no question");
        let _ = watch.observe::<()>(Err(anyhow::anyhow!("lost")));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            *shown.lock().unwrap(),
            [Link::Confirmed, Link::ServerSilent]
        );
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(
            *shown.lock().unwrap(),
            [Link::Confirmed, Link::ServerSilent, Link::Confirmed]
        );
    };
    tokio::select! { () = run => unreachable!(), () = user => {} }
}

#[tokio::test]
async fn a_refused_device_opens_no_more_flows() {
    let watch = Watch::confirmed();
    watch.admit().unwrap();
    let refused = io_alert(rustls::AlertDescription::AccessDenied);
    let _ = watch.observe::<()>(Err(refused));
    assert!(watch.admit().is_err());
}
