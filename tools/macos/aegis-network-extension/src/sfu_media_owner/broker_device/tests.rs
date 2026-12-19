//! Actual extension preflight helper against strict v2 + ordinary device mTLS.
//! Static test pins only model wire compatibility; server live-policy tests are separate.
use super::*;
use aegis_webrtc::{
    BrokerLimits, MediaGrantIssuer, Operation, OwnedBroker, Role, Signaling, SignalingReply,
    SignalingRequest, TlsSignalingClient,
};
use std::time::Duration;

mod fixture;

struct NoGrant;
impl MediaGrantIssuer for NoGrant {
    fn issue_client(
        &self,
        _: aegis_webrtc::sfu_media::ProvisionedSession,
    ) -> aegis_webrtc::Result<aegis_webrtc::sfu_media::ProtectedMediaGrant> {
        panic!("wire fixture never requests a JWT")
    }
}

async fn attempt(allowed: bool, expired: bool) -> bool {
    let f = fixture::Fixture::new(allowed, true);
    let key = AdmissionKey::from_bytes([1; 32]).unwrap();
    let broker = OwnedBroker::new(
        key.clone(),
        AdmissionKey::from_bytes([2; 32]).unwrap(),
        BrokerLimits::default(),
    )
    .unwrap();
    let (c, s) = tokio::io::duplex(65536);
    let server = async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut tls = f.outer.accept(s).await.map_err(|_| ())?;
        broker
            .accept_media_device_v2(&mut tls, deadline)
            .await
            .map_err(|_| ())?;
        let tls = f.server.accept(tls).await.map_err(|_| ())?;
        broker.serve_tls_media(tls, &NoGrant).await.map_err(|_| ())
    };
    let client = async {
        let tls = f
            .connector
            .connect("localhost".try_into().unwrap(), c)
            .await
            .unwrap();
        let deadline = tokio::time::Instant::now()
            + if expired {
                Duration::ZERO
            } else {
                Duration::from_secs(2)
            };
        let authenticated = authenticate(tls, &f.client, key.clone(), deadline).await;
        if expired {
            return authenticated.is_ok();
        }
        let Ok(tls) = authenticated else { return false };
        let signaling = TlsSignalingClient::new(tls);
        matches!(
            signaling
                .exchange(
                    SignalingRequest::new(Role::Client, key, Operation::MediaBegin),
                    deadline
                )
                .await,
            Ok(SignalingReply::MediaSubmitted(_))
        )
    };
    let (_server, result) = tokio::time::timeout(Duration::from_secs(4), async {
        tokio::join!(server, client)
    })
    .await
    .expect("bounded extension preflight");
    result
}

#[tokio::test]
async fn ownserver_rotation3_r2_ne_current_device_uses_v2_then_mtls_before_media_begin() {
    assert!(attempt(true, false).await);
}

#[tokio::test]
async fn ownserver_rotation3_r2_ne_unlisted_device_cannot_create_media_session() {
    assert!(!attempt(false, false).await);
}

#[tokio::test]
async fn ownserver_rotation3_r2_ne_preflight_never_renews_an_elapsed_deadline() {
    assert!(!attempt(true, true).await);
}

#[tokio::test]
async fn classical_broker_gets_no_admission_preface() {
    use tokio::io::AsyncReadExt;
    let f = fixture::Fixture::new(true, false);
    let (c, s) = tokio::io::duplex(65536);
    let (tls, peer) = tokio::join!(
        f.connector.connect("localhost".try_into().unwrap(), c),
        f.outer.accept(s)
    );
    let key = AdmissionKey::from_bytes([1; 32]).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let result = authenticate(tls.unwrap(), &f.client, key, deadline).await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    let mut peer = peer.unwrap();
    assert!(!matches!(peer.read(&mut [0]).await, Ok(n) if n > 0));
}
