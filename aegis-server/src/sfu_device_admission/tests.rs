use super::*;
use aegis_webrtc::{
    Operation, Role, Signaling, SignalingReply, SignalingRequest, TlsSignalingClient,
};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
pub(crate) mod fixture;
use fixture::{Device, Fixture};

struct Issuer(AtomicUsize);
impl MediaGrantIssuer for Issuer {
    fn issue_client(
        &self,
        descriptor: aegis_webrtc::sfu_media::ProvisionedSession,
    ) -> aegis_webrtc::Result<aegis_webrtc::sfu_media::ProtectedMediaGrant> {
        self.0.fetch_add(1, Ordering::SeqCst);
        descriptor
            .into_protected_client_grant(zeroize::Zeroizing::new("test-only-token".into()))
            .map_err(|_| aegis_webrtc::Error::Signaling)
    }
}

async fn legacy_attack(device: Device) {
    let f = Fixture::new(device);
    let issuer = Issuer(AtomicUsize::new(0));
    let (c, s) = tokio::io::duplex(65536);
    let server = async {
        let tls = tokio_rustls::TlsAcceptor::from(f.outer.clone())
            .accept(s)
            .await
            .unwrap();
        serve(&f.broker, &issuer, tls, &f.device).await
    };
    let attack = async {
        let tls = f
            .connector
            .connect("broker.test".try_into().unwrap(), c)
            .await
            .unwrap();
        let signaling = TlsSignalingClient::new(tls);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let begin = signaling
            .exchange(
                SignalingRequest::new(Role::Client, f.client_key.clone(), Operation::MediaBegin),
                deadline,
            )
            .await;
        let Ok(SignalingReply::MediaSubmitted(session)) = begin else {
            return (0, false);
        };
        let claim = f.broker.claim_media_v1(&f.intermediary_key, deadline).await;
        if claim.is_err() {
            return (0, false);
        }
        let grant = signaling
            .exchange(
                SignalingRequest::new(
                    Role::Client,
                    f.client_key.clone(),
                    Operation::MediaTake {
                        session,
                        claim: None,
                    },
                ),
                deadline,
            )
            .await;
        (1, matches!(grant, Ok(SignalingReply::MediaGrant(_))))
    };
    let (_, result) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(server, attack)
    })
    .await
    .expect("bounded broker fixture");
    assert_eq!(
        (issuer.0.load(Ordering::SeqCst), result),
        (0, (0, false)),
        "denied device cannot get grant or create claimable media session"
    );
}

#[tokio::test]
async fn ownserver_rotation3_sfu_revoked_retaining_broker_key_gets_no_grant_or_session() {
    legacy_attack(Device::Revoked).await;
}
#[tokio::test]
async fn ownserver_rotation3_sfu_unlisted_retaining_broker_key_gets_no_grant_or_session() {
    legacy_attack(Device::Unlisted).await;
}
#[tokio::test]
async fn ownserver_rotation3_sfu_unavailable_registry_gets_no_grant_or_session() {
    legacy_attack(Device::Unavailable).await;
}

#[tokio::test]
async fn ownserver_rotation3_sfu_v1_does_not_fallback_even_for_a_current_device() {
    legacy_attack(Device::Active).await;
}

async fn v2_attempt(device: Device) -> (usize, usize, bool) {
    let f = Fixture::new(device);
    let issuer = Issuer(AtomicUsize::new(0));
    let (c, s) = tokio::io::duplex(65536);
    let server = async {
        let tls = tokio_rustls::TlsAcceptor::from(f.outer.clone())
            .accept(s)
            .await
            .unwrap();
        serve(&f.broker, &issuer, tls, &f.device).await
    };
    let client = async {
        let mut tls = f
            .connector
            .connect("broker.test".try_into().unwrap(), c)
            .await
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        aegis_webrtc::begin_media_device_v2(&mut tls, f.client_key.clone(), deadline)
            .await
            .unwrap();
        let Ok(tls) = f.client.connect(tls).await else {
            return (0, false);
        };
        let signaling = TlsSignalingClient::new(tls);
        let begin = signaling
            .exchange(
                SignalingRequest::new(Role::Client, f.client_key.clone(), Operation::MediaBegin),
                deadline,
            )
            .await;
        let Ok(SignalingReply::MediaSubmitted(session)) = begin else {
            return (0, false);
        };
        if f.broker
            .claim_media_v1(&f.intermediary_key, deadline)
            .await
            .is_err()
        {
            return (0, false);
        }
        let grant = signaling
            .exchange(
                SignalingRequest::new(
                    Role::Client,
                    f.client_key.clone(),
                    Operation::MediaTake {
                        session,
                        claim: None,
                    },
                ),
                deadline,
            )
            .await;
        (1, matches!(grant, Ok(SignalingReply::MediaGrant(_))))
    };
    let (_, result) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(server, client)
    })
    .await
    .expect("bounded v2 fixture");
    (issuer.0.load(Ordering::SeqCst), result.0, result.1)
}

#[tokio::test]
async fn ownserver_rotation3_sfu_v2_revoked_proof_denies_before_resource_allocation() {
    assert_eq!(v2_attempt(Device::Revoked).await, (0, 0, false));
}
#[tokio::test]
async fn ownserver_rotation3_sfu_v2_unlisted_proof_denies_before_resource_allocation() {
    assert_eq!(v2_attempt(Device::Unlisted).await, (0, 0, false));
}
#[tokio::test]
async fn ownserver_rotation3_sfu_v2_unavailable_policy_denies_before_resource_allocation() {
    assert_eq!(v2_attempt(Device::Unavailable).await, (0, 0, false));
}
#[tokio::test]
async fn ownserver_rotation3_sfu_v2_current_device_gets_one_grant_after_mtls() {
    assert_eq!(v2_attempt(Device::Active).await, (1, 1, true));
}

#[tokio::test]
async fn ownserver_rotation3_sfu_rechecks_lease_immediately_before_issuer_callback() {
    let mut f = Fixture::new(Device::Active);
    let (c, s) = tokio::io::duplex(65536);
    let (client, accepted) = tokio::join!(f.client.connect(c), f.device.accept_with_lease(s));
    let _client = client.unwrap();
    let (_server, authorization) = accepted.unwrap();
    let session = f.broker.begin_media_v1(&f.client_key).unwrap();
    let _claim = f
        .broker
        .claim_media_v1(
            &f.intermediary_key,
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    let descriptor = f
        .broker
        .take_claimed_media_v1(Role::Client, &f.client_key, session, None)
        .unwrap();
    let counter = Issuer(AtomicUsize::new(0));
    let issuer = AuthorizedIssuer {
        issuer: &counter,
        authorization: std::sync::Arc::new(DeviceAuthorization(authorization.clone())),
    };
    assert!(issuer.authorize_control(Role::Client).is_ok());
    assert!(issuer.authorize_control(Role::Intermediary).is_err());
    drop(f._watcher.take());
    assert!(issuer.issue_client(descriptor).is_err());
    assert_eq!(counter.0.load(Ordering::SeqCst), 0);
}
