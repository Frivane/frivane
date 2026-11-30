use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

struct Guard(AtomicBool);
impl MediaDeviceAuthorization for Guard {
    fn check_current(&self) -> Result<()> {
        if self.0.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(Error::Admission)
        }
    }
    fn revoked(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(std::future::pending())
    }
}

struct Issuer(MediaDeviceLease);
impl MediaGrantIssuer for Issuer {
    fn device_authorization(&self) -> Option<MediaDeviceLease> {
        Some(self.0.clone())
    }
    fn issue_client(&self, _: ProvisionedSession) -> Result<ProtectedMediaGrant> {
        panic!("binding-only fixture never issues a token")
    }
}

fn broker() -> (OwnedBroker, AdmissionKey, AdmissionKey) {
    let client = AdmissionKey::from_bytes([3; 32]).unwrap();
    let intermediary = AdmissionKey::from_bytes([4; 32]).unwrap();
    (
        OwnedBroker::new(
            client.clone(),
            intermediary.clone(),
            BrokerLimits::default(),
        )
        .unwrap(),
        client,
        intermediary,
    )
}

#[test]
fn ownserver_rotation3_r2_binding_cannot_cross_device_control_channels() {
    let (broker, client, _) = broker();
    let device = Arc::new(Guard(AtomicBool::new(true)));
    let issuer = Issuer(device.clone());
    let session = broker.begin_media_for_issuer(&client, &issuer).unwrap();
    assert!(broker
        .check_media_device_binding(session, Some(&issuer.0))
        .is_ok());
    let other: MediaDeviceLease = Arc::new(Guard(AtomicBool::new(true)));
    assert!(broker
        .check_media_device_binding(session, Some(&other))
        .is_err());
    assert!(broker.check_media_device_binding(session, None).is_err());
    device.0.store(false, Ordering::SeqCst);
    assert!(broker
        .check_media_device_binding(session, Some(&issuer.0))
        .is_err());
}

#[tokio::test]
async fn ownserver_rotation3_r2_binding_intermediary_requires_exact_role_claim_and_bound_proof() {
    let (broker, client, intermediary) = broker();
    let issuer = Issuer(Arc::new(Guard(AtomicBool::new(true))));
    let session = broker.begin_media_for_issuer(&client, &issuer).unwrap();
    let (_, claim) = broker
        .claim_media_v1(&intermediary, Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
    let actual = broker
        .media_device_authorization(Role::Intermediary, &intermediary, session, Some(claim))
        .unwrap();
    assert!(Arc::ptr_eq(&actual, &issuer.0));
    assert!(broker
        .media_device_authorization(Role::Intermediary, &intermediary, session, None)
        .is_err());
    assert!(broker
        .media_device_authorization(Role::Client, &client, session, None)
        .is_err());
    assert!(broker
        .media_device_authorization(Role::Intermediary, &client, session, Some(claim))
        .is_err());
}

#[tokio::test]
async fn ownserver_rotation3_r2_binding_generic_reservation_is_not_a_device_authorization() {
    let (broker, client, intermediary) = broker();
    let session = broker.begin_media_v1(&client).unwrap();
    let (_, claim) = broker
        .claim_media_v1(&intermediary, Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
    assert!(broker
        .media_device_authorization(Role::Intermediary, &intermediary, session, Some(claim))
        .is_err());
}
