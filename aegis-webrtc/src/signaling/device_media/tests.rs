use super::*;

#[tokio::test]
async fn ownserver_lifecycle_r4_preface_is_refused_by_ordinary_signaling_for_both_roles() {
    let client = AdmissionKey::from_bytes([1; 32]).unwrap();
    let intermediary = AdmissionKey::from_bytes([2; 32]).unwrap();
    let broker = OwnedBroker::new(
        client.clone(),
        intermediary.clone(),
        BrokerLimits::default(),
    )
    .unwrap();
    for (role, key) in [(Role::Client, client), (Role::Intermediary, intermediary)] {
        let result = broker
            .exchange(
                SignalingRequest::new(role, key, Operation::MediaDeviceAuthV2),
                Instant::now() + Duration::from_secs(1),
            )
            .await;
        assert!(matches!(result, Err(Error::Admission)));
        assert!(broker.pending.lock().unwrap().is_empty());
        assert!(broker.media_pending.lock().unwrap().is_empty());
    }
}

struct NoToken;
impl MediaGrantIssuer for NoToken {
    fn issue_client(
        &self,
        _: crate::sfu_media::ProvisionedSession,
    ) -> Result<crate::sfu_media::ProtectedMediaGrant> {
        panic!("a preface must never call the token issuer")
    }
}

#[tokio::test]
async fn ownserver_rotation3_r2_preface_cannot_be_repeated_as_a_media_control() {
    let client = AdmissionKey::from_bytes([1; 32]).unwrap();
    let intermediary = AdmissionKey::from_bytes([2; 32]).unwrap();
    let broker = OwnedBroker::new(
        client.clone(),
        intermediary.clone(),
        BrokerLimits::default(),
    )
    .unwrap();
    for (role, key) in [(Role::Client, client), (Role::Intermediary, intermediary)] {
        let result = broker
            .exchange_media(
                SignalingRequest::new(role, key, Operation::MediaDeviceAuthV2),
                &NoToken,
                Instant::now() + Duration::from_secs(1),
            )
            .await;
        assert!(matches!(result, Err(Error::Admission)));
        assert!(broker.pending.lock().unwrap().is_empty());
        assert!(broker.media_pending.lock().unwrap().is_empty());
    }
}
