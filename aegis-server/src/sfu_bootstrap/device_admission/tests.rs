use super::*;
use crate::sfu_device_admission::tests::fixture::{Device, Fixture};
use aegis_core::secure_channel::registry;
use aegis_webrtc::{Operation, Signaling, SignalingReply, SignalingRequest, TlsSignalingClient};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

#[derive(Clone, Copy)]
enum PolicyChange {
    None,
    Revoke,
    Unavailable,
}

async fn revoke_and_observe(f: &Fixture) {
    let path = f._dir.path().join("registry.json");
    let mut snapshot = registry::DeviceRegistry::load(&path).unwrap();
    snapshot.generation += 1;
    snapshot.devices[0].revoked = true;
    registry::publish_snapshot(&path, &snapshot).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if f.device
                .registry_status()
                .is_ok_and(|s| s.generation == snapshot.generation)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("watcher published exact revoked generation");
}

fn is_join_jwt(issued: &IssuedMedia) -> bool {
    let parts: Vec<_> = issued.token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let body: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    body["video"]["roomJoin"] == true
}

async fn intermediary_attempt(change: PolicyChange) {
    let f = Fixture::new(Device::Active);
    let (_issuer_dir, settings) = crate::sfu_bootstrap::tests::fixture();
    let issuer = settings.load().unwrap();
    let (c, s) = tokio::io::duplex(65536);
    let (begin_tx, begin_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let server = async {
        let tls = tokio_rustls::TlsAcceptor::from(f.outer.clone())
            .accept(s)
            .await
            .unwrap();
        crate::sfu_device_admission::serve(&f.broker, &issuer, tls, &f.device).await
    };
    let client = client_begin(&f, c, begin_tx, release_rx);
    let intermediary = issue_after_begin(&f, &issuer, begin_rx, release_tx, change);
    let (_server, (), ()) = tokio::time::timeout(Duration::from_secs(6), async {
        tokio::join!(server, client, intermediary)
    })
    .await
    .expect("bounded v2 intermediary fixture");
}

async fn client_begin(
    f: &Fixture,
    c: tokio::io::DuplexStream,
    begin_tx: tokio::sync::oneshot::Sender<SessionId>,
    release_rx: tokio::sync::oneshot::Receiver<()>,
) {
    let mut tls = f
        .connector
        .connect("broker.test".try_into().unwrap(), c)
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    aegis_webrtc::begin_media_device_v2(&mut tls, f.client_key.clone(), deadline)
        .await
        .unwrap();
    let tls = f.client.connect(tls).await.unwrap();
    let signaling = TlsSignalingClient::new(tls);
    let SignalingReply::MediaSubmitted(session) = signaling
        .exchange(
            SignalingRequest::new(Role::Client, f.client_key.clone(), Operation::MediaBegin),
            deadline,
        )
        .await
        .unwrap()
    else {
        panic!("current device MediaBegin")
    };
    begin_tx.send(session).unwrap();
    let _ = release_rx.await;
}

async fn issue_after_begin(
    f: &Fixture,
    issuer: &SfuBootstrap,
    begin_rx: tokio::sync::oneshot::Receiver<SessionId>,
    release_tx: tokio::sync::oneshot::Sender<()>,
    change: PolicyChange,
) {
    let session = begin_rx.await.unwrap();
    let (claimed, claim) = f
        .broker
        .claim_media_v1(
            &f.intermediary_key,
            tokio::time::Instant::now() + Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert_eq!(session, claimed);
    match change {
        PolicyChange::None => {}
        PolicyChange::Revoke => revoke_and_observe(f).await,
        PolicyChange::Unavailable => {
            std::fs::write(
                f._dir.path().join("registry.json"),
                b"unavailable policy fixture\n",
            )
            .unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                while f.device.registry_status().is_ok() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("watcher observes unavailable policy");
        }
    }
    let issued = issue(
        &f.broker,
        issuer,
        Role::Intermediary,
        &f.intermediary_key,
        session,
        Some(claim),
    );
    let jwt = issued.as_ref().is_ok_and(is_join_jwt);
    let _ = release_tx.send(());
    assert_eq!(
        jwt,
        matches!(change, PolicyChange::None),
        "intermediary JWT at the actual production pre-Join boundary"
    );
}

#[tokio::test]
async fn ownserver_rotation3_r2_intermediary_revoked_after_v2_begin_mints_no_jwt() {
    intermediary_attempt(PolicyChange::Revoke).await;
}

#[tokio::test]
async fn ownserver_rotation3_r2_intermediary_current_v2_device_mints_real_join_jwt() {
    intermediary_attempt(PolicyChange::None).await;
}

#[tokio::test]
async fn ownserver_rotation3_r2_intermediary_unavailable_after_v2_begin_mints_no_jwt() {
    intermediary_attempt(PolicyChange::Unavailable).await;
}

#[tokio::test]
async fn ownserver_rotation3_r2_intermediary_unbound_broker_key_cannot_mint_jwt() {
    let f = Fixture::new(Device::Revoked);
    let (_dir, settings) = crate::sfu_bootstrap::tests::fixture();
    let issuer = settings.load().unwrap();
    let session = f.broker.begin_media_v1(&f.client_key).unwrap();
    let (_, claim) = f
        .broker
        .claim_media_v1(
            &f.intermediary_key,
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert!(
        issue(
            &f.broker,
            &issuer,
            Role::Intermediary,
            &f.intermediary_key,
            session,
            Some(claim)
        )
        .is_err(),
        "role credentials alone must not authorize the product intermediary JWT"
    );
}

#[tokio::test]
async fn ownserver_rotation3_r2_intermediary_cancellation_aborts_owned_media_pump() {
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let _ = started_tx.send(());
        std::future::pending::<()>().await;
    });
    started_rx.await.unwrap();
    let owner = AbortWorker(task.abort_handle());
    drop(owner);
    let result = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap();
    assert!(matches!(result, Err(error) if error.is_cancelled()));
}

struct SwitchGuard(std::sync::atomic::AtomicBool);
impl aegis_webrtc::MediaDeviceAuthorization for SwitchGuard {
    fn check_current(&self) -> aegis_webrtc::Result<()> {
        if self.0.load(std::sync::atomic::Ordering::SeqCst) {
            Ok(())
        } else {
            Err(aegis_webrtc::Error::Admission)
        }
    }
    fn revoked(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(std::future::pending())
    }
}

#[test]
fn ownserver_rotation3_r2_intermediary_checks_before_callback_and_after_policy_change() {
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    };
    let switch = Arc::new(SwitchGuard(AtomicBool::new(false)));
    let guard: MediaDeviceLease = switch.clone();
    let calls = AtomicUsize::new(0);
    assert!(checked_issue(&guard, || {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
    .is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    switch.0.store(true, Ordering::SeqCst);
    assert!(checked_issue(&guard, || {
        calls.fetch_add(1, Ordering::SeqCst);
        switch.0.store(false, Ordering::SeqCst);
        Ok(())
    })
    .is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
