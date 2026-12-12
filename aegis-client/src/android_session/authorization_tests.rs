use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn first_device_rejection_stops_the_engine_and_refuses_subsequent_flows() {
    let stop = Arc::new(AtomicBool::new(false));
    let auth = Authorization::new(stop.clone(), now() + 300);
    assert!(auth.check().is_ok());
    auth.observe::<()>(&Err(rustls::Error::AlertReceived(
        rustls::AlertDescription::CertificateRevoked,
    )
    .into()));
    assert!(stop.load(Ordering::Acquire));
    assert_eq!(auth.reason(), Some(DeviceRefusal::Revoked));
    assert_eq!(
        auth.check()
            .unwrap_err()
            .downcast::<DeviceRefusal>()
            .unwrap(),
        DeviceRefusal::Revoked
    );
    auth.observe::<()>(&Err(DeviceRefusal::Rejected.into()));
    assert_eq!(auth.reason(), Some(DeviceRefusal::Revoked));
}

#[test]
fn unavailable_server_does_not_stop_the_engine_as_an_authentication_failure() {
    let stop = Arc::new(AtomicBool::new(false));
    let auth = Authorization::new(stop.clone(), now() + 300);
    for kind in [
        std::io::ErrorKind::TimedOut,
        std::io::ErrorKind::ConnectionRefused,
    ] {
        auth.observe::<()>(&Err(std::io::Error::from(kind).into()));
        assert!(!stop.load(Ordering::Acquire));
        assert_eq!(auth.reason(), None);
        assert!(auth.check().is_ok());
    }
}

#[test]
fn certificate_end_stops_even_an_idle_engine_without_waiting_for_server_rejection() {
    let stop = Arc::new(AtomicBool::new(false));
    let auth = Authorization::new(stop.clone(), now() - 1);
    assert!(auth.check().is_err());
    assert!(stop.load(Ordering::Acquire));
    assert_eq!(auth.reason(), Some(DeviceRefusal::Expired));
}

#[test]
fn remote_refusal_is_bound_to_attempt_certificate_even_after_replacement() {
    let root = tempfile::tempdir().unwrap();
    let fingerprint = "78".repeat(32);
    let auth = Authorization::new(Arc::new(AtomicBool::new(false)), now() + 300)
        .with_persistence(root.path(), &fingerprint);
    auth.observe::<()>(&Err(DeviceRefusal::Revoked.into()));
    assert_eq!(
        aegis_client::android_refusal_store::load(root.path(), &fingerprint).unwrap(),
        Some(DeviceRefusal::Revoked)
    );
    assert_eq!(
        aegis_client::android_refusal_store::load(root.path(), &"90".repeat(32)).unwrap(),
        None
    );
}

#[test]
fn unauthenticated_outage_and_local_expiry_are_not_saved_as_server_refusals() {
    let root = tempfile::tempdir().unwrap();
    let fingerprint = "ab".repeat(32);
    let auth = Authorization::new(Arc::new(AtomicBool::new(false)), now() - 1)
        .with_persistence(root.path(), &fingerprint);
    auth.observe::<()>(&Err(std::io::Error::from(
        std::io::ErrorKind::ConnectionReset,
    )
    .into()));
    assert!(auth.check().is_err());
    assert_eq!(
        aegis_client::android_refusal_store::load(root.path(), &fingerprint).unwrap(),
        None
    );
}

/// The shell closes the VPN only for `server_refusal`. The certificate's end
/// by this phone's clock stops the flows and nothing more: a network that
/// sends a wrong time must not take the VPN down.
#[test]
fn only_the_servers_answer_is_a_server_refusal() {
    let local = Authorization::new(Arc::new(AtomicBool::new(false)), now() - 1);
    assert!(local.check().is_err());
    assert_eq!(local.reason(), Some(DeviceRefusal::Expired));
    assert_eq!(local.server_refusal(), None);

    let remote = Authorization::new(Arc::new(AtomicBool::new(false)), now() + 300);
    remote.observe::<()>(&Err(DeviceRefusal::Expired.into()));
    assert_eq!(remote.reason(), Some(DeviceRefusal::Expired));
    assert_eq!(remote.server_refusal(), Some(DeviceRefusal::Expired));
}

#[test]
fn flows_that_fail_in_a_row_ask_for_a_new_relay_answer() {
    let auth = Authorization::new(Arc::new(AtomicBool::new(false)), now() + 300);
    let outage = || Err::<(), _>(std::io::Error::from(std::io::ErrorKind::TimedOut).into());
    auth.observe(&outage());
    auth.observe(&outage());
    auth.observe(&Ok(()));
    auth.observe(&outage());
    auth.observe(&outage());
    assert!(!auth.doubt().needs_confirmation());
    auth.observe(&outage());
    assert!(auth.doubt().needs_confirmation());
    assert_eq!(auth.server_refusal(), None);
    auth.observe(&Ok(()));
    assert!(!auth.doubt().needs_confirmation());
}
