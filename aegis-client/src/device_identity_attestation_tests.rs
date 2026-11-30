//! Real owner transaction tests, compiled only on Linux qualification builds.
use super::*;
use std::{cell::RefCell, rc::Rc};

fn prepared(signed_binding: bool) -> (Fixture, EnrollmentReceipt, ProfileTransition) {
    let f = Fixture::new();
    if signed_binding {
        bind_initial_browser_identity(
            &f.args.identity_dir,
            PIN,
            Some(aegis_chrome_profile::active_browser_profile_id()),
        )
        .unwrap();
    }
    f.ready();
    let pending = f.begin(Operation::Renew, f.now + 60);
    let receipt = f.receipt(&pending, f.now + 60);
    let statement = ProfileTransition::sign(
        f.ca.as_bytes(),
        f.ca_key.as_bytes(),
        PIN,
        &"cd".repeat(32),
        f.now,
        f.now + 120,
        f.now + 95,
    )
    .unwrap();
    (f, receipt, statement)
}

#[test]
fn qualification_attestation_real_completion_is_after_cleanup_under_the_lock() {
    let (f, receipt, statement) = prepared(false);
    let frames = Rc::new(RefCell::new(Vec::new()));
    let observed = frames.clone();
    let _capture = attestation::capture(move |store, response| {
        assert!(
            Store::open(&store.directory, false).is_err(),
            "identity lock released too early"
        );
        assert!(store.path(COMPLETED).is_file());
        assert!(!store.path(REQUEST).exists());
        assert!(!store.path(RESPONSE).exists());
        observed
            .borrow_mut()
            .push(attestation::public_frame(store, response));
    });
    accept_signed_profile_transition(&f.args.identity_dir, &receipt, &statement, f.now + 95)
        .unwrap();
    assert_eq!(frames.borrow().len(), 1);
    let frame: serde_json::Value = serde_json::from_slice(&frames.borrow()[0]).unwrap();
    assert_eq!(
        frame["public_pin_sha256"],
        statement.successor_profile_sha256
    );
    assert_eq!(frame["certificate_sha256"], receipt.certificate_sha256);
    assert_eq!(
        frame["evidence_scope"],
        "post_completed_cleanup_under_store_lock_not_fresh_authorization"
    );
    assert!(frame.get("device_id").is_none() && frame.get("applied").is_none());
    assert!(
        frame["browser_profile_id"].is_null(),
        "absent binding must not become a default ID"
    );
    let raw = String::from_utf8(frames.borrow()[0].clone()).unwrap();
    for forbidden in [
        "device_a",
        "PRIVATE KEY",
        "device.key",
        "BEGIN CERTIFICATE",
        "invitation",
    ] {
        assert!(
            !raw.contains(forbidden),
            "private or raw identity material exported"
        );
    }
    // An idempotent replay returns through the existing completed fast path.
    accept_response(
        &f.args.identity_dir,
        &receipt,
        None,
        Some(statement.clone()),
        None,
        f.now + 96,
    )
    .unwrap();
    assert_eq!(
        frames.borrow().len(),
        1,
        "completed fast path is not a new durable event"
    );
}

#[test]
fn qualification_attestation_rejected_response_has_no_event_or_state_change() {
    let (f, mut receipt, statement) = prepared(false);
    receipt.binding.profile_sha256 = "ef".repeat(32);
    let before = f.snapshot();
    let calls = Rc::new(RefCell::new(0));
    let observed = calls.clone();
    let _capture = attestation::capture(move |_, _| *observed.borrow_mut() += 1);
    assert!(accept_signed_profile_transition(
        &f.args.identity_dir,
        &receipt,
        &statement,
        f.now + 95
    )
    .is_err());
    assert_eq!(*calls.borrow(), 0);
    assert_eq!(f.snapshot(), before);
}

#[test]
fn qualification_attestation_recovery_is_not_fresh_authorization() {
    let (f, receipt, statement) = prepared(false);
    {
        let store = Store::open(&f.args.identity_dir, false).unwrap();
        let pending: Pending = optional(&store, REQUEST).unwrap().unwrap();
        let saved = SavedResponse {
            version: 1,
            receipt,
            predecessor_certificate_pem: pending.predecessor_certificate_pem.clone(),
            ca_transition: None,
            predecessor_ca_pem: None,
            successor_ca_pem: None,
            profile_transition: Some(statement),
            successor_browser_binding: None,
        };
        save_large(&store, RESPONSE, &saved, false).unwrap();
    }
    let frames = Rc::new(RefCell::new(Vec::new()));
    let observed = frames.clone();
    let _capture = attestation::capture(move |store, response| {
        observed
            .borrow_mut()
            .push(attestation::public_frame(store, response))
    });
    let completion = resume_online_response(&f.args.identity_dir, f.now + 200)
        .unwrap()
        .unwrap();
    assert!(!completion.certificate_valid_now);
    assert_eq!(frames.borrow().len(), 1);
    let frame: serde_json::Value = serde_json::from_slice(&frames.borrow()[0]).unwrap();
    assert_eq!(
        frame["evidence_scope"],
        "post_completed_cleanup_under_store_lock_not_fresh_authorization"
    );
    assert!(frame.get("fresh_authorization").is_none());
}

#[test]
fn qualification_attestation_reports_actual_protected_browser_binding() {
    let (f, receipt, statement) = prepared(true);
    let frames = Rc::new(RefCell::new(Vec::new()));
    let observed = frames.clone();
    let _capture = attestation::capture(move |store, response| {
        observed
            .borrow_mut()
            .push(attestation::public_frame(store, response))
    });
    accept_signed_profile_transition(&f.args.identity_dir, &receipt, &statement, f.now + 95)
        .unwrap();
    assert_eq!(frames.borrow().len(), 1);
    let frame: serde_json::Value = serde_json::from_slice(&frames.borrow()[0]).unwrap();
    assert_eq!(
        frame["browser_profile_id"],
        aegis_chrome_profile::active_browser_profile_id()
    );
    assert_eq!(
        frame["public_pin_sha256"],
        statement.successor_profile_sha256
    );
}
