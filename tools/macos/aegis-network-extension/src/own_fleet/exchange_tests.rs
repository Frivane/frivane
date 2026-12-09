use super::*;

#[test]
fn recovery_never_supplies_a_new_trust_binding_and_requests_are_bounded_canonical_objects() {
    let canonical = request("envelope", None, b"synthetic envelope").unwrap();
    assert!(decode(&canonical).is_ok());
    let mut with_binding: Value = serde_json::from_slice(&canonical).unwrap();
    with_binding["binding"] = json!({"signing_key": "untrusted"});
    assert!(decode(&serde_json::to_vec(&with_binding).unwrap()).is_err());
    let mut whitespace = canonical.clone();
    whitespace.push(b'\n');
    assert!(decode(&whitespace).is_err());
    assert!(decode(&vec![b'x'; MAX_REQUEST + 1]).is_err());
    assert!(request("unknown", None, b"synthetic").is_err());
    assert!(request("install", None, b"synthetic").is_err());
    assert!(crate::provider_xpc::Verb::Fleet.requires_authorization());
    assert_eq!(
        crate::provider_xpc::query_provider(crate::provider_xpc::Verb::Fleet).unwrap_err(),
        "identity_authorization_required"
    );
}

#[test]
fn the_commit_report_contains_only_the_bounded_state_receipt() {
    let good =
        json!({"revision": 1, "accepted_at": 100, "preferred": null, "sha256": "a".repeat(64)});
    assert!(report(good.clone()).is_some());
    let encoded =
        crate::provider_xpc::encode_reply(&crate::provider_xpc::Reply::Fleet(good.clone()))
            .unwrap();
    assert_eq!(
        crate::provider_xpc::decode_reply(&encoded, crate::provider_xpc::Verb::Fleet).unwrap(),
        crate::provider_xpc::Reply::Fleet(good.clone())
    );
    let mut extra = good.clone();
    extra["state"] = json!("no state payload in a diagnostic reply");
    assert!(report(extra).is_none());
    let mut too_long = good;
    too_long["preferred"] = json!("x".repeat(129));
    assert!(report(too_long).is_none());
}
