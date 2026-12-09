use super::tests::{manifest, signed, trust};
use super::*;
use serde_json::{json, Value};

fn candidate() -> Value {
    let mut value = serde_json::to_value(manifest()).unwrap();
    value["home_exits"] = json!([{
        "id": "home-one",
        "role": "home_exit",
        "identity_sha256": "12".repeat(32),
        "rendezvous_server_id": "first",
        "rendezvous_only": true,
        "limits": {
            "upload_bytes_per_sec": 125_000,
            "download_bytes_per_sec": 625_000,
            "quota_bytes": 5_000_000_000_u64,
            "quota_period_secs": 86_400,
            "max_connections": 16
        }
    }]);
    value
}

fn body(value: Value) -> Manifest {
    serde_json::from_value(value).unwrap()
}

fn rejected(value: Value) {
    if let Ok(manifest) = serde_json::from_value::<Manifest>(value) {
        assert_eq!(manifest.signing_bytes().unwrap_err(), Error::Format);
    }
}

#[test]
fn home_exit_is_signed_metadata_and_never_a_direct_connection_candidate() {
    let manifest = body(candidate());
    let bytes = signed(manifest.clone());
    let fleet = trust().verify(&bytes, 100, None).unwrap();
    assert_eq!(fleet.servers(), manifest.servers);
    assert_eq!(fleet.home_exits(), manifest.home_exits);
    let mut attempts = fleet.attempts(100, Some("home-one")).unwrap();
    assert_eq!(attempts.current(100).unwrap().unwrap().id, "first");
    let inventory = network::Inventory::from_fleet(&fleet, 100, &[network::Protocol::Tcp]).unwrap();
    assert_eq!(inventory.relay().len(), 3);
    let value = serde_json::to_value(manifest).unwrap();
    assert_eq!(value["home_exits"], candidate()["home_exits"]);
}

#[test]
fn every_home_exit_field_is_covered_by_the_owner_signature() {
    let original = signed(body(candidate()));
    let edits = [
        ("id", json!("home-two")),
        ("identity_sha256", json!("34".repeat(32))),
        ("rendezvous_server_id", json!("second")),
    ];
    for (field, value) in edits {
        let mut envelope: Value = serde_json::from_slice(&original).unwrap();
        envelope["manifest"]["home_exits"][0][field] = value;
        let envelope: SignedManifest = serde_json::from_value(envelope).unwrap();
        let bytes = serde_json::to_vec(&envelope).unwrap();
        assert_eq!(
            trust().verify(&bytes, 100, None).unwrap_err(),
            Error::Signature
        );
    }
    for field in [
        "upload_bytes_per_sec",
        "download_bytes_per_sec",
        "quota_bytes",
        "quota_period_secs",
        "max_connections",
    ] {
        let mut envelope: Value = serde_json::from_slice(&original).unwrap();
        let limit = &mut envelope["manifest"]["home_exits"][0]["limits"][field];
        *limit = json!(limit.as_u64().unwrap() + 1);
        let envelope: SignedManifest = serde_json::from_value(envelope).unwrap();
        let bytes = serde_json::to_vec(&envelope).unwrap();
        assert_eq!(
            trust().verify(&bytes, 100, None).unwrap_err(),
            Error::Signature
        );
    }
}

#[test]
fn role_and_rendezvous_only_cannot_be_downgraded() {
    for (field, value) in [("role", json!("relay")), ("rendezvous_only", json!(false))] {
        let mut value_body = candidate();
        value_body["home_exits"][0][field] = value;
        rejected(value_body);
    }
}

#[test]
fn limits_are_required_positive_bounded_integers() {
    for field in [
        "upload_bytes_per_sec",
        "download_bytes_per_sec",
        "quota_bytes",
        "quota_period_secs",
        "max_connections",
    ] {
        for value in [json!(0), json!(-1), json!(1.5), Value::Null] {
            let mut value_body = candidate();
            value_body["home_exits"][0]["limits"][field] = value;
            rejected(value_body);
        }
        let mut value_body = candidate();
        value_body["home_exits"][0]["limits"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        rejected(value_body);
    }
    for (field, value) in [
        ("upload_bytes_per_sec", u64::MAX),
        ("download_bytes_per_sec", u64::MAX),
        ("quota_period_secs", 3_600 - 1),
        ("quota_period_secs", 31 * 86_400 + 1),
        ("max_connections", 1_025),
    ] {
        let mut value_body = candidate();
        value_body["home_exits"][0]["limits"][field] = json!(value);
        rejected(value_body);
    }
}

#[test]
fn identity_and_rendezvous_reference_are_checked() {
    for (field, value) in [
        ("id", ""),
        ("id", "bad/id"),
        ("id", "first"),
        ("identity_sha256", ""),
        ("identity_sha256", &"00".repeat(32)),
        ("identity_sha256", &"AB".repeat(32)),
        ("rendezvous_server_id", "missing"),
        ("rendezvous_server_id", "home-one"),
    ] {
        let mut value_body = candidate();
        value_body["home_exits"][0][field] = json!(value);
        rejected(value_body);
    }
    let mut value = candidate();
    let duplicate = value["home_exits"][0].clone();
    value["home_exits"].as_array_mut().unwrap().push(duplicate);
    rejected(value);
}

#[test]
fn home_exit_fields_are_strict_and_do_not_allow_implicit_defaults() {
    for field in [
        "role",
        "identity_sha256",
        "rendezvous_server_id",
        "rendezvous_only",
        "limits",
    ] {
        let mut value = candidate();
        value["home_exits"][0]
            .as_object_mut()
            .unwrap()
            .remove(field);
        rejected(value);
    }
    for pointer in ["/home_exits/0", "/home_exits/0/limits"] {
        let mut value = candidate();
        value
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), json!(true));
        rejected(value);
    }
    let mut value = candidate();
    value["home_exits"] = Value::Null;
    rejected(value);
}

#[test]
fn old_wire_bytes_stay_unchanged_and_explicit_empty_extension_is_noncanonical() {
    let original = signed(manifest());
    assert!(!String::from_utf8(original.clone())
        .unwrap()
        .contains("home_exits"));
    let mut text = String::from_utf8(original.clone()).unwrap();
    let marker = "},\"signature\":";
    text = text.replacen(marker, ",\"home_exits\":[]},\"signature\":", 1);
    assert_eq!(
        trust().verify(text.as_bytes(), 100, None).unwrap_err(),
        Error::Format
    );
    assert!(trust().verify(&original, 100, None).is_ok());
}

#[test]
fn home_exit_removal_requires_a_new_revision_and_never_replaces_legacy_servers() {
    let old = trust()
        .verify(&signed(body(candidate())), 100, None)
        .unwrap();
    assert_eq!(
        trust()
            .verify(&signed(manifest()), 101, old.checkpoint())
            .unwrap_err(),
        Error::Rollback
    );
    let mut next = manifest();
    next.revision += 1;
    assert!(trust().verify(&signed(next), 101, old.checkpoint()).is_ok());
    assert!(Fleet::from_legacy(manifest().servers.remove(0)).is_ok());
}

#[test]
fn combined_inventory_bound_and_duplicate_identity_are_enforced() {
    let mut value = candidate();
    let duplicate = value["home_exits"][0].clone();
    value["home_exits"].as_array_mut().unwrap().push(duplicate);
    value["home_exits"][1]["id"] = json!("home-two");
    rejected(value);
    let mut value = candidate();
    let template = value["home_exits"][0].clone();
    let exits = value["home_exits"].as_array_mut().unwrap();
    exits.clear();
    for index in 0..MAX_SERVERS - 3 {
        let mut exit = template.clone();
        exit["id"] = json!(format!("home-{index}"));
        exit["identity_sha256"] = json!(format!("{:064x}", index + 1));
        exits.push(exit);
    }
    assert!(body(value.clone()).signing_bytes().is_ok());
    let mut extra = template;
    extra["identity_sha256"] = json!("56".repeat(32));
    value["home_exits"].as_array_mut().unwrap().push(extra);
    rejected(value);
}

#[test]
fn limit_boundaries_are_accepted() {
    for period in [3_600, 31 * 86_400] {
        for connections in [1, 1_024] {
            let mut value = candidate();
            value["home_exits"][0]["limits"]["quota_period_secs"] = json!(period);
            value["home_exits"][0]["limits"]["max_connections"] = json!(connections);
            value["home_exits"][0]["limits"]["quota_bytes"] = json!(1);
            assert!(body(value).signing_bytes().is_ok());
        }
    }
}

#[test]
fn removing_or_reordering_home_exits_needs_a_new_signature() {
    let mut value = candidate();
    let mut second = value["home_exits"][0].clone();
    second["id"] = json!("home-two");
    second["identity_sha256"] = json!("34".repeat(32));
    value["home_exits"].as_array_mut().unwrap().push(second);
    let original = signed(body(value));
    for remove in [false, true] {
        let mut envelope: Value = serde_json::from_slice(&original).unwrap();
        if remove {
            envelope["manifest"]
                .as_object_mut()
                .unwrap()
                .remove("home_exits");
        } else {
            envelope["manifest"]["home_exits"]
                .as_array_mut()
                .unwrap()
                .reverse();
        }
        let envelope: SignedManifest = serde_json::from_value(envelope).unwrap();
        assert_eq!(
            trust()
                .verify(&serde_json::to_vec(&envelope).unwrap(), 100, None)
                .unwrap_err(),
            Error::Signature
        );
    }
}

#[test]
fn duplicate_fields_in_home_exit_wire_are_rejected() {
    let original = String::from_utf8(signed(body(candidate()))).unwrap();
    for (field, replacement) in [
        (
            "\"role\":\"home_exit\"",
            "\"role\":\"home_exit\",\"role\":\"home_exit\"",
        ),
        (
            "\"rendezvous_only\":true",
            "\"rendezvous_only\":true,\"rendezvous_only\":true",
        ),
        (
            "\"max_connections\":16",
            "\"max_connections\":16,\"max_connections\":16",
        ),
    ] {
        let text = original.replacen(field, replacement, 1);
        assert_ne!(text, original);
        assert_eq!(
            trust().verify(text.as_bytes(), 100, None).unwrap_err(),
            Error::Format
        );
    }
}

#[test]
fn home_exit_transcript_has_a_fixed_field_order() {
    let old = manifest().signing_bytes().unwrap();
    let prefix = std::str::from_utf8(&old)
        .unwrap()
        .strip_suffix('}')
        .unwrap();
    let expected = format!(
        concat!(
            "{},\"home_exits\":[{{\"id\":\"home-one\",\"role\":\"home_exit\",",
            "\"identity_sha256\":\"{}\",\"rendezvous_server_id\":\"first\",",
            "\"rendezvous_only\":true,\"limits\":{{\"upload_bytes_per_sec\":125000,",
            "\"download_bytes_per_sec\":625000,\"quota_bytes\":5000000000,",
            "\"quota_period_secs\":86400,\"max_connections\":16}}}}]}}"
        ),
        prefix,
        "12".repeat(32)
    );
    assert_eq!(
        body(candidate()).signing_bytes().unwrap(),
        expected.as_bytes()
    );
}
