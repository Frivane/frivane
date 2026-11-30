use super::*;

fn receipt() -> serde_json::Value {
    let profile =
        b"{\"secure_grpc_path\":\"/original-path\",\"tls_server_name\":\"relay.aegis.invalid\"}\n";
    let ca = b"test-ca";
    serde_json::json!({"owner_update":{"phase":"prepared","profile_hex":hex::encode(profile),
        "ca_hex":hex::encode(ca),"profile_sha256":profile::profile_digest(profile,ca)}})
}

#[test]
fn ownserver_rotation3_owner_receipt_preserves_flat_path_and_legacy_name_bytes() {
    let value = receipt();
    let saved = preserved(&value, Lang::En).unwrap().unwrap();
    assert_eq!(
        hex::encode(saved.profile),
        value["owner_update"]["profile_hex"]
    );
    assert_eq!(saved.ca, b"test-ca");
}

#[test]
fn ownserver_rotation3_owner_receipt_tamper_does_not_become_a_regenerated_profile() {
    let mut value = receipt();
    value["owner_update"]["profile_hex"] = hex::encode(b"new-profile").into();
    assert!(preserved(&value, Lang::En).is_err());
    assert!(preserved(
        &serde_json::json!({"owner_update":{"phase":"prepared"}}),
        Lang::En
    )
    .is_err());
}

#[test]
fn ownserver_rotation3_owner_fresh_receipt_is_not_an_owner_migration() {
    assert!(
        preserved(&serde_json::json!({"owner_update":null}), Lang::En)
            .unwrap()
            .is_none()
    );
}
