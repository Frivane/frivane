use aegis_desktop::invitation::{parse, MAX_BYTES};
use serde_json::json;

fn fixture() -> serde_json::Value {
    json!({"schema":"aegis_device_invite_v1", "device_id":"qa-device_1", "invitation":"a".repeat(64), "bundle": {
        "bundle.json":"{\"product_mode\":\"full-wide-tun\"}", "device-ca.pem":"public-device-ca", "inner-ca.pem":"public-inner-ca", "outer-ca.pem":"public-outer-ca"
    }})
}

#[test]
fn canonical_envelope_has_exact_public_members_and_valid_device_id() {
    let raw = serde_json::to_vec(&fixture()).unwrap();
    let invite = parse(&raw).unwrap();
    assert_eq!(invite.device_id, "qa-device_1");
    assert_eq!(invite.members.len(), 4);
    let mut newline = raw;
    newline.push(b'\n');
    assert!(parse(&newline).is_ok());
}

#[test]
fn malformed_envelopes_never_echo_secrets() {
    for (key, value) in [
        ("device_id", "../root"),
        ("invitation", "SECRET-INVITATION"),
        ("schema", "other"),
    ] {
        let mut f = fixture();
        f[key] = json!(value);
        let error = parse(&serde_json::to_vec(&f).unwrap())
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains(value));
    }
    assert!(parse(&vec![b'a'; MAX_BYTES + 1]).is_err());
    assert!(parse(&serde_json::to_vec_pretty(&fixture()).unwrap()).is_err());
    let mut f = fixture();
    f["extra"] = json!("ignored field");
    assert!(parse(&serde_json::to_vec(&f).unwrap()).is_err());
}

#[test]
fn private_key_and_profile_downgrade_are_refused() {
    let mut f = fixture();
    f["bundle"]["device-ca.pem"] = json!("-----BEGIN PRIVATE KEY-----");
    assert!(parse(&serde_json::to_vec(&f).unwrap()).is_err());
    f = fixture();
    f["bundle"]["bundle.json"] = json!("{\"product_mode\":\"socks-only\"}");
    assert!(parse(&serde_json::to_vec(&f).unwrap()).is_err());
}
