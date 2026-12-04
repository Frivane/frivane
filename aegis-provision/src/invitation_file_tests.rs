use super::*;

fn outcome() -> Outcome {
    Outcome {
        fingerprint: String::new(),
        device_id: "laptop-a".into(),
        digest: String::new(),
        advertise: String::new(),
        relay_port: 443,
        enroll_port: 9445,
        product_mode: "full-wide-tun".into(),
        decision: "install".into(),
        carriers: "quic".into(),
        macos_packet: true,
        profile: br#"{"product_mode":"full-wide-tun"}"#.to_vec(),
        ca_pem: b"public CA fixture\n".to_vec(),
        invitation: crate::SecretString::new("a".repeat(64)),
        completion_warning: None,
    }
}

#[test]
fn envelope_is_canonical_and_private_without_changing_public_metadata() {
    let dir = tempfile::tempdir().unwrap();
    crate::write_outcome(dir.path(), &outcome()).unwrap();
    let bytes = std::fs::read(dir.path().join("device.aegis-invite")).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(serde_json::to_vec(&value).unwrap(), bytes);
    assert_eq!(value["schema"], "aegis_device_invite_v1");
    assert_eq!(value["device_id"], "laptop-a");
    assert_eq!(value["invitation"], "a".repeat(64));
    assert_eq!(value["bundle"].as_object().unwrap().len(), 4);
    assert_eq!(value["bundle"]["outer-ca.pem"], "public CA fixture\n");
    let public = std::fs::read_to_string(dir.path().join("result.json")).unwrap();
    assert!(!public.contains(&"a".repeat(64)));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("device.aegis-invite"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn refuses_to_overwrite_an_existing_envelope() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("device.aegis-invite");
    std::fs::write(&path, b"existing").unwrap();
    assert!(write(dir.path(), &outcome()).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"existing");
}

#[cfg(unix)]
#[test]
fn refuses_symlink_without_modifying_its_target() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    std::fs::write(&target, b"existing").unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join("device.aegis-invite")).unwrap();
    assert!(write(dir.path(), &outcome()).is_err());
    assert_eq!(std::fs::read(target).unwrap(), b"existing");
}
