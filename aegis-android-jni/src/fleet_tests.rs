use super::import;

#[test]
fn jni_recovery_reports_no_trust_and_never_echoes_input() {
    let root = tempfile::tempdir().unwrap();
    let input = b"private address or malformed document";
    let value: serde_json::Value = serde_json::from_str(&import(root.path(), input)).unwrap();
    assert_eq!(value, serde_json::json!({"code": "fleet_unavailable"}));
    assert!(!root.path().join("identity").exists());
}

#[test]
fn jni_recovery_rejects_empty_oversize_and_non_ascii_input() {
    let root = tempfile::tempdir().unwrap();
    for input in [Vec::new(), vec![b'x'; 256 * 1024], vec![255]] {
        let value: serde_json::Value = serde_json::from_str(&import(root.path(), &input)).unwrap();
        assert_eq!(value, serde_json::json!({"code": "fleet_rejected"}));
    }
}
