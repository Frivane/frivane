use super::*;

#[test]
fn ownserver_rotation_v2_real_leaf_is_healthy_on_issuance_day() {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["legacy.invalid".into()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2026, 1, 1);
    params.not_after = rcgen::date_time_ymd(2026, 4, 1);
    let now = params.not_before.unix_timestamp() as u64;
    let cert = params.self_signed(&key).unwrap();
    let report = inspect_pem("relay", cert.pem().as_bytes(), now).unwrap();
    assert_eq!(report[0].state, "valid");
    assert!(!report[0].action_required);
}

#[test]
fn ownserver_g04_warning_critical_expiry_and_not_yet_valid_boundaries() {
    let start = 100;
    let end = start + 825 * 86400;
    for (now, state, action) in [
        (start - 1, "not_yet_valid", true),
        (end - 180 * 86400 - 1, "valid", false),
        (end - 180 * 86400, "expiring", true),
        (end - 120 * 86400, "critical", true),
        (end - 1, "critical", true),
        (end, "expired", true),
        (end + 1, "expired", true),
    ] {
        let status = from_window("ca", start, end, Kind::Ca, now).unwrap();
        assert_eq!(status.state, state);
        assert_eq!(status.action_required, action);
        assert_eq!(status.seconds_left, end.saturating_sub(now));
    }
}

#[test]
fn ownserver_g04_real_pem_is_read_only_and_errors_are_not_healthy() {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
    params.not_before = rcgen::date_time_ymd(2026, 1, 1);
    params.not_after = rcgen::date_time_ymd(2027, 1, 1);
    let end = params.not_after.unix_timestamp() as u64;
    let pem = params.self_signed(&key).unwrap().pem();
    let status = inspect_pem("server", pem.as_bytes(), end).unwrap();
    assert_eq!(status.len(), 1);
    assert_eq!(status[0].state, "expired");
    let encoded = serde_json::to_string(&status).unwrap();
    assert!(!encoded.contains("PRIVATE KEY") && !encoded.contains("BEGIN CERTIFICATE"));
    assert!(inspect_pem("ca", b"not a certificate", end).is_err());
    assert!(inspect_pem("ca", &vec![b'x'; 64 * 1024 + 1], end).is_err());
    assert!(from_window("ca", 100, 100, Kind::Ca, 100).is_err());
}

#[test]
fn ownserver_rotation_v2_chain_ca_is_classified_by_metadata_not_relay_role() {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.not_before = rcgen::date_time_ymd(2026, 1, 1);
    params.not_after = rcgen::date_time_ymd(2027, 1, 1);
    let now = params.not_after.unix_timestamp() as u64 - 150 * 86400;
    let cert = params.self_signed(&key).unwrap();
    let report = inspect_pem("relay", cert.pem().as_bytes(), now).unwrap();
    assert_eq!(report[0].kind, Kind::Ca);
    assert_eq!(report[0].state, "expiring");
}
