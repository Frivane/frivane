use super::*;

#[test]
fn ownserver_g04_server_status_warns_for_real_expired_pem_without_reading_keys() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("ca.pem");
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.not_before = rcgen::date_time_ymd(2026, 1, 1);
    params.not_after = rcgen::date_time_ymd(2027, 1, 1);
    let end = params.not_after.unix_timestamp() as u64;
    let pem = params.self_signed(&key).unwrap().pem();
    std::fs::write(&path, &pem).unwrap();
    let report = certificate_report(end, &[("ca", &path)], |requested| {
        assert_eq!(requested, path);
        Ok(std::fs::read(requested)?)
    })
    .unwrap();
    assert_eq!(report["certificate_action_required"], true);
    assert_eq!(report["certificates"][0]["state"], "expired");
    assert_eq!(
        report["schema"],
        aegis_own_server_policy::certificate_time::STATUS_SCHEMA
    );
    assert_eq!(
        report["certificate_time_policy"],
        aegis_own_server_policy::certificate_time::POLICY
    );
    assert_eq!(report["certificates"][0]["kind"], "ca");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), pem);
    assert!(!report.to_string().contains("BEGIN CERTIFICATE"));
    assert!(certificate_report(end, &[("ca", &path)], |_| anyhow::bail!("unreadable")).is_err());
}
