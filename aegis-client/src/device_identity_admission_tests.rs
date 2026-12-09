use super::*;
use aegis_client::device_certificate_status::{CertificateStatus, DeviceRefusal};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};

#[test]
fn protected_store_expiry_refuses_admission_before_any_tunnel_is_created() {
    let directory = tempfile::tempdir().unwrap();
    let mut issuer = CertificateParams::new(Vec::<String>::new()).unwrap();
    issuer.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    issuer.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let ca = issuer.self_signed(&ca_key).unwrap().pem();
    let ca_path = directory.path().join("issuer.pem");
    enrollment::write_private_new(&ca_path, ca.as_bytes()).unwrap();
    let args = PrepareArgs {
        device_id: "expiry-test".into(),
        identity_dir: directory.path().join("identity"),
        device_ca: ca_path.clone(),
    };
    assert!(certificate_window(&args.identity_dir, 0).is_err());
    prepare(&args).unwrap();
    assert!(certificate_window(&args.identity_dir, 0).is_err());
    let now = registry::unix_now().unwrap();
    let csr = fs::read_to_string(args.identity_dir.join("device.csr")).unwrap();
    let issued = enrollment::sign_csr(
        &args.device_id,
        &csr,
        &ca,
        &ca_key.serialize_pem(),
        now,
        300,
    )
    .unwrap();
    let cert_path = directory.path().join("response.pem");
    enrollment::write_private_new(&cert_path, issued.certificate_pem.as_bytes()).unwrap();
    complete(&CompleteArgs {
        identity_dir: args.identity_dir.clone(),
        certificate: cert_path,
        device_ca: ca_path,
    })
    .unwrap();
    let (before, after) = certificate_window(&args.identity_dir, now).unwrap();
    let (fingerprint, admitted_before, admitted_after) =
        certificate_admission(&args.identity_dir, now).unwrap();
    assert_eq!(fingerprint.len(), 64);
    assert_eq!((admitted_before, admitted_after), (before, after));
    assert_eq!(after, now + 300);
    assert!(CertificateStatus::at(now, before, after).admit().is_ok());
    let (before, after) = certificate_window(&args.identity_dir, after).unwrap();
    let mut established = false;
    let refusal = CertificateStatus::at(after, before, after)
        .admit()
        .map(|_| established = true);
    assert_eq!(refusal, Err(DeviceRefusal::Expired));
    assert!(!established);
    assert_eq!(
        online_status(&args.identity_dir, after).unwrap().state,
        "expired"
    );
    // A parseable but substituted certificate is never used for admission.
    fs::remove_file(args.identity_dir.join("device.pem")).unwrap();
    enrollment::write_private_new(&args.identity_dir.join("device.pem"), ca.as_bytes()).unwrap();
    assert!(certificate_window(&args.identity_dir, now).is_err());
    assert!(certificate_admission(&args.identity_dir, now).is_err());
}
