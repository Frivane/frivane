use super::*;
use aegis_own_server_policy::certificate_time::DAY;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivatePkcs8KeyDer};
use x509_parser::parse_x509_certificate;

fn key(seed: u8) -> KeyPair {
    // RFC8410 Ed25519 PKCS#8: deterministic test-only 32-byte seed.
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&[seed; 32]);
    KeyPair::from_pkcs8_der_and_sign_algo(&PrivatePkcs8KeyDer::from(der), &rcgen::PKCS_ED25519)
        .unwrap()
}

struct Fixture {
    ca: Vec<u8>,
    ca_key: String,
    leaf: Vec<u8>,
    start: u64,
    end: u64,
}

fn fixture(ca_days: i64) -> Fixture {
    fixture_with(ca_days, 1)
}

fn fixture_with(ca_days: i64, seed: u8) -> Fixture {
    let ca_key = key(seed);
    let mut ca = CertificateParams::new(vec![]).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca.not_before = rcgen::date_time_ymd(2026, 1, 1);
    ca.not_after = ca.not_before + time::Duration::days(ca_days);
    let mut leaf = CertificateParams::new(vec!["192.0.2.9".into(), "old.invalid".into()]).unwrap();
    leaf.not_before = ca.not_before;
    leaf.not_after = leaf.not_before + time::Duration::days(90);
    leaf.serial_number = Some(7u64.into());
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf.is_ca = IsCa::ExplicitNoCa;
    leaf.use_authority_key_identifier_extension = true;
    let (start, end) = (
        leaf.not_before.unix_timestamp() as u64,
        leaf.not_after.unix_timestamp() as u64,
    );
    let ca = ca.self_signed(&ca_key).unwrap();
    let leaf = leaf.signed_by(&key(2), &ca, &ca_key).unwrap();
    Fixture {
        ca: ca.pem().into_bytes(),
        ca_key: ca_key.serialize_pem(),
        leaf: leaf.pem().into_bytes(),
        start,
        end,
    }
}

#[test]
fn ownserver_rotation_signer_preserves_spki_san_subject_extensions_and_ca() {
    let f = fixture(730);
    assert!(
        renew(&f.ca, &f.ca_key, &f.leaf, f.start, [3; 20], Mode::Scheduled)
            .unwrap()
            .is_none()
    );
    let pem = renew(
        &f.ca,
        &f.ca_key,
        &f.leaf,
        f.start + 60 * DAY,
        [3; 20],
        Mode::Scheduled,
    )
    .unwrap()
    .unwrap();
    let old_der = CertificateDer::from_pem_slice(&f.leaf).unwrap();
    let new_der = CertificateDer::from_pem_slice(&pem).unwrap();
    let ca_der = CertificateDer::from_pem_slice(&f.ca).unwrap();
    let old = parse_x509_certificate(&old_der).unwrap().1;
    let new = parse_x509_certificate(&new_der).unwrap().1;
    let ca = parse_x509_certificate(&ca_der).unwrap().1;
    new.verify_signature(Some(ca.public_key())).unwrap();
    assert_eq!(old.public_key().raw, new.public_key().raw);
    assert_eq!(old.subject().as_raw(), new.subject().as_raw());
    assert_eq!(old.issuer().as_raw(), new.issuer().as_raw());
    assert_eq!(old.extensions(), new.extensions());
    assert_ne!(old.raw_serial(), new.raw_serial());
    assert_eq!(
        new.validity().not_after.timestamp() as u64,
        f.start + 150 * DAY
    );
}

#[test]
fn ownserver_rotation_signer_expired_leaf_recovery_requires_live_matching_ca() {
    let f = fixture(730);
    assert!(renew(&f.ca, &f.ca_key, &f.leaf, f.end, [3; 20], Mode::Scheduled).is_err());
    assert!(renew(
        &f.ca,
        &f.ca_key,
        &f.leaf,
        f.end,
        [3; 20],
        Mode::RecoverExpired
    )
    .unwrap()
    .is_some());
    assert!(renew(
        &f.ca,
        &f.ca_key,
        &f.leaf,
        f.start,
        [3; 20],
        Mode::RecoverExpired
    )
    .is_err());
    assert!(renew(
        &f.ca,
        &key(9).serialize_pem(),
        &f.leaf,
        f.end,
        [3; 20],
        Mode::RecoverExpired
    )
    .is_err());
    let short = fixture(170);
    assert!(renew(
        &short.ca,
        &short.ca_key,
        &short.leaf,
        short.end,
        [3; 20],
        Mode::RecoverExpired
    )
    .is_err());
    assert!(renew(
        &f.ca,
        &f.ca_key,
        &f.leaf,
        f.start + 730 * DAY,
        [3; 20],
        Mode::RecoverExpired
    )
    .is_err());
    assert!(renew(
        &f.ca,
        &f.ca_key,
        &f.leaf,
        f.start - 1,
        [3; 20],
        Mode::Scheduled
    )
    .is_err());
}

#[test]
fn ownserver_rotation_signer_refuses_foreign_signatures_bad_serial_and_ambiguous_chain() {
    let f = fixture(730);
    let foreign = fixture_with(730, 9);
    let now = f.start + 60 * DAY;
    assert!(renew(
        &f.ca,
        &f.ca_key,
        &foreign.leaf,
        now,
        [3; 20],
        Mode::Scheduled
    )
    .is_err());
    assert!(renew(
        &foreign.ca,
        &foreign.ca_key,
        &f.leaf,
        now,
        [3; 20],
        Mode::Scheduled
    )
    .is_err());
    for serial in [[0; 20], [0x80; 20]] {
        assert!(renew(&f.ca, &f.ca_key, &f.leaf, now, serial, Mode::Scheduled).is_err());
    }
    let mut chain = f.leaf.clone();
    chain.extend_from_slice(&f.ca);
    assert!(renew(&f.ca, &f.ca_key, &chain, now, [3; 20], Mode::Scheduled).is_err());
    assert!(renew(&f.leaf, &f.ca_key, &f.leaf, now, [3; 20], Mode::Scheduled).is_err());
}

#[test]
fn ownserver_rotation_signer_refuses_unknown_extension_semantics() {
    let mut params = CertificateParams::new(vec![]).unwrap();
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[1, 2, 3, 4],
            vec![0x05, 0x00],
        ));
    let cert = params.self_signed(&key(2)).unwrap();
    let parsed = parse_x509_certificate(cert.der()).unwrap().1;
    assert!(validate_ca_extensions(&parsed).is_err());
    let mut copied = CertificateParams::from_ca_cert_der(cert.der()).unwrap();
    assert!(preserve_extensions(&mut copied, &parsed).is_err());
}

#[test]
fn ownserver_rotation_signer_exact_due_and_ca_safety_boundaries() {
    let f = fixture(151);
    let due = f.start + 60 * DAY;
    assert!(
        renew(&f.ca, &f.ca_key, &f.leaf, due - 1, [3; 20], Mode::Scheduled)
            .unwrap()
            .is_none()
    );
    assert!(
        renew(&f.ca, &f.ca_key, &f.leaf, due, [3; 20], Mode::Scheduled)
            .unwrap()
            .is_some()
    );
    let long = fixture(730);
    let next = renew(
        &long.ca,
        &long.ca_key,
        &long.leaf,
        due,
        [3; 20],
        Mode::Scheduled,
    )
    .unwrap()
    .unwrap();
    // Reusing the previous serial cannot manufacture a new renewal generation.
    assert!(renew(
        &long.ca,
        &long.ca_key,
        &next,
        due + 60 * DAY,
        [3; 20],
        Mode::Scheduled
    )
    .is_err());
    let insufficient = fixture(150);
    assert!(renew(
        &insufficient.ca,
        &insufficient.ca_key,
        &insufficient.leaf,
        due,
        [3; 20],
        Mode::Scheduled
    )
    .is_err());
}

/// The renewal job refuses to wait for the operation lock, so a run that meets
/// an install is lost. The timer runs it every six hours; a lost run costs that
/// much of the thirty days between the due time and the leaf's end.
#[test]
fn ownserver_rotation_survives_runs_lost_to_a_busy_lock() {
    const RUN: u64 = 6 * 3600 + 120;
    let f = fixture(730);
    // The run at install time would not have renewed a fresh leaf anyway.
    let renewed = |now| {
        renew(&f.ca, &f.ca_key, &f.leaf, now, [3; 20], Mode::Scheduled)
            .unwrap()
            .is_some()
    };
    assert!(!renewed(f.start));
    let due = f.start + 60 * DAY;
    for lost in [1, 4, 100] {
        let next = due + lost * RUN;
        assert!(next < f.end && renewed(next), "after {lost} lost runs");
    }
}
