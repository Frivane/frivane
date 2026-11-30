use super::*;

#[test]
fn invite_hash_retries_only_a_transient_registry_refusal() {
    let mut calls = 0;
    let mut pauses = 0;
    let result = register_hash_retrying(
        || {
            calls += 1;
            if calls == 1 {
                Err(anyhow::anyhow!("device registry transaction busy"))
            } else {
                Ok(())
            }
        },
        || pauses += 1,
    );
    assert!(result.is_ok());
    assert_eq!(calls, 2);
    assert_eq!(pauses, 1);

    calls = 0;
    pauses = 0;
    let result = register_hash_retrying(
        || {
            calls += 1;
            Err(anyhow::anyhow!(
                "registry rollback or same-generation equivocation rejected"
            ))
        },
        || pauses += 1,
    );
    assert_eq!(calls, 2);
    assert_eq!(pauses, 1);
    assert_eq!(
        result.unwrap_err().to_string(),
        "registry rollback or same-generation equivocation rejected"
    );

    calls = 0;
    pauses = 0;
    let result = register_hash_retrying(
        || {
            calls += 1;
            Err(anyhow::anyhow!(
                "device id already registered; use rotate-invite explicitly"
            ))
        },
        || pauses += 1,
    );
    assert!(result.is_err());
    assert_eq!(calls, 1);
    assert_eq!(pauses, 0);
    let source = include_str!("invitation_hash.rs");
    assert!(source.contains("Duration::from_secs(1)"));
    assert_eq!(source.matches("register_hash_retrying(").count(), 2);
}

#[test]
fn hash_registration_preserves_registry_guards_without_token_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("registry.json");
    initialize(&path).unwrap();
    let now = registry::unix_now().unwrap();
    let token = enrollment::new_invitation_token();
    let hash = hex::encode(Sha256::digest(token.as_bytes()));
    let register = |device, ttl| {
        invite_with_purpose(
            &path,
            device,
            Delivery::Hash(&hash),
            ttl,
            now,
            false,
            InvitationProfile::Manual(None),
        )
    };
    assert!(register("fixture", 0).is_err());
    register("fixture", 60).unwrap();
    assert!(register("fixture", 60).is_err()); // duplicate live invitation still refuses
    let transaction = Transaction::begin(&path).unwrap();
    let registered = transaction.load().unwrap();
    assert_eq!(registered.invitations.len(), 1);
    assert_eq!(registered.invitations[0].token_sha256, hash);
    assert!(matches!(
        registered.invitations[0].purpose,
        InvitationPurpose::Enroll
    ));
    assert!(!std::fs::read_to_string(&path)
        .unwrap()
        .contains(token.as_str()));
}

#[test]
fn locally_retained_token_redeems_once_with_existing_issuer() {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("registry.json");
    initialize(&path).unwrap();
    let now = registry::unix_now().unwrap();
    let token = enrollment::new_invitation_token();
    let hash = hex::encode(Sha256::digest(token.as_bytes()));
    invite_with_purpose(
        &path,
        "fixture",
        Delivery::Hash(&hash),
        60,
        now,
        false,
        InvitationProfile::Manual(None),
    )
    .unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let ca_cert = params.self_signed(&key).unwrap();
    let ca = directory.path().join("ca.pem");
    let ca_key = directory.path().join("ca.key");
    let csr = directory.path().join("device.csr");
    let invitation = directory.path().join("local-invitation");
    let output = directory.path().join("device.pem");
    for (path, bytes) in [
        (&ca, ca_cert.pem().into_bytes()),
        (&ca_key, key.serialize_pem().as_bytes().to_vec()),
        (
            &csr,
            enrollment::generate_csr("fixture")
                .unwrap()
                .csr_pem
                .into_bytes(),
        ),
        (&invitation, token.as_bytes().to_vec()),
    ] {
        enrollment::write_private_new(path, &bytes).unwrap();
    }
    let issue = |now, output: &Path| {
        super::super::issue_with_clock(&path, &csr, &invitation, &ca, &ca_key, output, 3600, || {
            Ok(now)
        })
    };
    assert!(issue(now + 61, &output).is_err());
    assert!(issue(now, &output).is_ok());
    assert!(issue(now, &directory.path().join("replay.pem")).is_err());
    assert!(DeviceRegistry::load(&path).unwrap().invitations[0].consumed);
}
