use super::*;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use std::fs;

struct Fixture {
    _dir: tempfile::TempDir,
    registry: PathBuf,
    csr: PathBuf,
    invitation: PathBuf,
    ca: PathBuf,
    ca_key: PathBuf,
    output: PathBuf,
    now: u64,
}

fn fixture(ttl: u64) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let registry = dir.path().join("registry.json");
    initialize(&registry).unwrap();
    let invitation = dir.path().join("invitation.txt");
    let now = registry::unix_now().unwrap();
    invite(&registry, "device-a", &invitation, ttl, now).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let ca_cert = params.self_signed(&key).unwrap();
    let ca = dir.path().join("ca.pem");
    enrollment::write_private_new(&ca, ca_cert.pem().as_bytes()).unwrap();
    let ca_key = dir.path().join("ca.key");
    enrollment::write_private_new(&ca_key, key.serialize_pem().as_bytes()).unwrap();
    let material = enrollment::generate_csr("device-a").unwrap();
    let csr = dir.path().join("device.csr");
    enrollment::write_private_new(&csr, material.csr_pem.as_bytes()).unwrap();
    enrollment::write_private_new(
        &dir.path().join("device.key"),
        material.private_key_pem.as_bytes(),
    )
    .unwrap();
    let output = dir.path().join("device.pem");
    Fixture {
        _dir: dir,
        registry,
        csr,
        invitation,
        ca,
        ca_key,
        output,
        now,
    }
}

fn issue_fixture(f: &Fixture, now: u64, output: &Path) -> Result<registry::DeviceRecord> {
    issue_with_clock(
        &f.registry,
        &f.csr,
        &f.invitation,
        &f.ca,
        &f.ca_key,
        output,
        3600,
        || Ok(now),
    )
}

fn policy_validity(path: &Path) -> serde_json::Value {
    serde_json::to_value(DeviceRegistry::load(path).unwrap().validity).unwrap()
}

#[test]
fn device_enrollment_consumes_invitation_once_and_revoke_is_persistent() {
    let f = fixture(300);
    let original_validity = policy_validity(&f.registry);
    let record = issue_fixture(&f, f.now, &f.output).unwrap();
    assert_eq!(policy_validity(&f.registry), original_validity);
    assert_eq!(record.device_id, "device-a");
    assert_eq!(record.not_after_unix_secs, f.now + 3600);
    let snapshot = DeviceRegistry::load(&f.registry).unwrap();
    assert!(snapshot.invitations[0].consumed);
    assert_eq!(snapshot.devices.len(), 1);
    assert!(issue_fixture(&f, f.now, &f._dir.path().join("replay.pem")).is_err());
    assert_eq!(
        DeviceRegistry::load(&f.registry).unwrap().generation,
        snapshot.generation
    );
    let token = fs::read_to_string(&f.invitation).unwrap();
    let serialized = fs::read_to_string(&f.registry).unwrap();
    assert!(!serialized.contains(&token));
    assert!(!serialized.contains("PRIVATE KEY"));
    let certificate =
        CertificateParams::from_ca_cert_pem(&fs::read_to_string(&f.output).unwrap()).unwrap();
    assert_eq!(
        certificate.extended_key_usages,
        vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth]
    );
    assert_eq!(
        certificate.key_usages,
        vec![KeyUsagePurpose::DigitalSignature]
    );
    assert!(matches!(certificate.is_ca, IsCa::NoCa));
    assert!(certificate.subject_alt_names.is_empty());
    revoke(&f.registry, "device-a").unwrap();
    let revoked = DeviceRegistry::load(&f.registry).unwrap();
    assert_eq!(policy_validity(&f.registry), original_validity);
    assert!(revoked.devices[0].revoked);
    assert!(revoked.generation > snapshot.generation);
    revoke(&f.registry, "device-a").unwrap();
    assert_eq!(
        DeviceRegistry::load(&f.registry).unwrap().generation,
        revoked.generation
    );
    invite(
        &f.registry,
        "device-b",
        &f._dir.path().join("device-b.invitation"),
        300,
        f.now + 1,
    )
    .unwrap();
    assert_eq!(policy_validity(&f.registry), original_validity);
}

#[test]
fn direct_issue_refuses_profile_bound_invitation_without_side_effects() {
    let f = fixture(300);
    let transaction = Transaction::begin(&f.registry).unwrap();
    let mut snapshot = transaction.load().unwrap();
    snapshot.invitations[0].expected_profile_sha256 = Some("ab".repeat(32));
    advance(&mut snapshot).unwrap();
    transaction.save(&f.registry, &snapshot, false).unwrap();
    drop(transaction);
    let original_registry = fs::read(&f.registry).unwrap();
    let original_token = fs::read(&f.invitation).unwrap();
    let original_floor = fs::read(registry_floor(&f.registry)).unwrap();

    let error = issue_fixture(&f, f.now, &f.output).unwrap_err();
    assert!(error.to_string().contains("profile-bound"));
    assert_eq!(fs::read(&f.registry).unwrap(), original_registry);
    assert_eq!(fs::read(&f.invitation).unwrap(), original_token);
    assert_eq!(
        fs::read(registry_floor(&f.registry)).unwrap(),
        original_floor
    );
    assert!(!f.output.exists());
    assert!(!registry::pending_path(&f.registry).exists());
}

#[test]
fn expired_invitation_and_invalid_csr_do_not_consume_authorization() {
    let f = fixture(1);
    assert!(issue_fixture(&f, f.now + 1, &f.output).is_err());
    assert!(!DeviceRegistry::load(&f.registry).unwrap().invitations[0].consumed);
    fs::write(&f.csr, b"invalid CSR fixture").unwrap();
    assert!(issue_fixture(&f, f.now, &f.output).is_err());
    assert!(!DeviceRegistry::load(&f.registry).unwrap().invitations[0].consumed);
    assert!(!f.output.exists());
}

#[test]
fn invitation_expiring_while_issue_waits_for_lock_is_not_consumed() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    let f = Arc::new(fixture(1));
    let original_registry = fs::read(&f.registry).unwrap();
    let original_floor = fs::read(registry_floor(&f.registry)).unwrap();
    let clock = Arc::new(AtomicU64::new(f.now));
    let transaction = Transaction::begin(&f.registry).unwrap();
    let (started_tx, started_rx) = mpsc::channel();
    let (observed_tx, observed_rx) = mpsc::channel();
    let worker = {
        let f = f.clone();
        let clock = clock.clone();
        std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            issue_with_clock(
                &f.registry,
                &f.csr,
                &f.invitation,
                &f.ca,
                &f.ca_key,
                &f.output,
                3600,
                || {
                    let now = clock.load(Ordering::SeqCst);
                    observed_tx.send(now).unwrap();
                    Ok(now)
                },
            )
        })
    };
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(matches!(
        observed_rx.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    // Advance the injected clock while the real registry lock is still held;
    // invitation expiry never depends on sleeping until a wall-clock second.
    clock.store(f.now + 1, Ordering::SeqCst);
    drop(transaction);
    assert_eq!(
        observed_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        f.now + 1
    );
    let error = worker.join().unwrap().unwrap_err();
    assert!(error.to_string().contains("invitation expired"));
    assert!(!f.output.exists());
    assert!(!registry::pending_path(&f.registry).exists());
    assert_eq!(fs::read(&f.registry).unwrap(), original_registry);
    assert_eq!(
        fs::read(registry_floor(&f.registry)).unwrap(),
        original_floor
    );
    assert!(!DeviceRegistry::load(&f.registry).unwrap().invitations[0].consumed);
}

#[test]
fn incorrect_ca_key_and_existing_output_fail_without_consuming_invitation() {
    let f = fixture(300);
    let other = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let original = fs::read(&f.ca_key).unwrap();
    fs::write(&f.ca_key, other.serialize_pem()).unwrap();
    assert!(issue_fixture(&f, f.now, &f.output).is_err());
    assert!(!DeviceRegistry::load(&f.registry).unwrap().invitations[0].consumed);
    fs::write(&f.ca_key, original).unwrap();
    enrollment::write_private_new(&f.output, b"existing user file").unwrap();
    assert!(issue_fixture(&f, f.now, &f.output).is_err());
    assert_eq!(fs::read(&f.output).unwrap(), b"existing user file");
    assert!(!DeviceRegistry::load(&f.registry).unwrap().invitations[0].consumed);
}

#[test]
fn concurrent_issuance_has_one_durable_winner() {
    let f = std::sync::Arc::new(fixture(300));
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let workers: Vec<_> = (0..2)
        .map(|index| {
            let f = f.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                issue_fixture(&f, f.now, &f._dir.path().join(format!("cert-{index}.pem"))).is_ok()
            })
        })
        .collect();
    let successes = workers
        .into_iter()
        .map(|w| usize::from(w.join().unwrap()))
        .sum::<usize>();
    assert_eq!(successes, 1);
    let registry = DeviceRegistry::load(&f.registry).unwrap();
    assert!(registry.invitations[0].consumed);
    assert_eq!(registry.devices.len(), 1);
}

#[test]
fn explicit_rotation_renews_expired_identity_once_and_preserves_old_until_commit() {
    let mut f = fixture(300);
    let original_validity = policy_validity(&f.registry);
    let old = issue_fixture(&f, f.now, &f.output).unwrap();
    f.now = old.not_after_unix_secs + 1;
    f.invitation = f._dir.path().join("rotation.invitation");
    assert!(invite(&f.registry, "device-a", &f.invitation, 300, f.now).is_err());
    rotate_invite(&f.registry, "device-a", &f.invitation, 300, f.now).unwrap();
    assert_eq!(policy_validity(&f.registry), original_validity);
    assert_eq!(
        DeviceRegistry::load(&f.registry).unwrap().devices[0].certificate_sha256,
        old.certificate_sha256
    );
    let replacement = enrollment::generate_csr("device-a").unwrap();
    fs::write(&f.csr, replacement.csr_pem).unwrap();
    // Failed output must not retire the old identity or consume authorization.
    assert!(issue_fixture(&f, f.now, &f.output).is_err());
    let pending = DeviceRegistry::load(&f.registry).unwrap();
    assert_eq!(
        pending.devices[0].certificate_sha256,
        old.certificate_sha256
    );
    assert!(!pending.invitations[1].consumed);
    let renewed = issue_fixture(&f, f.now, &f._dir.path().join("renewed.pem")).unwrap();
    assert_eq!(policy_validity(&f.registry), original_validity);
    let committed = DeviceRegistry::load(&f.registry).unwrap();
    assert_eq!(committed.devices.len(), 1);
    assert_ne!(renewed.certificate_sha256, old.certificate_sha256);
    assert!(renewed.not_after_unix_secs > old.not_after_unix_secs);
    assert_eq!(
        committed.devices[0].certificate_sha256,
        renewed.certificate_sha256
    );
    assert!(committed.invitations[1].consumed);
    assert!(issue_fixture(&f, f.now, &f._dir.path().join("replayed.pem")).is_err());
}

#[test]
fn rotation_does_not_resurrect_revoked_or_superseded_identity() {
    for revoked in [true, false] {
        let mut f = fixture(300);
        issue_fixture(&f, f.now, &f.output).unwrap();
        f.invitation = f._dir.path().join("rotation.invitation");
        rotate_invite(&f.registry, "device-a", &f.invitation, 300, f.now).unwrap();
        if revoked {
            revoke(&f.registry, "device-a").unwrap();
        } else {
            // An operator replaced the current key through another lifecycle.
            let transaction = Transaction::begin(&f.registry).unwrap();
            let mut registry = transaction.load().unwrap();
            registry.devices[0].certificate_sha256 = "ab".repeat(32);
            advance(&mut registry).unwrap();
            transaction.save(&f.registry, &registry, false).unwrap();
        }
        assert!(issue_fixture(&f, f.now, &f._dir.path().join("forbidden.pem")).is_err());
        assert!(!DeviceRegistry::load(&f.registry).unwrap().invitations[1].consumed);
        if revoked {
            assert!(rotate_invite(
                &f.registry,
                "device-a",
                &f._dir.path().join("new.invitation"),
                300,
                f.now + 301
            )
            .is_err());
        }
    }
}

#[test]
fn operator_cli_parses_registry_commands_before_file_access() {
    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        device: DeviceArgs,
    }
    use clap::Parser;
    let parsed = Cli::try_parse_from([
        "device",
        "--registry",
        "fixture.json",
        "rotate-invite",
        "--device-id",
        "device-a",
        "--token-out",
        "fixture.invitation",
    ])
    .unwrap();
    assert!(matches!(
        parsed.device.command,
        DeviceCommand::RotateInvite { .. }
    ));
    assert!(Cli::try_parse_from(["device", "init"]).is_err());
    let parsed = Cli::try_parse_from([
        "device",
        "--registry",
        "replica.json",
        "apply-snapshot",
        "--input",
        "trusted-snapshot.json",
    ])
    .unwrap();
    assert_eq!(parsed.device.registry, PathBuf::from("replica.json"));
    assert!(matches!(
        parsed.device.command,
        DeviceCommand::ApplySnapshot { input } if input == Path::new("trusted-snapshot.json")
    ));
    assert!(
        Cli::try_parse_from(["device", "--registry", "replica.json", "apply-snapshot"]).is_err()
    );
    let parsed =
        Cli::try_parse_from(["device", "--registry", "replica.json", "refresh-registry"]).unwrap();
    assert!(matches!(
        parsed.device.command,
        DeviceCommand::RefreshRegistry { ttl_secs: 900 }
    ));
    let parsed = Cli::try_parse_from([
        "device",
        "--registry",
        "replica.json",
        "refresh-registry",
        "--ttl-secs",
        "1800",
    ])
    .unwrap();
    assert!(matches!(
        parsed.device.command,
        DeviceCommand::RefreshRegistry { ttl_secs: 1800 }
    ));
    let parsed = Cli::try_parse_from([
        "device",
        "--registry",
        "replica.json",
        "compensate-rotation",
        "--manifest",
        "rotation-manifest.json",
    ])
    .unwrap();
    assert!(matches!(
        parsed.device.command,
        DeviceCommand::CompensateRotation { manifest } if manifest == Path::new("rotation-manifest.json")
    ));
}

#[test]
fn profile_bound_invite_is_explicit_and_preserves_legacy_snapshot_bytes() {
    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        device: DeviceArgs,
    }
    use clap::Parser;
    let expected = "ab".repeat(32);
    let parsed = Cli::try_parse_from([
        "device",
        "--registry",
        "fixture.json",
        "invite",
        "--device-id",
        "device-b",
        "--token-out",
        "fixture.invitation",
        "--expected-profile-sha256",
        &expected,
    ])
    .unwrap();
    assert!(matches!(
        parsed.device.command,
        DeviceCommand::Invite {
            expected_profile_sha256: Some(ref profile),
            ..
        } if profile == &expected
    ));

    let f = fixture(300);
    let before = fs::read(&f.registry).unwrap();
    assert!(!String::from_utf8_lossy(&before).contains("expected_profile_sha256"));
    let mut explicit_null: serde_json::Value = serde_json::from_slice(&before).unwrap();
    explicit_null["invitations"][0]["expected_profile_sha256"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<DeviceRegistry>(explicit_null).is_err());
    let mut malformed: DeviceRegistry = serde_json::from_slice(&before).unwrap();
    malformed.invitations[0].expected_profile_sha256 = Some("AB".repeat(32));
    assert!(malformed.validate().is_err());
    let invalid_token = f._dir.path().join("invalid-profile.invitation");
    assert!(invite_with_expected_profile(
        &f.registry,
        "device-b",
        &invalid_token,
        300,
        f.now,
        Some("NOT-A-SHA256"),
    )
    .is_err());
    assert!(!invalid_token.exists());
    assert_eq!(fs::read(&f.registry).unwrap(), before);

    let token = f._dir.path().join("profile-bound.invitation");
    invite_with_expected_profile(&f.registry, "device-b", &token, 300, f.now, Some(&expected))
        .unwrap();
    let current = DeviceRegistry::load(&f.registry).unwrap();
    assert_eq!(
        current
            .invitations
            .iter()
            .find(|invitation| invitation.device_id == "device-b")
            .unwrap()
            .expected_profile_sha256
            .as_deref(),
        Some(expected.as_str())
    );
    assert!(token.exists());
}

#[test]
fn chrome_cohort_plan_pins_invitation_and_refuses_unqualified_identity() {
    let f = fixture(300);
    let root = f._dir.path().canonicalize().unwrap();
    let plan = root.join("chrome-cohorts.json");
    let token = f._dir.path().join("device-b.invitation");
    let current = aegis_chrome_profile::active_browser_profile_id();
    let bundle = root.join("public-bundle");
    fs::create_dir(&bundle).unwrap();
    let ca = fs::read(&f.ca).unwrap();
    let payload = [
        serde_json::to_vec(&serde_json::json!({"browser_profile_id": current})).unwrap(),
        ca.clone(),
        ca.clone(),
        ca,
    ];
    let mut digest = Sha256::new();
    for (name, bytes) in [
        "bundle.json",
        "outer-ca.pem",
        "inner-ca.pem",
        "device-ca.pem",
    ]
    .iter()
    .zip(&payload)
    {
        fs::write(bundle.join(name), bytes).unwrap();
        digest.update(name.as_bytes());
        digest.update((bytes.len() as u64).to_le_bytes());
        digest.update(bytes);
    }
    let profile = hex::encode(digest.finalize());
    let issuer = root.join("issuer.json");
    fs::write(
        &issuer,
        serde_json::to_vec(&serde_json::json!({
            "registry": f.registry,
            "ca_cert": f.ca.canonicalize().unwrap(),
            "ca_key": f.ca_key,
            "profile_sha256": profile,
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &plan,
        serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "seed_sha256": "cd".repeat(32),
            "cohorts": [{
                "browser_profile_id": current,
                "public_profile_sha256": profile,
                "public_bundle_dir": bundle,
                "issuer_config": issuer,
                "weight": 100
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    invite_with_chrome_cohort_plan(&f.registry, "device-b", &token, 300, f.now, &plan).unwrap();
    let enrolled = DeviceRegistry::load(&f.registry).unwrap();
    assert_eq!(
        enrolled
            .invitations
            .iter()
            .find(|invitation| invitation.device_id == "device-b")
            .unwrap()
            .expected_profile_sha256
            .as_deref(),
        Some(profile.as_str())
    );
    let retry = f._dir.path().join("device-b.retry.invitation");
    assert!(
        invite_with_chrome_cohort_plan(&f.registry, "device-b", &retry, 300, f.now, &plan).is_err()
    );
    assert!(!retry.exists());

    let original_token = fs::read(&token).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let before_paths = fs::read(&f.registry).unwrap();
        let alias = root.join("plan-alias");
        symlink(&root, &alias).unwrap();
        let alias_token = root.join("device-c.alias.invitation");
        let alias_allowed = invite_with_chrome_cohort_plan(
            &f.registry,
            "device-c",
            &alias_token,
            300,
            f.now,
            &alias.join("chrome-cohorts.json"),
        )
        .is_ok();
        let hardlink = root.join("hardlinked-inner-ca.pem");
        fs::hard_link(bundle.join("inner-ca.pem"), &hardlink).unwrap();
        let hardlink_token = root.join("device-d.hardlink.invitation");
        let hardlink_allowed = invite_with_chrome_cohort_plan(
            &f.registry,
            "device-d",
            &hardlink_token,
            300,
            f.now,
            &plan,
        )
        .is_ok();
        eprintln!("cohort path RED: ancestor_alias_allowed={alias_allowed}, hardlink_allowed={hardlink_allowed}");
        assert!(!alias_allowed && !hardlink_allowed);
        assert_eq!(fs::read(&f.registry).unwrap(), before_paths);
        assert_eq!(fs::read(&token).unwrap(), original_token);
        assert!(!alias_token.exists() && !hardlink_token.exists());
        fs::remove_file(hardlink).unwrap();
        let check_refusal = |device_id: &str, suffix: &str, input_plan: &Path| {
            let output = root.join(format!("{suffix}.invitation"));
            assert!(invite_with_chrome_cohort_plan(
                &f.registry,
                device_id,
                &output,
                300,
                f.now,
                input_plan,
            )
            .is_err());
            assert_eq!(fs::read(&f.registry).unwrap(), before_paths);
            assert_eq!(fs::read(&token).unwrap(), original_token);
            assert!(!output.exists());
        };

        let original_plan = fs::read(&plan).unwrap();
        let mut alias_config: serde_json::Value = serde_json::from_slice(&original_plan).unwrap();
        alias_config["cohorts"][0]["issuer_config"] = serde_json::json!(alias.join("issuer.json"));
        fs::write(&plan, serde_json::to_vec(&alias_config).unwrap()).unwrap();
        check_refusal("device-e", "alias-issuer", &plan);
        fs::write(&plan, &original_plan).unwrap();

        let original_issuer = fs::read(&issuer).unwrap();
        let mut alias_ca: serde_json::Value = serde_json::from_slice(&original_issuer).unwrap();
        alias_ca["ca_cert"] = serde_json::json!(alias.join("ca.pem"));
        fs::write(&issuer, serde_json::to_vec(&alias_ca).unwrap()).unwrap();
        check_refusal("device-f", "alias-ca", &plan);
        fs::write(&issuer, &original_issuer).unwrap();
        fs::remove_file(alias).unwrap();

        for (source, link_name, device_id) in [
            (&plan, "plan-hardlink.json", "device-g"),
            (&issuer, "issuer-hardlink.json", "device-h"),
            (&f.ca, "ca-hardlink.pem", "device-i"),
        ] {
            let link = root.join(link_name);
            fs::hard_link(source, &link).unwrap();
            check_refusal(device_id, link_name, &plan);
            fs::remove_file(link).unwrap();
        }
    }
    fs::write(
        bundle.join("bundle.json"),
        b"{\"browser_profile_id\":\"tampered\"}",
    )
    .unwrap();
    let before_swap = fs::read(&f.registry).unwrap();
    let swapped_token = f._dir.path().join("device-c.swap.invitation");
    assert!(invite_with_chrome_cohort_plan(
        &f.registry,
        "device-c",
        &swapped_token,
        300,
        f.now,
        &plan,
    )
    .is_err());
    assert_eq!(fs::read(&f.registry).unwrap(), before_swap);
    assert_eq!(fs::read(&token).unwrap(), original_token);
    assert!(!swapped_token.exists());

    let bad_plan = f._dir.path().join("unqualified-cohorts.json");
    fs::write(
        &bad_plan,
        serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "seed_sha256": "cd".repeat(32),
            "cohorts": [{
                "browser_profile_id": "chrome-158-unqualified",
                "public_profile_sha256": "ef".repeat(32),
                "weight": 100
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let rejected_token = f._dir.path().join("device-c.invitation");
    let before = fs::read(&f.registry).unwrap();
    assert!(invite_with_chrome_cohort_plan(
        &f.registry,
        "device-c",
        &rejected_token,
        300,
        f.now,
        &bad_plan,
    )
    .is_err());
    assert_eq!(fs::read(&f.registry).unwrap(), before);
    assert!(!rejected_token.exists());

    // A changed issuer digest cannot authorize the previously inspected
    // bundle. The live issuer also checks this binding at redemption.
    fs::write(bundle.join("bundle.json"), &payload[0]).unwrap();
    fs::write(
        &issuer,
        serde_json::to_vec(&serde_json::json!({
            "registry": f.registry,
            "ca_cert": f.ca.canonicalize().unwrap(),
            "ca_key": f.ca_key,
            "profile_sha256": "ef".repeat(32),
        }))
        .unwrap(),
    )
    .unwrap();
    let wrong_issuer_token = f._dir.path().join("device-c.wrong-issuer.invitation");
    assert!(invite_with_chrome_cohort_plan(
        &f.registry,
        "device-c",
        &wrong_issuer_token,
        300,
        f.now,
        &plan,
    )
    .is_err());
    assert_eq!(fs::read(&f.registry).unwrap(), before);
    assert_eq!(fs::read(&token).unwrap(), original_token);
    assert!(!wrong_issuer_token.exists());

    // Even once the original invitation expires, changing the operator seed
    // or public bundle cannot silently assign this device to another digest.
    let mut changed_payload = payload.clone();
    changed_payload[0] =
        serde_json::to_vec(&serde_json::json!({"browser_profile_id": current, "revision": 2}))
            .unwrap();
    let mut changed_hash = Sha256::new();
    for (name, bytes) in [
        "bundle.json",
        "outer-ca.pem",
        "inner-ca.pem",
        "device-ca.pem",
    ]
    .iter()
    .zip(&changed_payload)
    {
        changed_hash.update(name.as_bytes());
        changed_hash.update((bytes.len() as u64).to_le_bytes());
        changed_hash.update(bytes);
    }
    let changed_profile = hex::encode(changed_hash.finalize());
    fs::write(bundle.join("bundle.json"), &changed_payload[0]).unwrap();
    fs::write(
        &issuer,
        serde_json::to_vec(&serde_json::json!({
            "registry": f.registry,
            "ca_cert": f.ca.canonicalize().unwrap(),
            "ca_key": f.ca_key,
            "profile_sha256": changed_profile,
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &plan,
        serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "seed_sha256": "aa".repeat(32),
            "cohorts": [{
                "browser_profile_id": current,
                "public_profile_sha256": changed_profile,
                "public_bundle_dir": bundle,
                "issuer_config": issuer,
                "weight": 100,
            }],
        }))
        .unwrap(),
    )
    .unwrap();
    let expired_retry = f._dir.path().join("device-b.expired-retry.invitation");
    let error = invite_with_chrome_cohort_plan(
        &f.registry,
        "device-b",
        &expired_retry,
        300,
        f.now + 301,
        &plan,
    )
    .unwrap_err();
    assert!(error
        .to_string()
        .contains("prior invitation pins another profile"));
    assert_eq!(fs::read(&f.registry).unwrap(), before);
    assert_eq!(fs::read(&token).unwrap(), original_token);
    assert!(!expired_retry.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        fs::remove_file(bundle.join("outer-ca.pem")).unwrap();
        symlink(&f.ca, bundle.join("outer-ca.pem")).unwrap();
        let linked_token = f._dir.path().join("device-c.link.invitation");
        assert!(invite_with_chrome_cohort_plan(
            &f.registry,
            "device-c",
            &linked_token,
            300,
            f.now,
            &plan,
        )
        .is_err());
        assert_eq!(fs::read(&f.registry).unwrap(), before);
        assert_eq!(fs::read(&token).unwrap(), original_token);
        assert!(!linked_token.exists());
    }
}

#[test]
fn chrome_cohort_cli_refuses_a_manual_profile_override() {
    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        device: DeviceArgs,
    }
    use clap::Parser;
    let parsed = Cli::try_parse_from([
        "device",
        "--registry",
        "registry.json",
        "invite",
        "--device-id",
        "device-b",
        "--token-out",
        "invitation",
        "--cohort-plan",
        "/operator/cohorts.json",
    ])
    .unwrap();
    assert!(matches!(
        parsed.device.command,
        DeviceCommand::Invite {
            cohort_plan: Some(ref path),
            expected_profile_sha256: None,
            ..
        } if path == Path::new("/operator/cohorts.json")
    ));
    assert!(Cli::try_parse_from([
        "device",
        "--registry",
        "registry.json",
        "invite",
        "--device-id",
        "device-b",
        "--token-out",
        "invitation",
        "--cohort-plan",
        "/operator/cohorts.json",
        "--expected-profile-sha256",
        &"ab".repeat(32),
    ])
    .is_err());
}

fn floor_generation(path: &Path) -> u64 {
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(registry_floor(path)).unwrap()).unwrap();
    value["generation"].as_u64().unwrap()
}

fn write_rotation_manifest(path: &Path, devices: &[(&str, &str)]) {
    let body = serde_json::json!({
        "version": 1,
        "devices": devices.iter().map(|(device_id, replaces_certificate_sha256)| {
            serde_json::json!({
                "device_id": device_id,
                "replaces_certificate_sha256": replaces_certificate_sha256,
            })
        }).collect::<Vec<_>>()
    });
    fs::write(path, serde_json::to_vec(&body).unwrap()).unwrap();
}

#[test]
fn compensating_rotation_rollback_is_accepted_by_registry_startup_load() {
    let mut f = fixture(300);
    let first = issue_fixture(&f, f.now, &f.output).unwrap();
    let invite_b = f._dir.path().join("device-b.invitation");
    invite(&f.registry, "device-b", &invite_b, 300, f.now).unwrap();
    let material = enrollment::generate_csr("device-b").unwrap();
    fs::write(&f.csr, material.csr_pem.as_bytes()).unwrap();
    f.invitation = invite_b;
    let second = issue_fixture(&f, f.now, &f._dir.path().join("device-b.pem")).unwrap();
    let issued_bytes = fs::read(&f.registry).unwrap();
    let issued_generation = DeviceRegistry::load(&f.registry).unwrap().generation;
    assert_eq!(floor_generation(&f.registry), issued_generation);

    rotate_invite(
        &f.registry,
        "device-a",
        &f._dir.path().join("rotate-a"),
        300,
        f.now,
    )
    .unwrap();
    rotate_invite(
        &f.registry,
        "device-b",
        &f._dir.path().join("rotate-b"),
        300,
        f.now,
    )
    .unwrap();
    let invited_bytes = fs::read(&f.registry).unwrap();
    let invited = DeviceRegistry::load(&f.registry).unwrap();
    assert_eq!(invited.generation, issued_generation + 2);
    assert_eq!(floor_generation(&f.registry), invited.generation);
    assert_eq!(
        invited
            .devices
            .iter()
            .find(|device| device.device_id == "device-a")
            .unwrap()
            .certificate_sha256,
        first.certificate_sha256
    );
    assert_eq!(
        invited
            .devices
            .iter()
            .find(|device| device.device_id == "device-b")
            .unwrap()
            .certificate_sha256,
        second.certificate_sha256
    );

    // The withdrawn rollback wrote the pre-invite snapshot over the new floor.
    fs::write(&f.registry, &issued_bytes).unwrap();
    let rejected = DeviceRegistry::load(&f.registry).unwrap_err();
    assert!(
        rejected
            .to_string()
            .contains("does not match durable floor"),
        "{rejected}"
    );
    let broken_snapshot = fs::read(&f.registry).unwrap();
    let broken_floor = fs::read(registry_floor(&f.registry)).unwrap();
    let manifest = f._dir.path().join("rotation-manifest.json");
    write_rotation_manifest(
        &manifest,
        &[
            ("device-a", first.certificate_sha256.as_str()),
            ("device-b", second.certificate_sha256.as_str()),
        ],
    );
    assert!(compensate_rotation(&f.registry, &manifest).is_err());
    assert_eq!(fs::read(&f.registry).unwrap(), broken_snapshot);
    assert_eq!(fs::read(registry_floor(&f.registry)).unwrap(), broken_floor);

    fs::write(&f.registry, &invited_bytes).unwrap();
    let compensated = compensate_rotation(&f.registry, &manifest).unwrap();
    assert_eq!(compensated.withdrawn, 2);
    assert_eq!(compensated.generation, invited.generation + 1);
    let restored = DeviceRegistry::load(&f.registry).unwrap();
    assert_eq!(restored.generation, compensated.generation);
    assert_eq!(floor_generation(&f.registry), restored.generation);
    assert!(restored.generation > issued_generation);
    assert_eq!(
        serde_json::to_value(&restored.devices).unwrap(),
        serde_json::to_value(&invited.devices).unwrap()
    );
    assert!(restored
        .invitations
        .iter()
        .all(|invitation| { matches!(invitation.purpose, InvitationPurpose::Enroll) }));
    assert!(restored
        .invitations
        .iter()
        .any(|invitation| invitation.device_id == "device-a" && invitation.consumed));
    assert!(!registry::pending_path(&f.registry).exists());

    let again = compensate_rotation(&f.registry, &manifest).unwrap();
    assert_eq!(again.withdrawn, 0);
    assert_eq!(again.generation, compensated.generation);
    assert_eq!(
        DeviceRegistry::load(&f.registry).unwrap().generation,
        compensated.generation
    );
    assert_eq!(floor_generation(&f.registry), compensated.generation);
}

#[test]
fn compensating_rotation_refuses_a_consumed_invitation_without_writing() {
    let mut f = fixture(300);
    let old = issue_fixture(&f, f.now, &f.output).unwrap();
    f.invitation = f._dir.path().join("rotation.invitation");
    rotate_invite(&f.registry, "device-a", &f.invitation, 300, f.now).unwrap();
    let transaction = Transaction::begin(&f.registry).unwrap();
    let mut registry = transaction.load().unwrap();
    let invitation = registry
        .invitations
        .iter_mut()
        .find(|invitation| matches!(invitation.purpose, InvitationPurpose::Rotate { .. }))
        .unwrap();
    invitation.consumed = true;
    advance(&mut registry).unwrap();
    transaction.save(&f.registry, &registry, false).unwrap();
    drop(transaction);
    let before = fs::read(&f.registry).unwrap();
    let floor = fs::read(registry_floor(&f.registry)).unwrap();
    let generation = DeviceRegistry::load(&f.registry).unwrap().generation;
    let manifest = f._dir.path().join("manifest.json");
    write_rotation_manifest(&manifest, &[("device-a", old.certificate_sha256.as_str())]);
    assert!(compensate_rotation(&f.registry, &manifest).is_err());
    assert_eq!(fs::read(&f.registry).unwrap(), before);
    assert_eq!(fs::read(registry_floor(&f.registry)).unwrap(), floor);
    assert_eq!(
        DeviceRegistry::load(&f.registry).unwrap().generation,
        generation
    );
}

fn registry_floor(path: &Path) -> PathBuf {
    let mut floor = path.as_os_str().to_os_string();
    floor.push(".floor");
    PathBuf::from(floor)
}

fn trusted_snapshot(path: &Path, generation: u64, revoked: bool) {
    let snapshot = DeviceRegistry {
        generation,
        devices: vec![registry::DeviceRecord {
            device_id: "snapshot-device".into(),
            certificate_sha256: "ab".repeat(32),
            not_after_unix_secs: 4_000_000_000,
            revoked,
        }],
        ..Default::default()
    };
    enrollment::write_private_new(path, &serde_json::to_vec_pretty(&snapshot).unwrap()).unwrap();
}

fn apply_snapshot_command(target: &Path, input: &Path) -> Result<()> {
    run(DeviceArgs {
        registry: target.to_owned(),
        command: DeviceCommand::ApplySnapshot {
            input: input.to_owned(),
        },
    })
}

#[test]
fn operator_init_creates_private_floor_and_refuses_overwrite() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.json");
    let before = registry::unix_now().unwrap();
    run(DeviceArgs {
        registry: path.clone(),
        command: DeviceCommand::Init,
    })
    .unwrap();
    let after = registry::unix_now().unwrap();
    let floor = registry_floor(&path);
    let original_registry = fs::read(&path).unwrap();
    let original_floor = fs::read(&floor).unwrap();
    assert!(!original_floor.is_empty());
    for private in [&path, &floor] {
        assert_eq!(
            fs::metadata(private).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let initialized = DeviceRegistry::load(&path).unwrap();
    assert_eq!(initialized.version, 2);
    assert_eq!(initialized.generation, 1);
    let validity = initialized.validity.unwrap();
    assert!((before..=after).contains(&validity.issued_at_unix_secs));
    assert_eq!(
        validity.expires_at_unix_secs - validity.issued_at_unix_secs,
        900
    );
    assert!(run(DeviceArgs {
        registry: path.clone(),
        command: DeviceCommand::Init,
    })
    .is_err());
    assert_eq!(fs::read(&path).unwrap(), original_registry);
    assert_eq!(fs::read(&floor).unwrap(), original_floor);
}

#[test]
fn snapshot_command_accepts_new_target_replay_and_newer_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("replica.json");
    let initial = dir.path().join("generation-7.json");
    trusted_snapshot(&initial, 7, false);
    assert!(!registry_floor(&initial).exists());

    apply_snapshot_command(&target, &initial).unwrap();
    let loaded = DeviceRegistry::load(&target).unwrap();
    assert_eq!(loaded.generation, 7);
    assert!(!loaded.devices[0].revoked);
    let accepted_registry = fs::read(&target).unwrap();
    let accepted_floor = fs::read(registry_floor(&target)).unwrap();
    apply_snapshot_command(&target, &initial).unwrap();
    assert_eq!(fs::read(&target).unwrap(), accepted_registry);
    assert_eq!(fs::read(registry_floor(&target)).unwrap(), accepted_floor);

    let revoked = dir.path().join("generation-8.json");
    trusted_snapshot(&revoked, 8, true);
    apply_snapshot_command(&target, &revoked).unwrap();
    let loaded = DeviceRegistry::load(&target).unwrap();
    assert_eq!(loaded.generation, 8);
    assert!(loaded.devices[0].revoked);
}

#[test]
fn snapshot_command_rejects_rollback_and_same_generation_changes_without_writes() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("replica.json");
    let accepted = dir.path().join("accepted.json");
    trusted_snapshot(&accepted, 8, true);
    apply_snapshot_command(&target, &accepted).unwrap();
    let accepted_registry = fs::read(&target).unwrap();
    let accepted_floor = fs::read(registry_floor(&target)).unwrap();

    for (name, generation) in [("older", 7), ("changed", 8)] {
        let rejected = dir.path().join(format!("{name}.json"));
        trusted_snapshot(&rejected, generation, false);
        assert!(apply_snapshot_command(&target, &rejected).is_err());
        assert_eq!(fs::read(&target).unwrap(), accepted_registry);
        assert_eq!(fs::read(registry_floor(&target)).unwrap(), accepted_floor);
        assert!(DeviceRegistry::load(&target).unwrap().devices[0].revoked);
    }
}

#[test]
fn snapshot_command_recovers_interrupted_publication_only_from_exact_floor_snapshot() {
    for missing_registry in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("replica.json");
        let old = dir.path().join("old.json");
        let accepted = dir.path().join("accepted.json");
        let changed = dir.path().join("changed.json");
        let newer = dir.path().join("newer.json");
        trusted_snapshot(&old, 7, false);
        trusted_snapshot(&accepted, 8, true);
        trusted_snapshot(&changed, 8, false);
        trusted_snapshot(&newer, 9, true);
        apply_snapshot_command(&target, &old).unwrap();
        let old_registry = fs::read(&target).unwrap();
        apply_snapshot_command(&target, &accepted).unwrap();
        let accepted_registry = fs::read(&target).unwrap();
        let accepted_floor = fs::read(registry_floor(&target)).unwrap();

        // Reproduce the observable state after the floor became durable but
        // the corresponding registry replacement did not finish.
        if missing_registry {
            fs::remove_file(&target).unwrap();
        } else {
            fs::write(&target, &old_registry).unwrap();
        }
        assert!(DeviceRegistry::load(&target).is_err());
        for rejected in [&old, &changed, &newer] {
            assert!(apply_snapshot_command(&target, rejected).is_err());
            assert_eq!(fs::read(registry_floor(&target)).unwrap(), accepted_floor);
            if missing_registry {
                assert!(!target.exists());
            } else {
                assert_eq!(fs::read(&target).unwrap(), old_registry);
            }
        }

        apply_snapshot_command(&target, &accepted).unwrap();
        assert_eq!(fs::read(&target).unwrap(), accepted_registry);
        assert_eq!(fs::read(registry_floor(&target)).unwrap(), accepted_floor);
        let loaded = DeviceRegistry::load(&target).unwrap();
        assert_eq!(loaded.generation, 8);
        assert!(loaded.devices[0].revoked);
    }
}

#[test]
fn pending_snapshot_blocks_operator_changes_until_explicit_snapshot_recovery() {
    let f = fixture(300);
    issue_fixture(&f, f.now, &f.output).unwrap();
    let mut intended = DeviceRegistry::load(&f.registry).unwrap();
    intended.generation += 1;
    intended.devices[0].revoked = true;
    let pending = registry::pending_path(&f.registry);
    let pending_bytes = serde_json::to_vec_pretty(&intended).unwrap();
    let original_registry = fs::read(&f.registry).unwrap();
    let original_floor = fs::read(registry_floor(&f.registry)).unwrap();

    // The durable pending snapshot exists, but neither the old floor nor the
    // current authorization registry has been replaced yet.
    enrollment::write_private_new(&pending, &pending_bytes).unwrap();
    let new_invitation = f._dir.path().join("another-device.invitation");
    assert!(invite(&f.registry, "device-b", &new_invitation, 300, f.now).is_err());
    assert!(!new_invitation.exists());
    assert_eq!(fs::read(&f.registry).unwrap(), original_registry);
    assert_eq!(
        fs::read(registry_floor(&f.registry)).unwrap(),
        original_floor
    );
    assert_eq!(fs::read(&pending).unwrap(), pending_bytes);
    assert!(revoke(&f.registry, "device-a").is_err());
    assert_eq!(fs::read(&f.registry).unwrap(), original_registry);
    assert_eq!(
        fs::read(registry_floor(&f.registry)).unwrap(),
        original_floor
    );
    assert_eq!(fs::read(&pending).unwrap(), pending_bytes);

    apply_snapshot_command(&f.registry, &pending).unwrap();
    assert!(!pending.exists());
    assert!(!new_invitation.exists());
    let recovered = DeviceRegistry::load(&f.registry).unwrap();
    assert_eq!(recovered.generation, intended.generation);
    assert!(recovered.devices[0].revoked);
    assert_eq!(recovered.invitations.len(), intended.invitations.len());
}

#[test]
fn refresh_explicitly_migrates_a_legacy_registry_with_its_durable_floor() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("legacy-input.json");
    let target = dir.path().join("registry.json");
    trusted_snapshot(&input, 7, false);
    apply_snapshot_command(&target, &input).unwrap();
    let legacy = DeviceRegistry::load(&target).unwrap();
    assert_eq!(legacy.version, 1);
    assert!(legacy.validity.is_none());
    invite(
        &target,
        "legacy-device",
        &dir.path().join("legacy.invitation"),
        60,
        1000,
    )
    .unwrap();
    let legacy = DeviceRegistry::load(&target).unwrap();
    assert_eq!(legacy.version, 1);
    assert!(legacy.validity.is_none());

    let refreshed = refresh_registry_with_clock(&target, 900, || Ok(1000)).unwrap();
    assert_eq!(refreshed.version, 2);
    assert_eq!(refreshed.generation, legacy.generation + 1);
    let validity = refreshed.validity.as_ref().unwrap();
    assert_eq!(validity.issued_at_unix_secs, 1000);
    assert_eq!(validity.expires_at_unix_secs, 1900);
    assert_eq!(
        serde_json::to_value(&refreshed.devices).unwrap(),
        serde_json::to_value(&legacy.devices).unwrap()
    );
    assert_eq!(
        serde_json::to_value(&refreshed.invitations).unwrap(),
        serde_json::to_value(&legacy.invitations).unwrap()
    );
    assert_eq!(
        serde_json::to_value(DeviceRegistry::load(&target).unwrap()).unwrap(),
        serde_json::to_value(refreshed).unwrap()
    );
    assert!(!registry::pending_path(&target).exists());
}

#[test]
fn refresh_does_not_migrate_a_legacy_registry_without_its_floor() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("registry.json");
    trusted_snapshot(&target, 7, false);
    let original = fs::read(&target).unwrap();
    assert!(refresh_registry_with_clock(&target, 900, || Ok(1000)).is_err());
    assert_eq!(fs::read(&target).unwrap(), original);
    assert!(!registry_floor(&target).exists());
    assert!(!registry::pending_path(&target).exists());
}

#[test]
fn refresh_can_renew_an_expired_v2_registry_administratively() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("registry.json");
    let expired = DeviceRegistry::new(1000, 60).unwrap();
    registry::publish_snapshot(&target, &expired).unwrap();
    assert_eq!(
        DeviceRegistry::load(&target)
            .unwrap()
            .validity
            .unwrap()
            .expires_at_unix_secs,
        1060
    );

    let refreshed = refresh_registry_with_clock(&target, 120, || Ok(1100)).unwrap();
    assert_eq!(refreshed.version, 2);
    assert_eq!(refreshed.generation, expired.generation + 1);
    let validity = refreshed.validity.as_ref().unwrap();
    assert_eq!(validity.issued_at_unix_secs, 1100);
    assert_eq!(validity.expires_at_unix_secs, 1220);
    assert_eq!(
        serde_json::to_value(DeviceRegistry::load(&target).unwrap()).unwrap(),
        serde_json::to_value(refreshed).unwrap()
    );
}

#[test]
fn refresh_command_rejects_invalid_ttl_and_generation_overflow_without_writes() {
    for (generation, ttl_secs) in [(1, 0), (1, 3601), (u64::MAX, 900)] {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("registry.json");
        let original = DeviceRegistry {
            generation,
            ..DeviceRegistry::new(1000, 900).unwrap()
        };
        registry::publish_snapshot(&target, &original).unwrap();
        let original_registry = fs::read(&target).unwrap();
        let original_floor = fs::read(registry_floor(&target)).unwrap();

        assert!(run(DeviceArgs {
            registry: target.clone(),
            command: DeviceCommand::RefreshRegistry { ttl_secs },
        })
        .is_err());
        assert_eq!(fs::read(&target).unwrap(), original_registry);
        assert_eq!(fs::read(registry_floor(&target)).unwrap(), original_floor);
        assert!(!registry::pending_path(&target).exists());
    }
}

#[test]
fn offline_issue_accepts_p256_and_rejects_p384_without_consuming_the_invitation() {
    let f = fixture(300);
    let p384 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let mut requested = CertificateParams::new(Vec::<String>::new()).unwrap();
    requested
        .distinguished_name
        .push(rcgen::DnType::CommonName, "device-a");
    let rejected = requested.serialize_request(&p384).unwrap().pem().unwrap();
    fs::write(&f.csr, rejected).unwrap();
    assert!(issue_fixture(&f, f.now, &f.output).is_err());
    assert!(!DeviceRegistry::load(&f.registry).unwrap().invitations[0].consumed);
    assert!(!f.output.exists());

    let p256 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let accepted = enrollment::csr_for_key("device-a", &p256.serialize_pem()).unwrap();
    fs::write(&f.csr, accepted).unwrap();
    let record = issue_fixture(&f, f.now, &f.output).unwrap();
    let certificate = fs::read(&f.output).unwrap();
    let ca = fs::read(&f.ca).unwrap();
    let facts = enrollment::validate_device_certificate(
        "device-a",
        &certificate,
        &ca,
        p256.serialize_pem().as_bytes(),
        f.now,
    )
    .unwrap();
    assert_eq!(facts, record.certificate_sha256);
    match enrollment::device_public_key(&p256).unwrap() {
        enrollment::DevicePublicKey::EcdsaP256(point) => assert_eq!(point[0], 0x04),
        enrollment::DevicePublicKey::Ed25519(_) => panic!("expected ECDSA P-256"),
    }
}
