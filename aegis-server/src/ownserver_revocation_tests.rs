//! Actual issuer/registry tests through the product owner revocation function.
use super::*;

fn owner_revoke(f: &Fixture) -> CancellationOutcome {
    let issuer = Issuer::open_cancellation(&f.issuer.config).unwrap();
    crate::own_server::revoke_issuer(&issuer, &"cd".repeat(32), "device_a").unwrap()
}

#[test]
fn ownserver_os06_list_dates_come_from_authenticated_retained_receipts() {
    let f = Fixture::new();
    assert!(f.issuer.owner_receipt_times().unwrap().is_empty());
    let receipt = f.issue();
    let times = f.issuer.owner_receipt_times().unwrap();
    assert_eq!(
        times["device_a"].enrolled,
        Some(receipt.not_before_unix_secs)
    );
    assert_eq!(times["device_a"].renewed, None);
}

#[test]
fn ownserver_os06_enrollment_and_renewal_dates_survive_normal_receipt_pruning() {
    let mut f = Fixture::new();
    // Same fixed-layout role bit as product startup; real files and issuance,
    // without writing the installed root paths on the test machine.
    f.issuer.owner_history = true;
    let first = f.issue();
    let (request, mut challenge) = f.request(
        Operation::Renew,
        ProofPurpose::Authorize,
        2,
        Some(&first),
        f.now + 61,
    );
    let renewed = f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(f.now + 61))
        .unwrap();
    f.issuer
        .prepare_quota(renewed.not_after_unix_secs + f.issuer.config.receipt_grace_secs + 1)
        .unwrap();
    assert_eq!(fs::read_dir(&f.issuer.receipts).unwrap().count(), 0);
    let dates = f.issuer.owner_receipt_times().unwrap();
    let dates = dates
        .get("device_a")
        .expect("normal pruning must preserve owner dates");
    assert_eq!(dates.enrolled, Some(first.not_before_unix_secs));
    assert_eq!(dates.renewed, Some(renewed.not_before_unix_secs));
}

#[test]
fn ownserver_os06_failed_history_archive_preserves_receipt_without_new_barrier() {
    let mut f = Fixture::new();
    f.issuer.owner_history = true;
    let receipt = f.issue();
    let path = PathBuf::from(format!(
        "{}.owner-history.json",
        f.issuer.config.registry.display()
    ));
    enrollment::write_private_new(&path, b"invalid history").unwrap();
    assert!(f
        .issuer
        .prepare_quota(receipt.not_after_unix_secs + f.issuer.config.receipt_grace_secs + 1)
        .is_err());
    assert_eq!(fs::read_dir(&f.issuer.receipts).unwrap().count(), 1);
    assert!(!registry::issuance_pending_path(&f.issuer.config.registry).exists());
}

#[test]
fn ownserver_g05_before_enrollment_cancels_invitation_and_old_token_cannot_return() {
    let f = Fixture::new();
    fs::remove_file(&f.issuer.config.ca_key).unwrap();
    let outcome = owner_revoke(&f);
    assert_eq!(outcome.device_id, "device_a");
    assert!(!outcome.live_relay_acknowledgements_confirmed);
    let (request, mut challenge) =
        f.request(Operation::Redeem, ProofPurpose::Authorize, 1, None, f.now);
    let error = f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(f.now))
        .err()
        .expect("cancelled invitation must be refused");
    assert!(error.to_string().contains("invitation rejected"));
    // A mistaken trusted snapshot restoring the old token must not restore
    // authority: the separate permanent-ID tombstone still wins.
    let tx = RegistryTransaction::begin(&f.issuer.config.registry).unwrap();
    let mut restored = tx.load().unwrap();
    for token in &mut restored.invitations {
        token.consumed = false;
    }
    restored.generation += 1;
    tx.save(&f.issuer.config.registry, &restored, false)
        .unwrap();
    drop(tx);
    let (request, mut challenge) =
        f.request(Operation::Redeem, ProofPurpose::Authorize, 2, None, f.now);
    let error = f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(f.now))
        .err()
        .expect("restored token must remain cancelled");
    assert!(error.to_string().contains("permanently cancelled"));
    assert!(crate::devices::invite(
        &f.issuer.config.registry,
        "device_a",
        &f._dir.path().join("another-invite"),
        60,
        f.now
    )
    .is_err());
}

#[test]
fn ownserver_g05_after_enrollment_refuses_renewal_and_old_invitation_replay() {
    let f = Fixture::new();
    let receipt = f.issue();
    owner_revoke(&f);
    let snapshot = DeviceRegistry::load(&f.issuer.config.registry).unwrap();
    assert!(
        snapshot
            .devices
            .iter()
            .find(|d| d.device_id == "device_a")
            .unwrap()
            .revoked
    );
    let (renew, mut challenge) = f.request(
        Operation::Renew,
        ProofPurpose::Authorize,
        2,
        Some(&receipt),
        f.now + 61,
    );
    assert!(f
        .issuer
        .exchange_with_clock(&renew, &mut challenge, || Ok(f.now + 61))
        .is_err());
    let (replay, mut challenge) =
        f.request(Operation::Redeem, ProofPurpose::Authorize, 1, None, f.now);
    assert!(f
        .issuer
        .exchange_with_clock(&replay, &mut challenge, || Ok(f.now))
        .is_err());
}
