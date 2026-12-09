use super::*;
use aegis_core::secure_channel::enrollment::protocol::{sign_proof, RequestBinding};
use rcgen::{CertificateParams, IsCa, KeyPair, KeyUsagePurpose};

#[path = "enrollment_cancellation_tests.rs"]
mod cancellation;

#[path = "enrollment_cancellation_protocol_tests.rs"]
mod cancellation_protocol;
#[path = "ownserver_revocation_tests.rs"]
mod ownserver_revocation;

struct Fixture {
    _dir: tempfile::TempDir,
    issuer: Issuer,
    key: enrollment::DeviceCsr,
    token: String,
    now: u64,
}
impl Fixture {
    fn new() -> Self {
        Self::with_policy_start_offset(0)
    }
    // Simulate an initialization crossing a Unix-second boundary without a
    // real sleep or a weaker production policy check.
    fn with_policy_start_offset(offset: u64) -> Self {
        Self::with(offset, &rcgen::PKCS_ED25519)
    }
    /// An issuer whose CA key has `ca_algorithm`; device keys stay Ed25519.
    fn with_ca_algorithm(ca_algorithm: &'static rcgen::SignatureAlgorithm) -> Self {
        Self::with(0, ca_algorithm)
    }
    /// A registry whose first policy was issued at `issued_at`. Policy can only
    /// move forward, so a test that needs issuance in the past starts the
    /// registry there instead of refreshing it backwards.
    fn with_policy_issued_at(issued_at: u64) -> Self {
        Self::with_policy(Some(issued_at), 0, &rcgen::PKCS_ED25519)
    }
    fn with(offset: u64, ca_algorithm: &'static rcgen::SignatureAlgorithm) -> Self {
        Self::with_policy(None, offset, ca_algorithm)
    }
    fn with_policy(
        issued_at: Option<u64>,
        offset: u64,
        ca_algorithm: &'static rcgen::SignatureAlgorithm,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let setup_now = registry::unix_now().unwrap();
        let registry_path = dir.path().join("registry.json");
        match issued_at {
            Some(issued_at) => {
                let tx = RegistryTransaction::begin(&registry_path).unwrap();
                let policy =
                    DeviceRegistry::new(issued_at, registry::DEFAULT_POLICY_TTL_SECS).unwrap();
                tx.save(&registry_path, &policy, true).unwrap();
            }
            None => crate::devices::initialize(&registry_path).unwrap(),
        }
        if offset != 0 {
            let tx = RegistryTransaction::begin(&registry_path).unwrap();
            let mut policy = tx.load().unwrap();
            policy
                .refresh_validity(setup_now + offset, registry::DEFAULT_POLICY_TTL_SECS)
                .unwrap();
            tx.save(&registry_path, &policy, false).unwrap();
        }
        // Issuance uses an injected, fixed epoch. Bind it to the actual policy
        // produced by initialization, rather than an earlier wall-clock sample.
        let now = DeviceRegistry::load(&registry_path)
            .unwrap()
            .validity
            .unwrap()
            .issued_at_unix_secs;
        let token_path = dir.path().join("token");
        crate::devices::invite(&registry_path, "device_a", &token_path, 3600, now).unwrap();
        let ca_key = KeyPair::generate_for(ca_algorithm).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = params.self_signed(&ca_key).unwrap();
        let ca_cert = dir.path().join("ca.pem");
        let ca_key_path = dir.path().join("ca.key");
        enrollment::write_private_new(&ca_cert, ca.pem().as_bytes()).unwrap();
        enrollment::write_private_new(&ca_key_path, ca_key.serialize_pem().as_bytes()).unwrap();
        let config = IssuerConfig {
            registry: registry_path,
            ca_cert,
            ca_key: ca_key_path,
            profile_sha256: "ab".repeat(32),
            predecessor_ca_cert: None,
            ca_transition: None,
            profile_transition: None,
            receipt_namespace: None,
            lifetime_secs: 90,
            max_receipts: 1024,
            max_receipt_bytes_total: MAX_TOTAL,
            receipt_grace_secs: 60,
        };
        let issuer = Issuer::open(&config).unwrap();
        let token = fs::read_to_string(token_path).unwrap();
        Self {
            _dir: dir,
            issuer,
            key: enrollment::generate_csr("device_a").unwrap(),
            token,
            now,
        }
    }
    fn request(
        &self,
        operation: Operation,
        purpose: ProofPurpose,
        id: u8,
        predecessor: Option<&EnrollmentReceipt>,
        now: u64,
    ) -> (ExchangeRequest, ConnectionChallenge) {
        let binding = RequestBinding {
            operation,
            request_id: hex::encode([id; 32]),
            profile_sha256: self.issuer.config.profile_sha256.clone(),
            csr_sha256: hex::encode(Sha256::digest(self.key.csr_pem.as_bytes())),
            predecessor_sha256: predecessor.map(|r| r.certificate_sha256.clone()),
        };
        let challenge = ConnectionChallenge::new(now).unwrap();
        let signature = sign_proof(
            self.key.private_key_pem.as_bytes(),
            &challenge.message(),
            &binding,
            purpose,
            now,
        )
        .unwrap();
        (
            ExchangeRequest {
                binding,
                purpose,
                csr_pem: self.key.csr_pem.clone(),
                signature: hex::encode(signature),
                predecessor_signature: None,
                invitation: if purpose == ProofPurpose::Authorize && operation == Operation::Redeem
                {
                    Some(self.token.clone())
                } else {
                    None
                },
                predecessor_certificate_pem: if purpose == ProofPurpose::Authorize {
                    predecessor.map(|r| r.certificate_pem.clone())
                } else {
                    None
                },
            },
            challenge,
        )
    }
    fn issue(&self) -> EnrollmentReceipt {
        let (request, mut challenge) = self.request(
            Operation::Redeem,
            ProofPurpose::Authorize,
            1,
            None,
            self.now,
        );
        self.issuer
            .exchange_with_clock(&request, &mut challenge, || Ok(self.now))
            .unwrap()
    }
    fn at_policy(&self, now: u64) {
        let tx = RegistryTransaction::begin(&self.issuer.config.registry).unwrap();
        let mut registry = tx.load().unwrap();
        registry.refresh_validity(now, 900).unwrap();
        tx.save(&self.issuer.config.registry, &registry, false)
            .unwrap();
    }
}

#[test]
fn fixture_issuance_survives_policy_initialization_second_boundary() {
    let f = Fixture::with_policy_start_offset(1);
    let validity = DeviceRegistry::load(&f.issuer.config.registry)
        .unwrap()
        .validity
        .unwrap();
    assert_eq!(f.now, validity.issued_at_unix_secs);
    let issued = f.issue();
    assert_eq!(issued.not_after_unix_secs, f.now + 90);
}

#[test]
fn opt_in_profile_receipts_preserve_legacy_replay_and_issue_independently() {
    let f = Fixture::new();
    let old = f.issue();
    let legacy_path = f
        .issuer
        .receipts
        .join(format!("{}.json", old.binding.request_id));
    let legacy_bytes = fs::read(&legacy_path).unwrap();
    assert!(legacy_path.exists());
    assert_eq!(f.issuer.config.receipt_namespace, None);

    let mut config = f.issuer.config.clone();
    config.profile_sha256 = "cd".repeat(32);
    config.receipt_namespace = Some(config.profile_sha256.clone());
    let new_issuer = Issuer::open(&config).unwrap();
    assert_eq!(
        new_issuer.receipts,
        PathBuf::from(format!(
            "{}.issuance-receipts-{}",
            config.registry.display(),
            config.profile_sha256
        ))
    );
    assert!(!new_issuer.receipts.exists());
    let token_path = f._dir.path().join("device-b-token");
    crate::devices::invite(&config.registry, "device_b", &token_path, 900, f.now + 1).unwrap();
    let token = fs::read_to_string(token_path).unwrap();
    let key = enrollment::generate_csr("device_b").unwrap();
    let binding = RequestBinding {
        operation: Operation::Redeem,
        request_id: hex::encode([2; 32]),
        profile_sha256: config.profile_sha256.clone(),
        csr_sha256: hex::encode(Sha256::digest(key.csr_pem.as_bytes())),
        predecessor_sha256: None,
    };
    let mut challenge = ConnectionChallenge::new(f.now + 1).unwrap();
    let request = ExchangeRequest {
        signature: hex::encode(
            sign_proof(
                key.private_key_pem.as_bytes(),
                &challenge.message(),
                &binding,
                ProofPurpose::Authorize,
                f.now + 1,
            )
            .unwrap(),
        ),
        binding: binding.clone(),
        purpose: ProofPurpose::Authorize,
        csr_pem: key.csr_pem.clone(),
        invitation: Some(token),
        predecessor_certificate_pem: None,
        predecessor_signature: None,
    };
    let issued = new_issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(f.now + 1))
        .unwrap();
    assert_eq!(issued.device_id, "device_b");
    assert_eq!(fs::read(&legacy_path).unwrap(), legacy_bytes);
    assert!(new_issuer
        .receipts
        .join(format!("{}.json", issued.binding.request_id))
        .exists());

    let mut challenge = ConnectionChallenge::new(f.now + 2).unwrap();
    let replay = ExchangeRequest {
        binding: binding.clone(),
        purpose: ProofPurpose::Receipt,
        csr_pem: key.csr_pem.clone(),
        predecessor_certificate_pem: None,
        invitation: None,
        signature: hex::encode(
            sign_proof(
                key.private_key_pem.as_bytes(),
                &challenge.message(),
                &binding,
                ProofPurpose::Receipt,
                f.now + 2,
            )
            .unwrap(),
        ),
        predecessor_signature: None,
    };
    let same = new_issuer
        .exchange_with_clock(&replay, &mut challenge, || Ok(f.now + 2))
        .unwrap();
    assert_eq!(same.certificate_sha256, issued.certificate_sha256);
    let (old_replay, mut old_challenge) =
        f.request(Operation::Redeem, ProofPurpose::Receipt, 1, None, f.now + 2);
    assert_eq!(
        f.issuer
            .exchange_with_clock(&old_replay, &mut old_challenge, || Ok(f.now + 2))
            .unwrap()
            .certificate_sha256,
        old.certificate_sha256
    );
    assert_eq!(fs::read(&legacy_path).unwrap(), legacy_bytes);
    let (foreign_replay, mut foreign_challenge) =
        f.request(Operation::Redeem, ProofPurpose::Receipt, 1, None, f.now + 2);
    assert!(new_issuer
        .exchange_with_clock(&foreign_replay, &mut foreign_challenge, || Ok(f.now + 2))
        .is_err());
}

#[test]
fn profile_bound_invitation_refuses_other_issuer_without_consuming_token() {
    let f = Fixture::new();
    let expected = f.issuer.config.profile_sha256.clone();
    let legacy = fs::read(&f.issuer.config.registry).unwrap();
    assert!(!String::from_utf8_lossy(&legacy).contains("expected_profile_sha256"));

    let mut other_config = f.issuer.config.clone();
    other_config.profile_sha256 = "cd".repeat(32);
    other_config.receipt_namespace = Some(other_config.profile_sha256.clone());
    let other = Issuer::open(&other_config).unwrap();
    let token_path = f._dir.path().join("cohort-token");
    crate::devices::invite_with_expected_profile(
        &other_config.registry,
        "device_b",
        &token_path,
        900,
        f.now,
        Some(&expected),
    )
    .unwrap();
    let token = fs::read_to_string(&token_path).unwrap();
    let key = enrollment::generate_csr("device_b").unwrap();
    let request_for = |profile: &str, id: u8| {
        let binding = RequestBinding {
            operation: Operation::Redeem,
            request_id: hex::encode([id; 32]),
            profile_sha256: profile.to_owned(),
            csr_sha256: hex::encode(Sha256::digest(key.csr_pem.as_bytes())),
            predecessor_sha256: None,
        };
        let challenge = ConnectionChallenge::new(f.now).unwrap();
        let request = ExchangeRequest {
            signature: hex::encode(
                sign_proof(
                    key.private_key_pem.as_bytes(),
                    &challenge.message(),
                    &binding,
                    ProofPurpose::Authorize,
                    f.now,
                )
                .unwrap(),
            ),
            binding,
            purpose: ProofPurpose::Authorize,
            csr_pem: key.csr_pem.clone(),
            invitation: Some(token.clone()),
            predecessor_certificate_pem: None,
            predecessor_signature: None,
        };
        (request, challenge)
    };
    let before = fs::read(&f.issuer.config.registry).unwrap();
    let (wrong_request, mut wrong_challenge) = request_for(&other_config.profile_sha256, 2);
    assert!(other
        .exchange_with_clock(&wrong_request, &mut wrong_challenge, || Ok(f.now))
        .is_err());
    assert_eq!(fs::read(&f.issuer.config.registry).unwrap(), before);
    assert!(!other.receipts.exists());
    assert!(!registry::issuance_pending_path(&f.issuer.config.registry).exists());

    let (right_request, mut right_challenge) = request_for(&expected, 3);
    let issued = f
        .issuer
        .exchange_with_clock(&right_request, &mut right_challenge, || Ok(f.now))
        .unwrap();
    assert_eq!(issued.device_id, "device_b");
    let current = DeviceRegistry::load(&f.issuer.config.registry).unwrap();
    assert!(
        current
            .invitations
            .iter()
            .find(|invitation| invitation.device_id == "device_b")
            .unwrap()
            .consumed
    );
}

#[test]
fn receipt_namespace_refuses_wrong_or_malformed_profile_without_side_effects() {
    let f = Fixture::new();
    let mut wrong = f.issuer.config.clone();
    wrong.receipt_namespace = Some("cd".repeat(32));
    assert!(Issuer::open(&wrong).is_err());
    wrong.receipt_namespace = Some("not-a-digest".into());
    assert!(Issuer::open(&wrong).is_err());
    assert!(!f.issuer.receipts.exists());
    assert!(!PathBuf::from(format!(
        "{}.issuance-receipts-{}",
        wrong.registry.display(),
        "cd".repeat(32)
    ))
    .exists());
}

#[test]
fn cross_profile_pending_journal_blocks_new_namespace_startup() {
    let f = Fixture::new();
    let mut other = f.issuer.config.clone();
    other.profile_sha256 = "cd".repeat(32);
    other.receipt_namespace = Some(other.profile_sha256.clone());
    let _old = interrupted(&f, 0);
    assert!(registry::issuance_pending_path(&f.issuer.config.registry).exists());
    assert!(Issuer::open(&other).is_err());
    assert!(registry::issuance_pending_path(&f.issuer.config.registry).exists());
    assert!(!PathBuf::from(format!(
        "{}.issuance-receipts-{}",
        other.registry.display(),
        other.profile_sha256
    ))
    .exists());
}

#[test]
fn issuance_before_policy_start_refuses_without_registry_or_receipt_mutation() {
    let f = Fixture::with_policy_start_offset(1);
    let before = fs::read(&f.issuer.config.registry).unwrap();
    let validity = DeviceRegistry::load(&f.issuer.config.registry)
        .unwrap()
        .validity
        .unwrap();
    let stale = validity.issued_at_unix_secs - 1;
    let (request, mut challenge) =
        f.request(Operation::Redeem, ProofPurpose::Authorize, 1, None, stale);
    let error = f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(stale))
        .err()
        .unwrap();
    // The policy window has not started. That is not a rejection of this invitation.
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    assert_eq!(fs::read(&f.issuer.config.registry).unwrap(), before);
    assert!(!f.issuer.receipts.exists());
    assert!(!registry::issuance_pending_path(&f.issuer.config.registry).exists());
}

#[test]
fn lost_response_receipt_and_authorize_replay_keep_exact_certificate_generation_and_policy() {
    let f = Fixture::new();
    assert!(!f.issuer.receipts.exists(), "open/check is read-only");
    let first = f.issue();
    let before = fs::read(&f.issuer.config.registry).unwrap();
    for purpose in [ProofPurpose::Receipt, ProofPurpose::Authorize] {
        let (request, mut challenge) = f.request(Operation::Redeem, purpose, 1, None, f.now + 1);
        let second = f
            .issuer
            .exchange_with_clock(&request, &mut challenge, || Ok(f.now + 1))
            .unwrap();
        assert_eq!(
            serialize(&first, MAX_RECEIPT).unwrap(),
            serialize(&second, MAX_RECEIPT).unwrap()
        );
        assert_eq!(fs::read(&f.issuer.config.registry).unwrap(), before);
    }
    let receipt_bytes = fs::read(
        f.issuer
            .receipts
            .join(format!("{}.json", first.binding.request_id)),
    )
    .unwrap();
    assert!(!String::from_utf8_lossy(&receipt_bytes).contains(&f.token));
    assert!(!String::from_utf8_lossy(&receipt_bytes).contains("PRIVATE KEY"));
    let (request, mut challenge) = f.request(
        Operation::Redeem,
        ProofPurpose::Authorize,
        2,
        None,
        f.now + 1,
    );
    assert!(f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(f.now + 1))
        .is_err());
    assert_eq!(fs::read(&f.issuer.config.registry).unwrap(), before);
}

#[test]
fn receipt_proof_without_a_committed_request_never_issues() {
    let f = Fixture::new();
    let before = fs::read(&f.issuer.config.registry).unwrap();
    let (request, mut challenge) =
        f.request(Operation::Redeem, ProofPurpose::Receipt, 1, None, f.now);
    assert!(f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(f.now))
        .is_err());
    assert!(!f.issuer.receipts.exists());
    assert_eq!(fs::read(&f.issuer.config.registry).unwrap(), before);
}

#[test]
fn omitted_lifetime_is_thirty_days() {
    let parsed: IssuerConfig = toml::from_str(
        r#"
        registry = "/var/lib/aegis/registry.json"
        ca_cert = "/var/lib/aegis/ca.pem"
        ca_key = "/var/lib/aegis/ca.key"
        profile_sha256 = "abababababababababababababababababababababababababababababababab"
        "#,
    )
    .unwrap();
    assert_eq!(
        parsed.lifetime_secs,
        enrollment::DEFAULT_DEVICE_CERTIFICATE_LIFETIME_SECS
    );
    assert_eq!(parsed.lifetime_secs, 2_592_000);
}

#[test]
fn thirty_day_certificate_renews_at_twenty_days_and_not_one_second_earlier() {
    let mut f = Fixture::new();
    let life = enrollment::DEFAULT_DEVICE_CERTIFICATE_LIFETIME_SECS;
    f.issuer.config.lifetime_secs = life;
    let first = f.issue();
    assert_eq!(first.not_after_unix_secs - first.not_before_unix_secs, life);
    let due = enrollment::renewal_due_unix(first.not_before_unix_secs, first.not_after_unix_secs);
    assert_eq!(due, f.now + 20 * 24 * 3600);
    f.at_policy(due - 1);
    let (request, mut challenge) = f.request(
        Operation::Renew,
        ProofPurpose::Authorize,
        2,
        Some(&first),
        due - 1,
    );
    let early = f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(due - 1));
    let message = match early {
        Err(error) => error.to_string(),
        Ok(_) => panic!("renewal before two thirds was accepted"),
    };
    assert!(message.contains("not due"), "{message}");
    f.at_policy(due);
    let (request, mut challenge) = f.request(
        Operation::Renew,
        ProofPurpose::Authorize,
        2,
        Some(&first),
        due,
    );
    let renewed = f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(due))
        .unwrap();
    assert_ne!(renewed.certificate_sha256, first.certificate_sha256);
    assert_eq!(
        renewed.not_after_unix_secs - renewed.not_before_unix_secs,
        life
    );
    assert_eq!(renewed.not_before_unix_secs, due);
}

#[test]
fn renewal_is_same_key_due_only_and_receipt_survives_predecessor_expiry() {
    let f = Fixture::new();
    let first = f.issue();
    let (request, mut challenge) = f.request(
        Operation::Renew,
        ProofPurpose::Authorize,
        2,
        Some(&first),
        f.now + 59,
    );
    assert!(f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(f.now + 59))
        .is_err());
    f.at_policy(f.now + 60);
    let (request, mut challenge) = f.request(
        Operation::Renew,
        ProofPurpose::Authorize,
        2,
        Some(&first),
        f.now + 60,
    );
    let renewed = f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(f.now + 60))
        .unwrap();
    assert_ne!(renewed.certificate_sha256, first.certificate_sha256);
    assert_eq!(renewed.not_after_unix_secs, f.now + 150);
    let ca = read_public(&f.issuer.config.ca_cert).unwrap();
    let facts = enrollment::validate_device_certificate_public(
        "device_a",
        renewed.certificate_pem.as_bytes(),
        &ca,
        f.now + 60,
    )
    .unwrap();
    assert_eq!(
        facts.public_key,
        protocol::csr_public_key(&f.key.csr_pem).unwrap()
    );
    let before = fs::read(&f.issuer.config.registry).unwrap();
    let (request, mut challenge) = f.request(
        Operation::Renew,
        ProofPurpose::Receipt,
        2,
        Some(&first),
        f.now + 95,
    );
    let replay = f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(f.now + 95))
        .unwrap();
    assert_eq!(replay.certificate_pem, renewed.certificate_pem);
    assert_eq!(fs::read(&f.issuer.config.registry).unwrap(), before);
    let (request, mut challenge) = f.request(
        Operation::Renew,
        ProofPurpose::Authorize,
        3,
        Some(&first),
        f.now + 95,
    );
    assert!(f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(f.now + 95))
        .is_err());
}

#[test]
fn changed_key_revoked_and_expired_predecessors_cannot_renew_or_recover() {
    let f = Fixture::new();
    let first = f.issue();
    let alternate = enrollment::generate_csr("device_a").unwrap();
    let (mut request, mut challenge) = f.request(
        Operation::Renew,
        ProofPurpose::Authorize,
        2,
        Some(&first),
        f.now + 60,
    );
    request.csr_pem = alternate.csr_pem;
    request.binding.csr_sha256 = hex::encode(Sha256::digest(request.csr_pem.as_bytes()));
    request.signature = hex::encode(
        sign_proof(
            alternate.private_key_pem.as_bytes(),
            &challenge.message(),
            &request.binding,
            request.purpose,
            f.now + 60,
        )
        .unwrap(),
    );
    assert!(f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(f.now + 60))
        .is_err());
    for purpose in [ProofPurpose::Authorize, ProofPurpose::Receipt] {
        let (request, mut challenge) =
            f.request(Operation::Renew, purpose, 2, Some(&first), f.now + 90);
        assert!(f
            .issuer
            .exchange_with_clock(&request, &mut challenge, || Ok(f.now + 90))
            .is_err());
    }
    crate::devices::revoke(&f.issuer.config.registry, "device_a").unwrap();
    let (request, mut challenge) =
        f.request(Operation::Redeem, ProofPurpose::Receipt, 1, None, f.now + 1);
    assert!(f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(f.now + 1))
        .is_err());
    let (request, mut challenge) = f.request(
        Operation::Renew,
        ProofPurpose::Authorize,
        2,
        Some(&first),
        f.now + 60,
    );
    assert!(f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(f.now + 60))
        .is_err());
}

#[test]
fn invitation_expiry_and_lock_wait_clock_are_not_extended() {
    let f = Fixture::new();
    let (request, mut challenge) =
        f.request(Operation::Redeem, ProofPurpose::Authorize, 1, None, f.now);
    assert!(f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(f.now + 30))
        .is_err());
    let (request, mut challenge) = f.request(
        Operation::Redeem,
        ProofPurpose::Authorize,
        1,
        None,
        f.now + 3600,
    );
    f.at_policy(f.now + 3600);
    assert!(f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(f.now + 3600))
        .is_err());
    assert!(!f.issuer.receipts.exists());
}

// Recreate each on-disk crash cut using synthetic files only. These writes do
// not expose a runtime fault-injection option, reset API or production bypass.
fn interrupted(f: &Fixture, cut: u8) -> EnrollmentReceipt {
    let old = DeviceRegistry::load(&f.issuer.config.registry).unwrap();
    let old_bytes = fs::read(&f.issuer.config.registry).unwrap();
    let old_floor = fs::read(registry::floor_path(&f.issuer.config.registry)).unwrap();
    let receipt = f.issue();
    let new = DeviceRegistry::load(&f.issuer.config.registry).unwrap();
    let new_floor = fs::read(registry::floor_path(&f.issuer.config.registry)).unwrap();
    let stored = f
        .issuer
        .receipt(&receipt.binding.request_id, &receipt.binding.profile_sha256)
        .unwrap()
        .unwrap();
    let pending = Pending {
        version: 1,
        predecessor_generation: old.generation,
        predecessor_sha256: hex::encode(registry::registry_digest(&old).unwrap()),
        successor: new.clone(),
        stored,
    };
    if cut < 3 {
        fs::write(&f.issuer.config.registry, old_bytes).unwrap();
    }
    if cut < 2 {
        fs::write(registry::floor_path(&f.issuer.config.registry), old_floor).unwrap();
    } else {
        fs::write(registry::floor_path(&f.issuer.config.registry), new_floor).unwrap();
    }
    if cut == 1 || cut == 2 {
        enrollment::write_private_new(
            &registry::pending_path(&f.issuer.config.registry),
            &serde_json::to_vec(&new).unwrap(),
        )
        .unwrap();
    }
    if cut < 4 {
        fs::remove_file(
            f.issuer
                .receipts
                .join(format!("{}.json", receipt.binding.request_id)),
        )
        .unwrap();
    }
    write_new(
        &registry::issuance_pending_path(&f.issuer.config.registry),
        &serialize(&pending, MAX_JOURNAL).unwrap(),
    )
    .unwrap();
    receipt
}

#[test]
fn every_publication_crash_cut_recovers_exact_receipt_and_blocks_other_mutations() {
    for cut in 0..=4 {
        let f = Fixture::new();
        let receipt = interrupted(&f, cut);
        assert!(DeviceRegistry::load(&f.issuer.config.registry).is_err());
        assert!(crate::devices::revoke(&f.issuer.config.registry, "device_a").is_err());
        assert!(crate::devices::refresh_registry(&f.issuer.config.registry, 900).is_err());
        let restarted = Issuer::open(&f.issuer.config).unwrap();
        let (unrelated, mut challenge) =
            f.request(Operation::Redeem, ProofPurpose::Receipt, 8, None, f.now + 1);
        assert!(restarted
            .exchange_with_clock(&unrelated, &mut challenge, || Ok(f.now + 1))
            .is_err());
        assert!(registry::issuance_pending_path(&f.issuer.config.registry).exists());
        let (request, mut challenge) =
            f.request(Operation::Redeem, ProofPurpose::Receipt, 1, None, f.now + 1);
        let replay = restarted
            .exchange_with_clock(&request, &mut challenge, || Ok(f.now + 1))
            .unwrap();
        assert_eq!(replay.certificate_pem, receipt.certificate_pem, "cut {cut}");
        let current = DeviceRegistry::load(&f.issuer.config.registry).unwrap();
        assert_eq!(current.generation, receipt.issued_generation);
        assert!(!registry::pending_path(&f.issuer.config.registry).exists());
        assert!(!registry::issuance_pending_path(&f.issuer.config.registry).exists());
        assert!(registry::floor_path(&f.issuer.config.registry).exists());
        assert!(f
            .issuer
            .config
            .registry
            .with_extension("json.lock")
            .exists());
    }
}

#[test]
fn expired_pending_can_finish_without_authorizing_and_operator_can_recover_without_request_key() {
    let f = Fixture::new();
    let receipt = interrupted(&f, 2);
    let (request, mut challenge) = f.request(
        Operation::Redeem,
        ProofPurpose::Receipt,
        1,
        None,
        f.now + 100,
    );
    assert!(f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(f.now + 100))
        .is_err());
    assert!(!registry::issuance_pending_path(&f.issuer.config.registry).exists());
    assert_eq!(
        DeviceRegistry::load(&f.issuer.config.registry)
            .unwrap()
            .generation,
        receipt.issued_generation
    );
    let f = Fixture::new();
    let receipt = interrupted(&f, 0);
    f.issuer.recover_pending().unwrap();
    assert_eq!(
        DeviceRegistry::load(&f.issuer.config.registry)
            .unwrap()
            .generation,
        receipt.issued_generation
    );
}

#[test]
fn quotas_are_bounded_and_invalid_requests_cannot_gc_or_create_state() {
    let mut f = Fixture::new();
    f.issuer.config.max_receipts = 1;
    let first = f.issue();
    f.at_policy(f.now + 60);
    let (request, mut challenge) = f.request(
        Operation::Renew,
        ProofPurpose::Authorize,
        2,
        Some(&first),
        f.now + 60,
    );
    assert_eq!(
        f.issuer
            .exchange_with_clock(&request, &mut challenge, || Ok(f.now + 60))
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn journal_symlinks_hardlinks_corruption_and_limits_fail_closed() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let f = Fixture::new();
    let path = registry::issuance_pending_path(&f.issuer.config.registry);
    symlink(&f.issuer.config.ca_key, &path).unwrap();
    assert!(Issuer::open(&f.issuer.config).is_err());
    fs::remove_file(&path).unwrap();
    fs::hard_link(&f.issuer.config.ca_key, &path).unwrap();
    assert!(Issuer::open(&f.issuer.config).is_err());
    fs::remove_file(&path).unwrap();
    enrollment::write_private_new(&path, b"{}").unwrap();
    assert!(Issuer::open(&f.issuer.config).is_err());
    let file = OpenOptions::new().write(true).open(&path).unwrap();
    file.set_len(MAX_JOURNAL + 1).unwrap();
    assert!(Issuer::open(&f.issuer.config).is_err());
    fs::remove_file(&path).unwrap();
    fs::set_permissions(&f.issuer.config.ca_key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Issuer::open(&f.issuer.config).is_err());
}

#[test]
fn startup_rejects_missing_registry_malformed_key_and_wrong_ca_key_without_mutations() {
    let f = Fixture::new();
    let before = fs::read(&f.issuer.config.registry).unwrap();
    let key = fs::read(&f.issuer.config.ca_key).unwrap();
    fs::write(&f.issuer.config.ca_key, b"invalid key").unwrap();
    assert!(Issuer::open(&f.issuer.config).is_err());
    let other = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    fs::write(&f.issuer.config.ca_key, other.serialize_pem()).unwrap();
    assert!(Issuer::open(&f.issuer.config).is_err());
    fs::write(&f.issuer.config.ca_key, key).unwrap();
    assert_eq!(fs::read(&f.issuer.config.registry).unwrap(), before);
    assert!(!f.issuer.receipts.exists());
    fs::remove_file(&f.issuer.config.registry).unwrap();
    assert!(Issuer::open(&f.issuer.config).is_err());
}

#[test]
fn pending_recovery_cannot_recreate_a_lost_floor_and_registry() {
    let f = Fixture::new();
    interrupted(&f, 0);
    fs::remove_file(&f.issuer.config.registry).unwrap();
    fs::remove_file(registry::floor_path(&f.issuer.config.registry)).unwrap();
    assert!(f.issuer.recover_pending().is_err());
    assert!(registry::issuance_pending_path(&f.issuer.config.registry).exists());
    assert!(!f.issuer.config.registry.exists());
    assert!(!registry::floor_path(&f.issuer.config.registry).exists());
}

#[test]
fn expired_receipts_are_collected_only_after_authorization_with_count_bounded_replacement() {
    let mut f = Fixture::new();
    f.issuer.config.max_receipts = 1;
    let first = f.issue();
    let receipt_path = f
        .issuer
        .receipts
        .join(format!("{}.json", first.binding.request_id));
    let now = f.now + 151;
    f.at_policy(now);
    let (request, mut challenge) =
        f.request(Operation::Redeem, ProofPurpose::Receipt, 9, None, now);
    assert!(f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(now))
        .is_err());
    assert!(receipt_path.exists());
    let token_path = f._dir.path().join("neighbor-token");
    crate::devices::invite(
        &f.issuer.config.registry,
        "device_b",
        &token_path,
        3600,
        now,
    )
    .unwrap();
    f.token = fs::read_to_string(token_path).unwrap();
    f.key = enrollment::generate_csr("device_b").unwrap();
    let (request, mut challenge) =
        f.request(Operation::Redeem, ProofPurpose::Authorize, 2, None, now);
    let issued = f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(now))
        .unwrap();
    assert_eq!(issued.device_id, "device_b");
    assert!(!receipt_path.exists());
    assert_eq!(fs::read_dir(&f.issuer.receipts).unwrap().count(), 1);
}

#[test]
fn historical_recovery_with_expired_ca_and_missing_signer_cannot_issue() {
    let mut f = Fixture::new();
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2021, 1, 1);
    let ca = params.self_signed(&ca_key).unwrap();
    // Reconstruct an issuance that happened when this synthetic CA was valid,
    // then a crash and restart years later after the signing key was removed.
    fs::write(&f.issuer.config.ca_cert, ca.pem()).unwrap();
    fs::write(&f.issuer.config.ca_key, ca_key.serialize_pem()).unwrap();
    f.now = rcgen::date_time_ymd(2020, 6, 1).unix_timestamp() as u64;
    // Construct historical test state, not an administrative renewal backwards
    // from the fixture's present-day policy (which must now be refused).
    {
        let tx = RegistryTransaction::begin(&f.issuer.config.registry).unwrap();
        let mut policy = tx.load().unwrap();
        policy.generation += 1;
        policy.validity = DeviceRegistry::new(f.now, 900).unwrap().validity;
        tx.save(&f.issuer.config.registry, &policy, false).unwrap();
    }
    let receipt = interrupted(&f, 2);
    assert!(
        Issuer::open(&f.issuer.config).is_err(),
        "normal startup rejects expired CA"
    );
    fs::remove_file(&f.issuer.config.ca_key).unwrap();
    let recovery = Issuer::open_recovery(&f.issuer.config).unwrap();
    let (request, mut challenge) = f.request(
        Operation::Redeem,
        ProofPurpose::Receipt,
        1,
        None,
        registry::unix_now().unwrap(),
    );
    assert!(recovery.exchange(&request, &mut challenge).is_err());
    recovery.recover_pending().unwrap();
    assert_eq!(
        DeviceRegistry::load(&f.issuer.config.registry)
            .unwrap()
            .generation,
        receipt.issued_generation
    );
    assert!(!registry::issuance_pending_path(&f.issuer.config.registry).exists());
    assert!(!f.issuer.config.ca_key.exists());
    assert!(Issuer::open(&f.issuer.config).is_err());
}

#[cfg(unix)]
#[test]
fn startup_publication_waits_for_os_lock_and_verified_new_floor() {
    use std::time::Duration;
    let f = Fixture::new();
    let transaction = RegistryTransaction::begin(&f.issuer.config.registry).unwrap();
    assert_eq!(
        DeviceRegistry::load(&f.issuer.config.registry)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    let mut successor = transaction.load().unwrap();
    successor.generation += 1;
    successor.invitations[0].consumed = true;
    let (send, receive) = std::sync::mpsc::channel();
    let config = f.issuer.config.clone();
    let worker = std::thread::spawn(move || send.send(Issuer::open(&config)).unwrap());
    assert!(
        receive.recv_timeout(Duration::from_millis(100)).is_err(),
        "authority startup must wait for the live publication, not exit or adopt the old snapshot"
    );
    transaction
        .save(&f.issuer.config.registry, &successor, false)
        .unwrap();
    drop(transaction);
    let issuer = receive
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
        .unwrap();
    worker.join().unwrap();
    let current = DeviceRegistry::load(&issuer.config.registry).unwrap();
    assert_eq!(current.generation, successor.generation);
    assert_eq!(
        registry::registry_digest(&current).unwrap(),
        registry::registry_digest(&successor).unwrap()
    );
    assert!(current.invitations[0].consumed);
    assert!(!issuer.receipts.exists(), "startup remains read-only");
}

#[cfg(unix)]
#[test]
fn startup_publication_deadline_and_attempt_bound_leave_state_unchanged() {
    use std::time::{Duration, Instant};
    let f = Fixture::new();
    let before = fs::read(&f.issuer.config.registry).unwrap();
    let floor = fs::read(registry::floor_path(&f.issuer.config.registry)).unwrap();
    let _transaction = RegistryTransaction::begin(&f.issuer.config.registry).unwrap();
    let started = Instant::now();
    let error = load_registry_for_startup(
        &f.issuer.config.registry,
        Duration::from_millis(70),
        Duration::from_millis(10),
        101,
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert!(started.elapsed() >= Duration::from_millis(70));
    assert!(started.elapsed() < Duration::from_secs(2));
    let started = Instant::now();
    let error = load_registry_for_startup(
        &f.issuer.config.registry,
        Duration::from_secs(5),
        Duration::from_secs(1),
        1,
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(fs::read(&f.issuer.config.registry).unwrap(), before);
    assert_eq!(
        fs::read(registry::floor_path(&f.issuer.config.registry)).unwrap(),
        floor
    );
    assert!(!f.issuer.receipts.exists());
    drop(_transaction);
    // A valid pair is not permission to overrun the original startup clock.
    assert_eq!(
        load_registry_for_startup(
            &f.issuer.config.registry,
            Duration::ZERO,
            Duration::from_millis(50),
            101
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::TimedOut
    );
}

#[cfg(unix)]
#[test]
fn startup_publication_never_retries_malformed_missing_or_wrong_floor() {
    use std::time::{Duration, Instant};
    let f = Fixture::new();
    let before = fs::read(&f.issuer.config.registry).unwrap();
    let floor = fs::read(registry::floor_path(&f.issuer.config.registry)).unwrap();
    fs::write(&f.issuer.config.registry, b"malformed registry").unwrap();
    let started = Instant::now();
    assert_eq!(
        load_registry_for_startup(
            &f.issuer.config.registry,
            Duration::from_secs(5),
            Duration::from_secs(1),
            101
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::InvalidData
    );
    assert!(started.elapsed() < Duration::from_millis(500));
    assert!(Issuer::open(&f.issuer.config).is_err());
    let mut wrong = serde_json::from_slice::<DeviceRegistry>(&before).unwrap();
    wrong.generation += 1;
    fs::write(
        &f.issuer.config.registry,
        serde_json::to_vec(&wrong).unwrap(),
    )
    .unwrap();
    let started = Instant::now();
    assert_eq!(
        load_registry_for_startup(
            &f.issuer.config.registry,
            Duration::from_secs(5),
            Duration::from_secs(1),
            101
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::InvalidData
    );
    assert!(started.elapsed() < Duration::from_millis(500));
    fs::remove_file(&f.issuer.config.registry).unwrap();
    let started = Instant::now();
    assert_eq!(
        load_registry_for_startup(
            &f.issuer.config.registry,
            Duration::from_secs(5),
            Duration::from_secs(1),
            101
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::NotFound
    );
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(
        fs::read(registry::floor_path(&f.issuer.config.registry)).unwrap(),
        floor
    );
    assert!(!f.issuer.receipts.exists());
}

#[cfg(unix)]
#[test]
fn startup_publication_rechecks_floor_and_issuance_barrier_after_lock_release() {
    use std::time::Duration;
    for pending_journal in [false, true] {
        let f = Fixture::new();
        let before = fs::read(&f.issuer.config.registry).unwrap();
        let floor = fs::read(registry::floor_path(&f.issuer.config.registry)).unwrap();
        let transaction = RegistryTransaction::begin(&f.issuer.config.registry).unwrap();
        let (send, receive) = std::sync::mpsc::channel();
        let path = f.issuer.config.registry.clone();
        let worker = std::thread::spawn(move || {
            send.send(load_registry_for_startup(
                &path,
                Duration::from_secs(2),
                Duration::from_millis(10),
                201,
            ))
            .unwrap()
        });
        assert!(receive.recv_timeout(Duration::from_millis(50)).is_err());
        if pending_journal {
            write_new(
                &registry::issuance_pending_path(&f.issuer.config.registry),
                b"{}",
            )
            .unwrap();
        } else {
            let mut wrong = serde_json::from_slice::<DeviceRegistry>(&before).unwrap();
            wrong.generation += 1;
            fs::write(
                &f.issuer.config.registry,
                serde_json::to_vec(&wrong).unwrap(),
            )
            .unwrap();
        }
        drop(transaction);
        assert_eq!(
            receive
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        worker.join().unwrap();
        let started = std::time::Instant::now();
        assert!(Issuer::open(&f.issuer.config).is_err());
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(
            fs::read(registry::floor_path(&f.issuer.config.registry)).unwrap(),
            floor
        );
        assert!(!f.issuer.receipts.exists());
        if pending_journal {
            assert_eq!(fs::read(&f.issuer.config.registry).unwrap(), before);
            assert!(registry::issuance_pending_path(&f.issuer.config.registry).exists());
        }
    }
}

#[test]
fn startup_publication_preserves_authenticated_pending_recovery_semantics() {
    let f = Fixture::new();
    let receipt = interrupted(&f, 2);
    let registry_before = fs::read(&f.issuer.config.registry).unwrap();
    let floor_before = fs::read(registry::floor_path(&f.issuer.config.registry)).unwrap();
    let journal_before =
        fs::read(registry::issuance_pending_path(&f.issuer.config.registry)).unwrap();
    let issuer = Issuer::open(&f.issuer.config).unwrap();
    let recovery = Issuer::open_recovery(&f.issuer.config).unwrap();
    assert!(!issuer.recovery_only);
    assert!(recovery.recovery_only);
    assert_eq!(
        fs::read(&f.issuer.config.registry).unwrap(),
        registry_before
    );
    assert_eq!(
        fs::read(registry::floor_path(&f.issuer.config.registry)).unwrap(),
        floor_before
    );
    assert_eq!(
        fs::read(registry::issuance_pending_path(&f.issuer.config.registry)).unwrap(),
        journal_before
    );
    let (unrelated, mut challenge) =
        f.request(Operation::Redeem, ProofPurpose::Receipt, 8, None, f.now + 1);
    assert!(issuer
        .exchange_with_clock(&unrelated, &mut challenge, || Ok(f.now + 1))
        .is_err());
    assert!(recovery
        .exchange_with_clock(&unrelated, &mut challenge, || Ok(f.now + 1))
        .is_err());
    recovery.recover_pending().unwrap();
    let current = DeviceRegistry::load(&f.issuer.config.registry).unwrap();
    assert_eq!(current.generation, receipt.issued_generation);
    assert_eq!(
        current.devices[0].certificate_sha256,
        receipt.certificate_sha256
    );
}

fn other_ca() -> (String, String) {
    other_ca_with(&rcgen::PKCS_ED25519)
}

fn other_ca_with(algorithm: &'static rcgen::SignatureAlgorithm) -> (String, String) {
    let key = KeyPair::generate_for(algorithm).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    (params.self_signed(&key).unwrap().pem(), key.serialize_pem())
}

fn renew_as(
    fixture: &Fixture,
    profile: &str,
    predecessor: &EnrollmentReceipt,
    now: u64,
) -> (ExchangeRequest, ConnectionChallenge) {
    let binding = RequestBinding {
        operation: Operation::Renew,
        request_id: hex::encode([9u8; 32]),
        profile_sha256: profile.to_owned(),
        csr_sha256: hex::encode(Sha256::digest(fixture.key.csr_pem.as_bytes())),
        predecessor_sha256: Some(predecessor.certificate_sha256.clone()),
    };
    let challenge = ConnectionChallenge::new(now).unwrap();
    let signature = sign_proof(
        fixture.key.private_key_pem.as_bytes(),
        &challenge.message(),
        &binding,
        ProofPurpose::Authorize,
        now,
    )
    .unwrap();
    (
        ExchangeRequest {
            binding,
            purpose: ProofPurpose::Authorize,
            csr_pem: fixture.key.csr_pem.clone(),
            signature: hex::encode(signature),
            predecessor_signature: None,
            invitation: None,
            predecessor_certificate_pem: Some(predecessor.certificate_pem.clone()),
        },
        challenge,
    )
}

#[test]
fn same_ca_profile_transition_restricts_predecessor_to_due_renewal_and_replay() {
    use aegis_core::secure_channel::ca_transition::ProfileTransition;

    let fixture = Fixture::new();
    let first = fixture.issue();
    let old_profile = fixture.issuer.config.profile_sha256.clone();
    let new_profile = "cd".repeat(32);
    let ca = fs::read(&fixture.issuer.config.ca_cert).unwrap();
    let key = aegis_core::secret_file::read(&fixture.issuer.config.ca_key, 64 * 1024).unwrap();
    let when = fixture.now + 60;
    let statement = ProfileTransition::sign(
        &ca,
        &key,
        &old_profile,
        &new_profile,
        fixture.now,
        when + 1,
        when,
    )
    .unwrap();
    let path = fixture._dir.path().join("profile-transition.json");
    enrollment::write_private_new(&path, &serde_json::to_vec(&statement).unwrap()).unwrap();

    let mut successor = fixture.issuer.config.clone();
    successor.profile_sha256 = new_profile.clone();
    successor.receipt_namespace = Some(new_profile);
    successor.profile_transition = Some(path);
    fixture.at_policy(when);
    let issuer = Issuer::open(&successor).unwrap();
    // The predecessor used the legacy unnamespaced receipt directory; its
    // exact receipt still replays under the new profile namespace.
    let old_challenge = ConnectionChallenge::new(when).unwrap();
    let old_request = ExchangeRequest {
        binding: first.binding.clone(),
        purpose: ProofPurpose::Receipt,
        csr_pem: fixture.key.csr_pem.clone(),
        signature: hex::encode(
            sign_proof(
                fixture.key.private_key_pem.as_bytes(),
                &old_challenge.message(),
                &first.binding,
                ProofPurpose::Receipt,
                when,
            )
            .unwrap(),
        ),
        predecessor_signature: None,
        invitation: None,
        predecessor_certificate_pem: None,
    };
    let mut old_challenge = old_challenge;
    let old_replay = issuer
        .exchange_with_clock(&old_request, &mut old_challenge, || Ok(when))
        .unwrap();
    assert_eq!(old_replay.certificate_sha256, first.certificate_sha256);
    assert_eq!(old_replay.binding.profile_sha256, old_profile);
    assert_eq!(
        enrollment::validate_device_certificate_public(
            &old_replay.device_id,
            old_replay.certificate_pem.as_bytes(),
            &ca,
            when,
        )
        .unwrap()
        .fingerprint,
        first.certificate_sha256,
    );
    let old_receipt_path = issuer
        .legacy_receipts()
        .join(format!("{}.json", first.binding.request_id));
    let old_receipt_bytes = fs::read(&old_receipt_path).unwrap();
    // Even a colliding ID in the successor namespace must not shadow the
    // predecessor's exact retained receipt.
    ensure_directory(&issuer.receipts).unwrap();
    let current_receipt_path = issuer
        .receipts
        .join(format!("{}.json", first.binding.request_id));
    let mut collision: StoredReceipt = serde_json::from_slice(&old_receipt_bytes).unwrap();
    collision.receipt.binding.profile_sha256 = successor.profile_sha256.clone();
    enrollment::write_private_new(
        &current_receipt_path,
        &serde_json::to_vec(&collision).unwrap(),
    )
    .unwrap();
    let mut collision_challenge = ConnectionChallenge::new(when).unwrap();
    let collision_request = ExchangeRequest {
        binding: first.binding.clone(),
        purpose: ProofPurpose::Receipt,
        csr_pem: fixture.key.csr_pem.clone(),
        signature: hex::encode(
            sign_proof(
                fixture.key.private_key_pem.as_bytes(),
                &collision_challenge.message(),
                &first.binding,
                ProofPurpose::Receipt,
                when,
            )
            .unwrap(),
        ),
        predecessor_signature: None,
        invitation: None,
        predecessor_certificate_pem: None,
    };
    assert_eq!(
        issuer
            .exchange_with_clock(&collision_request, &mut collision_challenge, || Ok(when))
            .unwrap()
            .certificate_sha256,
        first.certificate_sha256
    );
    fs::remove_file(&current_receipt_path).unwrap();
    let mut forged: StoredReceipt = serde_json::from_slice(&old_receipt_bytes).unwrap();
    forged.receipt.binding.profile_sha256 = "ef".repeat(32);
    fs::write(&old_receipt_path, serde_json::to_vec(&forged).unwrap()).unwrap();
    let mut forged_challenge = ConnectionChallenge::new(when).unwrap();
    let forged_request = ExchangeRequest {
        binding: first.binding.clone(),
        purpose: ProofPurpose::Receipt,
        csr_pem: fixture.key.csr_pem.clone(),
        signature: hex::encode(
            sign_proof(
                fixture.key.private_key_pem.as_bytes(),
                &forged_challenge.message(),
                &first.binding,
                ProofPurpose::Receipt,
                when,
            )
            .unwrap(),
        ),
        predecessor_signature: None,
        invitation: None,
        predecessor_certificate_pem: None,
    };
    assert!(issuer
        .exchange_with_clock(&forged_request, &mut forged_challenge, || Ok(when))
        .is_err());
    fs::write(&old_receipt_path, old_receipt_bytes).unwrap();
    let before = fs::read(&successor.registry).unwrap();
    let (wrong_request, mut wrong_challenge) = renew_as(&fixture, &"ef".repeat(32), &first, when);
    assert!(issuer
        .exchange_with_clock(&wrong_request, &mut wrong_challenge, || Ok(when))
        .is_err());
    assert_eq!(fs::read(&successor.registry).unwrap(), before);

    let (expired_request, mut expired_challenge) =
        renew_as(&fixture, &old_profile, &first, when + 1);
    assert!(issuer
        .exchange_with_clock(&expired_request, &mut expired_challenge, || Ok(when + 1))
        .is_err());
    assert_eq!(fs::read(&successor.registry).unwrap(), before);

    // A fresh, due predecessor renewal must fail before publication if the
    // successor namespace already owns the same request ID. There is no old
    // receipt for this ID to replay.
    let mut successor_collision: StoredReceipt =
        serde_json::from_slice(&fs::read(&old_receipt_path).unwrap()).unwrap();
    successor_collision.receipt.binding.request_id = hex::encode([9u8; 32]);
    successor_collision.receipt.binding.profile_sha256 = successor.profile_sha256.clone();
    let renewal_collision_path = issuer
        .receipts
        .join(format!("{}.json", hex::encode([9u8; 32])));
    let collision_bytes = serde_json::to_vec(&successor_collision).unwrap();
    enrollment::write_private_new(&renewal_collision_path, &collision_bytes).unwrap();
    let floor_path = registry::floor_path(&successor.registry);
    let floor_before = fs::read(&floor_path).unwrap();
    let pending_path = registry::issuance_pending_path(&successor.registry);
    let pending_before = fs::read(&pending_path).ok();
    let (blocked_request, mut blocked_challenge) = renew_as(&fixture, &old_profile, &first, when);
    assert!(issuer
        .exchange_with_clock(&blocked_request, &mut blocked_challenge, || Ok(when))
        .is_err());
    assert_eq!(fs::read(&successor.registry).unwrap(), before);
    assert_eq!(fs::read(&floor_path).unwrap(), floor_before);
    assert_eq!(fs::read(&pending_path).ok(), pending_before);
    assert_eq!(fs::read(&renewal_collision_path).unwrap(), collision_bytes);
    assert!(!issuer
        .legacy_receipts()
        .join(format!("{}.json", blocked_request.binding.request_id))
        .exists());
    assert_eq!(
        DeviceRegistry::load(&successor.registry).unwrap().devices[0].certificate_sha256,
        first.certificate_sha256,
    );
    fs::remove_file(&renewal_collision_path).unwrap();

    let (request, mut challenge) = renew_as(&fixture, &old_profile, &first, when);
    let renewed = issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(when))
        .unwrap();
    assert_eq!(renewed.binding.profile_sha256, old_profile);
    assert_eq!(fs::read(&successor.ca_cert).unwrap(), ca);
    let (replay_request, mut replay_challenge) = renew_as(&fixture, &old_profile, &first, when);
    let replay = issuer
        .exchange_with_clock(&replay_request, &mut replay_challenge, || Ok(when))
        .unwrap();
    assert_eq!(replay.certificate_sha256, renewed.certificate_sha256);
    assert_eq!(replay.certificate_pem, renewed.certificate_pem);
    assert_eq!(replay.binding.profile_sha256, old_profile);
    assert_eq!(
        enrollment::validate_device_certificate_public(
            &replay.device_id,
            replay.certificate_pem.as_bytes(),
            &ca,
            when,
        )
        .unwrap()
        .fingerprint,
        renewed.certificate_sha256,
    );
}

#[test]
fn issuer_refuses_v2_transition_to_unreleased_browser_identity_before_boot() {
    use aegis_core::secure_channel::ca_transition::ProfileTransition;

    let fixture = Fixture::new();
    let ca = fs::read(&fixture.issuer.config.ca_cert).unwrap();
    let key = aegis_core::secret_file::read(&fixture.issuer.config.ca_key, 64 * 1024).unwrap();
    let next_profile = "cd".repeat(32);
    let now = fixture.now;
    let transition = ProfileTransition::sign_with_browser_id(
        &ca,
        &key,
        &fixture.issuer.config.profile_sha256,
        &next_profile,
        "chrome-158.0.8127.18-unqualified",
        now,
        now + 3600,
        now,
    )
    .unwrap();
    let path = fixture
        ._dir
        .path()
        .join("unsupported-browser-transition.json");
    enrollment::write_private_new(&path, &serde_json::to_vec(&transition).unwrap()).unwrap();
    let unsupported_path = path.clone();
    let mut successor = fixture.issuer.config.clone();
    successor.profile_sha256 = next_profile.clone();
    successor.receipt_namespace = Some(next_profile);
    successor.profile_transition = Some(path);
    let registry_before = fs::read(&successor.registry).unwrap();
    assert!(Issuer::open(&successor).is_err());
    assert_eq!(fs::read(&successor.registry).unwrap(), registry_before);

    // A signed ID that is actually present in the release catalog remains
    // eligible for the existing same-CA renewal path.
    let known = ProfileTransition::sign_with_browser_id(
        &ca,
        &key,
        &fixture.issuer.config.profile_sha256,
        &successor.profile_sha256,
        aegis_chrome_profile::active_browser_profile_id(),
        now,
        now + 3600,
        now,
    )
    .unwrap();
    let path = fixture
        ._dir
        .path()
        .join("supported-browser-transition.json");
    enrollment::write_private_new(&path, &serde_json::to_vec(&known).unwrap()).unwrap();
    successor.profile_transition = Some(path);
    assert!(Issuer::open(&successor).is_ok());

    // A downgrade must still finish the exact authenticated journal that was
    // written before the catalog lost this ID. Recovery-only cannot issue a
    // new certificate or serve an enrollment request.
    let receipt = interrupted(&fixture, 2);
    successor.profile_transition = Some(unsupported_path);
    let recovery = Issuer::open_recovery(&successor).unwrap();
    assert!(recovery.recovery_only);
    recovery.recover_pending().unwrap();
    assert!(!registry::issuance_pending_path(&successor.registry).exists());
    assert_eq!(
        DeviceRegistry::load(&successor.registry)
            .unwrap()
            .generation,
        receipt.issued_generation
    );
    assert!(Issuer::open(&successor).is_err());
}

#[test]
fn old_profile_renews_onto_the_new_ca_only_inside_a_signed_transition() {
    renews_onto_the_successor_only_inside_a_signed_transition(
        &rcgen::PKCS_ED25519,
        &rcgen::PKCS_ED25519,
    );
}

/// The 8 November 2026 relay rotation: Ed25519 CA to an ECDSA P-256 successor.
#[test]
fn old_profile_renews_onto_an_ecdsa_p256_successor_ca() {
    renews_onto_the_successor_only_inside_a_signed_transition(
        &rcgen::PKCS_ED25519,
        &rcgen::PKCS_ECDSA_P256_SHA256,
    );
}

/// The next rotation: the ECDSA P-256 CA signs the transition to its successor.
#[test]
fn ecdsa_p256_predecessor_signs_the_transition_to_its_successor() {
    renews_onto_the_successor_only_inside_a_signed_transition(
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P256_SHA256,
    );
}

fn renews_onto_the_successor_only_inside_a_signed_transition(
    predecessor_algorithm: &'static rcgen::SignatureAlgorithm,
    successor_algorithm: &'static rcgen::SignatureAlgorithm,
) {
    let fixture = Fixture::with_ca_algorithm(predecessor_algorithm);
    let first = fixture.issue();
    let old_profile = fixture.issuer.config.profile_sha256.clone();
    let new_profile = "cd".repeat(32);
    let (successor_pem, successor_key) = other_ca_with(successor_algorithm);
    let successor_path = fixture._dir.path().join("successor-ca.pem");
    let successor_key_path = fixture._dir.path().join("successor-ca.key");
    enrollment::write_private_new(&successor_path, successor_pem.as_bytes()).unwrap();
    enrollment::write_private_new(&successor_key_path, successor_key.as_bytes()).unwrap();
    let predecessor_path = fixture.issuer.config.ca_cert.clone();
    let predecessor_pem = fs::read(&predecessor_path).unwrap();
    let predecessor_key =
        aegis_core::secret_file::read(&fixture.issuer.config.ca_key, 64 * 1024).unwrap();
    let when = fixture.now + 60;
    let statement = aegis_core::secure_channel::ca_transition::CaTransition::sign(
        &predecessor_pem,
        &predecessor_key,
        successor_pem.as_bytes(),
        &old_profile,
        &new_profile,
        fixture.now,
        fixture.now + 86400,
        when,
    )
    .unwrap();
    let statement_path = fixture._dir.path().join("ca-transition.json");
    enrollment::write_private_new(&statement_path, &serde_json::to_vec(&statement).unwrap())
        .unwrap();
    let mut rotated = fixture.issuer.config.clone();
    rotated.ca_cert = successor_path;
    rotated.profile_sha256 = new_profile.clone();
    rotated.ca_key = successor_key_path;
    fixture.at_policy(when);
    let registry_before = fs::read(&rotated.registry).unwrap();
    let plain = Issuer::open(&rotated).unwrap();
    let (request, mut challenge) = renew_as(&fixture, &old_profile, &first, when);
    let refused = match plain.exchange_with_clock(&request, &mut challenge, || Ok(when)) {
        Err(error) => error,
        Ok(_) => panic!("old profile renewal without a transition was issued"),
    };
    assert!(refused
        .to_string()
        .contains("issuer profile binding rejected"));
    assert_eq!(fs::read(&rotated.registry).unwrap(), registry_before);

    let mut flipped = statement.clone();
    let mut signature = flipped.signature.into_bytes();
    signature[0] = if signature[0] == b'a' { b'b' } else { b'a' };
    flipped.signature = String::from_utf8(signature).unwrap();
    let bad_path = fixture._dir.path().join("bad-transition.json");
    enrollment::write_private_new(&bad_path, &serde_json::to_vec(&flipped).unwrap()).unwrap();
    let mut bad = rotated.clone();
    bad.predecessor_ca_cert = Some(predecessor_path.clone());
    bad.ca_transition = Some(bad_path);
    match Issuer::open(&bad) {
        Err(error) => assert!(error.to_string().contains("issuer CA transition rejected")),
        Ok(_) => panic!("a bad CA transition was accepted"),
    }
    assert_eq!(fs::read(&rotated.registry).unwrap(), registry_before);

    let closed = aegis_core::secure_channel::ca_transition::CaTransition::sign(
        &predecessor_pem,
        &predecessor_key,
        successor_pem.as_bytes(),
        &old_profile,
        &new_profile,
        fixture.now + 10_000,
        fixture.now + 20_000,
        fixture.now + 10_000,
    )
    .unwrap();
    let closed_path = fixture._dir.path().join("closed-transition.json");
    enrollment::write_private_new(&closed_path, &serde_json::to_vec(&closed).unwrap()).unwrap();
    let mut waiting = rotated.clone();
    waiting.predecessor_ca_cert = Some(predecessor_path.clone());
    waiting.ca_transition = Some(closed_path);
    let waiting = Issuer::open(&waiting).unwrap();
    let (request, mut challenge) = renew_as(&fixture, &old_profile, &first, when);
    let refused = match waiting.exchange_with_clock(&request, &mut challenge, || Ok(when)) {
        Err(error) => error,
        Ok(_) => panic!("renewal outside the CA transition window was issued"),
    };
    assert!(refused
        .to_string()
        .contains("issuer profile binding rejected"));
    assert_eq!(fs::read(&rotated.registry).unwrap(), registry_before);

    let mut open = rotated.clone();
    open.predecessor_ca_cert = Some(predecessor_path);
    open.ca_transition = Some(statement_path);
    let issuer = Issuer::open(&open).unwrap();
    let (request, mut challenge) = renew_as(&fixture, &old_profile, &first, when);
    let renewed = issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(when))
        .unwrap();
    assert_eq!(renewed.device_id, "device_a");
    assert_eq!(renewed.binding.profile_sha256, old_profile);
    assert_ne!(renewed.certificate_sha256, first.certificate_sha256);
    let successor = fs::read(&open.ca_cert).unwrap();
    let issued = enrollment::validate_device_certificate_public(
        "device_a",
        renewed.certificate_pem.as_bytes(),
        &successor,
        when,
    )
    .unwrap();
    assert_eq!(issued.fingerprint, renewed.certificate_sha256);
    // The successor CA key signs the renewed device certificate.
    use rustls::pki_types::pem::PemObject;
    const ECDSA_WITH_SHA256: [u8; 10] =
        [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    let der = rustls::pki_types::CertificateDer::from_pem_slice(renewed.certificate_pem.as_bytes())
        .unwrap();
    assert_eq!(
        der.windows(ECDSA_WITH_SHA256.len())
            .any(|window| window == ECDSA_WITH_SHA256),
        successor_algorithm == &rcgen::PKCS_ECDSA_P256_SHA256
    );
    assert!(enrollment::validate_device_certificate_public(
        "device_a",
        renewed.certificate_pem.as_bytes(),
        &predecessor_pem,
        when,
    )
    .is_err());
    let previous = enrollment::validate_device_certificate_public(
        "device_a",
        first.certificate_pem.as_bytes(),
        &predecessor_pem,
        when,
    )
    .unwrap();
    assert_eq!(previous.public_key, issued.public_key);
    assert!(DeviceRegistry::load(&open.registry).is_ok());
    let (again, mut challenge) = renew_as(&fixture, &old_profile, &first, when);
    let replay = issuer
        .exchange_with_clock(&again, &mut challenge, || Ok(when))
        .unwrap();
    assert_eq!(replay.certificate_pem, renewed.certificate_pem);
}

#[test]
fn predecessor_receipt_directory_still_replays_the_old_certificate() {
    let fixture = Fixture::new();
    let first = fixture.issue();
    let old_profile = fixture.issuer.config.profile_sha256.clone();
    let new_profile = "cd".repeat(32);
    let (successor_pem, successor_key) = other_ca();
    let successor_path = fixture._dir.path().join("successor-ca.pem");
    let successor_key_path = fixture._dir.path().join("successor-ca.key");
    enrollment::write_private_new(&successor_path, successor_pem.as_bytes()).unwrap();
    enrollment::write_private_new(&successor_key_path, successor_key.as_bytes()).unwrap();
    let predecessor_path = fixture.issuer.config.ca_cert.clone();
    let predecessor_pem = fs::read(&predecessor_path).unwrap();
    let predecessor_key =
        aegis_core::secret_file::read(&fixture.issuer.config.ca_key, 64 * 1024).unwrap();
    let statement = aegis_core::secure_channel::ca_transition::CaTransition::sign(
        &predecessor_pem,
        &predecessor_key,
        successor_pem.as_bytes(),
        &old_profile,
        &new_profile,
        fixture.now,
        fixture.now + 86400,
        fixture.now + 10,
    )
    .unwrap();
    let statement_path = fixture._dir.path().join("ca-transition.json");
    enrollment::write_private_new(&statement_path, &serde_json::to_vec(&statement).unwrap())
        .unwrap();
    let retained = PathBuf::from(format!(
        "{}-{}",
        fixture.issuer.receipts.display(),
        old_profile
    ));
    fs::rename(&fixture.issuer.receipts, &retained).unwrap();
    let mut rotated = fixture.issuer.config.clone();
    rotated.ca_cert = successor_path;
    rotated.ca_key = successor_key_path;
    rotated.profile_sha256 = new_profile;
    rotated.predecessor_ca_cert = Some(predecessor_path);
    rotated.ca_transition = Some(statement_path);
    let issuer = Issuer::open(&rotated).unwrap();
    let binding = first.binding.clone();
    let now = fixture.now + 10;
    let challenge = ConnectionChallenge::new(now).unwrap();
    let signature = sign_proof(
        fixture.key.private_key_pem.as_bytes(),
        &challenge.message(),
        &binding,
        ProofPurpose::Receipt,
        now,
    )
    .unwrap();
    let request = ExchangeRequest {
        binding,
        purpose: ProofPurpose::Receipt,
        csr_pem: fixture.key.csr_pem.clone(),
        signature: hex::encode(signature),
        predecessor_signature: None,
        invitation: None,
        predecessor_certificate_pem: None,
    };
    let mut challenge = challenge;
    let replay = issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(now))
        .unwrap();
    assert_eq!(replay.certificate_pem, first.certificate_pem);
    enrollment::validate_device_certificate_public(
        "device_a",
        replay.certificate_pem.as_bytes(),
        &predecessor_pem,
        now,
    )
    .unwrap();
}

fn p256_renewal(
    fixture: &Fixture,
    predecessor: &EnrollmentReceipt,
    successor: &KeyPair,
    csr: &str,
    now: u64,
    request_id: u8,
    predecessor_signature: Option<Vec<u8>>,
) -> (ExchangeRequest, ConnectionChallenge) {
    let binding = RequestBinding {
        operation: Operation::Renew,
        request_id: hex::encode([request_id; 32]),
        profile_sha256: fixture.issuer.config.profile_sha256.clone(),
        csr_sha256: hex::encode(Sha256::digest(csr.as_bytes())),
        predecessor_sha256: Some(predecessor.certificate_sha256.clone()),
    };
    let challenge = ConnectionChallenge::new(now).unwrap();
    let successor_key = protocol::csr_public_key(csr).unwrap();
    let message = protocol::proof_transcript(
        &challenge.message(),
        &binding,
        ProofPurpose::Authorize,
        &successor_key,
        now,
    )
    .unwrap();
    let possession =
        protocol::sign_message(successor.serialize_pem().as_bytes(), &message).unwrap();
    (
        ExchangeRequest {
            binding,
            purpose: ProofPurpose::Authorize,
            csr_pem: csr.to_owned(),
            signature: hex::encode(possession),
            predecessor_signature: predecessor_signature.map(hex::encode),
            invitation: None,
            predecessor_certificate_pem: Some(predecessor.certificate_pem.clone()),
        },
        challenge,
    )
}

fn predecessor_over(
    key_pem: &str,
    request: &ExchangeRequest,
    challenge: &ConnectionChallenge,
    now: u64,
) -> String {
    let message = protocol::proof_transcript(
        &challenge.message(),
        &request.binding,
        request.purpose,
        &protocol::csr_public_key(&request.csr_pem).unwrap(),
        now,
    )
    .unwrap();
    hex::encode(protocol::sign_message(key_pem.as_bytes(), &message).unwrap())
}

#[test]
fn ed25519_renews_once_onto_p256_and_refuses_every_other_key_change() {
    let f = Fixture::new();
    let first = f.issue();
    let legacy_path = f
        .issuer
        .receipts
        .join(format!("{}.json", first.binding.request_id));
    let legacy_bytes = fs::read(&legacy_path).unwrap();
    assert!(!String::from_utf8(legacy_bytes.clone())
        .unwrap()
        .contains("algorithm"));
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct LegacyReceipt {
        version: u8,
        receipt: EnrollmentReceipt,
        public_key: String,
        invitation_sha256: Option<String>,
        retain_until_unix_secs: u64,
    }
    let legacy: LegacyReceipt = serde_json::from_slice(&legacy_bytes).unwrap();
    assert_eq!(legacy.version, 1);
    assert_eq!(legacy.public_key.len(), 64);
    f.at_policy(f.now + 60);
    let now = f.now + 60;
    let (mut same, mut challenge) = f.request(
        Operation::Renew,
        ProofPurpose::Authorize,
        4,
        Some(&first),
        now,
    );
    same.predecessor_signature = Some("ab".repeat(64));
    let before = fs::read(&f.issuer.config.registry).unwrap();
    assert!(f
        .issuer
        .exchange_with_clock(&same, &mut challenge, || Ok(now))
        .is_err());
    assert_eq!(fs::read(&f.issuer.config.registry).unwrap(), before);

    let successor = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = enrollment::csr_for_key("device_a", &successor.serialize_pem()).unwrap();
    let (request, mut challenge) = p256_renewal(&f, &first, &successor, &csr, now, 7, None);
    assert!(f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(now))
        .is_err());
    let (mut request, mut challenge) = p256_renewal(&f, &first, &successor, &csr, now, 7, None);
    let wrong_domain = protocol::sign_proof(
        f.key.private_key_pem.as_bytes(),
        &challenge.message(),
        &request.binding,
        ProofPurpose::Authorize,
        now,
    )
    .unwrap();
    request.predecessor_signature = Some(hex::encode(wrong_domain));
    assert!(f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(now))
        .is_err());
    assert_eq!(fs::read(&f.issuer.config.registry).unwrap(), before);

    let (mut request, mut challenge) = p256_renewal(&f, &first, &successor, &csr, now, 7, None);
    request.predecessor_signature = Some(predecessor_over(
        &f.key.private_key_pem,
        &request,
        &challenge,
        now,
    ));
    let renewed = f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(now))
        .unwrap();
    assert_ne!(renewed.certificate_sha256, first.certificate_sha256);
    let registry = DeviceRegistry::load(&f.issuer.config.registry).unwrap();
    assert!(registry.devices.iter().any(|device| {
        device.certificate_sha256 == renewed.certificate_sha256 && !device.revoked
    }));
    assert!(!registry
        .devices
        .iter()
        .any(|device| device.certificate_sha256 == first.certificate_sha256));
    let stored_bytes = fs::read(
        f.issuer
            .receipts
            .join(format!("{}.json", renewed.binding.request_id)),
    )
    .unwrap();
    let stored_text = String::from_utf8(stored_bytes.clone()).unwrap();
    assert!(stored_text.contains("\"algorithm\":\"ecdsa-p256\""));
    assert_eq!(stored_text.matches("\"public_key\"").count(), 1);
    assert!(serde_json::from_slice::<LegacyReceipt>(&stored_bytes).is_err());
    let mut stripped: serde_json::Value = serde_json::from_slice(&stored_bytes).unwrap();
    stripped.as_object_mut().unwrap().remove("algorithm");
    let stripped: StoredReceipt = serde_json::from_value(stripped).unwrap();
    assert!(f.issuer.validate_stored(&stripped).is_err());

    let mut challenge = ConnectionChallenge::new(now + 1).unwrap();
    let replay = ExchangeRequest {
        binding: renewed.binding.clone(),
        purpose: ProofPurpose::Receipt,
        csr_pem: csr.clone(),
        signature: hex::encode(
            protocol::sign_proof(
                successor.serialize_pem().as_bytes(),
                &challenge.message(),
                &renewed.binding,
                ProofPurpose::Receipt,
                now + 1,
            )
            .unwrap(),
        ),
        predecessor_signature: None,
        invitation: None,
        predecessor_certificate_pem: None,
    };
    assert_eq!(
        f.issuer
            .exchange_with_clock(&replay, &mut challenge, || Ok(now + 1))
            .unwrap()
            .certificate_sha256,
        renewed.certificate_sha256
    );

    f.at_policy(f.now + 120);
    let later = f.now + 120;
    let (same_p256, mut challenge) = p256_renewal(&f, &renewed, &successor, &csr, later, 8, None);
    let same_again = f
        .issuer
        .exchange_with_clock(&same_p256, &mut challenge, || Ok(later))
        .unwrap();
    f.at_policy(f.now + 180);
    let due_again = f.now + 180;
    let other = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let other_csr = enrollment::csr_for_key("device_a", &other.serialize_pem()).unwrap();
    let (other_request, mut challenge) =
        p256_renewal(&f, &same_again, &other, &other_csr, due_again, 9, None);
    assert!(f
        .issuer
        .exchange_with_clock(&other_request, &mut challenge, || Ok(due_again))
        .is_err());
    let back = enrollment::csr_for_key("device_a", &f.key.private_key_pem).unwrap();
    let mut binding = same_again.binding.clone();
    binding.request_id = hex::encode([10u8; 32]);
    binding.csr_sha256 = hex::encode(Sha256::digest(back.as_bytes()));
    binding.predecessor_sha256 = Some(same_again.certificate_sha256.clone());
    let mut challenge = ConnectionChallenge::new(due_again).unwrap();
    let backwards = ExchangeRequest {
        signature: hex::encode(
            protocol::sign_proof(
                f.key.private_key_pem.as_bytes(),
                &challenge.message(),
                &binding,
                ProofPurpose::Authorize,
                due_again,
            )
            .unwrap(),
        ),
        binding,
        purpose: ProofPurpose::Authorize,
        csr_pem: back,
        predecessor_signature: None,
        invitation: None,
        predecessor_certificate_pem: Some(same_again.certificate_pem.clone()),
    };
    assert!(f
        .issuer
        .exchange_with_clock(&backwards, &mut challenge, || Ok(due_again))
        .is_err());
}

#[tokio::test]
async fn ed25519_and_p256_leaves_lease_until_their_fingerprint_is_replaced_or_revoked() {
    let wall = registry::unix_now().unwrap();
    let started = wall.saturating_sub(60);
    let f = Fixture::with_policy_issued_at(started.saturating_sub(10));
    let (request, mut challenge) =
        f.request(Operation::Redeem, ProofPurpose::Authorize, 1, None, started);
    let issued = f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(started))
        .unwrap();
    let token_path = f._dir.path().join("device-b-token");
    crate::devices::invite(
        &f.issuer.config.registry,
        "device_b",
        &token_path,
        900,
        wall,
    )
    .unwrap();
    let token = fs::read_to_string(&token_path).unwrap();
    let p256 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = enrollment::csr_for_key("device_b", &p256.serialize_pem()).unwrap();
    let binding = RequestBinding {
        operation: Operation::Redeem,
        request_id: hex::encode([2u8; 32]),
        profile_sha256: f.issuer.config.profile_sha256.clone(),
        csr_sha256: hex::encode(Sha256::digest(csr.as_bytes())),
        predecessor_sha256: None,
    };
    let mut challenge = ConnectionChallenge::new(wall).unwrap();
    let p256_request = ExchangeRequest {
        binding: binding.clone(),
        purpose: ProofPurpose::Authorize,
        csr_pem: csr,
        signature: hex::encode(
            protocol::sign_proof(
                p256.serialize_pem().as_bytes(),
                &challenge.message(),
                &binding,
                ProofPurpose::Authorize,
                wall,
            )
            .unwrap(),
        ),
        predecessor_signature: None,
        invitation: Some(token),
        predecessor_certificate_pem: None,
    };
    let p256_issued = f
        .issuer
        .exchange_with_clock(&p256_request, &mut challenge, || Ok(wall))
        .unwrap();
    let (server, roots) = lease_server(&f);
    let watcher = server.start_registry_watcher().unwrap();
    let ed_client = lease_client(&roots, &issued.certificate_pem, &f.key.private_key_pem);
    let p256_client = lease_client(&roots, &p256_issued.certificate_pem, &p256.serialize_pem());
    lease(&server, &ed_client).await.unwrap();
    lease(&server, &p256_client).await.unwrap();

    let successor = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let successor_csr = enrollment::csr_for_key("device_a", &successor.serialize_pem()).unwrap();
    let (mut request, mut challenge) =
        p256_renewal(&f, &issued, &successor, &successor_csr, wall, 3, None);
    request.predecessor_signature = Some(predecessor_over(
        &f.key.private_key_pem,
        &request,
        &challenge,
        wall,
    ));
    let renewed = f
        .issuer
        .exchange_with_clock(&request, &mut challenge, || Ok(wall))
        .unwrap();
    drop(watcher);
    let server = reload_server(&f);
    let watcher = server.start_registry_watcher().unwrap();
    assert!(lease(
        &server,
        &lease_client(&roots, &issued.certificate_pem, &f.key.private_key_pem)
    )
    .await
    .is_err());
    lease(
        &server,
        &lease_client(&roots, &renewed.certificate_pem, &successor.serialize_pem()),
    )
    .await
    .unwrap();
    lease(&server, &p256_client).await.unwrap();
    crate::devices::revoke(&f.issuer.config.registry, "device_b").unwrap();
    drop(watcher);
    let server = reload_server(&f);
    let _watcher = server.start_registry_watcher().unwrap();
    assert!(lease(&server, &p256_client).await.is_err());
    lease(
        &server,
        &lease_client(&roots, &renewed.certificate_pem, &successor.serialize_pem()),
    )
    .await
    .unwrap();
}

fn lease_client(roots: &str, certificate: &str, key: &str) -> aegis_core::secure_channel::Client {
    aegis_core::secure_channel::Client::from_captured_pem(
        &aegis_core::secure_channel::ClientSettings {
            kx_floor: None,
            server_name: "origin.aegis.test".into(),
            server_ca: std::path::PathBuf::from("/unused-server-ca"),
            cert: std::path::PathBuf::from("/unused-device-cert"),
            key: std::path::PathBuf::from("/unused-device-key"),
        },
        roots.as_bytes(),
        certificate.as_bytes(),
        key.as_bytes(),
    )
    .unwrap()
}

fn reload_server(fixture: &Fixture) -> aegis_core::secure_channel::Server {
    let dir = fixture._dir.path();
    aegis_core::secure_channel::Server::load(&aegis_core::secure_channel::ServerSettings {
        kx_floor: None,
        cert: dir.join("server.pem"),
        key: dir.join("server.key"),
        client_ca: fixture.issuer.config.ca_cert.clone(),
        allowed_client_sha256: Vec::new(),
        device_registry: Some(fixture.issuer.config.registry.clone()),
        admission: Default::default(),
        handshake_timeout_ms: 2000,
        idle_timeout_ms: 2000,
    })
    .unwrap()
}

fn lease_server(fixture: &Fixture) -> (aegis_core::secure_channel::Server, String) {
    let dir = fixture._dir.path();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let mut params = CertificateParams::new(vec!["origin.aegis.test".into()]).unwrap();
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
    enrollment::write_private_new(dir.join("server.pem").as_path(), cert.pem().as_bytes()).unwrap();
    enrollment::write_private_new(
        dir.join("server.key").as_path(),
        key.serialize_pem().as_bytes(),
    )
    .unwrap();
    (
        aegis_core::secure_channel::Server::load(&aegis_core::secure_channel::ServerSettings {
            kx_floor: None,
            cert: dir.join("server.pem"),
            key: dir.join("server.key"),
            client_ca: fixture.issuer.config.ca_cert.clone(),
            allowed_client_sha256: Vec::new(),
            device_registry: Some(fixture.issuer.config.registry.clone()),
            admission: Default::default(),
            handshake_timeout_ms: 2000,
            idle_timeout_ms: 2000,
        })
        .unwrap(),
        ca.pem(),
    )
}

async fn lease(
    server: &aegis_core::secure_channel::Server,
    client: &aegis_core::secure_channel::Client,
) -> std::io::Result<()> {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let (connected, accepted) = tokio::join!(
        client.connect(client_io),
        server.accept_with_lease(server_io)
    );
    connected?;
    accepted.map(|_| ())
}
