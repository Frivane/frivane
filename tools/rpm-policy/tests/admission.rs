use aegis_rpm_policy::admission::*;

fn fixture() -> Evidence<'static> {
    let identity = Identity {
        name: "aegis-client",
        epoch: 0,
        version: "0.3.50",
        release: "1.el9",
        arch: "x86_64",
    };
    let process = Process {
        pid: 4210,
        start_ticks: 7001,
        boot_id: "fixture-boot",
    };
    let lock = Lock {
        process: process.clone(),
        device: (8, 1),
        inode: 702,
        path: "/var/lib/rpm/.rpm.lock",
        root_owned_regular: true,
        writable_by_others: false,
        posix_write_whole_file: true,
    };
    let digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    Evidence {
        expected: identity.clone(),
        installed: identity.clone(),
        signed_manifest_sha256: digest,
        signature: Signature {
            crypto_valid: true,
            fingerprint: "1111111111111111111111111111111111111111",
            artifact_sha256: digest,
        },
        pinned_fingerprint: "1111111111111111111111111111111111111111",
        transaction: process,
        lock_before: lock.clone(),
        lock_after: lock,
        reviewed_lock_path: "/var/lib/rpm/.rpm.lock",
        rpmdb_cookie_before: "fixture-cookie-1",
        rpmdb_cookie_after: "fixture-cookie-1",
        required_files: vec!["/usr/local/bin/aegis-client"],
        files: vec![OwnedFile {
            path: "/usr/local/bin/aegis-client",
            owners: vec![identity],
            verify_clean: true,
            root_owned_regular: true,
            mode: 0o755,
            sha256: digest,
            expected_sha256: digest,
        }],
        protected_predecessor: true,
        predecessor_handoff_verified: true,
    }
}

#[test]
fn reviewed_fixture_is_admitted() {
    assert_eq!(assess(&fixture()), Ok(()));
}

#[test]
fn exact_nevra_and_arch_are_required() {
    for field in 0..5 {
        let mut e = fixture();
        match field {
            0 => e.installed.epoch = 1,
            1 => e.installed.version = "0.3.49",
            2 => e.installed.release = "2.el9",
            3 => e.installed.arch = "aarch64",
            _ => e.installed.name = "aegis-server",
        }
        assert_eq!(assess(&e), Err(Refusal::Identity));
    }
}

#[test]
fn digest_only_unsigned_wrong_key_and_wrong_archive_refuse() {
    for field in 0..5 {
        let mut e = fixture();
        match field {
            0 => e.signature.crypto_valid = false,
            1 => e.signature.fingerprint = "2222222222222222222222222222222222222222",
            2 => {
                e.signature.artifact_sha256 =
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            }
            3 => e.pinned_fingerprint = "11111111",
            _ => e.signed_manifest_sha256 = "not-a-digest",
        }
        assert_eq!(assess(&e), Err(Refusal::Signature));
    }
}

#[test]
fn pid_reuse_boot_change_inode_swap_and_lock_release_refuse() {
    for field in 0..9 {
        let mut e = fixture();
        match field {
            0 => e.lock_after.process.pid += 1,
            1 => e.lock_after.process.start_ticks += 1,
            2 => e.lock_after.process.boot_id = "next-boot",
            3 => e.lock_after.inode += 1,
            4 => e.lock_after.device = (8, 2),
            5 => e.lock_before.posix_write_whole_file = false,
            6 => e.lock_before.writable_by_others = true,
            7 => e.lock_before.root_owned_regular = false,
            _ => e.reviewed_lock_path = "/var/lib/dpkg/lock-frontend",
        }
        assert_eq!(assess(&e), Err(Refusal::Lock));
    }
}

#[test]
fn rpmdb_change_refuses() {
    let mut e = fixture();
    e.rpmdb_cookie_after = "fixture-cookie-2";
    assert_eq!(assess(&e), Err(Refusal::DatabaseChanged));
}

#[test]
fn missing_foreign_and_multiple_owners_refuse() {
    for field in 0..3 {
        let mut e = fixture();
        match field {
            0 => e.files[0].owners.clear(),
            1 => e.files[0].owners[0].name = "aegis-server",
            _ => e.files[0].owners.push(e.expected.clone()),
        }
        assert_eq!(assess(&e), Err(Refusal::Ownership));
    }
}

#[test]
fn incomplete_duplicate_and_changed_files_refuse() {
    for field in 0..8 {
        let mut e = fixture();
        match field {
            0 => e.files.clear(),
            1 => e.files.push(e.files[0].clone()),
            2 => e.files[0].verify_clean = false,
            3 => e.files[0].root_owned_regular = false,
            4 => e.files[0].mode = 0o777,
            5 => e.files[0].mode = 0o4755,
            6 => e.files[0].sha256 = "different",
            _ => e.required_files.push(e.required_files[0]),
        }
        assert_eq!(assess(&e), Err(Refusal::Files));
    }
}

#[test]
fn old_monitor_without_handoff_refuses() {
    let mut e = fixture();
    e.predecessor_handoff_verified = false;
    assert_eq!(assess(&e), Err(Refusal::Handoff));
    e.protected_predecessor = false;
    assert_eq!(assess(&e), Ok(()));
}

#[test]
fn proc_locks_fixture_rejects_waiter_read_flock_and_partial_range() {
    let rows: Vec<_> = include_str!("fixtures/proc-locks.txt").lines().collect();
    assert!(matching_proc_lock(rows[0], 4210, (8, 1), 702));
    for line in &rows[1..] {
        assert!(!matching_proc_lock(line, 4210, (8, 1), 702));
    }
    assert!(!matching_proc_lock(rows[0], 4211, (8, 1), 702));
    assert!(!matching_proc_lock(rows[0], 4210, (8, 2), 702));
    assert!(!matching_proc_lock(rows[0], 4210, (8, 1), 703));
    assert!(!matching_proc_lock("", 4210, (8, 1), 702));
}

#[test]
fn stable_but_untrusted_lock_facts_refuse() {
    for field in 0..6 {
        let mut e = fixture();
        match field {
            0 => e.lock_before.root_owned_regular = false,
            1 => e.lock_before.writable_by_others = true,
            2 => e.lock_before.posix_write_whole_file = false,
            3 => e.lock_before.process.pid += 1,
            4 => e.lock_before.process.start_ticks += 1,
            _ => e.lock_before.process.boot_id = "other-boot",
        }
        e.lock_after = e.lock_before.clone();
        assert_eq!(assess(&e), Err(Refusal::Lock));
    }
}

#[test]
fn malformed_expected_identity_and_empty_cookie_refuse() {
    let mut e = fixture();
    e.expected.version = "../0.3.50";
    e.installed = e.expected.clone();
    assert_eq!(assess(&e), Err(Refusal::Identity));
    let mut e = fixture();
    e.rpmdb_cookie_before = "";
    e.rpmdb_cookie_after = "";
    assert_eq!(assess(&e), Err(Refusal::DatabaseChanged));
}
