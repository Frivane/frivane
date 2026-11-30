use super::*;
use std::os::unix::fs::symlink;

fn older_runtime() -> Vec<u8> {
    let mut old = runtime_raw();
    let length = crate::RUNTIME_PROTOCOL.len();
    while let Some(at) = old
        .windows(length)
        .position(|part| part == crate::RUNTIME_PROTOCOL.as_bytes())
    {
        old[at..at + length].copy_from_slice(b"aegis-boot-policy-runtime-v0");
    }
    old
}

#[test]
fn provision_is_idempotent_and_retained_copy_outlives_source() {
    let fixture = Fixture::new();
    let source = fixture.source(&runtime_raw());
    let hash = hash(&source).unwrap();
    fixture.provision(&source, &hash).unwrap();
    let before = fixture.owner_raw();
    fixture.provision(&source, &hash).unwrap();
    assert_eq!(fixture.owner_raw(), before);
    fs::remove_file(fixture.path("/source.elf")).unwrap();
    assert!(checked(&fixture.root()).is_ok());
}

#[test]
fn source_digest_old_binary_and_opt_in_refuse_before_any_vault_write() {
    let fixture = Fixture::new();
    let source = fixture.source(&runtime_raw());
    let before = fixture.owner_raw();
    assert!(fixture.provision(&source, &"a".repeat(64)).is_err());
    assert!(!fixture.path(VAULT).exists());
    assert_eq!(fixture.owner_raw(), before);
    assert!(provision(
        source.as_raw_fd(),
        &hash(&source).unwrap(),
        &fixture.owner_sha(),
        false
    )
    .is_err());
    assert!(restore(source.as_raw_fd(), &fixture.owner_sha(), false).is_err());
}

#[test]
fn an_authenticated_older_elf_generation_refuses_before_owner_transition() {
    let fixture = Fixture::new();
    let old = older_runtime();
    let source = fixture.source(&old);
    let sealed = execute::Prepared::seal(&source, &digest(&old)).unwrap();
    assert!(sealed.probe().is_err());
    let before = fixture.owner_raw();
    assert!(fixture.provision(&source, &digest(&old)).is_err());
    assert!(!fixture.path(VAULT).exists());
    assert_eq!(fixture.owner_raw(), before);
}

#[test]
fn a_valid_digest_and_marker_without_the_runtime_interface_do_not_authorize_transition() {
    let fixture = Fixture::new();
    let mut raw = older_runtime();
    raw.extend_from_slice(crate::RUNTIME_PROTOCOL.as_bytes());
    let source = fixture.source(&raw);
    let before = fixture.owner_raw();
    assert!(fixture.provision(&source, &hash(&source).unwrap()).is_err());
    assert!(!fixture.path(VAULT).exists());
    assert_eq!(fixture.owner_raw(), before);
}

#[test]
fn missing_or_busy_transaction_lock_does_not_create_a_replacement() {
    let fixture = Fixture::new();
    let source = fixture.source(&runtime_raw());
    let path = fixture.path(crate::lease::LOCKS[2]);
    fs::remove_file(&path).unwrap();
    assert!(fixture.provision(&source, &hash(&source).unwrap()).is_err());
    assert!(!path.exists() && !fixture.path(VAULT).exists());
    fixture.put(crate::lease::LOCKS[2], b"", 0o600);
    let lock = io::lock(&fixture.root()).unwrap();
    assert!(fixture.provision(&source, &hash(&source).unwrap()).is_err());
    drop(lock);
    assert!(fixture.provision(&source, &hash(&source).unwrap()).is_ok());
}

#[test]
fn source_link_mode_and_writable_descriptor_refuse() {
    let fixture = Fixture::new();
    let source = fixture.source(&runtime_raw());
    let hash = hash(&source).unwrap();
    fs::hard_link(fixture.path("/source.elf"), fixture.path("/link")).unwrap();
    assert!(fixture.provision(&source, &hash).is_err());
    fs::remove_file(fixture.path("/link")).unwrap();
    fs::set_permissions(
        fixture.path("/source.elf"),
        fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    assert!(fixture.provision(&source, &hash).is_err());
    fs::set_permissions(
        fixture.path("/source.elf"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let writable = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fixture.path("/source.elf"))
        .unwrap();
    assert!(fixture.provision(&writable, &hash).is_err());
    assert!(!fixture.path(VAULT).exists());
}

#[test]
fn vault_symlink_and_nonprivate_directory_refuse() {
    let fixture = Fixture::new();
    let source = fixture.source(&runtime_raw());
    symlink("missing", fixture.path(VAULT)).unwrap();
    assert!(fixture.provision(&source, &hash(&source).unwrap()).is_err());
    fs::remove_file(fixture.path(VAULT)).unwrap();
    fs::create_dir(fixture.path(VAULT)).unwrap();
    fs::set_permissions(fixture.path(VAULT), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(fixture.provision(&source, &hash(&source).unwrap()).is_err());
}

#[test]
fn each_real_publication_boundary_preserves_guard_and_allows_a_retry() {
    let points = [
        "validated",
        "directory",
        "binary-durable",
        "binary-published",
        "before-owner",
        "owner-published",
    ];
    for point in points {
        let fixture = Fixture::new();
        fixture.put(state::GUARD, b"armed guard is untouched\n", 0o600);
        let source = fixture.source(&runtime_raw());
        let hash = hash(&source).unwrap();
        let result = provision_with(
            &fixture.root(),
            source.as_raw_fd(),
            &hash,
            &fixture.owner_sha(),
            false,
            |at| {
                if at == point {
                    Err(stdio::Error::other("injected publication interruption"))
                } else {
                    Ok(())
                }
            },
        );
        assert!(result.is_err(), "{point}");
        assert_eq!(
            fs::read(fixture.path(state::GUARD)).unwrap(),
            b"armed guard is untouched\n"
        );
        if let Ok(mut entries) = fs::read_dir(fixture.path(VAULT)) {
            assert!(entries.all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".removal-runtime-")));
        }
        fixture.provision(&source, &hash).unwrap();
        assert!(checked(&fixture.root()).is_ok(), "{point}");
    }
}

#[test]
fn missing_corrupt_empty_or_different_copy_requires_exact_offline_restore() {
    for kind in ["missing", "corrupt", "empty"] {
        let fixture = Fixture::new();
        let raw = runtime_raw();
        let source = fixture.source(&raw);
        let hash = hash(&source).unwrap();
        fixture.provision(&source, &hash).unwrap();
        let path = fixture.path(&format!("{VAULT}/{hash}.elf"));
        if kind == "missing" {
            fs::remove_file(&path).unwrap();
        } else {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            let damaged: &[u8] = if kind == "empty" { b"" } else { b"corrupt" };
            fs::write(&path, damaged).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
        }
        assert!(checked(&fixture.root()).is_err(), "{kind}");
        provision_with(
            &fixture.root(),
            source.as_raw_fd(),
            &hash,
            &fixture.owner_sha(),
            true,
            |_| Ok(()),
        )
        .unwrap();
        assert!(checked(&fixture.root()).is_ok());
        let mut different = raw;
        different[4000] = 1;
        let other = fixture.source(&different);
        assert!(fixture.provision(&other, &digest(&different)).is_err());
    }
}

#[test]
fn replaced_owner_or_lock_during_publication_refuses_binding() {
    for target in [state::MANIFEST, crate::lease::LOCKS[2]] {
        let fixture = Fixture::new();
        let source = fixture.source(&runtime_raw());
        let hash = hash(&source).unwrap();
        let result = provision_with(
            &fixture.root(),
            source.as_raw_fd(),
            &hash,
            &fixture.owner_sha(),
            false,
            |at| {
                if at == "binary-published" {
                    fs::rename(
                        fixture.path(target),
                        fixture.path(&format!("{target}.retired")),
                    )?;
                    fixture.put(target, b"replacement", 0o600);
                }
                Ok(())
            },
        );
        assert!(result.is_err());
        assert!(!fixture
            .owner_raw()
            .windows(b"removal_runtime".len())
            .any(|w| w == b"removal_runtime"));
    }
}

#[test]
fn offline_restore_does_not_overwrite_a_replaced_or_linked_destination() {
    for link in [false, true] {
        let fixture = Fixture::new();
        let source = fixture.source(&runtime_raw());
        let hash = hash(&source).unwrap();
        fixture.provision(&source, &hash).unwrap();
        let path = format!("{VAULT}/{hash}.elf");
        fixture.put(&path, b"corrupt", 0o500);
        fixture.put("/foreign", b"unrelated contents", 0o500);
        let before = fixture.owner_raw();
        let result = provision_with(
            &fixture.root(),
            source.as_raw_fd(),
            &hash,
            &fixture.owner_sha(),
            true,
            |at| {
                if at == "binary-durable" {
                    fs::rename(fixture.path(&path), fixture.path(&format!("{path}.old")))?;
                    if link {
                        symlink(fixture.path("/foreign"), fixture.path(&path))?;
                    } else {
                        fixture.put(&path, b"different inode", 0o500);
                    }
                }
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(
            fs::read(fixture.path("/foreign")).unwrap(),
            b"unrelated contents"
        );
        assert_eq!(fixture.owner_raw(), before);
    }
}

#[test]
fn abrupt_process_exit_at_each_publication_boundary_keeps_a_resumable_owner() {
    use std::os::unix::fs::MetadataExt;
    for point in [
        "validated",
        "directory",
        "binary-durable",
        "binary-published",
        "before-owner",
        "owner-published",
    ] {
        let fixture = Fixture::new();
        let source = fixture.source(&runtime_raw());
        let expected = hash(&source).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "runtime::tests::store_tests::abrupt_child",
                "--test-threads=1",
            ])
            .env("AEGIS_TEST_CUSTODY_CRASH_ROOT", fixture.0.path())
            .env("AEGIS_TEST_CUSTODY_CRASH_POINT", point)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(86), "{point}");
        let target = fixture.path(&format!("{VAULT}/{expected}.elf"));
        if target.exists() {
            assert_eq!(target.metadata().unwrap().nlink(), 1, "{point}");
        }
        fixture.provision(&source, &expected).unwrap();
        assert!(checked(&fixture.root()).is_ok(), "{point}");
    }
}

#[test]
fn abrupt_child() {
    let Some(path) = std::env::var_os("AEGIS_TEST_CUSTODY_CRASH_ROOT") else {
        return;
    };
    let point = std::env::var("AEGIS_TEST_CUSTODY_CRASH_POINT").unwrap();
    let path = std::path::Path::new(&path);
    let root = Root::fixture(path);
    let source = File::open(path.join("source.elf")).unwrap();
    let expected = hash(&source).unwrap();
    let owner_sha = digest(&root.read(state::MANIFEST, 4 << 20).unwrap());
    let _ = provision_with(
        &root,
        source.as_raw_fd(),
        &expected,
        &owner_sha,
        false,
        |at| {
            if at == point {
                unsafe { libc::_exit(86) };
            }
            Ok(())
        },
    );
    unsafe { libc::_exit(99) };
}
