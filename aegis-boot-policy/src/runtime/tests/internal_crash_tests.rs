use super::*;

#[test]
fn abrupt_death_at_each_internal_publication_step_keeps_a_retryable_owner() {
    let points = [
        ("created", 1),
        ("binary-written", 1),
        ("binary-file-synced", 1),
        ("publish-file-synced", 1),
        ("renamed", 1),
        ("directory-synced", 1),
        ("created", 2),
        ("owner-written", 1),
        ("owner-file-synced", 1),
        ("publish-file-synced", 2),
        ("renamed", 2),
        ("directory-synced", 2),
    ];
    for (label, ordinal) in points {
        let fixture = Fixture::new();
        fixture.put(state::GUARD, b"armed guard remains\n", 0o600);
        let source = fixture.source(&runtime_raw());
        let expected = hash(&source).unwrap();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            INTERNAL_TARGET.with(|slot| *slot.borrow_mut() = Some((label, ordinal, 0)));
            let exit = if fixture.provision(&source, &expected).is_ok() {
                0
            } else {
                3
            };
            unsafe { libc::_exit(exit) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert_eq!(status, 77 << 8, "{label} {ordinal}");
        assert_eq!(
            fs::read(fixture.path(state::GUARD)).unwrap(),
            b"armed guard remains\n"
        );
        fixture.provision(&source, &expected).unwrap();
        checked(&fixture.root()).unwrap();
    }
}

#[test]
fn abrupt_death_during_offline_restore_preserves_the_owner_and_retries() {
    for label in [
        "created",
        "binary-written",
        "binary-file-synced",
        "publish-file-synced",
        "renamed",
        "directory-synced",
    ] {
        let fixture = Fixture::new();
        fixture.put(state::GUARD, b"armed guard remains\n", 0o600);
        let source = fixture.source(&runtime_raw());
        let expected = hash(&source).unwrap();
        fixture.provision(&source, &expected).unwrap();
        let owner = fixture.owner_raw();
        fixture.put(&format!("{VAULT}/{expected}.elf"), b"corrupt", 0o500);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            INTERNAL_TARGET.with(|slot| *slot.borrow_mut() = Some((label, 1, 0)));
            let result = provision_with(
                &fixture.root(),
                source.as_raw_fd(),
                &expected,
                &fixture.owner_sha(),
                true,
                |_| Ok(()),
            );
            unsafe { libc::_exit(if result.is_ok() { 0 } else { 3 }) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert_eq!(status, 77 << 8, "{label}");
        assert_eq!(fixture.owner_raw(), owner);
        assert_eq!(
            fs::read(fixture.path(state::GUARD)).unwrap(),
            b"armed guard remains\n"
        );
        provision_with(
            &fixture.root(),
            source.as_raw_fd(),
            &expected,
            &fixture.owner_sha(),
            true,
            |_| Ok(()),
        )
        .unwrap();
        checked(&fixture.root()).unwrap();
    }
}
