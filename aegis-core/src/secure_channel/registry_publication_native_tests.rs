//! Real-file custody checks that the synthetic `Facts` unit tests cannot pin:
//! write-side caller/owner/group predicates, special mode bits and read-side roles.
use super::*;

const DELIVERED: &str = "registry.json";
const PRIVATE: &str = "registry.json.pending";

/// A real staging file in `mode`, or `None` when the kernel did not keep every bit.
fn staged(root: &Path, mode: u32) -> Option<tempfile::NamedTempFile> {
    let staging = tempfile::NamedTempFile::new_in(root).unwrap();
    staging
        .as_file()
        .set_permissions(fs::Permissions::from_mode(mode))
        .ok()?;
    let kept = staging.as_file().metadata().unwrap().mode() & 0o7777;
    (kept == mode).then_some(staging)
}

/// Setuid is always settable by the owner; setgid may be dropped for a non-member group.
fn staged_or_skip(root: &Path, mode: u32) -> Option<tempfile::NamedTempFile> {
    let staging = staged(root, mode);
    assert!(
        staging.is_some() || mode & 0o2000 != 0,
        "fixture mode {mode:o} was not kept"
    );
    staging
}

fn current(file: &File) -> u32 {
    file.metadata().unwrap().mode() & 0o7777
}

fn refuses_without_chmod(destination: &Path, staging: &tempfile::NamedTempFile, mode: u32) {
    let error = prepare_output(destination, staging.as_file()).unwrap_err();
    assert_eq!(
        error.kind(),
        io::ErrorKind::PermissionDenied,
        "{destination:?}"
    );
    assert_eq!(current(staging.as_file()), mode, "{destination:?} {mode:o}");
}

#[test]
fn ownserver_os07_publication_output_refuses_non_writer_caller_and_foreign_owner_or_group() {
    let temp = tempfile::tempdir().unwrap();
    let b = binding();
    let passing = Scene {
        root: temp.path().to_owned(),
        file_uid: b.writer_uid,
        file_gid: b.reader_gid,
        caller: b.writer_uid,
    };
    let refused = [
        Scene {
            caller: 0,
            ..passing.clone()
        },
        Scene {
            caller: 1002,
            ..passing.clone()
        },
        Scene {
            file_uid: 0,
            ..passing.clone()
        },
        Scene {
            file_uid: 1003,
            ..passing.clone()
        },
        Scene {
            file_gid: 2002,
            ..passing.clone()
        },
    ];
    for scene in refused {
        let _scope = OutputScope::with(scene);
        // Each start mode is one the role would change, so a skipped check shows as a chmod.
        for (name, start) in [(DELIVERED, 0o600), (PRIVATE, 0o640)] {
            let staging = staged(temp.path(), start).unwrap();
            refuses_without_chmod(&temp.path().join(name), &staging, start);
        }
    }
    // Control: the passing scene still publishes, so the refusals above are not vacuous.
    let _scope = OutputScope::with(passing);
    for (name, start, expected) in [(DELIVERED, 0o600, 0o640), (PRIVATE, 0o640, 0o600)] {
        let staging = staged(temp.path(), start).unwrap();
        prepare_output(&temp.path().join(name), staging.as_file()).unwrap();
        assert_eq!(current(staging.as_file()), expected, "{name}");
    }
}

#[test]
fn ownserver_os07_publication_output_refuses_setuid_and_setgid_real_files() {
    let temp = tempfile::tempdir().unwrap();
    let _scope = OutputScope::enter(temp.path());
    let mut setuid_cases = 0;
    for mode in [0o4600, 0o4640, 0o2600, 0o2640, 0o6640] {
        for name in [DELIVERED, PRIVATE] {
            let Some(staging) = staged_or_skip(temp.path(), mode) else {
                continue;
            };
            setuid_cases += usize::from(mode & 0o4000 != 0);
            refuses_without_chmod(&temp.path().join(name), &staging, mode);
        }
    }
    assert!(setuid_cases >= 4, "setuid fixtures must execute");
}

#[test]
fn ownserver_os07_publication_read_roles_use_real_file_mode_bits() {
    let temp = tempfile::tempdir().unwrap();
    let b = binding();
    let (writer, reader, operator) = ((1001, 2001), (1002, 2001), (0, 0));
    let cases = [
        (PRIVATE, 0o600, writer, true),
        (PRIVATE, 0o600, operator, true),
        (PRIVATE, 0o600, reader, false),
        (PRIVATE, 0o640, writer, false),
        (PRIVATE, 0o640, operator, false),
        (DELIVERED, 0o640, reader, true),
        (DELIVERED, 0o640, writer, true),
        (DELIVERED, 0o600, reader, false),
        (DELIVERED, 0o644, reader, false),
        (PRIVATE, 0o4600, writer, false),
        (DELIVERED, 0o4640, reader, false),
        (PRIVATE, 0o2600, writer, false),
        (DELIVERED, 0o2640, reader, false),
    ];
    let mut executed = 0;
    for (name, mode, (uid, gid), expected) in cases {
        let Some(staging) = staged_or_skip(temp.path(), mode) else {
            continue;
        };
        // Mode, type and link count are the kernel's; only the owner pair is synthetic.
        let mut file = super::super::facts(&staging.as_file().metadata().unwrap());
        file.uid = b.writer_uid;
        file.gid = b.reader_gid;
        let role = kind(&temp.path().join(name)).unwrap();
        assert_eq!(
            b.allows(&file, role, uid, gid),
            expected,
            "{name} {mode:o} read by {uid}:{gid}"
        );
        executed += 1;
    }
    assert!(executed >= 11, "real-file read cases must execute");
}
