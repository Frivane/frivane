//! Same-UID interference is outside the threat model, but must fail without cleanup.
use crate::{issue, path_hooks, public_config, rotate};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

type Snapshot = BTreeMap<PathBuf, (u64, u64, Vec<u8>)>;

fn snapshot(parent: &Path) -> Snapshot {
    std::fs::read_dir(parent)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let stat = path.symlink_metadata().unwrap();
            (
                path.clone(),
                (stat.dev(), stat.ino(), std::fs::read(path).unwrap()),
            )
        })
        .collect()
}

#[test]
fn issue_source_substitution_preserves_every_entry() {
    check_substitution("issue", "source");
}

#[test]
fn issue_destination_substitution_preserves_every_entry() {
    check_substitution("issue", "destination");
}

#[test]
fn lock_source_substitution_preserves_every_entry() {
    check_substitution("lock", "source");
}

#[test]
fn lock_destination_substitution_preserves_every_entry() {
    check_substitution("lock", "destination");
}

#[test]
fn rotation_source_substitution_preserves_every_entry() {
    check_substitution("rotate", "source");
}

#[test]
fn rotation_destination_substitution_preserves_every_entry() {
    check_substitution("rotate", "destination");
}

#[test]
fn rotation_parked_previous_substitution_preserves_every_entry() {
    check_substitution("rotate", "parked");
}

fn check_substitution(mode: &str, boundary: &str) {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("keys ' $() Ж");
    std::fs::create_dir(&parent).unwrap();
    let path = parent.join("keys.json");
    if mode != "lock" {
        issue(&path, "cover.test").unwrap();
        if mode == "issue" {
            std::fs::remove_file(&path).unwrap();
        } else {
            // A fresh lock must survive the later rotation mismatch too.
            std::fs::remove_file(path.with_extension("ech-lock")).unwrap();
        }
    }
    let destination = if mode == "lock" {
        path.with_extension("ech-lock")
    } else {
        path.clone()
    };
    let old = std::fs::read(&path).ok();
    let parent = path.parent().unwrap().to_owned();
    let changed = destination.clone();
    let captured = Rc::new(RefCell::new(None));
    let capture = Rc::clone(&captured);
    let point = match (mode, boundary) {
        ("rotate", "source") => "rename-replace",
        ("rotate", _) => "replace-exchanged",
        (_, "source") => "rename-new",
        _ => "new-renamed",
    };
    let source = boundary == "source";
    let parked = boundary == "parked";
    let message = RefCell::new(String::new());
    path_hooks::during(
        move |stage, name| {
            if stage != point {
                return;
            }
            let temporary = parent.join(name.unwrap().to_str().unwrap());
            let target = if source || parked {
                &temporary
            } else {
                &changed
            };
            std::fs::rename(target, parent.join("saved-generation")).unwrap();
            std::fs::write(target, b"substitute").unwrap();
            // Occupy the old staging name too: reverse RENAME_EXCL must not run.
            if !source && !parked && temporary != *target && !temporary.exists() {
                std::fs::write(&temporary, b"occupied staging").unwrap();
            }
            *capture.borrow_mut() = Some(snapshot(&parent));
        },
        || {
            let error = if mode == "rotate" {
                rotate(&path, 3600)
            } else {
                issue(&path, "cover.test")
            }
            .unwrap_err();
            let text = format!("{error:#}");
            *message.borrow_mut() = text;
        },
    );
    verify_preserved(
        path.parent().unwrap(),
        &captured,
        old.as_ref(),
        source,
        mode,
    );
    let message = message.into_inner();
    check_diagnostic(&message, mode, boundary, &destination);
    recover(&message, mode, boundary, &path, &destination);
}

fn check_diagnostic(message: &str, mode: &str, boundary: &str, destination: &Path) {
    for expected in [
        "no rollback or cleanup",
        "new generation dev=",
        "saved-generation",
        "Recovery:",
    ] {
        assert!(message.contains(expected), "{message}");
    }
    if boundary != "parked" {
        assert!(message.contains("mv -i --"), "{message}");
    }
    assert!(message.contains(destination.file_name().unwrap().to_str().unwrap()));
    if mode == "rotate" {
        assert!(message.contains("previous generation dev="), "{message}");
    }
}

fn recover(message: &str, mode: &str, boundary: &str, path: &Path, destination: &Path) {
    if let Some(command) = message.split("run in bash: ").nth(1) {
        let command = command.split(" ; then").next().unwrap();
        assert!(std::process::Command::new("bash")
            .arg("-c")
            .arg(command)
            .status()
            .unwrap()
            .success());
        if mode == "lock" {
            assert_eq!(std::fs::read(destination).unwrap(), b"ECH writer lock v1\n");
            issue(path, "cover.test").unwrap();
        } else {
            public_config(path).unwrap();
        }
    } else {
        assert_eq!(boundary, "parked");
        public_config(path).unwrap();
    }
}

fn verify_preserved(
    parent: &Path,
    captured: &RefCell<Option<Snapshot>>,
    old: Option<&Vec<u8>>,
    source: bool,
    mode: &str,
) {
    let after = snapshot(parent);
    let before = captured.borrow();
    let before = before.as_ref().expect("mutation hook was reached");
    // Before-syscall interference allows exactly the initial atomic rename;
    // neither that step nor later error unwinding may delete a generation.
    if source {
        let saved = parent.join("saved-generation");
        assert_eq!(after.get(&saved), before.get(&saved));
        assert_eq!(after.len(), before.len());
        assert!(after.values().any(|entry| entry.2 == b"substitute"));
    } else {
        assert_eq!(
            &after, before,
            "changed entries after detecting substitution"
        );
    }
    if let Some(old) = old {
        assert!(after.values().any(|entry| &entry.2 == old));
    }
    if mode == "lock" {
        assert!(after
            .values()
            .any(|entry| entry.2 == b"ECH writer lock v1\n"));
    } else {
        let (new, _) = after
            .iter()
            .find(|(_, entry)| {
                entry.2 != b"substitute"
                    && entry.2 != b"occupied staging"
                    && entry.2 != b"ECH writer lock v1\n"
                    && Some(&entry.2) != old
            })
            .expect("own new generation survived");
        public_config(new).unwrap();
    }
}

#[test]
fn pre_rename_process_exit_recovers_with_one_explicit_move() {
    for key in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.json");
        if key {
            issue(&path, "cover.test").unwrap();
            std::fs::remove_file(&path).unwrap();
        }
        crate::publication_race_tests::crash(&path, "rename-new", false);
        let staging = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(".ech-tmp-")
            })
            .unwrap();
        let destination = if key {
            path.clone()
        } else {
            path.with_extension("ech-lock")
        };
        let before = std::fs::read(&staging).unwrap();
        // Execute the documented recovery primitive, using exact private names.
        assert!(std::process::Command::new("mv")
            .arg("-i")
            .arg("--")
            .arg(&staging)
            .arg(&destination)
            .status()
            .unwrap()
            .success());
        assert_eq!(std::fs::read(&destination).unwrap(), before);
        assert_eq!(std::fs::metadata(&destination).unwrap().nlink(), 1);
        if key {
            public_config(&path).unwrap();
        } else {
            issue(&path, "cover.test").unwrap();
        }
    }
}
