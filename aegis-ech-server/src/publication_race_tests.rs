//! Publication-boundary substitutions and process exits without destructors.
use crate::{issue, path_hooks, public_config, rotate};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;

#[test]
fn last_inspection_substitution_never_reports_a_missing_generation() {
    for mode in ["issue", "lock", "rotate"] {
        for kind in ["regular", "symlink", "directory"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("keys.json");
            let rotation = mode == "rotate";
            if mode != "lock" {
                issue(&path, "cover.test").unwrap();
                if !rotation {
                    std::fs::remove_file(&path).unwrap();
                }
            }
            let lock = path.with_extension("ech-lock");
            let lock_before = std::fs::read(&lock).ok();
            let before = std::fs::read(&path).ok();
            let parent = dir.path().to_owned();
            let point = if rotation {
                "rename-replace"
            } else {
                "rename-new"
            };
            path_hooks::during(
                move |stage, name| {
                    if stage == point {
                        let source = parent.join(name.unwrap().to_str().unwrap());
                        std::fs::remove_file(&source).unwrap();
                        if kind == "regular" {
                            std::fs::write(&source, b"substitute").unwrap();
                            std::fs::set_permissions(
                                &source,
                                std::fs::Permissions::from_mode(0o600),
                            )
                            .unwrap();
                        } else if kind == "directory" {
                            std::fs::create_dir(&source).unwrap();
                        } else {
                            symlink(parent.join("absent"), &source).unwrap();
                        }
                    }
                },
                || {
                    let result = if rotation {
                        rotate(&path, 3600)
                    } else {
                        issue(&path, "cover.test")
                    };
                    assert!(result.is_err(), "published a pin for an absent generation");
                },
            );
            let destination = if mode == "lock" { &lock } else { &path };
            assert!(destination.symlink_metadata().is_ok());
            if rotation {
                assert!(std::fs::read_dir(dir.path())
                    .unwrap()
                    .any(|entry| { std::fs::read(entry.unwrap().path()).ok() == before }));
            }
            if mode != "lock" {
                assert_eq!(std::fs::read(&lock).ok(), lock_before);
            }
            assert!(!dir.path().join("absent").exists());
        }
    }
}

#[test]
fn interrupted_publication_child() {
    let Some(path) = std::env::var_os("ECH_TEST_CRASH_PATH") else {
        return;
    };
    let point = std::env::var("ECH_TEST_CRASH_POINT").unwrap();
    let rotation = std::env::var_os("ECH_TEST_CRASH_ROTATE").is_some();
    path_hooks::during(
        move |stage, _| {
            if stage == point {
                std::process::exit(73);
            }
        },
        || {
            let path = Path::new(&path);
            if rotation {
                rotate(path, 3600).unwrap();
            } else {
                issue(path, "cover.test").unwrap();
            }
        },
    );
    panic!("crash boundary was not reached");
}

pub(crate) fn crash(path: &Path, point: &str, rotation: bool) {
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child
        .args([
            "--exact",
            "publication_race_tests::interrupted_publication_child",
            "--nocapture",
        ])
        .env("ECH_TEST_CRASH_PATH", path)
        .env("ECH_TEST_CRASH_POINT", point);
    if rotation {
        child.env("ECH_TEST_CRASH_ROTATE", "1");
    }
    assert_eq!(child.status().unwrap().code(), Some(73));
}

#[test]
fn atomic_new_publication_has_no_two_link_crash_state_and_can_retry() {
    for key in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.json");
        if key {
            issue(&path, "cover.test").unwrap();
            std::fs::remove_file(&path).unwrap();
        }
        crash(&path, "new-renamed", false);
        let published = if key {
            path.clone()
        } else {
            path.with_extension("ech-lock")
        };
        assert_eq!(std::fs::metadata(&published).unwrap().nlink(), 1);
        assert!(std::fs::read_dir(dir.path()).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".ech-tmp-")));
        if key {
            public_config(&path).unwrap();
            rotate(&path, 3600).unwrap();
        } else {
            issue(&path, "cover.test").unwrap();
        }
    }
}

#[test]
fn legacy_two_link_crash_names_the_alias_and_retry_after_removal_succeeds() {
    for key in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.json");
        issue(&path, "cover.test").unwrap();
        let published = if key {
            path.clone()
        } else {
            path.with_extension("ech-lock")
        };
        let alias = dir.path().join(".ech-tmp-00000000000000000000000000000001");
        std::fs::hard_link(&published, &alias).unwrap();
        if !key {
            std::fs::remove_file(&path).unwrap();
        }
        let error = if key {
            rotate(&path, 3600)
        } else {
            issue(&path, "cover.test")
        }
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains(alias.file_name().unwrap().to_str().unwrap()),
            "{message}"
        );
        assert!(message.contains("interrupted"), "{message}");
        std::fs::remove_file(&alias).unwrap();
        if key {
            rotate(&path, 3600).unwrap();
        } else {
            issue(&path, "cover.test").unwrap();
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}

#[test]
fn interrupted_exchange_keeps_complete_generation_and_allows_next_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    issue(&path, "cover.test").unwrap();
    let old = std::fs::read(&path).unwrap();
    crash(&path, "replace-exchanged", true);
    public_config(&path).unwrap();
    assert_ne!(std::fs::read(&path).unwrap(), old);
    let backup = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".ech-tmp-")
        })
        .unwrap();
    assert_eq!(std::fs::read(&backup).unwrap(), old);
    assert!(rotate(&path, 3600)
        .unwrap_err()
        .to_string()
        .contains("overlap"));
    // Expire only the synthetic predecessor; no wall-clock sleeps are needed.
    let mut ring: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    ring["previous"]["not_after"] = 1.into();
    std::fs::write(&path, serde_json::to_vec(&ring).unwrap()).unwrap();
    rotate(&path, 3600).unwrap();
}

#[test]
fn destination_is_checked_after_the_atomic_syscall() {
    for rotation in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.json");
        issue(&path, "cover.test").unwrap();
        if !rotation {
            std::fs::remove_file(&path).unwrap();
        }
        let before = std::fs::read(&path).ok();
        let changed = path.clone();
        let point = if rotation {
            "replace-exchanged"
        } else {
            "new-renamed"
        };
        path_hooks::during(
            move |stage, _| {
                if stage == point {
                    std::fs::remove_file(&changed).unwrap();
                    symlink("absent", &changed).unwrap();
                }
            },
            || {
                let result = if rotation {
                    rotate(&path, 3600)
                } else {
                    issue(&path, "cover.test")
                };
                assert!(result.is_err());
            },
        );
        assert_eq!(std::fs::read_link(&path).unwrap(), Path::new("absent"));
        if rotation {
            assert!(std::fs::read_dir(dir.path())
                .unwrap()
                .any(|entry| { std::fs::read(entry.unwrap().path()).ok() == before }));
        }
    }
}

#[test]
fn legacy_alias_diagnosis_does_not_follow_links_or_remove_unrelated_entries() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    issue(&path, "cover.test").unwrap();
    let original = std::fs::read(&path).unwrap();
    let alias = dir.path().join(".ech-tmp-00000000000000000000000000000001");
    let unrelated = dir.path().join(".ech-tmp-00000000000000000000000000000002");
    let link = dir.path().join(".ech-tmp-00000000000000000000000000000003");
    std::fs::hard_link(&path, &alias).unwrap();
    std::fs::write(&unrelated, &original).unwrap();
    symlink(&path, &link).unwrap();
    let error = format!("{:#}", rotate(&path, 3600).unwrap_err());
    assert!(error.contains(alias.file_name().unwrap().to_str().unwrap()));
    assert!(!error.contains(unrelated.file_name().unwrap().to_str().unwrap()));
    assert!(!error.contains(link.file_name().unwrap().to_str().unwrap()));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 5);
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert_eq!(std::fs::read(&unrelated).unwrap(), original);
    assert_eq!(std::fs::read_link(&link).unwrap(), path);
    std::fs::remove_file(&alias).unwrap();
    rotate(&path, 3600).unwrap();
    assert!(unrelated.exists());
    assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
}

#[test]
fn occupied_destination_at_the_rename_boundary_is_never_replaced() {
    for key in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.json");
        if key {
            issue(&path, "cover.test").unwrap();
            std::fs::remove_file(&path).unwrap();
        }
        let destination = if key {
            path.clone()
        } else {
            path.with_extension("ech-lock")
        };
        let changed = destination.clone();
        path_hooks::during(
            move |stage, _| {
                if stage == "rename-new" {
                    std::fs::write(&changed, b"occupied at syscall").unwrap();
                }
            },
            || assert!(issue(&path, "cover.test").is_err()),
        );
        assert_eq!(std::fs::read(&destination).unwrap(), b"occupied at syscall");
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1 + usize::from(key)
        );
    }
}
