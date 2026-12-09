//! Synthetic same-UID substitutions between inspection and descriptor open.
use crate::{issue, path_hooks, rotate};
use std::os::unix::fs::symlink;

#[test]
fn destination_swapped_to_absent_lock_is_rejected_without_new_files() {
    for point in ["lock-open", "lock-publish"] {
        for rotation in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("keys.json");
            let lock = path.with_extension("ech-lock");
            if rotation {
                issue(&path, "cover.test").unwrap();
                std::fs::remove_file(&lock).unwrap();
            }
            let destination = path.clone();
            let target = lock.clone();
            path_hooks::during(
                move |stage, _| {
                    if stage == point {
                        if rotation {
                            std::fs::remove_file(&destination).unwrap();
                        }
                        symlink(&target, &destination).unwrap();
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
            assert_eq!(std::fs::read_link(&path).unwrap(), lock);
            assert!(!lock.exists(), "a refused writer left a new sidecar");
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        }
    }
}

#[test]
fn existing_key_swapped_to_symlink_before_open_is_never_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.json");
    issue(&path, "cover.test").unwrap();
    let lock = path.with_extension("ech-lock");
    std::fs::remove_file(&lock).unwrap();
    let target = dir.path().join("absent");
    let destination = path.clone();
    let replacement = target.clone();
    path_hooks::during(
        move |stage, _| {
            if stage == "key-open" {
                std::fs::remove_file(&destination).unwrap();
                symlink(&replacement, &destination).unwrap();
            }
        },
        || assert!(rotate(&path, 3600).is_err()),
    );
    assert_eq!(std::fs::read_link(&path).unwrap(), target);
    assert!(!target.exists());
    assert!(!lock.exists());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn lock_substitution_between_inspection_and_open_is_exclusive_and_nofollow() {
    for rotation in [false, true] {
        for existing in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("keys.json");
            let lock = path.with_extension("ech-lock");
            if rotation || existing {
                issue(&path, "cover.test").unwrap();
                if !rotation {
                    std::fs::remove_file(&path).unwrap();
                }
                if !existing {
                    std::fs::remove_file(&lock).unwrap();
                }
            }
            let before = std::fs::read(&path).ok();
            let changed = lock.clone();
            let target = dir.path().join("absent");
            let replacement = target.clone();
            path_hooks::during(
                move |stage, _| {
                    if stage == "lock-open" {
                        if existing {
                            std::fs::remove_file(&changed).unwrap();
                        }
                        symlink(&replacement, &changed).unwrap();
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
            assert_eq!(std::fs::read(&path).ok(), before);
            assert_eq!(std::fs::read_link(&lock).unwrap(), target);
            assert!(!target.exists());
            assert_eq!(
                std::fs::read_dir(dir.path()).unwrap().count(),
                1 + usize::from(rotation)
            );
        }
    }
}

#[test]
fn substituted_temporary_names_are_not_opened_or_unlinked() {
    for rotation in [false, true] {
        for stage in ["lock-temp-open", "temp-open"] {
            for kind in ["symlink", "directory", "regular"] {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("keys.json");
                let lock = path.with_extension("ech-lock");
                if rotation {
                    issue(&path, "cover.test").unwrap();
                    std::fs::remove_file(&lock).unwrap();
                }
                let before = std::fs::read(&path).ok();
                let parent = dir.path().to_owned();
                let target = parent.join("absent");
                let replacement = target.clone();
                let inserted = std::sync::Arc::new(std::sync::Mutex::new(None));
                let saved = inserted.clone();
                path_hooks::during(
                    move |point, name| {
                        if point == stage {
                            let leaf = name.unwrap().to_str().unwrap();
                            let entry = parent.join(leaf);
                            match kind {
                                "symlink" => symlink(&replacement, &entry).unwrap(),
                                "directory" => std::fs::create_dir(&entry).unwrap(),
                                "regular" => {
                                    std::fs::write(&entry, b"synthetic foreign entry").unwrap()
                                }
                                _ => unreachable!(),
                            }
                            *saved.lock().unwrap() = Some(entry);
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
                assert_eq!(std::fs::read(&path).ok(), before);
                assert!(!lock.exists());
                assert!(!target.exists());
                let inserted = inserted.lock().unwrap();
                let inserted = inserted.as_ref().unwrap();
                match kind {
                    "symlink" => assert_eq!(std::fs::read_link(inserted).unwrap(), target),
                    "directory" => assert!(inserted.is_dir()),
                    "regular" => {
                        assert_eq!(std::fs::read(inserted).unwrap(), b"synthetic foreign entry")
                    }
                    _ => unreachable!(),
                }
                assert_eq!(
                    std::fs::read_dir(dir.path()).unwrap().count(),
                    1 + usize::from(rotation)
                );
            }
        }
    }
}

#[test]
fn final_substitution_before_publication_preserves_substitute_and_cleans_new_files() {
    for rotation in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.json");
        let lock = path.with_extension("ech-lock");
        if rotation {
            issue(&path, "cover.test").unwrap();
            std::fs::remove_file(&lock).unwrap();
        }
        let destination = path.clone();
        let target = dir.path().join("absent");
        let replacement = target.clone();
        path_hooks::during(
            move |stage, _| {
                if stage == "publish" {
                    if rotation {
                        std::fs::remove_file(&destination).unwrap();
                    }
                    symlink(&replacement, &destination).unwrap();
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
        assert_eq!(std::fs::read_link(&path).unwrap(), target);
        assert!(!target.exists());
        assert!(!lock.exists());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}

#[test]
fn replaced_parent_path_cannot_redirect_descriptor_relative_writes() {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("keys");
    let moved = dir.path().join("moved");
    let other = dir.path().join("other");
    std::fs::create_dir(&parent).unwrap();
    std::fs::create_dir(&other).unwrap();
    let path = parent.join("keys.json");
    let changed = parent.clone();
    let pinned = moved.clone();
    let replacement = other.clone();
    path_hooks::during(
        move |stage, _| {
            if stage == "lock-open" {
                std::fs::rename(&changed, &pinned).unwrap();
                symlink(&replacement, &changed).unwrap();
            }
        },
        || {
            issue(&path, "cover.test").unwrap();
        },
    );
    assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
    assert!(crate::public_config(&moved.join("keys.json")).is_ok());
    assert_eq!(std::fs::read_dir(&moved).unwrap().count(), 2);
}

#[test]
fn a_different_regular_inode_cannot_pass_post_open_checks() {
    use std::os::unix::fs::PermissionsExt;
    for key in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.json");
        let lock = path.with_extension("ech-lock");
        issue(&path, "cover.test").unwrap();
        let changed = if key { path.clone() } else { lock.clone() };
        let bytes = std::fs::read(&changed).unwrap();
        let replacement = dir.path().join("replacement");
        std::fs::write(&replacement, &bytes).unwrap();
        std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o600)).unwrap();
        let target = changed.clone();
        path_hooks::during(
            move |stage, _| {
                if stage == if key { "key-open" } else { "lock-open" } {
                    std::fs::rename(&replacement, &target).unwrap();
                }
            },
            || assert!(rotate(&path, 3600).is_err()),
        );
        assert_eq!(std::fs::read(&changed).unwrap(), bytes);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}
