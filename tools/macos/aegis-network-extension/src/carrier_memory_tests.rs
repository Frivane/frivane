//! v46: the provider's carrier memory directory in its App Group container.
use super::*;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// A new canonical directory of this euid with `mode`, unique per call.
pub(crate) fn private_temp(name: &str, mode: u32) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let base = std::env::temp_dir().canonicalize().unwrap();
    // A reused pid can meet a directory a crashed earlier run left behind:
    // skip taken names instead of failing on them.
    let path = loop {
        let path = base.join(format!(
            "aegis-v46-carrier-memory-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => break path,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => panic!("{}: {error}", path.display()),
        }
    };
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

#[test]
fn the_directory_is_created_private_in_the_container_and_admitted_again() {
    let container = private_temp("create", 0o700);
    let dir = prepare_directory(&container, euid()).unwrap();
    assert_eq!(dir, container.join(DIRECTORY));
    let meta = std::fs::symlink_metadata(&dir).unwrap();
    assert!(meta.file_type().is_dir());
    assert_eq!(meta.mode() & 0o7777, 0o700);
    assert_eq!(meta.uid(), euid());
    assert!(admitted(&dir));
    // The next boot finds it and admits the same directory.
    assert_eq!(prepare_directory(&container, euid()).unwrap(), dir);
    assert_eq!(std::fs::symlink_metadata(&dir).unwrap().ino(), meta.ino());
    // Nothing else is created in the container.
    assert_eq!(std::fs::read_dir(&container).unwrap().count(), 1);
    std::fs::remove_dir_all(container).unwrap();
}

#[test]
fn a_link_a_file_or_a_shared_directory_in_its_place_is_refused() {
    // A link to a private directory elsewhere is never followed.
    let container = private_temp("link", 0o700);
    let elsewhere = private_temp("link-target", 0o700);
    symlink(&elsewhere, container.join(DIRECTORY)).unwrap();
    assert!(prepare_directory(&container, euid()).is_err());
    assert!(!admitted(&container.join(DIRECTORY)));
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    // A regular file of that name.
    let file = private_temp("file", 0o700);
    std::fs::write(file.join(DIRECTORY), b"x").unwrap();
    assert!(prepare_directory(&file, euid()).is_err());
    assert!(!admitted(&file.join(DIRECTORY)));
    assert_eq!(std::fs::read(file.join(DIRECTORY)).unwrap(), b"x");
    // A directory other users can read or write.
    let shared = private_temp("shared", 0o700);
    std::fs::create_dir(shared.join(DIRECTORY)).unwrap();
    std::fs::set_permissions(
        shared.join(DIRECTORY),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert!(prepare_directory(&shared, euid()).is_err());
    assert!(!admitted(&shared.join(DIRECTORY)));
    for dir in [container, elsewhere, file, shared] {
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn a_container_others_can_write_gets_no_memory_directory() {
    let container = private_temp("open-container", 0o777);
    assert!(prepare_directory(&container, euid()).is_err());
    assert!(!container.join(DIRECTORY).exists());
    // A relative or non-canonical container is refused before anything.
    assert!(prepare_directory(Path::new("relative"), euid()).is_err());
    assert!(prepare_directory(&container.join("..").join("x"), euid()).is_err());
    std::fs::remove_dir_all(container).unwrap();
}
