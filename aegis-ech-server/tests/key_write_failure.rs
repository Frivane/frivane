#![cfg(unix)]
//! Disk-write failure must preserve a complete generation and its persistent lock.
use aegis_ech_server::{issue, rotate};

#[test]
fn limited_writer_child() {
    let Some(path) = std::env::var_os("ECH_TEST_LIMITED_WRITE_PATH") else {
        return;
    };
    let path = std::path::Path::new(&path);
    // SAFETY: this test is invoked in its own child process. The signal and
    // resource limit affect only that child, never the parallel test runner.
    unsafe {
        assert_ne!(libc::signal(libc::SIGXFSZ, libc::SIG_IGN), libc::SIG_ERR);
        let limit = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
    }
    let result = if std::env::var_os("ECH_TEST_LIMITED_ROTATION").is_some() {
        rotate(path, 3600)
    } else {
        issue(path, "cover.test")
    };
    assert!(result.is_err());
}

#[test]
fn failed_key_write_preserves_old_generation_and_leaves_no_temporary_files() {
    for rotation in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.json");
        let lock = path.with_extension("ech-lock");
        issue(&path, "cover.test").unwrap();
        if !rotation {
            std::fs::remove_file(&path).unwrap();
        }
        let before = std::fs::read(&path).ok();
        let lock_before = std::fs::read(&lock).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", "limited_writer_child", "--nocapture"])
            .env("ECH_TEST_LIMITED_WRITE_PATH", &path);
        if rotation {
            child.env("ECH_TEST_LIMITED_ROTATION", "1");
        }
        assert!(child.status().unwrap().success());
        assert_eq!(std::fs::read(&path).ok(), before);
        assert_eq!(std::fs::read(&lock).unwrap(), lock_before);
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1 + usize::from(rotation)
        );
    }
}
