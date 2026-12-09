//! Match the real Store's private-directory and published-file custody contract.
use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

#[tokio::test(start_paused = true)]
async fn ownserver_rotation2_fixture_matches_real_route_journal_writer_contract() {
    let dir = private_dir();
    let config = settings(dir.path());
    publish(&config, &plan(14));
    let uid = unsafe { libc::geteuid() };
    let directory = fs::metadata(dir.path()).unwrap();
    assert_eq!(directory.mode() & 0o7777, 0o700);
    assert_eq!(directory.uid(), uid);
    let plan_meta = fs::symlink_metadata(&config.plan_file).unwrap();
    assert!(plan_meta.is_file());
    assert_eq!(plan_meta.mode() & 0o7777, 0o644);
    assert_eq!(plan_meta.uid(), uid);
    assert_eq!(plan_meta.nlink(), 1);
    let mut store = store::Store::open(&config).unwrap();
    assert!(tick(&mut store, Instant::now(), 0).alias.is_some());
    for path in [
        &config.state_file,
        &config.state_file.with_extension("lock"),
    ] {
        let meta = fs::symlink_metadata(path).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert_eq!(meta.uid(), uid);
        assert_eq!(meta.nlink(), 1);
    }
    let journal: serde_json::Value =
        serde_json::from_slice(&fs::read(&config.state_file).unwrap()).unwrap();
    use sha2::{Digest, Sha256};
    assert_eq!(
        journal,
        serde_json::json!({
            "schema":"aegis.own-server.route-runtime.v1",
            "plan_sha256":hex::encode(Sha256::digest(fs::read(&config.plan_file).unwrap())),
            "last_wall":1000,"last_boot_secs":500,"dirty":false,"retired":false,
        })
    );
}

#[test]
fn ownserver_rotation2_public_or_group_accessible_state_directory_still_refuses() {
    for mode in [0o755, 0o750, 0o770] {
        let dir = private_dir();
        let config = settings(dir.path());
        publish(&config, &plan(14));
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
        // Writable ancestry is rejected by trusted_parent before Store's
        // stricter exact-0700 check handles read/execute-only group access.
        let kind = if mode & 0o022 != 0 {
            io::ErrorKind::InvalidInput
        } else {
            io::ErrorKind::PermissionDenied
        };
        assert!(matches!(store::Store::open(&config),Err(e) if e.kind()==kind));
        assert!(!config.state_file.exists());
        assert!(!config.state_file.with_extension("lock").exists());
    }
}

#[tokio::test(start_paused = true)]
async fn ownserver_rotation2_mutable_plan_and_nonprivate_journal_still_refuse() {
    let dir = private_dir();
    let config = settings(dir.path());
    publish(&config, &plan(14));
    let mut store = store::Store::open(&config).unwrap();
    fs::set_permissions(&config.plan_file, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(store
        .tick_with_clock(Instant::now(), unsafe { libc::geteuid() }, || panic!(
            "invalid plan custody must refuse before sampling"
        ))
        .is_err());
    assert!(!config.state_file.exists());
    fs::set_permissions(&config.plan_file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(tick(&mut store, Instant::now(), 0).alias.is_some());
    drop(store);
    fs::set_permissions(&config.state_file, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(
        matches!(store::Store::open(&config),Err(e) if e.kind()==io::ErrorKind::PermissionDenied)
    );
}

fn descriptor_path(fd: i32) -> Option<std::path::PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let mut buf = [0u8; 1024];
        // SAFETY: fd is a small integer we are probing; F_GETPATH writes a
        // NUL-terminated path into `buf` or returns -1.
        let rc = unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) };
        if rc != 0 {
            None
        } else {
            let bytes = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr().cast()) };
            use std::os::unix::ffi::OsStrExt;
            Some(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(
                bytes.to_bytes(),
            )))
        }
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = fd;
        None
    }
}

fn lock_descriptor(path: &std::path::Path) -> i32 {
    let want = std::fs::canonicalize(path).expect("lock path");
    for fd in 0..8192 {
        if descriptor_path(fd).as_deref() == Some(want.as_path()) {
            return fd;
        }
    }
    panic!("route owner lock descriptor not found");
}

fn assert_lock_cloexec(fd: i32) {
    // SAFETY: fd is the owner lock this test just opened.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(flags >= 0, "owner lock flags");
    assert_ne!(
        flags & libc::FD_CLOEXEC,
        0,
        "owner lock must already be close-on-exec; exec is not the leak"
    );
}

fn assert_owner_busy(config: &Settings) {
    match store::Store::open(config) {
        Err(error) => assert!(
            error
                .to_string()
                .contains("route state owner already active"),
            "{error}"
        ),
        Ok(extra) => {
            drop(extra);
            panic!("second route owner was admitted");
        }
    }
}

struct CloseFd(i32);

impl Drop for CloseFd {
    fn drop(&mut self) {
        // SAFETY: this is the duplicated owner descriptor the test opened.
        unsafe { libc::close(self.0) };
    }
}

struct ReleaseChild {
    pid: i32,
    release_fd: i32,
}

impl Drop for ReleaseChild {
    fn drop(&mut self) {
        let byte = [1u8; 1];
        // SAFETY: release_fd is the write end of the pipe the child reads,
        // and pid is that child. A missed wait is followed by SIGKILL.
        unsafe {
            libc::write(self.release_fd, byte.as_ptr().cast(), 1);
            libc::close(self.release_fd);
            let mut status = 0;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                let got = libc::waitpid(self.pid, &mut status, libc::WNOHANG);
                if got == self.pid || got < 0 {
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    libc::kill(self.pid, libc::SIGKILL);
                    libc::waitpid(self.pid, &mut status, 0);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
}

fn read_byte_until(fd: i32, pid: i32) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut got = [0u8; 1];
    // SAFETY: fd is the read end of the ready pipe. Non-blocking so a child
    // that never answers is killed instead of stalling the suite.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        assert!(flags >= 0, "ready pipe flags");
        assert_eq!(libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK), 0);
        loop {
            let n = libc::read(fd, got.as_mut_ptr().cast(), 1);
            if n > 0 {
                return;
            }
            if std::time::Instant::now() >= deadline {
                libc::kill(pid, libc::SIGKILL);
                let mut status = 0;
                libc::waitpid(pid, &mut status, 0);
                panic!("forked holder did not keep only the route lock");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

fn fork_holding_lock(lock_fd: i32) -> ReleaseChild {
    assert!((0..8192).contains(&lock_fd), "lock descriptor out of scan");
    let mut ready = [0i32; 2];
    let mut release = [0i32; 2];
    // SAFETY: pipe creates two fresh descriptors stored in the arrays.
    unsafe {
        assert_eq!(libc::pipe(ready.as_mut_ptr()), 0);
        assert_eq!(libc::pipe(release.as_mut_ptr()), 0);
    }
    // SAFETY: fork in this test; the child uses only close, write, read
    // and _exit so it does not run Rust destructors.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        unsafe {
            libc::close(ready[0]);
            libc::close(release[1]);
            let mut fd = 0i32;
            while fd < 8192 {
                if fd != lock_fd && fd != ready[1] && fd != release[0] {
                    libc::close(fd);
                }
                fd += 1;
            }
            let byte = [1u8; 1];
            libc::write(ready[1], byte.as_ptr().cast(), 1);
            libc::close(ready[1]);
            let mut got = [0u8; 1];
            while libc::read(release[0], got.as_mut_ptr().cast(), 1) < 0 {}
            libc::_exit(0);
        }
    }
    unsafe {
        libc::close(ready[1]);
        libc::close(release[0]);
    }
    read_byte_until(ready[0], pid);
    unsafe { libc::close(ready[0]) };
    ReleaseChild {
        pid,
        release_fd: release[1],
    }
}

#[test]
fn forked_child_descriptor_must_not_keep_route_owner() {
    let dir = private_dir();
    let config = settings(dir.path());
    let store = store::Store::open(&config).expect("owner");
    let lock_fd = lock_descriptor(&config.state_file.with_extension("lock"));
    assert_lock_cloexec(lock_fd);
    assert_owner_busy(&config);
    // FD_CLOEXEC does not run until exec. fork copies the descriptor first,
    // and that copy keeps the single flock after the parent closes its own.
    let _child = fork_holding_lock(lock_fd);
    drop(store);
    let reopened = store::Store::open(&config).unwrap_or_else(|error| {
        panic!("forked child still owns the route state after drop: {error}")
    });
    assert_owner_busy(&config);
    drop(reopened);
}

#[test]
fn duplicated_descriptor_must_not_keep_route_owner() {
    let dir = private_dir();
    let config = settings(dir.path());
    let store = store::Store::open(&config).expect("owner");
    let lock_fd = lock_descriptor(&config.state_file.with_extension("lock"));
    assert_lock_cloexec(lock_fd);
    // SAFETY: dup of the live owner descriptor. The duplicate shares the
    // flock reference the same way fork does, and is closed by CloseFd.
    let extra = unsafe { libc::dup(lock_fd) };
    assert!(extra >= 0, "dup");
    let _extra = CloseFd(extra);
    assert_owner_busy(&config);
    drop(store);
    let reopened = store::Store::open(&config).unwrap_or_else(|error| {
        panic!("duplicated descriptor still owns the route state after drop: {error}")
    });
    assert_owner_busy(&config);
    drop(reopened);
}
