use super::*;

#[test]
fn ownserver_rotation_timer_is_rust_root_local_and_has_no_restart_or_trust_bypass() {
    let (service, timer) = bodies();
    assert!(service.contains("User=root\n"));
    assert!(service.contains("ExecStart=/opt/aegis-own/bin/aegis-server own-server renew-leaf\n"));
    assert!(service.contains("TimeoutStartSec=45s\n"));
    assert!(service.contains("ProtectSystem=strict\n"));
    assert!(timer.contains("Unit=aegis-own-leaf-renewal.service\n"));
    assert!(timer.contains("Persistent=true\n"));
    for text in [service, timer] {
        assert!(!text.contains("python") && !text.contains("openssl") && !text.contains("restart"));
        assert!(!text.contains("recover-expired") && !text.contains("insecure"));
    }
    assert_eq!(timer_activation(true), &["enable", TIMER]);
    assert_eq!(timer_activation(false), &["enable", "--now", TIMER]);
    assert_eq!(SERVICE, "aegis-own-leaf-renewal.service");
    assert_eq!(TIMER, "aegis-own-leaf-renewal.timer");
}

/// On a server that has been up for two minutes the first run starts within
/// `RandomizedDelaySec` of the timer, while the installation may still hold
/// the operation lock: it finds the lock busy and fails. Nothing may keep the
/// later runs away.
#[test]
fn ownserver_a_run_lost_to_the_install_lock_is_repeated_by_the_calendar() {
    let (service, timer) = bodies();
    assert!(timer.contains("OnCalendar=*-*-* 0/6:00:00\n"));
    assert!(service.contains("Type=oneshot\n"));
    for keeps_away in ["RemainAfterExit", "StartLimit", "OnFailure", "Condition"] {
        assert!(!service.contains(keeps_away) && !timer.contains(keeps_away));
    }
}

/// The installed body of every server so far. A changed body would be refused
/// as "renewal unit differs" on the next update.
#[test]
fn ownserver_renewal_unit_stays_the_installed_one() {
    use sha2::{Digest, Sha256};
    let (service, timer) = bodies();
    assert_eq!(
        hex::encode(Sha256::digest(service.as_bytes())),
        "5164287374c81c5bbcd203424e3e7706bc4ff61bcb70ed293d2ee7384d1e5583"
    );
    assert_eq!(
        hex::encode(Sha256::digest(timer.as_bytes())),
        "1f94e124a5fceae6436acf2d5ea33192e3ea2876ee38ef799a9d6b4c10585cb9"
    );
}

/// RED: 226/NAMESPACE after a reboot on Ubuntu 26.04, `/run/aegis-own.lock`
/// was a required sandbox path that nothing created at boot.
#[test]
fn ownserver_every_run_path_of_the_sandbox_is_created_at_boot() {
    let (service, _) = bodies();
    let needed: Vec<&str> = service
        .lines()
        .filter_map(|line| line.strip_prefix("ReadWritePaths="))
        .flat_map(str::split_whitespace)
        .filter(|path| path.starts_with("/run"))
        .collect();
    assert_eq!(needed, ["/run/aegis-own.lock"]);
    for path in needed {
        let line = format!("f {path} 0600 root root - -");
        assert!(renewal_boot::BODY.lines().any(|known| known == line));
    }
    // Nothing else is created, removed or reopened at boot.
    assert_eq!(
        renewal_boot::BODY
            .lines()
            .filter(|line| !line.starts_with('#'))
            .count(),
        1
    );
}

#[test]
fn ownserver_boot_file_is_public_and_never_replaced() {
    use std::os::unix::fs::{symlink, MetadataExt};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let directory = root.join("tmpfiles.d");
    renewal_boot::ensure_directory(&directory).unwrap();
    assert_eq!(fs::metadata(&directory).unwrap().mode() & 0o777, 0o755);
    renewal_boot::ensure_directory(&directory).unwrap();
    let path = directory.join(renewal_boot::FILE);
    ensure_file(&path, renewal_boot::BODY.as_bytes()).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), renewal_boot::BODY);
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o644);
    fs::write(&path, "f /run/other 0666 root root - -\n").unwrap();
    assert!(ensure_file(&path, renewal_boot::BODY.as_bytes()).is_err());
    fs::remove_file(&path).unwrap();
    symlink("/nonexistent", &path).unwrap();
    assert!(ensure_file(&path, renewal_boot::BODY.as_bytes()).is_err());
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
}

#[test]
fn ownserver_boot_file_removal_keeps_everything_it_did_not_write() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let directory = root.join("tmpfiles.d");
    renewal_boot::ensure_directory(&directory).unwrap();
    let path = directory.join(renewal_boot::FILE);
    assert!(!renewal_boot::remove(&path).unwrap());
    let write = || ensure_file(&path, renewal_boot::BODY.as_bytes()).unwrap();
    write();
    assert!(renewal_boot::remove(&path).unwrap());
    assert!(fs::symlink_metadata(&path).is_err());
    let kept = |why: &str| {
        assert!(renewal_boot::remove(&path).is_err(), "{why}");
        assert!(fs::symlink_metadata(&path).is_ok(), "{why}");
    };
    for mode in [0o666, 0o664, 0o600, 0o755, 0o4644] {
        write();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        kept("mode");
        fs::remove_file(&path).unwrap();
    }
    write();
    fs::hard_link(&path, directory.join("second")).unwrap();
    kept("hard link");
    fs::remove_file(&path).unwrap();
    symlink(directory.join("second"), &path).unwrap();
    kept("link");
    fs::remove_file(&path).unwrap();
    fs::remove_file(directory.join("second")).unwrap();
    fs::write(&path, "f /run/foreign-application 0644 root root - -\n").unwrap();
    kept("foreign body");
    fs::remove_file(&path).unwrap();
    let name = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o644) }, 0);
    kept("fifo, and no wait for a writer");
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    kept("directory");
    fs::remove_dir(&path).unwrap();
    write();
    symlink(&directory, root.join("alias")).unwrap();
    assert!(renewal_boot::remove(&root.join("alias").join(renewal_boot::FILE)).is_err());
    kept_file(&path);
}

fn kept_file(path: &Path) {
    assert_eq!(fs::read_to_string(path).unwrap(), renewal_boot::BODY);
}
