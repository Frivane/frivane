use super::*;
use std::os::unix::fs::symlink;

fn temp(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("gateway-{name}-{}", std::process::id()))
}

#[test]
fn marker_requires_regular_private_owned_file() {
    let path = temp("marker");
    let link = temp("link");
    let hard = temp("hard");
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    let uid = file.metadata().unwrap().uid();
    fs::write(&path, "{}").unwrap();
    assert_eq!(read_marker(path.to_str().unwrap(), uid).unwrap(), "{}");
    assert!(read_marker(path.to_str().unwrap(), uid + 1).is_err());
    symlink(&path, &link).unwrap();
    assert!(read_marker(link.to_str().unwrap(), uid).is_err());
    fs::hard_link(&path, &hard).unwrap();
    assert!(read_marker(path.to_str().unwrap(), uid).is_err());
    fs::remove_file(hard).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_marker(path.to_str().unwrap(), uid).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    file.set_len(4097).unwrap();
    assert!(read_marker(path.to_str().unwrap(), uid).is_err());
    fs::remove_file(link).unwrap();
    fs::remove_file(path).unwrap();
}

#[test]
fn lock_contention_has_a_deadline() {
    let path = temp("lock");
    let first = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    let second = File::open(&path).unwrap();
    lock_until(&first, Duration::from_secs(1)).unwrap();
    let start = Instant::now();
    assert!(lock_until(&second, Duration::from_millis(100)).is_err());
    assert!(start.elapsed() < Duration::from_secs(1));
    drop(first);
    lock_until(&second, Duration::from_secs(1)).unwrap();
    fs::remove_file(path).unwrap();
}
