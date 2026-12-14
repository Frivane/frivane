use super::*;

#[test]
fn file_is_synced_before_rename_and_directory_after() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fingerprints.json");
    let mut steps = Vec::new();
    write_observed(&path, b"{}", 0o600, &mut |step| steps.push(step)).unwrap();
    assert_eq!(
        steps,
        [
            Step::Written,
            Step::FileSynced,
            Step::Renamed,
            Step::DirectorySynced
        ]
    );
    assert_eq!(fs::read(&path).unwrap(), b"{}");
}

#[test]
fn replaces_an_existing_file_and_leaves_no_temporary() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("result.json");
    fs::write(&path, b"old").unwrap();
    write(&path, b"new", 0o644).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"new");
    let names: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
    assert_eq!(names.len(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }
}

#[test]
fn failed_rename_keeps_the_old_file() {
    let dir = tempfile::tempdir().unwrap();
    // A directory in the way: rename over it fails, the old entry stays.
    let path = dir.path().join("invitation");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("keep"), b"x").unwrap();
    assert!(write(&path, b"secret", 0o600).is_err());
    assert!(path.join("keep").exists());
    let names: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
    assert_eq!(names.len(), 1, "temporary left behind");
}
