use super::*;

#[test]
fn envelope_file_output_is_private_and_never_overwrites_or_follows_links() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("envelope.txt");
    let mut stdout = Vec::new();
    write_envelope(Some(&path), "synthetic envelope\n", &mut stdout).unwrap();
    assert!(stdout.is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), b"synthetic envelope\n");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(write_envelope(Some(&path), "replacement", &mut stdout).is_err());
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(write_envelope(Some(&link), "replacement", &mut stdout).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"synthetic envelope\n");
    write_envelope(None, "stdout envelope\n", &mut stdout).unwrap();
    assert_eq!(stdout, b"stdout envelope\n");
}
