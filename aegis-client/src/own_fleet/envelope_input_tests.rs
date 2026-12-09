use super::*;
use std::io::Cursor;

#[test]
fn file_and_stdin_share_one_bound_without_silently_truncating() {
    let bytes = vec![b'x'; MAX_ENVELOPE_BYTES];
    assert_eq!(read(None, Cursor::new(&bytes)).unwrap(), bytes);
    assert_eq!(
        read(Some(Path::new("-")), Cursor::new(&bytes)).unwrap(),
        bytes
    );
    let too_large = vec![b'x'; MAX_ENVELOPE_BYTES + 1];
    assert!(read(None, Cursor::new(&too_large)).is_err());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("received.txt");
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(read(Some(&path), Cursor::new(b"unused")).unwrap(), bytes);
    std::fs::write(&path, too_large).unwrap();
    assert!(read(Some(&path), Cursor::new(b"unused")).is_err());
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(read(Some(&link), Cursor::new(b"unused")).is_err());
    assert!(read(Some(dir.path()), Cursor::new(b"unused")).is_err());
}
