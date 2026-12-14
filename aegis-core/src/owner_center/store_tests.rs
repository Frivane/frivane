use super::{Error, OwnerKey, OwnerKeyStore, PrivateFileStore};

#[test]
fn private_file_store_adds_once_and_reads_back() {
    let directory = tempfile::tempdir().unwrap();
    let store = PrivateFileStore::new(directory.path()).unwrap();
    let group = OwnerKey::generate().unwrap().group_id().unwrap();
    assert!(store.load(&group).unwrap().is_none());
    store.insert_new(&group, b"first").unwrap();
    assert_eq!(store.insert_new(&group, b"second"), Err(Error::Exists));
    assert_eq!(store.load(&group).unwrap().unwrap().as_slice(), b"first");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = directory
            .path()
            .join(format!("owner-{}.key", group.as_str()));
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn private_file_store_needs_an_absolute_directory() {
    assert_eq!(
        PrivateFileStore::new(std::path::Path::new("relative")).err(),
        Some(Error::Store("owner_key_directory_not_absolute"))
    );
}

#[cfg(unix)]
#[test]
fn private_file_store_refuses_a_group_readable_key_file() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    let store = PrivateFileStore::new(directory.path()).unwrap();
    let group = OwnerKey::generate().unwrap().group_id().unwrap();
    store.insert_new(&group, b"secret").unwrap();
    let path = directory
        .path()
        .join(format!("owner-{}.key", group.as_str()));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(
        store.load(&group).err(),
        Some(Error::Store("owner_key_file_unreadable"))
    );
}
