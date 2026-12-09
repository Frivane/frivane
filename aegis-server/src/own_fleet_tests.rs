use super::*;

#[test]
fn server_reads_only_bounded_private_configuration_without_following_links() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("own-fleet.json");
    aegis_core::secret_file::write_private_new(&path, b"synthetic signed envelope").unwrap();
    assert_eq!(document(&path).unwrap(), b"synthetic signed envelope");
    std::fs::remove_file(&path).unwrap();
    aegis_core::secret_file::write_private_new(&path, &vec![0; 65_537]).unwrap();
    assert!(document(&path).is_err());
    #[cfg(unix)]
    {
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(dir.path().join("missing"), &path).unwrap();
        assert!(document(&path).is_err());
    }
}
