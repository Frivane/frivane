use aegis_rpm_policy::{
    boot::{
        cpio,
        pack::{self, Node},
    },
    Error,
};

fn node(path: &str, mode: u32, bytes: &[u8]) -> Node {
    Node {
        path: path.into(),
        mode,
        data: bytes.to_vec(),
    }
}

#[test]
fn canonical_archive_roundtrips_without_hardlinks_or_host_metadata() {
    let mut nodes = vec![
        node("/usr", 0o040755, b""),
        node("/init", 0o120777, b"usr/lib/systemd/systemd"),
        node("/usr/a", 0o100755, b"signed bytes"),
        node("/dev/console", 0o020600, b""),
    ];
    let a = pack::encode(&nodes).unwrap();
    nodes.reverse();
    assert_eq!(a, pack::encode(&nodes).unwrap());
    let entries = cpio::parse(&a).unwrap();
    assert_eq!(entries.len(), 4);
    assert_eq!(
        entries.iter().find(|e| e.path == "/usr/a").unwrap().data,
        b"signed bytes"
    );
}

#[test]
fn traversal_duplicate_device_and_directory_data_are_refused() {
    for n in [
        node("/../escape", 0o100644, b""),
        node("/dev/mem", 0o020600, b""),
        node("/usr", 0o040755, b"hidden"),
        node("/usr/a", 0o060600, b""),
    ] {
        assert!(pack::encode(&[n]).is_err());
    }
    let n = node("/usr/a", 0o100644, b"");
    assert_eq!(pack::encode(&[n.clone(), n]).unwrap_err(), Error::Format);
}

#[test]
fn excessive_names_and_embedded_link_nul_are_refused() {
    assert!(pack::encode(&[node(&format!("/{}", "a".repeat(4096)), 0o100644, b"")]).is_err());
    assert!(pack::encode(&[node("/init", 0o120777, b"usr/lib\0hidden")]).is_err());
}

#[test]
fn actual_dracut_character_devices_have_exact_major_minor_and_modes() {
    for path in ["/dev/kmsg", "/dev/null", "/dev/random", "/dev/urandom"] {
        let bytes = pack::encode(&[node(path, 0o020644, b"")]).unwrap();
        cpio::parse(&bytes).unwrap();
        let mut wrong = bytes.clone();
        wrong[86..94].copy_from_slice(b"00000002");
        assert_eq!(cpio::parse(&wrong).unwrap_err(), Error::Boot);
        assert!(pack::encode(&[node(path, 0o020666, b"")]).is_err());
    }
}

#[test]
fn raw_vendor_console_is_parseable_but_packer_requires_private_console_mode() {
    let mut bytes = pack::encode(&[node("/dev/console", 0o020600, b"")]).unwrap();
    bytes[14..22].copy_from_slice(format!("{:08x}", 0o020644).as_bytes());
    assert_eq!(cpio::parse(&bytes).unwrap()[0].mode, 0o020644);
    assert!(pack::encode(&[node("/dev/console", 0o020644, b"")]).is_err());
}
