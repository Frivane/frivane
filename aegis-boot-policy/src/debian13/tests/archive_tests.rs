use super::super::fixtures as fixture;
use super::*;
const KERNEL: &str = "6.12.107+deb13-cloud-amd64";
fn nonce() -> String {
    "a".repeat(64)
}

fn prepared() -> (tempfile::TempDir, Host, BTreeMap<String, Entry>) {
    let (root, mut host) = fixture::host();
    let entries = prepare(
        &mut host,
        fixture::archive(),
        KERNEL,
        &nonce(),
        &fixture::gate(),
    )
    .unwrap();
    (root, host, entries)
}

#[test]
fn synthetic_catalog_archive_roles_roundtrip_and_parent_calls_only_rust_gates() {
    let (_root, mut host, entries) = prepared();
    let bytes = newc::encode(&entries).unwrap();
    let decoded = decode(&mut host, &bytes).unwrap();
    verify(&mut host, &decoded, KERNEL, &nonce(), &fixture::gate()).unwrap();
    let init = std::str::from_utf8(&entries["init"].data).unwrap();
    assert_eq!(init.matches("aegis-debian13 gate-cmdline").count(), 2);
    assert_eq!(
        init.matches("aegis-debian13 gate-late --generation")
            .count(),
        1
    );
    assert!(!init.contains("/usr/lib/aegis/"));
    assert!(!init.contains("for inittest"));
    assert!(init.contains("validate_init /sbin/init || aegis_debian13_hold"));
    let functions = std::str::from_utf8(&entries["scripts/functions"].data).unwrap();
    assert!(!functions.contains("sh -i"));
    assert!(functions.contains("while :; do /bin/sleep 3600 || :; done"));
    for name in ["init", "scripts/functions"] {
        let source = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(source.path(), &entries[name].data).unwrap();
        assert!(std::process::Command::new("/bin/sh")
            .arg("-n")
            .arg(source.path())
            .status()
            .unwrap()
            .success());
    }
    assert!(!host.receipt.installed_acceptance);
    assert!(!entries.keys().any(|name| roles::network(name)));
}

#[test]
fn every_archive_leaf_byte_mode_link_or_absence_substitution_is_refused() {
    let (_root, mut host, entries) = prepared();
    for (name, original) in entries.iter().filter(|(_, entry)| entry.kind() != 0o040000) {
        let mut changed = entries.clone();
        changed.get_mut(name).unwrap().data.push(0x7f);
        assert!(
            verify(&mut host, &changed, KERNEL, &nonce(), &fixture::gate()).is_err(),
            "bytes {name}"
        );
        let mut changed = entries.clone();
        changed.get_mut(name).unwrap().mode ^= 2;
        assert!(
            verify(&mut host, &changed, KERNEL, &nonce(), &fixture::gate()).is_err(),
            "mode {name}"
        );
        let mut changed = entries.clone();
        changed.get_mut(name).unwrap().gid = 1;
        assert!(
            verify(&mut host, &changed, KERNEL, &nonce(), &fixture::gate()).is_err(),
            "group {name}"
        );
        let mut changed = entries.clone();
        changed.get_mut(name).unwrap().uid = 1;
        assert!(
            verify(&mut host, &changed, KERNEL, &nonce(), &fixture::gate()).is_err(),
            "owner {name}"
        );
        if original.kind() == 0o100000 {
            let mut changed = entries.clone();
            changed.get_mut(name).unwrap().links = 2;
            assert!(
                verify(&mut host, &changed, KERNEL, &nonce(), &fixture::gate()).is_err(),
                "hardlink {name}"
            );
        }
    }
    for name in [
        "init",
        GATE,
        IDENTITY,
        "scripts/local",
        "scripts/init-top/ORDER",
        "usr/bin/sh",
        "usr/bin/mount",
    ] {
        let mut changed = entries.clone();
        changed.remove(name);
        assert!(
            verify(&mut host, &changed, KERNEL, &nonce(), &fixture::gate()).is_err(),
            "missing {name}"
        );
    }
    assert!(verify(
        &mut host,
        &entries,
        KERNEL,
        &"b".repeat(64),
        &fixture::gate()
    )
    .is_err());
    assert!(verify(&mut host, &entries, "unknown", &nonce(), &fixture::gate()).is_err());
}

#[test]
fn publisher_bytes_do_not_authorize_network_unknown_roles_or_extra_directories() {
    let (_root, mut host, entries) = prepared();
    for name in [
        "scripts/nfs",
        "usr/bin/ip",
        "usr/bin/cloud-init",
        "usr/bin/unreviewed",
        "conf/conf.d/unreviewed",
        "usr/lib/firmware/unreviewed",
    ] {
        let mut changed = entries.clone();
        changed.insert(name.into(), Entry::file(name, 0o755, fixture::gate()));
        assert!(
            verify(&mut host, &changed, KERNEL, &nonce(), &fixture::gate()).is_err(),
            "{name}"
        );
    }
    let mut changed = entries.clone();
    changed.insert(
        "unreviewed".into(),
        Entry {
            mode: 0o040755,
            ..Entry::file("unreviewed", 0, vec![])
        },
    );
    assert!(verify(&mut host, &changed, KERNEL, &nonce(), &fixture::gate()).is_err());
}

fn encoded() -> Vec<u8> {
    newc::encode(&BTreeMap::from([(
        "file".into(),
        Entry::file("file", 0o644, b"body".to_vec()),
    )]))
    .unwrap()
}
fn header(bytes: &mut [u8], field: usize, value: u32) {
    bytes[6 + 8 * field..14 + 8 * field].copy_from_slice(format!("{value:08x}").as_bytes());
}

#[test]
fn newc_rejects_all_truncations_header_special_nodes_paths_crc_and_padding() {
    let bytes = encoded();
    let (_, end) = newc::parse_one(&bytes, 0).unwrap();
    for length in 0..end {
        assert!(
            newc::parse_one(&bytes[..length], 0).is_err(),
            "length {length}"
        );
    }
    for (field, value) in [
        (1, 0o100664 | 0o4000),
        (1, 0o020600),
        (2, 1),
        (3, 1),
        (4, 0),
        (6, u32::MAX),
        (9, 1),
        (10, 1),
        (11, 0),
        (11, 4097),
        (12, 1),
    ] {
        let mut changed = bytes.clone();
        header(&mut changed, field, value);
        assert!(
            newc::parse_one(&changed, 0).is_err(),
            "field {field} {value}"
        );
    }
    for replacement in [b"../x\0", b"/bad\0", b"a\0xx\0"] {
        let mut changed = bytes.clone();
        changed[110..115].copy_from_slice(replacement);
        assert!(newc::parse_one(&changed, 0).is_err());
    }
    let mut crc = bytes.clone();
    crc[..6].copy_from_slice(b"070702");
    header(&mut crc, 12, b"body".iter().map(|b| *b as u32).sum());
    newc::parse_one(&crc, 0).unwrap();
    crc[116] ^= 1;
    assert!(newc::parse_one(&crc, 0).is_err());
    let mut changed = bytes.clone();
    changed[115] = 1;
    assert!(newc::parse_one(&changed, 0).is_err());
}

#[test]
fn newc_duplicate_and_incomplete_hardlinks_are_closed() {
    let mut one = Entry::file("bin/true", 0o755, b"publisher".to_vec());
    one.inode = (0, 0, 1);
    one.links = 2;
    let mut two = one.clone();
    two.name = "bin/false".into();
    two.data.clear();
    newc::merge(vec![one.clone(), two.clone()]).unwrap();
    assert!(newc::merge(vec![one.clone()]).is_err());
    two.data = b"substitution".to_vec();
    assert!(newc::merge(vec![one.clone(), two]).is_err());
    assert!(newc::merge(vec![one.clone(), one]).is_err());
}

#[test]
fn elf_fixture_requires_full_soname_and_interpreter_closure() {
    let raw = fixture::gate();
    elf::executable(&raw).unwrap();
    let elf = elf::identity(&raw).unwrap();
    assert!(!elf.needed.is_empty());
    let mut map = BTreeMap::from([(
        "usr/bin/true".into(),
        Entry::file("usr/bin/true", 0o755, raw.clone()),
    )]);
    assert!(elf::verify(&map).is_err());
    map.insert("usr/bin/a".into(), Entry::link("usr/bin/a", "b"));
    map.insert("usr/bin/b".into(), Entry::link("usr/bin/b", "a"));
    assert!(elf::resolve(&map, "usr/bin/a").is_err());
    for index in [0, 4, 5, 18, 52, 54] {
        let mut changed = raw.clone();
        changed[index] ^= 1;
        assert!(elf::identity(&changed).is_err(), "{index}");
    }
    for length in [0, 16, 63, 100] {
        assert!(elf::identity(&raw[..length]).is_err());
    }
}

#[test]
fn all_fixture_aliases_have_the_expected_publisher_or_generated_role() {
    let (_root, mut host) = fixture::host();
    for entry in fixture::archive()
        .values()
        .filter(|entry| entry.kind() == 0o120000)
    {
        alias_source(&mut host, entry).unwrap_or_else(|error| panic!("{}: {error:?}", entry.name));
    }
}

#[test]
fn emergency_shell_factory_refuses_changed_source_and_missing_anchors() {
    let (_root, mut host) = fixture::host();
    let original = host
        .source("/usr/share/initramfs-tools/scripts/functions")
        .unwrap();
    super::super::boot::prepare_functions(&original).unwrap();
    let mut changed = original.to_vec();
    changed[0] ^= 1;
    assert!(super::super::boot::prepare_functions(&changed).is_err());
    assert!(parent::close_fallback("unreviewed".into()).is_err());
}

fn factory_discards_unneeded_role(name: &str) {
    let (_root, mut host, mut entries) = prepared();
    entries.insert(
        name.into(),
        Entry::file(name, 0o644, b"unreviewed input".to_vec()),
    );
    assert!(verify(&mut host, &entries, KERNEL, &nonce(), &fixture::gate()).is_err());
    let candidate = prepare(&mut host, entries, KERNEL, &nonce(), &fixture::gate()).unwrap();
    assert!(!candidate.contains_key(name));
    verify(&mut host, &candidate, KERNEL, &nonce(), &fixture::gate()).unwrap();
}

#[test]
fn private_factory_omits_ldconfig_inputs_from_the_default_path_loader() {
    factory_discards_unneeded_role("etc/ld.so.conf");
}

#[test]
fn private_factory_omits_unqualified_generated_hardware_database() {
    factory_discards_unneeded_role("usr/lib/udev/hwdb.bin");
}

#[test]
fn private_factory_omits_network_udev_rules() {
    factory_discards_unneeded_role("usr/lib/udev/rules.d/80-net-setup-link.rules");
}

#[test]
fn generated_awk_alias_keeps_a_closed_mawk_destination() {
    assert!(roles::generated_link("usr/bin/awk", "mawk"));
    assert!(!roles::generated_link("usr/bin/awk", "../foreign"));
    let (_root, mut host, mut entries) = prepared();
    entries.insert("usr/bin/awk".into(), Entry::link("usr/bin/awk", "mawk"));
    assert!(verify(&mut host, &entries, KERNEL, &nonce(), &fixture::gate()).is_err());
}

#[test]
fn growroot_copy_of_udevadm_requires_the_exact_published_executable() {
    let (_root, mut host) = fixture::host();
    let bytes = host.source("/usr/bin/udevadm").unwrap();
    let mut entry = Entry::file("usr/sbin/udevadm", 0o755, bytes.to_vec());
    regular_source(&mut host, &entry).unwrap();
    entry.data[64] ^= 1;
    assert_eq!(
        regular_source(&mut host, &entry).unwrap_err().code,
        "archive_source"
    );
}

#[test]
fn factory_supplies_missing_commands_with_their_full_published_elf_closure() {
    let (_root, mut host, mut entries) = prepared();
    entries.remove("usr/bin/cut");
    entries.remove("usr/bin/cp");
    assert!(verify(&mut host, &entries, KERNEL, &nonce(), &fixture::gate()).is_err());
    let candidate = prepare(&mut host, entries, KERNEL, &nonce(), &fixture::gate()).unwrap();
    assert_eq!(
        digest(&candidate["usr/bin/cut"].data),
        publisher::catalog().files["/usr/bin/cut"].sha256
    );
    assert!(candidate.contains_key("usr/lib/x86_64-linux-gnu/libattr.so.1"));
    elf::verify(&candidate).unwrap();
    verify(&mut host, &candidate, KERNEL, &nonce(), &fixture::gate()).unwrap();
}
