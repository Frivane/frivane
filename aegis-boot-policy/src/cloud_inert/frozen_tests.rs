use super::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn word(raw: &mut [u8], offset: usize, value: u64) {
    raw[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn elf(
    needed: &[&str],
    soname: Option<&str>,
    interpreter: Option<&str>,
    search: Option<&str>,
) -> Vec<u8> {
    let mut raw = vec![0; 4096];
    raw[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    raw[16..18].copy_from_slice(&3u16.to_le_bytes());
    raw[18..20].copy_from_slice(&62u16.to_le_bytes());
    raw[52..54].copy_from_slice(&64u16.to_le_bytes());
    raw[54..56].copy_from_slice(&56u16.to_le_bytes());
    raw[56..58].copy_from_slice(&(if interpreter.is_some() { 3u16 } else { 2u16 }).to_le_bytes());
    word(&mut raw, 32, 64);
    raw[64..68].copy_from_slice(&1u32.to_le_bytes());
    word(&mut raw, 64 + 16, 0x400000);
    word(&mut raw, 64 + 32, 4096);
    let mut strings = vec![0];
    let mut tags = vec![(5u64, 0x400400u64), (10, 0)];
    for (tag, text) in needed
        .iter()
        .map(|name| (1, *name))
        .chain(soname.map(|name| (14, name)))
        .chain(search.map(|name| (29, name)))
    {
        tags.push((tag, strings.len() as u64));
        strings.extend_from_slice(text.as_bytes());
        strings.push(0);
    }
    tags[1].1 = strings.len() as u64;
    tags.push((0, 0));
    raw[120..124].copy_from_slice(&2u32.to_le_bytes());
    word(&mut raw, 128, 512);
    word(&mut raw, 152, (tags.len() * 16) as u64);
    for (index, (tag, value)) in tags.into_iter().enumerate() {
        word(&mut raw, 512 + index * 16, tag);
        word(&mut raw, 520 + index * 16, value);
    }
    raw[1024..1024 + strings.len()].copy_from_slice(&strings);
    if let Some(interpreter) = interpreter {
        raw[176..180].copy_from_slice(&3u32.to_le_bytes());
        word(&mut raw, 184, 2048);
        word(&mut raw, 208, (interpreter.len() + 1) as u64);
        raw[2048..2048 + interpreter.len()].copy_from_slice(interpreter.as_bytes());
    }
    raw
}

fn payloads() -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([
        (
            PROGRAM.into(),
            elf(
                &["libfixture.so"],
                None,
                Some("/lib64/ld-linux-x86-64.so.2"),
                None,
            ),
        ),
        (
            LOADER.into(),
            elf(&[], Some("ld-linux-x86-64.so.2"), None, None),
        ),
        (
            format!("{LIBRARY}/libfixture.so"),
            elf(&["ld-linux-x86-64.so.2"], Some("libfixture.so"), None, None),
        ),
    ])
}

fn put(root: &Path, path: &str, raw: &[u8], mode: u32) {
    let path = root.join(path.trim_start_matches('/'));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, raw).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn fixture() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    let files = payloads();
    for (path, raw) in &files {
        put(temp.path(), path, raw, 0o755);
    }
    let closure = Closure {
        schema: "aegis_cloud_inert_closure_v1".into(),
        source_sha256: source_digest(),
        files: files
            .iter()
            .map(|(path, raw)| (path.clone(), digest(raw)))
            .collect(),
    };
    put(
        temp.path(),
        MANIFEST,
        &serde_json::to_vec(&closure).unwrap(),
        0o644,
    );
    temp
}

#[test]
fn frozen_graph_refuses_missing_loader_library_and_loader_extensions() {
    assert!(validate_graph(&payloads()).is_ok());
    for missing in [LOADER, &format!("{LIBRARY}/libfixture.so")] {
        let mut files = payloads();
        files.remove(missing);
        assert!(validate_graph(&files).is_err());
    }
    for extension in [15u64, 29, 0x6ffffefb, 0x6ffffefc, 0x7ffffffd, 0x7fffffff] {
        let mut files = payloads();
        let raw = files.get_mut(PROGRAM).unwrap();
        // Change the string-table address tag: even malformed loader extensions
        // must refuse; the separate valid RUNPATH fixture checks the parser path.
        word(raw, 512, extension);
        assert!(validate_graph(&files).is_err());
    }
    let mut files = payloads();
    files.insert(
        PROGRAM.into(),
        elf(
            &["libfixture.so"],
            None,
            Some("/lib64/ld-linux-x86-64.so.2"),
            Some("/root/usr/lib"),
        ),
    );
    assert_eq!(validate_graph(&files).unwrap_err(), "closure_search_path");
    files = payloads();
    files.insert(
        format!("{LIBRARY}/extra.so"),
        elf(&[], Some("extra.so"), None, None),
    );
    assert_eq!(validate_graph(&files).unwrap_err(), "closure_extra_role");
    assert!(parent_invocation(true, &"a".repeat(64))
        .unwrap()
        .contains("--inhibit-cache --library-path"));
    assert!(parent_invocation(false, "; true").is_err());
}

#[test]
fn frozen_custody_refuses_each_tampered_or_extra_role_and_rechecks_generations() {
    let fixture = fixture();
    assert!(verify(&mut Reader::fixture(fixture.path())).is_ok());
    for path in [PROGRAM, LOADER, &format!("{LIBRARY}/libfixture.so")] {
        let file = fixture.path().join(path.trim_start_matches('/'));
        let raw = fs::read(&file).unwrap();
        fs::write(&file, b"tampered").unwrap();
        assert!(verify(&mut Reader::fixture(fixture.path())).is_err());
        fs::write(&file, &raw).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(verify(&mut Reader::fixture(fixture.path())).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink("/untrusted", &file).unwrap();
        assert!(verify(&mut Reader::fixture(fixture.path())).is_err());
        fs::remove_file(&file).unwrap();
        put(fixture.path(), path, &raw, 0o755);
    }
    for path in [
        "/etc/ld.so.preload",
        &format!("{LIBRARY}/extra.so"),
        &format!("{LIBRARY}/glibc-hwcaps/x86-64-v3/libfixture.so"),
    ] {
        put(fixture.path(), path, b"untrusted", 0o755);
        assert!(verify(&mut Reader::fixture(fixture.path())).is_err());
        fs::remove_file(fixture.path().join(path.trim_start_matches('/'))).unwrap();
        if path.contains("glibc-hwcaps") {
            fs::remove_dir_all(
                fixture
                    .path()
                    .join("usr/lib/aegis/cloud-inert/lib/glibc-hwcaps"),
            )
            .unwrap();
        }
    }
    let mut reader = Reader::fixture(fixture.path());
    verify(&mut reader).unwrap();
    put(fixture.path(), PROGRAM, b"changed after proof", 0o755);
    assert!(reader.revalidate().is_err());
}
