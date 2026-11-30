//! Exact empty-table diagnostics. A stripped release binary is not a failure.
use super::{admit_nm_output, read};
use std::path::Path;

fn phrase(path: &Path, gnu: bool) -> Vec<u8> {
    let file = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str());
    let mut line = Vec::new();
    if gnu {
        line.extend_from_slice(b"nm: ");
    }
    line.extend_from_slice(file);
    line.extend_from_slice(b": no symbols\n");
    line
}

#[test]
fn gnu_and_llvm_no_symbol_lines_are_an_empty_table() {
    let path = Path::new("/checked/aegis-client");
    for gnu in [false, true] {
        let stderr = phrase(path, gnu);
        let admitted = admit_nm_output(path, Vec::new(), &stderr, true, 0).unwrap();
        assert!(admitted.is_empty());
    }
}

#[test]
fn other_nm_text_status_and_extra_output_are_refused() {
    let path = Path::new("/checked/aegis-client");
    let exact = phrase(path, true);
    let cases = [
        (
            Vec::new(),
            exact.clone(),
            true,
            1,
            "opsec required nm returned failure",
        ),
        (
            Vec::new(),
            exact.clone(),
            false,
            0,
            "opsec required nm returned failure",
        ),
        (
            Vec::new(),
            phrase(Path::new("/other"), true),
            true,
            0,
            "opsec required nm emitted diagnostics",
        ),
        (
            Vec::new(),
            b"nm: /checked/aegis-client: no symbols\nextra\n".to_vec(),
            true,
            0,
            "opsec required nm emitted diagnostics",
        ),
        (
            Vec::new(),
            b"/checked/aegis-client: No symbols\n".to_vec(),
            true,
            0,
            "opsec required nm emitted diagnostics",
        ),
        (
            Vec::new(),
            b"no symbols\n".to_vec(),
            true,
            0,
            "opsec required nm emitted diagnostics",
        ),
        (
            b"000000 T main\n".to_vec(),
            exact,
            true,
            0,
            "opsec required nm emitted diagnostics",
        ),
        (
            Vec::new(),
            b"nm: /checked/aegis-client: file format not recognized\n".to_vec(),
            true,
            0,
            "opsec required nm emitted diagnostics",
        ),
    ];
    for (stdout, stderr, exited, status, message) in cases {
        let error = admit_nm_output(path, stdout, &stderr, exited, status).unwrap_err();
        assert_eq!(error, message);
    }
    let symbols = b"000000 T aegis_client\n".to_vec();
    assert_eq!(
        admit_nm_output(path, symbols.clone(), b"", true, 0).unwrap(),
        symbols
    );
}

#[cfg(target_os = "macos")]
fn symbol_less_object(path: &Path) {
    let cpu: u32 = if cfg!(target_arch = "aarch64") {
        0x0100_000c
    } else {
        0x0100_0007
    };
    let mut header = vec![0u8; 32];
    header[..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    header[4..8].copy_from_slice(&cpu.to_le_bytes());
    header[12..16].copy_from_slice(&1u32.to_le_bytes());
    std::fs::write(path, header).unwrap();
}

#[cfg(target_os = "linux")]
fn symbol_less_object(path: &Path) {
    let machine: u16 = if cfg!(target_arch = "aarch64") {
        183
    } else {
        62
    };
    let mut header = vec![0u8; 64];
    header[..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&machine.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    std::fs::write(path, header).unwrap();
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn host_nm_accepts_only_its_own_empty_symbol_table() {
    let temp = tempfile::tempdir().unwrap();
    let object = temp.path().join("stripped-release");
    symbol_less_object(&object);
    assert!(read(&object).unwrap().is_empty());
    let text = temp.path().join("notes");
    std::fs::write(&text, b"not an object\n").unwrap();
    assert!(read(&text).is_err());
}
