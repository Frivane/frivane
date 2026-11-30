use super::*;
use std::{fs, process::Command};

#[test]
fn system_modprobe_reads_generated_dependency_and_alias_indexes_without_loading() {
    let root = tempfile::tempdir().unwrap();
    let d = root.path().join("lib/modules/aegis-fixture");
    fs::create_dir_all(d.join("kernel")).unwrap();
    for n in ["a", "b"] {
        fs::write(d.join(format!("kernel/{n}.ko")), b"never loaded").unwrap();
    }
    fs::write(
        d.join("modules.dep.bin"),
        encode(&[
            ("a".into(), "kernel/a.ko: kernel/b.ko".into()),
            ("b".into(), "kernel/b.ko:".into()),
        ])
        .unwrap(),
    )
    .unwrap();
    fs::write(
        d.join("modules.alias.bin"),
        encode(&[
            ("pci:v0000ABCD*".into(), "a".into()),
            (
                super::super::module_meta::normalize_alias("fs-xfs").unwrap(),
                "a".into(),
            ),
        ])
        .unwrap(),
    )
    .unwrap();
    for n in [
        "modules.builtin.bin",
        "modules.builtin.alias.bin",
        "modules.symbols.bin",
    ] {
        fs::write(d.join(n), encode(&[]).unwrap()).unwrap();
    }
    let out = Command::new("/usr/sbin/modprobe")
        .args([
            "--show-depends",
            "--ignore-install",
            "--config",
            "/dev/null",
            "--dirname",
        ])
        .arg(root.path())
        .args(["--set-version", "aegis-fixture", "pci:v0000ABCDd00001"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.find("kernel/b.ko").unwrap() < s.find("kernel/a.ko").unwrap());
    let out = Command::new("/usr/sbin/modprobe")
        .args([
            "--show-depends",
            "--ignore-install",
            "--config",
            "/dev/null",
            "--dirname",
        ])
        .arg(root.path())
        .args(["--set-version", "aegis-fixture", "fs-xfs"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains("kernel/a.ko"));
}

#[test]
fn nul_non_ascii_line_breaks_and_oversized_keys_are_refused() {
    for key in ["a\0b".into(), "a\nb".into(), "Ж".into(), "a".repeat(4097)] {
        assert!(encode(&[(key, "b".into())]).is_err());
    }
}
