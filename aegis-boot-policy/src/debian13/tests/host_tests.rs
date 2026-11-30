use super::super::fixtures as fixture;
use super::*;

#[test]
fn synthetic_publisher_fixture_is_read_and_every_substitution_refused() {
    let (root, mut host) = fixture::host();
    let path = "/usr/bin/true";
    let original = host.source(path).unwrap();
    assert_eq!(digest(&original), publisher::catalog().files[path].sha256);
    host.finish().unwrap();
    drop(host);
    for change in 0..6 {
        let (_root, _) = (&root, change);
        let status = std::fs::read(root.path().join("var/lib/dpkg/status")).unwrap();
        let mut host = Host::fixture(root.path(), &status);
        let pin = publisher::catalog().files[path].clone();
        match change {
            0 => {
                let mut forged = original.to_vec();
                forged[64] ^= 1;
                fixture::put(root.path(), path, &forged, pin.mode);
            }
            1 => fixture::put(root.path(), path, &original, 0o777),
            2 => host
                .packages
                .get_mut(&(pin.package.clone(), "amd64".into()))
                .unwrap()
                .version
                .push('x'),
            3 => {
                host.packages
                    .get_mut(&(pin.package.clone(), "amd64".into()))
                    .unwrap()
                    .status = "deinstall ok config-files".into()
            }
            4 => fixture::put(
                root.path(),
                &format!("/var/lib/dpkg/info/{}.list", pin.package),
                b"/unrelated\n",
                0o644,
            ),
            _ => {
                host.packages.remove(&(pin.package.clone(), "amd64".into()));
            }
        }
        assert!(host.source(path).is_err(), "substitution {change}");
        fixture::put(root.path(), path, &original, pin.mode);
        let list = publisher::catalog()
            .files
            .values()
            .filter(|file| file.package == pin.package)
            .map(|file| format!("{}\n", file.path))
            .collect::<String>();
        fixture::put(
            root.path(),
            &format!("/var/lib/dpkg/info/{}.list", pin.package),
            list.as_bytes(),
            0o644,
        );
    }
}

#[test]
fn ambiguous_owner_lists_and_publisher_alias_mutation_are_refused() {
    let (root, mut host) = fixture::host();
    let pin = &publisher::catalog().files["/usr/bin/true"];
    fixture::put(
        root.path(),
        &format!("/var/lib/dpkg/info/{}:amd64.list", pin.package),
        b"/usr/bin/true\n",
        0o644,
    );
    assert!(host.source("/usr/bin/true").is_err());
    let (root, mut host) = fixture::host();
    let alias = publisher::catalog()
        .files
        .values()
        .find(|pin| {
            pin.kind == "link" && root.path().join(pin.path.trim_start_matches('/')).exists()
        })
        .unwrap();
    let path = root.path().join(alias.path.trim_start_matches('/'));
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("/unrelated", &path).unwrap();
    assert!(host.source(&alias.path).is_err());
}

#[test]
fn malformed_status_cannot_erase_cloud_presence() {
    for status in ["Package: cloud-init\nStatus: install ok installed\n", "Package: cloud-init\nStatus: deinstall ok config-files\n", "Package: cloud-init\nPackage: other\nStatus: install ok installed\nVersion: 1\nArchitecture: all\n", "Status: install ok installed\nVersion: 1\nArchitecture: all\n"] {
        assert!(packages(status.as_bytes()).is_err());
    }
    let cloud = b"Package: cloud-init\nStatus: deinstall ok config-files\nVersion: 25.1.4\nArchitecture: all\n";
    let root = tempfile::tempdir().unwrap();
    let mut host = Host::fixture(root.path(), cloud);
    let error = host.cloud_absent().unwrap_err();
    assert_eq!(error.code, "cloud_init_present");
    assert_eq!(error.action, "purge_cloud_init_then_reboot");
    assert!(!host.receipt.installed_acceptance);
}

#[test]
fn every_cloud_absence_path_and_scan_root_is_checked() {
    let root = tempfile::tempdir().unwrap();
    Host::fixture(root.path(), b"").cloud_absent().unwrap();
    for path in super::super::cloud::ABSENT_PATHS {
        let root = tempfile::tempdir().unwrap();
        fixture::put(root.path(), path, b"residue", 0o644);
        assert!(
            Host::fixture(root.path(), b"").cloud_absent().is_err(),
            "{path}"
        );
    }
    for directory in super::super::cloud::SCAN_ROOTS {
        let root = tempfile::tempdir().unwrap();
        let directory = publisher::canonical(directory).unwrap();
        fixture::put(
            root.path(),
            &format!("{directory}/cloud-init-test.service"),
            b"residue",
            0o644,
        );
        assert!(
            Host::fixture(root.path(), b"").cloud_absent().is_err(),
            "{directory}"
        );
    }
}

#[test]
fn release_and_before_receipt_are_strict() {
    distribution(b"ID=debian\nVERSION_ID=\"13\"\n").unwrap();
    for raw in [
        b"ID=ubuntu\nVERSION_ID=\"13\"\n".as_slice(),
        b"ID=debian\nID=debian\nVERSION_ID=13\n",
        b"ID=debian\nVERSION_ID=14\n",
    ] {
        assert!(distribution(raw).is_err());
    }
    let (root, mut host) = fixture::host();
    let mut before = host.receipt.clone();
    before.status = "absence_prepared".into();
    before.source_files = 1;
    before.boot_id = "12345678-1234-1234-1234-123456789abc".into();
    fixture::put(
        root.path(),
        "/before.json",
        &serde_json::to_vec(&before).unwrap(),
        0o600,
    );
    host.before("/before.json").unwrap();
    for change in 0..5 {
        let mut changed = before.clone();
        match change {
            0 => changed.boot_id = host.receipt.boot_id.clone(),
            1 => changed.program_sha256 = "b".repeat(64),
            2 => changed.snapshot = "other".into(),
            3 => changed.installed_acceptance = true,
            _ => changed.schema = "other".into(),
        }
        fixture::put(
            root.path(),
            "/changed.json",
            &serde_json::to_vec(&changed).unwrap(),
            0o600,
        );
        let status = std::fs::read(root.path().join("var/lib/dpkg/status")).unwrap();
        assert!(Host::fixture(root.path(), &status)
            .before("/changed.json")
            .is_err());
    }
}

#[test]
fn init_alias_and_its_publisher_elf_closure_are_bound() {
    let (root, mut host) = fixture::host();
    std::os::unix::fs::symlink("usr/sbin", root.path().join("sbin")).unwrap();
    host.init_target().unwrap();
    host.finish().unwrap();
    let (root, mut host) = fixture::host();
    std::os::unix::fs::symlink("elsewhere", root.path().join("sbin")).unwrap();
    assert!(host.init_target().is_err());
    let (root, mut host) = fixture::host();
    std::os::unix::fs::symlink("usr/sbin", root.path().join("sbin")).unwrap();
    let init = root.path().join("usr/sbin/init");
    std::fs::remove_file(&init).unwrap();
    std::os::unix::fs::symlink("/unreviewed", &init).unwrap();
    assert!(host.init_target().is_err());
}

#[test]
fn generated_modules_file_accepts_only_comments_and_empty_lines() {
    let root = tempfile::tempdir().unwrap();
    fixture::put(
        root.path(),
        "/etc/initramfs-tools/modules",
        b"# modules\n\n # raid1\n",
        0o644,
    );
    let mut host = Host::fixture(root.path(), b"");
    host.framework_tree("/etc/initramfs-tools", 0).unwrap();
    host.finish().unwrap();
    fixture::put(
        root.path(),
        "/etc/initramfs-tools/modules",
        b"# modules\ne1000\n",
        0o644,
    );
    let error = Host::fixture(root.path(), b"")
        .framework_tree("/etc/initramfs-tools", 0)
        .unwrap_err();
    assert_eq!(error.code, "framework_modules_unreviewed");
}

#[test]
fn foreign_hook_and_modules_alias_are_refused() {
    let root = tempfile::tempdir().unwrap();
    fixture::put(
        root.path(),
        "/etc/initramfs-tools/hooks/foreign",
        b"#!/bin/sh\n",
        0o755,
    );
    assert!(Host::fixture(root.path(), b"")
        .framework_tree("/etc/initramfs-tools", 0)
        .is_err());
    let root = tempfile::tempdir().unwrap();
    fixture::put(root.path(), "/elsewhere", b"# modules\n", 0o644);
    std::fs::create_dir_all(root.path().join("etc/initramfs-tools")).unwrap();
    std::os::unix::fs::symlink(
        "/elsewhere",
        root.path().join("etc/initramfs-tools/modules"),
    )
    .unwrap();
    assert!(Host::fixture(root.path(), b"")
        .framework_tree("/etc/initramfs-tools", 0)
        .is_err());
}

fn publisher_hook_refuses_mutation(path: &str) {
    let (root, mut host) = fixture::host();
    host.source(path).unwrap();
    host.finish().unwrap();
    let mut bytes = std::fs::read(root.path().join(path.trim_start_matches('/'))).unwrap();
    bytes[0] ^= 1;
    fixture::put(root.path(), path, &bytes, 0o755);
    let status = std::fs::read(root.path().join("var/lib/dpkg/status")).unwrap();
    assert_eq!(
        Host::fixture(root.path(), &status)
            .source(path)
            .unwrap_err()
            .code,
        "publisher_bytes_changed"
    );
}

#[test]
fn dmsetup_hook_requires_exact_publisher_bytes() {
    publisher_hook_refuses_mutation("/usr/share/initramfs-tools/hooks/dmsetup");
}

#[test]
fn growroot_hook_requires_exact_publisher_bytes() {
    publisher_hook_refuses_mutation("/usr/share/initramfs-tools/hooks/growroot");
}

#[test]
fn growroot_script_requires_exact_publisher_bytes() {
    publisher_hook_refuses_mutation("/usr/share/initramfs-tools/scripts/local-bottom/growroot");
}

#[test]
fn boot_time_reads_proc_stat_and_refuses_neighbors() {
    let raw = proc_read("/proc/stat", 1 << 20).expect("btime source");
    let text = std::str::from_utf8(&raw).expect("utf-8");
    let boot = text
        .lines()
        .find_map(|line| line.strip_prefix("btime "))
        .expect("btime");
    assert!(boot.parse::<i64>().expect("integer") > 0);
    for path in ["/proc/uptime", "/proc/self/stat", "/proc/../etc/passwd"] {
        assert_eq!(proc_read(path, 4096).unwrap_err().code, "reader_path");
    }
    assert_eq!(
        proc_read("/proc/stat", 8).unwrap_err().code,
        "proc_unproved"
    );
}

#[test]
fn repeated_publisher_aliases_reuse_the_same_retained_proof() {
    let (_root, mut host) = fixture::host();
    host.source("/usr/sbin/init").unwrap();
    let retained = host.reader.retained();
    for _ in 0..128 {
        host.source("/usr/sbin/init").unwrap();
    }
    assert_eq!(host.reader.retained(), retained);
    host.finish().unwrap();
}
