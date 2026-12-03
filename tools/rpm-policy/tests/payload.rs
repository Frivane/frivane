#![cfg(unix)]

use aegis_rpm_policy::payload::{self, Entry};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static SERIAL: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "aegis-rpm-payload-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn prepare(&self) {
        for row in payload::entries(payload::MANIFEST).unwrap() {
            let base = if row.source == "rootfs" {
                "rootfs"
            } else {
                "repo"
            };
            let path = self.0.join(base).join(row.relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, format!("fixture bytes for {}", row.relative)).unwrap();
        }
    }
    fn stage(&self) -> std::io::Result<String> {
        payload::stage(
            &self.0.join("rootfs"),
            &self.0.join("repo"),
            &self.0.join("stage"),
        )
    }
    fn verify(&self) -> std::io::Result<()> {
        payload::verify(
            &self.0.join("rootfs"),
            &self.0.join("repo"),
            &self.0.join("stage"),
        )
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn manifest_is_closed_and_unique() {
    let rows = payload::entries(payload::MANIFEST).unwrap();
    assert_eq!(rows.len(), 113);
    let catalog = "usr/local/lib/aegis/helpers/lib/aegis_initrd_classic_editions.json";
    assert!(rows.iter().any(|row| row.source == "rootfs"
        && row.relative == catalog
        && row.destination == catalog));
    assert!(rows.iter().all(|r| !r.destination.contains("aegis-server")));
    assert_eq!(
        rows.iter()
            .filter(|r| r.destination.starts_with("etc/systemd/system/"))
            .count(),
        26
    );
    assert_eq!(
        rows.iter()
            .filter(|r| r
                .destination
                .starts_with("usr/share/aegis/package-payload/"))
            .count(),
        26
    );
}

#[test]
fn traversal_duplicate_absolute_and_spec_metacharacters_refuse() {
    for manifest in [
        "",
        "repo\t../escape\tusr/a",
        "repo\t/etc/x\tusr/a",
        "repo\tx\tusr/%evil",
        "rootfs\tx\tusr//x",
        "repo\tx\tusr/./x",
        "repo\tx\tusr/a\nrepo\ty\tusr/a",
        "unknown\tx\tusr/a",
    ] {
        assert!(payload::entries(manifest).is_err(), "{manifest}");
    }
}

#[test]
fn spec_owns_only_private_parents_and_each_added_file_once() {
    let rows = [Entry {
        source: "repo",
        relative: "x",
        destination: "usr/local/lib/aegis/helpers/lib/x",
    }];
    let spec = payload::spec_entries(&rows);
    assert!(spec.contains("%dir /usr/local/lib/aegis\n"));
    assert!(!spec
        .lines()
        .any(|s| matches!(s, "%dir /usr" | "%dir /usr/local" | "%dir /usr/local/lib")));
    assert_eq!(
        spec.lines()
            .filter(|s| *s == "/usr/local/lib/aegis/helpers/lib/x")
            .count(),
        1
    );
}

#[test]
fn staged_fixture_roundtrips_and_changed_final_bytes_refuse() {
    let f = Fixture::new();
    f.prepare();
    let spec = f.stage().unwrap();
    assert!(spec.contains("/usr/share/aegis/install.sh"));
    f.verify().unwrap();
    fs::write(f.0.join("stage/usr/share/aegis/install.sh"), "changed").unwrap();
    assert!(f.verify().is_err());
}

#[test]
fn missing_source_stops_before_stage_write() {
    let f = Fixture::new();
    f.prepare();
    fs::remove_file(f.0.join("repo/install.sh")).unwrap();
    assert!(f.stage().is_err());
    assert!(!f.0.join("stage").exists());
}

#[cfg(unix)]
#[test]
fn symlink_source_and_final_symlink_refuse() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new();
    f.prepare();
    let source = f.0.join("repo/install.sh");
    fs::rename(&source, source.with_extension("real")).unwrap();
    symlink("install.real", &source).unwrap();
    assert!(f.stage().is_err());
    fs::remove_file(&source).unwrap();
    fs::rename(source.with_extension("real"), &source).unwrap();
    f.stage().unwrap();
    let target = f.0.join("stage/usr/share/aegis/install.sh");
    fs::remove_file(&target).unwrap();
    symlink(&source, &target).unwrap();
    assert!(f.verify().is_err());
}

#[cfg(unix)]
#[test]
fn changed_final_mode_refuses() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    f.prepare();
    f.stage().unwrap();
    fs::set_permissions(
        f.0.join("stage/usr/share/aegis/install.sh"),
        fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    assert!(f.verify().is_err());
}

#[test]
fn repeated_staging_refuses_existing_destination() {
    let f = Fixture::new();
    f.prepare();
    f.stage().unwrap();
    assert!(f.stage().is_err());
}
