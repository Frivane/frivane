use crate::debian13::{archive::newc::Entry, host::Host, publisher};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

pub fn put(root: &Path, path: &str, body: &[u8], mode: u32) {
    let path = root.join(path.trim_start_matches('/'));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[path = "elf_fixture.rs"]
mod synthetic;

fn base() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/debian13")
}

fn body(path: &str, catalog: &publisher::Catalog) -> Vec<u8> {
    for root in [base(), base().join("publisher")] {
        let file = root.join(path.trim_start_matches('/'));
        if file.is_file() {
            return fs::read(file).unwrap();
        }
    }
    let name = path.rsplit('/').next().unwrap();
    if name.starts_with("lib") || name.starts_with("ld-linux") {
        let soname = catalog
            .files
            .values()
            .find(|pin| {
                pin.kind == "link"
                    && publisher::link_target(&pin.path, &pin.target)
                        .is_ok_and(|target| target == path)
            })
            .map(|pin| pin.path.rsplit('/').next().unwrap())
            .unwrap_or(name);
        return synthetic::elf(&[], Some(soname), None);
    }
    let needed = if path == "/usr/bin/cp" {
        vec!["libc.so.6", "libattr.so.1"]
    } else {
        vec!["libc.so.6"]
    };
    synthetic::elf(&needed, None, None)
}

pub fn bodies(catalog: &publisher::Catalog) -> BTreeMap<String, Vec<u8>> {
    let mut paths = BTreeSet::new();
    for list in ["fixture-paths.json", "host-paths.json"] {
        paths.extend(
            serde_json::from_slice::<Vec<String>>(
                &fs::read(base().join("publisher").join(list)).unwrap(),
            )
            .unwrap(),
        );
    }
    paths.extend(
        [
            "/usr/bin/chmod",
            "/usr/bin/cut",
            "/usr/bin/cp",
            "/usr/bin/sort",
            "/usr/lib/x86_64-linux-gnu/libattr.so.1.1.2502",
        ]
        .map(str::to_owned),
    );
    for pin in catalog.files.values() {
        if base().join(pin.path.trim_start_matches('/')).is_file()
            || base()
                .join("publisher")
                .join(pin.path.trim_start_matches('/'))
                .is_file()
            || pin.path.starts_with("/usr/lib/klibc-")
            || ["/usr/lib/klibc/bin/run-init", "/usr/lib/klibc/bin/fstype"]
                .contains(&pin.path.as_str())
            || pin.path.contains("6.12.107+") && pin.path.ends_with("/efivarfs.ko.xz")
        {
            paths.insert(pin.path.clone());
        }
    }
    paths
        .into_iter()
        .filter(|path| {
            catalog
                .files
                .get(path)
                .is_some_and(|pin| pin.kind == "file")
        })
        .map(|path| {
            let bytes = body(&path, catalog);
            (path, bytes)
        })
        .collect()
}

// Called only by cfg(test). The compiled production rows are never rewritten.
pub fn catalog(mut catalog: publisher::Catalog) -> publisher::Catalog {
    for (path, bytes) in bodies(&catalog) {
        let pin = catalog.files.get_mut(&path).unwrap();
        pin.size = bytes.len() as u64;
        pin.sha256 = crate::debian13::sources::digest(&bytes);
    }
    catalog
}

pub fn host() -> (tempfile::TempDir, Host) {
    let root = tempfile::tempdir().unwrap();
    let catalog = publisher::catalog();
    let mut installed = BTreeSet::new();
    for (logical, bytes) in bodies(catalog) {
        let pin = &catalog.files[&logical];
        put(root.path(), &logical, &bytes, pin.mode);
        installed.insert(pin.package.clone());
    }
    for pin in catalog.files.values().filter(|pin| pin.kind == "link") {
        let target = publisher::link_target(&pin.path, &pin.target).unwrap();
        if root.path().join(target.trim_start_matches('/')).is_file() {
            let path = root.path().join(pin.path.trim_start_matches('/'));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            symlink(&pin.target, path).unwrap();
            installed.insert(pin.package.clone());
        }
    }
    let mut status = String::new();
    for name in installed {
        let pin = &catalog.packages[&name];
        status.push_str(&format!(
            "Package: {name}\nStatus: install ok installed\nArchitecture: {}\nVersion: {}\n\n",
            pin.architecture, pin.version
        ));
        let list = catalog
            .files
            .values()
            .filter(|file| file.package == name)
            .map(|file| format!("{}\n", file.path))
            .collect::<String>();
        put(
            root.path(),
            &format!("/var/lib/dpkg/info/{name}.list"),
            list.as_bytes(),
            0o644,
        );
    }
    put(
        root.path(),
        "/var/lib/dpkg/status",
        status.as_bytes(),
        0o644,
    );
    let host = Host::fixture(root.path(), status.as_bytes());
    (root, host)
}

pub fn archive() -> BTreeMap<String, Entry> {
    let base = base().join("publisher");
    let paths: Vec<String> =
        serde_json::from_slice(&fs::read(base.join("fixture-paths.json")).unwrap()).unwrap();
    let catalog = publisher::catalog();
    let bodies = bodies(catalog);
    let mut entries = BTreeMap::new();
    for logical in paths {
        if logical == "/usr/bin/zstd" || logical == "/usr/bin/true" {
            continue;
        }
        let pin = &catalog.files[&logical];
        let name = logical.trim_start_matches('/');
        let entry = if pin.kind == "link" {
            Entry::link(name, &pin.target)
        } else {
            Entry::file(name, pin.mode, bodies[&format!("/{name}")].clone())
        };
        entries.insert(name.to_owned(), entry);
    }
    for name in [
        "init",
        "scripts/functions",
        "scripts/local",
        "scripts/init-top/udev",
        "scripts/init-bottom/udev",
    ] {
        let body = bodies[&format!("/usr/share/initramfs-tools/{name}")].clone();
        entries.insert(
            name.into(),
            Entry::file(
                name,
                catalog.files[&format!("/usr/share/initramfs-tools/{name}")].mode,
                body,
            ),
        );
    }
    let config = bodies["/etc/initramfs-tools/initramfs.conf"].clone();
    entries.insert(
        "conf/initramfs.conf".into(),
        Entry::file("conf/initramfs.conf", 0o644, config),
    );
    entries.insert("usr/bin/sh".into(), Entry::link("usr/bin/sh", "dash"));
    for name in ["run-init", "fstype"] {
        let path = format!("usr/lib/klibc/bin/{name}");
        let pin = &catalog.files[&format!("/{path}")];
        let name = format!("usr/bin/{name}");
        entries.insert(
            name.clone(),
            Entry::file(&name, pin.mode, bodies[&format!("/{path}")].clone()),
        );
    }
    for (path, pin) in &catalog.files {
        if path.starts_with("/usr/lib/klibc-") && bodies.contains_key(path) {
            let name = path.trim_start_matches('/');
            entries.insert(
                name.into(),
                Entry::file(name, pin.mode, bodies[&format!("/{name}")].clone()),
            );
        }
    }
    for name in [
        "mount", "umount", "mkdir", "cat", "chmod", "chroot", "ln", "readlink", "grep", "cut",
        "sed", "sort", "uname", "kill", "mknod", "rm", "mv", "cp", "blkid",
    ] {
        let name = format!("usr/bin/{name}");
        entries
            .entry(name.clone())
            .or_insert(Entry::link(&name, "busybox"));
    }
    for (name, target) in [
        ("usr/sbin/modprobe", "../bin/kmod"),
        ("usr/lib/systemd/systemd-udevd", "../../bin/udevadm"),
    ] {
        entries.insert(name.into(), Entry::link(name, target));
    }
    for pin in catalog
        .files
        .values()
        .filter(|pin| pin.path.contains("6.12.107+") && pin.path.ends_with("/efivarfs.ko.xz"))
    {
        let name = pin.path.trim_start_matches('/');
        entries.insert(
            name.into(),
            Entry::file(name, pin.mode, bodies[&format!("/{name}")].clone()),
        );
    }
    entries
}

pub fn gate() -> Vec<u8> {
    synthetic::elf(&["libc.so.6"], None, None)
}
