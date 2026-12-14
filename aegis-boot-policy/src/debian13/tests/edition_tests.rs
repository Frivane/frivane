use super::*;
use serde_json::{json, Value};

const RELEASE: &str = "6.12.200+deb13-cloud-amd64";
const KERNEL: &str = "linux-image-6.12.200+deb13-cloud-amd64";

struct Synthetic {
    header: Value,
    files: Vec<Value>,
    modules: Vec<Value>,
}

fn pin(name: &str, version: &str) -> Value {
    json!({"name": name, "version": version, "architecture": "amd64", "sha256": "b".repeat(64)})
}

fn file(package: &str, version: &str, path: &str, body: &str) -> Value {
    json!([
        package,
        version,
        path,
        0o644,
        "file",
        "",
        digest(body.as_bytes()),
        body.len()
    ])
}

fn synthetic() -> Synthetic {
    let builtin = vec!["kernel/fs/ext4/ext4.ko".to_owned()];
    let text = format!("{}\n", builtin.join("\n"));
    let module = format!("/usr/lib/modules/{RELEASE}/kernel/fs/xfs/xfs.ko.xz");
    Synthetic {
        header: json!({
            "builtins": {format!("/usr/lib/modules/{RELEASE}/modules.builtin"): builtin},
            "editions": [{
                "snapshot": "20261209T000000Z",
                "archive": "debian-security",
                "suite": "trixie-security",
                "inrelease_sha256": "c".repeat(64),
                "index_sha256": "d".repeat(64),
                "packages": [pin(KERNEL, "6.12.200-1"), pin("libc6", "2.41-12+deb13u9")],
            }],
        }),
        files: vec![
            file(
                KERNEL,
                "6.12.200-1",
                &format!("/boot/vmlinuz-{RELEASE}"),
                "kernel",
            ),
            file(
                KERNEL,
                "6.12.200-1",
                &format!("/usr/lib/modules/{RELEASE}/modules.builtin"),
                &text,
            ),
            file(KERNEL, "6.12.200-1", &module, "module"),
            file(
                "libc6",
                "2.41-12+deb13u9",
                "/usr/lib/x86_64-linux-gnu/libc.so.6",
                "libc",
            ),
        ],
        modules: vec![json!([
            module,
            "xfs",
            [],
            ["fs-xfs"],
            [],
            [],
            format!("{RELEASE} SMP preempt mod_unload modversions ")
        ])],
    }
}

impl Synthetic {
    fn parse(&self) -> Result<Editions> {
        let lines = |rows: &[Value]| {
            rows.iter()
                .map(|row| format!("{row}\n"))
                .collect::<String>()
        };
        parse(
            &self.header.to_string(),
            &lines(&self.files),
            &lines(&self.modules),
        )
    }
}

fn refused(change: impl FnOnce(&mut Synthetic)) {
    let mut data = synthetic();
    change(&mut data);
    assert_eq!(data.parse().unwrap_err().code, "edition_catalog");
}

#[test]
fn only_the_reviewed_cloud_kernel_family_is_a_kernel_edition() {
    assert_eq!(kernel_release(KERNEL), Some(RELEASE));
    for name in [
        "linux-image-6.12.200+deb13-amd64",
        "linux-image-6.13.1+deb13-cloud-amd64",
        "linux-image-6.12.2x+deb13-cloud-amd64",
        "linux-image-6.12+deb13-cloud-amd64",
        "linux-image-6.12.1.1+deb13-cloud-amd64",
        "linux-image-cloud-amd64",
        "linux-headers-6.12.200+deb13-cloud-amd64",
    ] {
        assert_eq!(kernel_release(name), None, "{name}");
    }
}

#[test]
fn exact_signed_edition_separates_kernel_and_revision() {
    let parsed = synthetic().parse().unwrap();
    assert_eq!(parsed.kernels.len(), 1);
    assert_eq!(parsed.kernels[0].release, RELEASE);
    assert_eq!(parsed.kernels[0].modules.len(), 1);
    assert_eq!(parsed.revisions.len(), 1);
    assert_eq!(parsed.revisions[0].files[0].0, "libc6");
    assert_eq!(parsed.sha256.len(), 64);
    let mut other = synthetic();
    other.header["editions"][0]["index_sha256"] = json!("e".repeat(64));
    assert_ne!(other.parse().unwrap().sha256, parsed.sha256);
}

#[test]
fn edited_rows_and_bindings_are_refused() {
    // A changed builtin list no longer matches the signed modules.builtin bytes.
    refused(|d| {
        d.header["builtins"][format!("/usr/lib/modules/{RELEASE}/modules.builtin")] =
            json!(["kernel/fs/xfs/xfs.ko"])
    });
    refused(|d| d.files[3][6] = json!("0".repeat(63)));
    // A regular file has no target; a link row hashes exactly its target.
    refused(|d| d.files[3][5] = json!("libc.so.6"));
    refused(|d| {
        d.files.push(json!([
            "libc6",
            "2.41-12+deb13u9",
            "/usr/lib/x86_64-linux-gnu/libc.so",
            0o777,
            "link",
            "libc.so.6",
            "0".repeat(64),
            9
        ]))
    });
    refused(|d| d.files.push(d.files[3].clone()));
    refused(|d| d.files[3][2] = json!("/lib/x86_64-linux-gnu/libc.so.6"));
    refused(|d| d.files[3][2] = json!("/usr/lib/../lib/libc.so.6"));
    refused(|d| d.header["unreviewed"] = json!(true));
    refused(|d| d.header["editions"][0]["packages"][1]["architecture"] = json!("arm64"));
}

#[test]
fn mixed_or_incomplete_editions_are_refused() {
    // A row from another version of the same package belongs to no edition.
    refused(|d| d.files[3][1] = json!("2.41-12+deb13u8"));
    // Every signed package needs its full rows; a kernel needs builtins and modules.
    refused(|d| {
        d.files.pop();
    });
    refused(|d| d.modules.clear());
    refused(|d| d.header["builtins"] = json!({}));
    // Module metadata must belong to the same release and the kernel's own file.
    refused(|d| d.modules[0][6] = json!("6.12.117+deb13-cloud-amd64 SMP"));
    refused(|d| d.modules[0][0] = json!(format!("/usr/lib/modules/{RELEASE}/kernel/fs/x.ko.xz")));
    // A kernel package cannot place files outside its release scope.
    refused(|d| {
        d.files
            .push(file(KERNEL, "6.12.200-1", "/usr/bin/kmod", "x"))
    });
    // The same package identity cannot come from two snapshots.
    refused(|d| {
        let mut second = d.header["editions"][0].clone();
        second["archive"] = json!("debian");
        second["suite"] = json!("trixie");
        second["packages"] = json!([pin("libc6", "2.41-12+deb13u9")]);
        d.header["editions"].as_array_mut().unwrap().push(second);
    });
    // Two package versions of one kernel release would share every path.
    refused(|d| {
        d.header["editions"][0]["packages"]
            .as_array_mut()
            .unwrap()
            .push(pin(KERNEL, "6.12.200-2"));
        d.files.push(file(
            KERNEL,
            "6.12.200-2",
            &format!("/boot/vmlinuz-{RELEASE}"),
            "k2",
        ));
    });
}

#[test]
fn snapshot_identity_is_exact_and_later_than_the_reviewed_catalog() {
    refused(|d| d.header["editions"][0]["snapshot"] = json!(super::super::SNAPSHOT));
    refused(|d| d.header["editions"][0]["snapshot"] = json!("20261209T000000"));
    refused(|d| d.header["editions"][0]["suite"] = json!("trixie"));
    refused(|d| d.header["editions"][0]["archive"] = json!("debian-ports"));
    refused(|d| d.header["editions"][0]["inrelease_sha256"] = json!("C".repeat(64)));
    refused(|d| d.header["editions"][0]["packages"] = json!([]));
}

#[test]
fn compiled_editions_parse_and_keep_their_digest() {
    let compiled = editions();
    assert_eq!(
        compiled.sha256,
        digest(format!("{HEADER}\0{FILES}\0{MODULES}").as_bytes())
    );
    for kernel in &compiled.kernels {
        assert_eq!(
            kernel_release(&kernel.pin.name),
            Some(kernel.release.as_str())
        );
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::debian13::publisher::{self, FilePin, Module};

    type Maps = (
        BTreeMap<String, PackagePin>,
        BTreeMap<String, FilePin>,
        BTreeMap<String, Module>,
        BTreeMap<String, Vec<String>>,
    );

    fn base() -> Maps {
        let libc = PackagePin {
            name: "libc6".into(),
            version: "2.41-12+deb13u4".into(),
            architecture: "amd64".into(),
            sha256: "a".repeat(64),
        };
        let row = (
            "libc6".to_owned(),
            "/usr/lib/x86_64-linux-gnu/libc.so.6".to_owned(),
            0o644,
            "file".to_owned(),
            String::new(),
            "f".repeat(64),
            1,
        );
        (
            BTreeMap::from([("libc6".to_owned(), libc)]),
            BTreeMap::from([(row.1.clone(), FilePin::from(row))]),
            BTreeMap::new(),
            BTreeMap::new(),
        )
    }

    fn merged(data: &Editions, maps: &mut Maps) -> Result<()> {
        merge(data, &mut maps.0, &mut maps.1, &mut maps.2, &mut maps.3)
    }

    #[test]
    fn kernel_edition_adds_only_its_own_release_and_keeps_the_base() {
        let data = synthetic().parse().unwrap();
        let mut maps = base();
        merged(&data, &mut maps).unwrap();
        assert!(maps.0.contains_key("libc6") && maps.0.contains_key(KERNEL));
        assert!(maps.2.keys().all(|path| path.contains(RELEASE)));
        assert!(maps
            .3
            .contains_key(&format!("/usr/lib/modules/{RELEASE}/modules.builtin")));
        // Merging the same kernel twice would replace reviewed rows.
        assert_eq!(merged(&data, &mut maps).unwrap_err().code, "edition_kernel");
    }

    #[test]
    fn revisions_need_a_reviewed_package_and_its_exact_layout() {
        let data = synthetic().parse().unwrap();
        let mut maps = base();
        maps.0.remove("libc6");
        assert_eq!(
            merged(&data, &mut maps).unwrap_err().code,
            "edition_package_unreviewed"
        );
        let mut maps = base();
        let extra = (
            "libc6".to_owned(),
            "/usr/lib/x86_64-linux-gnu/libm.so.6".to_owned(),
            0o644,
            "file".to_owned(),
            String::new(),
            "f".repeat(64),
            1,
        );
        maps.1.insert(extra.1.clone(), FilePin::from(extra));
        assert_eq!(merged(&data, &mut maps).unwrap_err().code, "edition_layout");
        let mut maps = base();
        maps.0.get_mut("libc6").unwrap().version = "2.41-12+deb13u9".into();
        assert_eq!(merged(&data, &mut maps).unwrap_err().code, "edition_layout");
    }

    #[test]
    fn production_catalog_keeps_every_reviewed_kernel() {
        let catalog = publisher::catalog();
        for kernel in [
            "6.12.94+deb13-cloud-amd64",
            "6.12.107+deb13-cloud-amd64",
            "6.12.117+deb13-cloud-amd64",
        ] {
            assert!(crate::debian13::modules::prefix(kernel).is_ok(), "{kernel}");
        }
        for kernel in &editions().kernels {
            assert!(crate::debian13::modules::prefix(&kernel.release).is_ok());
            assert_eq!(catalog.packages[&kernel.pin.name], kernel.pin);
        }
        assert!(crate::debian13::modules::prefix("6.12.999+deb13-cloud-amd64").is_err());
        assert_eq!(catalog.editions_sha256, editions().sha256);
    }

    #[test]
    fn current_debian13_cloud_image_is_admitted_only_by_exact_editions() {
        use crate::debian13::libc_editions::{file, version_allowed};
        let catalog = publisher::catalog();
        let kernel = "6.12.121+deb13-cloud-amd64";
        assert!(crate::debian13::modules::prefix(kernel).is_ok());
        let pin = &catalog.packages[&format!("linux-image-{kernel}")];
        assert_eq!(pin.version, "6.12.121-1");
        for (name, old, new) in [
            ("libc6", "2.41-12+deb13u4", "2.41-12+deb13u6"),
            ("libssl3t64", "3.5.7-1~deb13u3", "3.5.10-1~deb13u1"),
            (
                "openssl-provider-legacy",
                "3.5.7-1~deb13u3",
                "3.5.10-1~deb13u1",
            ),
            ("libzstd1", "1.5.7+dfsg-1", "1.5.7+dfsg-1+deb13u1"),
            ("zstd", "1.5.7+dfsg-1", "1.5.7+dfsg-1+deb13u1"),
            ("base-files", "13.8+deb13u7", "13.8+deb13u8"),
        ] {
            let base = &catalog.packages[name];
            assert_eq!(base.version, old, "{name}");
            assert!(version_allowed(base, new, &base.architecture), "{name}");
            assert!(!version_allowed(
                base,
                &format!("{new}.1"),
                &base.architecture
            ));
            assert!(!version_allowed(base, new, "arm64"));
            let rows: Vec<_> = catalog
                .files
                .values()
                .filter(|row| row.package == name)
                .collect();
            assert!(!rows.is_empty());
            for row in rows {
                let selected = file(row, new, &base.architecture).unwrap();
                assert_eq!(
                    (
                        &selected.path,
                        selected.mode,
                        &selected.kind,
                        &selected.target
                    ),
                    (&row.path, row.mode, &row.kind, &row.target)
                );
                assert!(file(row, &format!("{new}.1"), &base.architecture).is_err());
            }
        }
        let libc = &catalog.files["/usr/lib/x86_64-linux-gnu/libc.so.6"];
        let u5 = file(libc, "2.41-12+deb13u5", "amd64").unwrap().sha256;
        let u6 = file(libc, "2.41-12+deb13u6", "amd64").unwrap().sha256;
        assert_ne!(u5, u6);
        assert_ne!(libc.sha256, u6);
    }
}
