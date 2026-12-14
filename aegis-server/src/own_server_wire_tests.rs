use super::*;

struct Fixture(std::path::PathBuf);

impl Fixture {
    fn new() -> Self {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // SystemTime can repeat across parallel tests on a coarse clock.
        static NEXT_FIXTURE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let sequence = NEXT_FIXTURE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cert-readback-{}-{stamp}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let dir = dir.canonicalize().unwrap();
        assert!(init(&dir, Ipv4Addr::new(203, 0, 113, 1)).is_ok());
        Self(dir)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn substitute(dir: &Path, certificate: &str, key: &str, constraints: Option<&str>) {
    let mut args = vec![
        "req",
        "-new",
        "-x509",
        "-sha256",
        "-config",
        "/dev/null",
        "-key",
        key,
        "-out",
        certificate,
        "-days",
        "1",
        "-subj",
        "/CN=CA:TRUE-fixture",
    ];
    if let Some(constraints) = constraints {
        args.extend(["-addext", constraints]);
    }
    openssl(&args, dir).unwrap();
}

#[test]
fn generated_certificates_are_admitted_after_readback() {
    let fixture = Fixture::new();
    assert!(fixture.0.join("wire.json").is_file());
    assert!(cert_readback::verify(&fixture.0).is_ok());
}

#[test]
fn rejects_wrong_curve_in_either_generated_certificate() {
    for (name, constraints) in [("ca.pem", "CA:TRUE"), ("server.pem", "CA:FALSE")] {
        let fixture = Fixture::new();
        create(&fixture.0.join("alternate-key.pem"), &[]).unwrap();
        openssl(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-384",
                "-out",
                "alternate-key.pem",
            ],
            &fixture.0,
        )
        .unwrap();
        substitute(
            &fixture.0,
            name,
            "alternate-key.pem",
            Some(&format!("basicConstraints=critical,{constraints}")),
        );
        assert!(cert_readback::verify(&fixture.0).is_err());
    }
}

#[test]
fn rejects_ca_false_despite_ca_true_in_subject() {
    let fixture = Fixture::new();
    substitute(
        &fixture.0,
        "ca.pem",
        "ca-key.pem",
        Some("basicConstraints=critical,CA:FALSE"),
    );
    assert!(cert_readback::verify(&fixture.0).is_err());
}

#[test]
fn rejects_ca_without_basic_constraints() {
    let fixture = Fixture::new();
    substitute(&fixture.0, "ca.pem", "ca-key.pem", None);
    assert!(cert_readback::verify(&fixture.0).is_err());
}

#[test]
fn rejects_leaf_with_ca_true() {
    let fixture = Fixture::new();
    substitute(
        &fixture.0,
        "server.pem",
        "server-key.pem",
        Some("basicConstraints=critical,CA:TRUE"),
    );
    assert!(cert_readback::verify(&fixture.0).is_err());
}

#[test]
fn serial_shape_has_no_product_width_or_tag() {
    let mut sizes = std::collections::BTreeSet::new();
    for length in 0..9 {
        let mut bytes = [0x53; 22];
        bytes[0] = length;
        let value = serial(&bytes);
        assert!(value.starts_with("0x"));
        sizes.insert(value.len());
        assert!(value.len() >= 26 && value.len() <= 42);
    }
    assert_eq!(sizes.len(), 9);
}

#[test]
fn persisted_set_is_every_file_init_leaves() {
    // persist() fsyncs WRITTEN. A new output file must be added there, or a
    // power cut right after install can leave it empty (0.3.52 incident).
    let fixture = Fixture::new();
    let mut left: Vec<String> = fs::read_dir(&fixture.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    let mut expected: Vec<String> = WRITTEN.iter().map(|name| name.to_string()).collect();
    expected.sort();
    assert_eq!(left, expected);
    for name in WRITTEN {
        assert!(
            fs::metadata(fixture.0.join(name)).unwrap().len() > 0,
            "{name}"
        );
    }
}
