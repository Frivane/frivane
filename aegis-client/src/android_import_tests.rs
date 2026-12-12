//! Host tests for the import decision. The session that calls it is
//! Android-only; these drive the same code with a temporary app directory.

use super::*;
use crate::android_screen::{render, Snapshot};
use crate::device_invite::InvitePackage;
use serde_json::Value;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// The status JSON `finish` would send for `code` on this directory.
fn screen(code: &str, root: &Path) -> Value {
    let text = render(&Snapshot {
        code,
        enrolled: identity_present(root),
        lan: true,
        running: false,
        refused: false,
        renew: "idle",
        relay: "",
        transport: "auto",
        actual: "",
        language: "system",
        autostart: false,
        up_ms: 0,
        down_bps: 0,
        up_bps: 0,
        rtt_ms: None,
    });
    serde_json::from_str(&text).unwrap()
}

fn put(root: &Path, relative: &str, bytes: &[u8]) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

/// A link import that returns the attempt's code.
fn run_code(
    bytes: &[u8],
    root: &Path,
    enroll: impl FnOnce(&[u8]) -> Result<(), &'static str>,
) -> &'static str {
    run(bytes, root, true, enroll, |code| code)
}

fn parse_only(bytes: &[u8]) -> Result<(), &'static str> {
    InvitePackage::parse(bytes).map(|_| ())
}

#[test]
fn a_refused_invitation_returns_to_welcome_with_its_reason() {
    let _serial = super::race_tests::serial();
    // admit_import refuses these two; the third decodes and the package
    // parser refuses it (the emulator case).
    let cases: [(&[u8], &str, bool); 3] = [
        (b"not a link", "invite_link_refused", false),
        (
            b"aegis-invite:https://example.invalid/x",
            "invite_link_fetch_refused",
            false,
        ),
        (b"aegis-invite:%7B%7D", "invite_not_canonical", true),
    ];
    for (bytes, expected, reaches_enroll) in cases {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut called = false;
        let code = run_code(bytes, root, |admitted| {
            called = true;
            parse_only(admitted)
        });
        assert_eq!(code, expected);
        assert_eq!(called, reaches_enroll, "{expected}");
        let first = screen(code, root);
        assert_eq!(first["screen"], "welcome", "{expected}");
        assert_eq!(first["phase"], "error", "{expected}");
        assert_eq!(first["code"], expected);
        assert_eq!(first["step"], 1, "{expected}");
        assert!(!root.join("bundle").exists(), "{expected}");
        assert!(!root.join("identity").exists(), "{expected}");
        // The next status poll in the same process keeps the code and the
        // screen, so the reason stays visible.
        let polled = idle_code(code, identity_present(root));
        assert_eq!(polled, code);
        assert_eq!(screen(polled, root)["screen"], "welcome", "{expected}");
    }
}

#[test]
fn an_enrolled_phone_keeps_its_files_after_a_bad_invitation() {
    let _serial = super::race_tests::serial();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let files = [
        ("bundle/bundle.json", b"{\"pinned\":1}\n".as_slice()),
        ("identity/device.pem", b"device certificate\n".as_slice()),
        ("own-server.json", b"{\"own\":true}\n".as_slice()),
    ];
    for (name, bytes) in files {
        put(root, name, bytes);
    }
    for bytes in [b"not a link".as_slice(), b"aegis-invite:%7B%7D".as_slice()] {
        let code = run_code(bytes, root, |_| {
            panic!("an enrolled phone must not read a new invitation")
        });
        assert_eq!(code, "already_enrolled");
        let view = screen(code, root);
        assert_eq!(view["screen"], "home");
        assert_eq!(view["enrolled"], true);
        for (name, expected) in files {
            assert_eq!(fs::read(root.join(name)).unwrap(), expected, "{name}");
        }
    }
}

struct CountingKey {
    deletes: Arc<AtomicUsize>,
}

impl crate::device_key_ops::DeviceKey for CountingKey {
    fn public_point(&self) -> io::Result<[u8; 65]> {
        Err(io::Error::other("not used"))
    }

    fn sign(&self, _message: &[u8]) -> io::Result<Vec<u8>> {
        Err(io::Error::other("not used"))
    }

    fn delete(&self) -> io::Result<()> {
        self.deletes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[test]
fn a_failed_attempt_leaves_no_partial_identity_and_keeps_the_key() {
    let _serial = super::race_tests::serial();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // An earlier prepare stopped after identity.json; device.pem is absent.
    put(root, "identity/identity.json", b"{\"device_id\":\"old\"}\n");
    put(root, "own-server.json", b"{\"own\":true}\n");
    put(root, "lan", b"block\n");
    let deletes = Arc::new(AtomicUsize::new(0));
    crate::device_key_ops::install(Arc::new(CountingKey {
        deletes: deletes.clone(),
    }));
    let code = run_code(b"aegis-invite:%7B%7D", root, |_| {
        // This attempt gets as far as the bundle, then the server refuses.
        put(root, "bundle/device-ca.pem", b"ca\n");
        put(root, "identity/csr.pem", b"csr\n");
        Err("enroll_invitation_rejected")
    });
    let installed = crate::device_key_ops::installed();
    crate::device_key_ops::clear();
    assert_eq!(code, "enroll_invitation_rejected");
    assert!(!root.join("identity").exists());
    assert!(!root.join("bundle").exists());
    assert_eq!(deletes.load(Ordering::SeqCst), 0);
    assert!(installed);
    assert_eq!(
        fs::read(root.join("own-server.json")).unwrap(),
        b"{\"own\":true}\n"
    );
    assert_eq!(fs::read(root.join("lan")).unwrap(), b"block\n");
    assert_eq!(screen(code, root)["screen"], "welcome");
}
