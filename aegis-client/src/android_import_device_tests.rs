//! Device removal and an unread import refusal against a running import.
//! The same released pause points as the overlapping-import tests; an
//! operation that has to wait reports it through `WAITING`.

use super::race_tests::{expect, final_screen, put, serial, start, Order, Plan};
use super::*;
use crate::android_screen::classify;
use crate::device_key_ops::DeviceKey;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

struct CountingKey {
    deletes: Arc<AtomicUsize>,
}

impl DeviceKey for CountingKey {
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

/// Events, the published codes and the key-delete counter of one scenario.
struct Stage {
    events: Sender<&'static str>,
    received: Receiver<&'static str>,
    order: Order,
    deletes: Arc<AtomicUsize>,
}

impl Stage {
    fn new() -> Self {
        let (events, received) = channel();
        *WAITING.lock().unwrap() = Some(events.clone());
        let deletes = Arc::new(AtomicUsize::new(0));
        crate::device_key_ops::install(Arc::new(CountingKey {
            deletes: deletes.clone(),
        }));
        Stage {
            events,
            received,
            order: Arc::new(Mutex::new(Vec::new())),
            deletes,
        }
    }

    fn expect(&self, wanted: &[&str]) -> &'static str {
        expect(&self.received, wanted)
    }

    fn deletes(&self) -> usize {
        self.deletes.load(Ordering::SeqCst)
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        *WAITING.lock().unwrap_or_else(|poison| poison.into_inner()) = None;
        crate::device_key_ops::clear();
    }
}

/// Device removal on its own thread. With `pause`, it stops in the session
/// stop until released; it publishes `need_invite` as the session does.
fn removal(root: &Path, stage: &Stage, pause: bool) -> (Sender<()>, JoinHandle<()>) {
    let (go, wait) = channel::<()>();
    let root: PathBuf = root.to_path_buf();
    let inside = stage.events.clone();
    let reported = stage.events.clone();
    let order = stage.order.clone();
    let thread = thread::spawn(move || {
        remove_device(
            &root,
            || {
                if pause {
                    inside.send("D inside").unwrap();
                    wait.recv().unwrap();
                }
            },
            |_key_deleted| {
                order.lock().unwrap().push("need_invite");
                reported.send("D reported").unwrap();
            },
        )
    });
    (go, thread)
}

fn nothing_enrolled(root: &Path) {
    for name in ["identity", "bundle", "config", "invitation"] {
        assert!(!root.join(name).exists(), "{name} left after removal");
    }
    assert!(!identity_present(root));
}

#[test]
fn removal_waits_for_a_running_import_and_leaves_nothing_enrolled() {
    let _serial = serial();
    let stage = Stage::new();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let import = start(
        "A",
        root,
        b"aegis-invite:%7B%7D",
        Plan::Enrolls,
        &stage.events,
        &stage.order,
    );
    stage.expect(&["A inside"]);
    let (_go, remove) = removal(root, &stage, false);
    // Either removal waits for the import, or it runs beside it.
    let seen = stage.expect(&["waiting", "D reported"]);
    import.go.send(()).unwrap();
    stage.expect(&["A reported"]);
    import.thread.join().unwrap();
    if seen == "waiting" {
        stage.expect(&["D reported"]);
    }
    remove.join().unwrap();
    nothing_enrolled(root);
    assert_eq!(*stage.order.lock().unwrap(), ["enrolled", "need_invite"]);
    assert_eq!(final_screen(&stage.order, root), ("need_invite", "welcome"));
    assert_eq!(stage.deletes(), 1);
}

#[test]
fn an_import_waits_for_a_running_removal_and_then_enrolls() {
    let _serial = serial();
    let stage = Stage::new();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    put(root, "identity/device.pem", b"old");
    put(root, "bundle/bundle.json", b"old");
    let (go, remove) = removal(root, &stage, true);
    stage.expect(&["D inside"]);
    let import = start(
        "B",
        root,
        b"aegis-invite:%7B%7D",
        Plan::Enrolls,
        &stage.events,
        &stage.order,
    );
    let seen = stage.expect(&["waiting", "B inside", "B reported"]);
    go.send(()).unwrap();
    if seen == "waiting" {
        stage.expect(&["D reported"]);
        remove.join().unwrap();
        stage.expect(&["B inside"]);
        import.go.send(()).unwrap();
        stage.expect(&["B reported"]);
    } else {
        // Beside each other: the import found the old enrollment, or the
        // removal clears what the import prepared.
        let _ = import.go.send(());
        remove.join().unwrap();
    }
    import.thread.join().unwrap();
    assert_eq!(
        std::fs::read(root.join("identity/identity.json"))
            .ok()
            .as_deref(),
        Some(b"B".as_slice()),
        "prepared files of the import after the removal"
    );
    assert_eq!(
        std::fs::read(root.join("identity/device.pem"))
            .ok()
            .as_deref(),
        Some(b"B".as_slice())
    );
    assert_eq!(*stage.order.lock().unwrap(), ["need_invite", "enrolled"]);
    assert_eq!(final_screen(&stage.order, root), ("enrolled", "enrolling"));
    // Only the removal deletes the key.
    assert_eq!(stage.deletes(), 1);
}

#[test]
fn imports_never_delete_the_key() {
    let _serial = serial();
    let stage = Stage::new();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let failed = run(
        b"aegis-invite:%7B%7D",
        root,
        true,
        |_| Err("enroll_failed"),
        |c| c,
    );
    let refused = refuse(root, "invite_not_canonical", |c| c);
    assert_eq!((failed, refused), ("enroll_failed", "invite_not_canonical"));
    assert_eq!(stage.deletes(), 0);
}

#[test]
fn an_unread_import_is_published_and_kept_on_welcome() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut published = None;
    let shown = refuse(root, "invite_not_canonical", |code| {
        published = Some(code);
        code
    });
    assert_eq!(shown, "invite_not_canonical");
    assert_eq!(published, Some("invite_not_canonical"));
    // The next idle poll keeps the reason on the welcome screen.
    let polled = idle_code(shown, identity_present(root));
    assert_eq!(polled, "invite_not_canonical");
    assert_eq!(classify(polled).screen, "welcome");
    assert_eq!(classify(polled).phase, "error");
}

#[test]
fn an_unread_import_on_an_enrolled_phone_stays_home() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    put(root, "identity/device.pem", b"cert");
    put(root, "bundle/bundle.json", b"profile");
    let code = refuse(root, "invite_not_canonical", |code| code);
    assert_eq!(code, "already_enrolled");
    assert_eq!(classify(idle_code(code, true)).screen, "home");
    assert_eq!(
        std::fs::read(root.join("identity/device.pem")).unwrap(),
        b"cert"
    );
    assert_eq!(
        std::fs::read(root.join("bundle/bundle.json")).unwrap(),
        b"profile"
    );
}

#[test]
fn an_unread_import_waits_for_a_running_import() {
    let _serial = serial();
    let stage = Stage::new();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let import = start(
        "A",
        root,
        b"aegis-invite:%7B%7D",
        Plan::Enrolls,
        &stage.events,
        &stage.order,
    );
    stage.expect(&["A inside"]);
    let events = stage.events.clone();
    let order = stage.order.clone();
    let path = root.to_path_buf();
    let late = thread::spawn(move || {
        refuse(&path, "invite_not_canonical", |code| {
            order.lock().unwrap().push(code);
            events.send("R reported").unwrap();
        })
    });
    let seen = stage.expect(&["waiting", "R reported"]);
    import.go.send(()).unwrap();
    stage.expect(&["A reported"]);
    import.thread.join().unwrap();
    if seen == "waiting" {
        stage.expect(&["R reported"]);
    }
    late.join().unwrap();
    assert_eq!(
        *stage.order.lock().unwrap(),
        ["enrolled", "already_enrolled"]
    );
    assert!(identity_present(root));
    assert_eq!(
        final_screen(&stage.order, root),
        ("already_enrolled", "home")
    );
}
