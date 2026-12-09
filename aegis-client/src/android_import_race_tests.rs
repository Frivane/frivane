//! Two import attempts that overlap. Each attempt stops at fixed points and
//! the test releases it, so the order is the same on every run. An attempt
//! that has to wait for another reports it through `WAITING`.

use super::*;
use crate::android_screen::classify;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub(super) type Order = Arc<Mutex<Vec<&'static str>>>;

pub(super) struct Attempt {
    pub(super) go: Sender<()>,
    pub(super) thread: JoinHandle<()>,
}

/// What an attempt writes before it pauses, and how it ends.
#[derive(Clone, Copy)]
pub(super) enum Plan {
    /// Partial files, then the server refuses.
    FailsAfterPartial,
    /// The package parser refuses before anything is written.
    RefusedByParser,
    /// A full enrollment: prepared files, a pause, then the certificate.
    Enrolls,
}

/// Every test that runs an attempt holds this: attempts share the process.
pub(super) fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|poison| poison.into_inner())
}

static SERIAL: Mutex<()> = Mutex::new(());

pub(super) fn put(root: &Path, relative: &str, bytes: &[u8]) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

pub(super) fn start(
    name: &'static str,
    root: &Path,
    bytes: &'static [u8],
    plan: Plan,
    events: &Sender<&'static str>,
    order: &Order,
) -> Attempt {
    let (go, wait) = channel::<()>();
    let root: PathBuf = root.to_path_buf();
    let inside = events.clone();
    let reported = events.clone();
    let order = order.clone();
    let thread = thread::spawn(move || {
        run(
            bytes,
            &root,
            true,
            |_| {
                let result = match plan {
                    Plan::FailsAfterPartial => {
                        put(&root, "identity/identity.json", b"first\n");
                        put(&root, "bundle/device-ca.pem", b"first ca\n");
                        Err("enroll_invitation_rejected")
                    }
                    Plan::RefusedByParser => Err("invite_not_canonical"),
                    // Prepared, not yet redeemed: no certificate on disk.
                    Plan::Enrolls => {
                        put(&root, "bundle/device-ca.pem", name.as_bytes());
                        put(&root, "identity/identity.json", name.as_bytes());
                        Ok(())
                    }
                };
                inside
                    .send(if name == "A" { "A inside" } else { "B inside" })
                    .unwrap();
                wait.recv().unwrap();
                if result.is_ok() {
                    put(&root, "bundle/bundle.json", name.as_bytes());
                    put(&root, "identity/device.pem", name.as_bytes());
                    put(&root, "config/relay-ca.pem", name.as_bytes());
                }
                result
            },
            |code| {
                order.lock().unwrap().push(code);
                reported
                    .send(if name == "A" {
                        "A reported"
                    } else {
                        "B reported"
                    })
                    .unwrap();
            },
        )
    });
    Attempt { go, thread }
}

/// A guard against a hang, not a pacing delay: every expected event comes
/// from a step the test has already released.
pub(super) fn expect(events: &Receiver<&'static str>, wanted: &[&str]) -> &'static str {
    let event = events
        .recv_timeout(Duration::from_secs(30))
        .unwrap_or_else(|_| panic!("no event, wanted one of {wanted:?}"));
    assert!(
        wanted.contains(&event),
        "got {event}, wanted one of {wanted:?}"
    );
    event
}

/// The screen the last published code gives on this directory, after the
/// idle status poll.
pub(super) fn final_screen(order: &Order, root: &Path) -> (&'static str, &'static str) {
    let last = *order.lock().unwrap().last().unwrap();
    let code = idle_code(last, identity_present(root));
    (code, classify(code).screen)
}

/// The first attempt is paused in its enrollment; the second starts. Returns
/// after both ended. `second_pauses` is false when the second attempt is
/// refused before it enrolls.
fn overlap(root: &Path, first: Plan, second: (&'static [u8], Plan), second_pauses: bool) -> Order {
    let (events, received) = channel();
    *WAITING.lock().unwrap() = Some(events.clone());
    let order: Order = Arc::new(Mutex::new(Vec::new()));
    let a = start("A", root, b"aegis-invite:%7B%7D", first, &events, &order);
    expect(&received, &["A inside"]);
    let b = start("B", root, second.0, second.1, &events, &order);
    // Either the second attempt waits for the first, or it runs beside it.
    let seen = if second_pauses {
        expect(&received, &["waiting", "B inside"])
    } else {
        expect(&received, &["waiting", "B reported"])
    };
    a.go.send(()).unwrap();
    expect(&received, &["A reported"]);
    a.thread.join().unwrap();
    if second_pauses {
        if seen == "waiting" {
            expect(&received, &["B inside"]);
        }
        b.go.send(()).unwrap();
        expect(&received, &["B reported"]);
    } else if seen == "waiting" {
        expect(&received, &["B reported"]);
    }
    b.thread.join().unwrap();
    *WAITING.lock().unwrap() = None;
    order
}

#[test]
fn a_refusal_does_not_erase_an_attempt_that_started_meanwhile() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let order = overlap(
        root,
        Plan::FailsAfterPartial,
        (b"aegis-invite:%7B%7D", Plan::Enrolls),
        true,
    );
    assert_eq!(
        fs::read(root.join("identity/identity.json"))
            .ok()
            .as_deref(),
        Some(b"B".as_slice()),
        "prepared files of the attempt that enrolls"
    );
    assert_eq!(
        fs::read(root.join("identity/device.pem")).ok().as_deref(),
        Some(b"B".as_slice())
    );
    assert_eq!(
        fs::read(root.join("bundle/bundle.json")).ok().as_deref(),
        Some(b"B".as_slice())
    );
    assert!(identity_present(root));
    assert_eq!(
        *order.lock().unwrap(),
        ["enroll_invitation_rejected", "enrolled"]
    );
    assert_eq!(final_screen(&order, root), ("enrolled", "enrolling"));
}

#[test]
fn a_refused_second_attempt_does_not_erase_the_first() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let order = overlap(
        root,
        Plan::Enrolls,
        (b"not a link", Plan::RefusedByParser),
        false,
    );
    assert_eq!(
        fs::read(root.join("identity/identity.json"))
            .ok()
            .as_deref(),
        Some(b"A".as_slice()),
        "prepared files of the attempt that enrolls"
    );
    assert_eq!(
        fs::read(root.join("identity/device.pem")).ok().as_deref(),
        Some(b"A".as_slice())
    );
    assert_eq!(
        fs::read(root.join("bundle/bundle.json")).ok().as_deref(),
        Some(b"A".as_slice())
    );
    assert!(identity_present(root));
    // The second attempt comes after the enrollment and finds it.
    assert_eq!(*order.lock().unwrap(), ["enrolled", "already_enrolled"]);
    assert_eq!(final_screen(&order, root), ("already_enrolled", "home"));
}

#[test]
fn a_parser_refusal_then_a_good_invitation_at_once_enrolls() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let order = overlap(
        root,
        Plan::RefusedByParser,
        (b"aegis-invite:%7B%7D", Plan::Enrolls),
        true,
    );
    assert_eq!(
        fs::read(root.join("identity/identity.json"))
            .ok()
            .as_deref(),
        Some(b"B".as_slice()),
        "prepared files of the attempt that enrolls"
    );
    assert_eq!(
        fs::read(root.join("identity/device.pem")).ok().as_deref(),
        Some(b"B".as_slice())
    );
    assert!(root.join("config/relay-ca.pem").is_file());
    assert!(identity_present(root));
    assert_eq!(*order.lock().unwrap(), ["invite_not_canonical", "enrolled"]);
    assert_eq!(final_screen(&order, root), ("enrolled", "enrolling"));
}
