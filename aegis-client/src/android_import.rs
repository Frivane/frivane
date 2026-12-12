//! Which code an invitation import on Android ends with, and which code an
//! idle status keeps. The session owns the session lock, the keystore and
//! the enrollment itself; this module runs one import at a time, decides the
//! code and removes what a failed attempt left, so a host test can drive it.

use crate::android_invite_preview::Preview;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, TryLockError};

/// What an import attempt may write. The same names `delete_device` removes.
/// The keystore key, the preferences and the own-server record are not here.
const ATTEMPT_PATHS: [&str; 4] = ["identity", "bundle", "config", "invitation"];

/// One import at a time, from the first check to the published code. Every
/// attempt writes the same directories, and a refusal removes them, so a
/// second attempt waits for the first and then sees what it left: an
/// enrollment (`already_enrolled`) or nothing.
static GATE: Mutex<()> = Mutex::new(());

/// An enrollment is on disk when both the pinned bundle and the device
/// certificate exist.
pub fn identity_present(root: &Path) -> bool {
    root.join("bundle").join("bundle.json").is_file()
        && root.join("identity").join("device.pem").is_file()
}

/// The code an idle status poll keeps. A phone without an identity that was
/// disconnected goes back to the welcome code; a new process starts on the
/// welcome code, and an identity already on disk belongs on the home screen.
/// So does a finished enrollment: no tunnel runs yet, and the user connects
/// from there.
/// Any other code (an import refusal among them) stays as it is.
pub fn idle_code(code: &'static str, enrolled: bool) -> &'static str {
    if !enrolled && matches!(code, "disconnected" | "need_invite") {
        "need_invite"
    } else if enrolled && matches!(code, "need_invite" | "enrolled") {
        "disconnected"
    } else {
        code
    }
}

/// One import attempt. `enroll` gets the admitted package bytes and does the
/// enrollment; `report` gets the attempt's code and publishes it. A phone
/// that is already enrolled keeps its files and never reads the new bytes. A
/// refused or failed attempt on a phone without an enrollment leaves no
/// partial files.
pub fn run<R>(
    bytes: &[u8],
    root: &Path,
    link_only: bool,
    enroll: impl FnOnce(&[u8]) -> Result<(), &'static str>,
    report: impl FnOnce(&'static str) -> R,
) -> R {
    let _gate = enter();
    report(attempt(bytes, root, link_only, enroll))
}

/// What an invitation link from another app leads to, for the user to accept
/// or refuse. Inside the gate, so a running import answers first. Unlike a
/// refused import, a refused preview removes nothing: the phone did not ask
/// for it.
pub fn preview<R>(
    link: &[u8],
    root: &Path,
    report: impl FnOnce(Result<Preview, &'static str>) -> R,
) -> R {
    let _gate = enter();
    report(if identity_present(root) {
        Err("already_enrolled")
    } else {
        crate::android_invite_preview::preview(link)
    })
}

/// An import whose bytes did not arrive from the shell. Treated like a
/// refused link: inside the gate, an enrolled phone stays enrolled, otherwise
/// `code` is published (and kept by the idle poll) and partial files go.
pub fn refuse<R>(root: &Path, code: &'static str, publish: impl FnOnce(&'static str) -> R) -> R {
    let _gate = enter();
    publish(settle(root, || Err(code), |_| Ok(())))
}

/// Removes this phone's enrollment: `stop` ends the session, then the
/// keystore key and the enrollment files go. `report` gets whether the key
/// was deleted and publishes the result. Inside the import gate: a running
/// import finishes first, and an import that arrives waits for the removal.
pub fn remove_device<R>(root: &Path, stop: impl FnOnce(), report: impl FnOnce(bool) -> R) -> R {
    let _gate = enter();
    stop();
    let key_deleted = crate::device_key_ops::delete_key().is_ok();
    discard_attempt(root);
    report(key_deleted)
}

fn enter() -> MutexGuard<'static, ()> {
    match GATE.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::Poisoned(poison)) => poison.into_inner(),
        Err(TryLockError::WouldBlock) => {
            note_waiting();
            GATE.lock().unwrap_or_else(|poison| poison.into_inner())
        }
    }
}

#[cfg(not(test))]
fn note_waiting() {}

#[cfg(test)]
fn note_waiting() {
    let seam = WAITING.lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some(events) = seam.as_ref() {
        let _ = events.send("waiting");
    }
}

fn attempt(
    bytes: &[u8],
    root: &Path,
    link_only: bool,
    enroll: impl FnOnce(&[u8]) -> Result<(), &'static str>,
) -> &'static str {
    settle(
        root,
        || crate::android_screen::admit_import(bytes, link_only),
        enroll,
    )
}

fn settle(
    root: &Path,
    admit: impl FnOnce() -> Result<Vec<u8>, &'static str>,
    enroll: impl FnOnce(&[u8]) -> Result<(), &'static str>,
) -> &'static str {
    if identity_present(root) {
        return "already_enrolled";
    }
    // An enrolled phone never decodes the new bytes.
    let admitted = match admit() {
        Ok(admitted) => admitted,
        Err(code) => {
            discard_attempt(root);
            return code;
        }
    };
    match enroll(&admitted) {
        Ok(()) => "enrolled",
        Err(code) => {
            discard_attempt(root);
            code
        }
    }
}

/// Removes the four enrollment names. After a failed attempt (no enrollment
/// was on disk before it) the keystore key stays: a new attempt issues a new
/// request for the same key. Device removal deletes the key itself.
fn discard_attempt(root: &Path) {
    for name in ATTEMPT_PATHS {
        let path = root.join(name);
        let _ = if path.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
    }
}

/// Test seam: told when an attempt has to wait for another one.
#[cfg(test)]
pub(crate) static WAITING: std::sync::Mutex<Option<std::sync::mpsc::Sender<&'static str>>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
#[path = "android_import_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "android_import_race_tests.rs"]
pub(crate) mod race_tests;

#[cfg(test)]
#[path = "android_import_device_tests.rs"]
mod device_tests;
