//! Keep the Task Scheduler entry of `tray::watch` in step with autostart.
use crate::tray::watch;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::SystemTime;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

/// Start and Quit may follow each other at once; the later one decides.
static ORDER: Mutex<()> = Mutex::new(());
/// When this icon last asked for its task; `None` once it gave the task up.
static WRITTEN: Mutex<Option<SystemTime>> = Mutex::new(None);

fn written() -> std::sync::MutexGuard<'static, Option<SystemTime>> {
    WRITTEN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn schtasks(arguments: &[&std::ffi::OsStr]) -> bool {
    let Some(root) = std::env::var_os("SystemRoot") else {
        return false;
    };
    let program = PathBuf::from(root).join(r"System32\schtasks.exe");
    Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .is_ok_and(|status| status.success())
}

fn name() -> Option<(String, String)> {
    let sid = aegis_core::windows_file::current_sid().ok()?;
    Some((watch::task_name(&sid)?, sid))
}

fn write(program: &Path) -> Option<()> {
    let (name, sid) = name()?;
    let text = watch::task_xml(program, &sid, &watch::lease_end(SystemTime::now()))?;
    let mut bytes = vec![0xff, 0xfe];
    bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    let file = std::env::temp_dir().join(format!("frivane-icon-{}.xml", std::process::id()));
    std::fs::write(&file, bytes).ok()?;
    let made = schtasks(&[
        "/Create".as_ref(),
        "/F".as_ref(),
        "/TN".as_ref(),
        name.as_ref(),
        "/XML".as_ref(),
        file.as_os_str(),
    ]);
    let _ = std::fs::remove_file(&file);
    made.then_some(())
}

/// The icon comes back after its program was ended. On a worker thread:
/// Task Scheduler may take a second.
pub(super) fn keep(program: PathBuf) {
    *written() = Some(SystemTime::now());
    std::thread::spawn(move || {
        let _order = ORDER.lock();
        // Quit or autostart off came first.
        if written().is_some() {
            write(&program);
        }
    });
}

/// The task ends a day after it was written: the running icon writes it again
/// every hour. Only a task this icon itself asked for.
pub(super) fn renew(program: PathBuf) {
    let due = {
        let last = *written();
        last.is_some() && watch::renewal_due(last, SystemTime::now())
    };
    if due {
        keep(program);
    }
}

/// The icon stays away. Waits, so that the program may exit right after.
pub(super) fn forget() {
    let _order = ORDER.lock();
    *written() = None;
    if let Some((name, _)) = name() {
        schtasks(&[
            "/Delete".as_ref(),
            "/F".as_ref(),
            "/TN".as_ref(),
            name.as_ref(),
        ]);
    }
}
