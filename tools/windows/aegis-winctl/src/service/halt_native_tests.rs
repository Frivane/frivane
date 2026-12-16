//! Explicit disconnect and uninstall against a real SCM crash loop. The test
//! program registers itself as a short-lived service with restart actions; no
//! product service, filter, route or network connection is touched.
use super::*;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

const RESTART_DELAY_MS: u32 = 400;
static STATUS: AtomicUsize = AtomicUsize::new(0);

fn publish(state: u32, code: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwWin32ExitCode: if code == 0 { 0 } else { 1066 },
        dwServiceSpecificExitCode: code,
        dwWaitHint: 60_000,
        ..Default::default()
    };
    unsafe {
        SetServiceStatus(
            STATUS.load(Ordering::SeqCst) as SERVICE_STATUS_HANDLE,
            &status,
        );
    }
}

unsafe extern "system" fn control(
    _: u32,
    _: u32,
    _: *mut std::ffi::c_void,
    _: *mut std::ffi::c_void,
) -> u32 {
    0
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let name = wide("AegisHaltHelper").unwrap();
    let handle = RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), ptr::null());
    STATUS.store(handle as usize, Ordering::SeqCst);
    publish(SERVICE_START_PENDING, 0);
    let exe = std::env::current_exe().unwrap();
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(exe.with_extension("starts"))
        .unwrap()
        .write_all(b"x")
        .unwrap();
    // Like the client without a usable adapter: never RUNNING, then a failure.
    let pending: u64 = fs::read_to_string(exe.with_extension("pending"))
        .unwrap()
        .parse()
        .unwrap();
    thread::sleep(Duration::from_millis(pending));
    publish(SERVICE_STOPPED, 20);
}

/// Started only by SCM; an ordinary `--ignored` run returns immediately.
#[test]
#[ignore = "service process entry point for the SCM restart tests"]
fn halt_helper_service() {
    let mut name = wide("AegisHaltHelper").unwrap();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
}

struct Fixture {
    name: String,
    exe: PathBuf,
    _directory: tempfile::TempDir,
}

impl Fixture {
    /// `pending` is how long each start stays START_PENDING before it fails.
    fn new(label: &str, pending: Duration) -> Self {
        assert!(crate::is_elevated(), "requires administrator");
        let directory =
            tempfile::tempdir_in(std::env::var_os("ProgramData").expect("ProgramData")).unwrap();
        let exe = directory.path().join("halt-helper.exe");
        fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        fs::write(
            exe.with_extension("pending"),
            pending.as_millis().to_string(),
        )
        .unwrap();
        fs::write(exe.with_extension("starts"), b"").unwrap();
        let name = format!("AEGIS-Halt-Test-{label}-{}", std::process::id());
        let command = format!(
            "\"{}\" service::halt_native_tests::halt_helper_service --exact --ignored",
            exe.display()
        );
        register(&name, &command).unwrap();
        Self {
            name,
            exe,
            _directory: directory,
        }
    }

    fn start(&self) {
        let handle = open(&self.name, SERVICE_START).unwrap();
        assert_ne!(
            unsafe { StartServiceW(handle.0, 0, ptr::null()) },
            0,
            "{}",
            io::Error::last_os_error()
        );
    }

    fn starts(&self) -> u64 {
        fs::metadata(self.exe.with_extension("starts"))
            .unwrap()
            .len()
    }

    fn assert_no_restart(&self) {
        let before = self.starts();
        thread::sleep(Duration::from_secs(4));
        assert_eq!(self.starts(), before, "SCM restarted the service");
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Best effort for a red run: prevent new starts, then let the last one
        // finish and delete only this uniquely named service.
        let _ = set_start_type(&self.name, SERVICE_DISABLED);
        if let Ok(handle) = open(&self.name, SERVICE_QUERY_STATUS | DELETE) {
            let _ = wait(&handle, SERVICE_STOPPED);
            unsafe { DeleteService(handle.0) };
        }
        let _ = wait_removed(&self.name);
        thread::sleep(Duration::from_millis(500));
    }
}

fn register(name: &str, command: &str) -> io::Result<()> {
    let manager = manager(SC_MANAGER_CREATE_SERVICE)?;
    let (name, command) = (wide(name)?, wide(command)?);
    let service = Handle::new(unsafe {
        CreateServiceW(
            manager.0,
            name.as_ptr(),
            name.as_ptr(),
            SERVICE_CHANGE_CONFIG | SERVICE_START | DELETE,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            command.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    })?;
    let mut action = SC_ACTION {
        Type: SC_ACTION_RESTART,
        Delay: RESTART_DELAY_MS,
    };
    let failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 3600,
        lpRebootMsg: ptr::null_mut(),
        lpCommand: ptr::null_mut(),
        cActions: 1,
        lpsaActions: &mut action,
    };
    let flag = SERVICE_FAILURE_ACTIONS_FLAG {
        fFailureActionsOnNonCrashFailures: 1,
    };
    for (level, value) in [
        (
            SERVICE_CONFIG_FAILURE_ACTIONS,
            ptr::from_ref(&failure).cast(),
        ),
        (
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            ptr::from_ref(&flag).cast(),
        ),
    ] {
        if unsafe { ChangeServiceConfig2W(service.0, level, value) } == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn wait_for(mut ready: impl FnMut() -> bool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
#[ignore = "administrator; unique self-hosted service with SCM restart actions"]
fn native_scm_restart_loop_is_real() {
    let fixture = Fixture::new("loop", Duration::from_millis(100));
    fixture.start();
    wait_for(|| fixture.starts() >= 3, "three SCM restarts");
    disable_then_stop(&fixture.name).unwrap();
    fixture.assert_no_restart();
}

#[test]
#[ignore = "administrator; unique self-hosted service with SCM restart actions"]
fn native_disconnect_holds_when_a_failed_start_is_in_progress() {
    let fixture = Fixture::new("pending", Duration::from_millis(1500));
    fixture.start();
    wait_for(|| fixture.starts() >= 1, "first start");
    assert_eq!(query(&fixture.name).unwrap()["state"], "START_PENDING");
    disable_then_stop(&fixture.name).expect("disconnect during a failed start");
    assert_eq!(query(&fixture.name).unwrap()["state"], "STOPPED");
    fixture.assert_no_restart();
}

#[test]
#[ignore = "administrator; unique self-hosted service with SCM restart actions"]
fn native_disconnect_holds_at_every_point_of_the_restart_loop() {
    for step in 0..12u64 {
        let fixture = Fixture::new(&format!("sweep{step}"), Duration::from_millis(250));
        fixture.start();
        wait_for(|| fixture.starts() >= 2, "second start");
        thread::sleep(Duration::from_millis(step * 60));
        disable_then_stop(&fixture.name)
            .unwrap_or_else(|error| panic!("disconnect at step {step}: {error}"));
        let before = fixture.starts();
        thread::sleep(Duration::from_millis(1500));
        assert_eq!(fixture.starts(), before, "restarted after step {step}");
        assert_eq!(query(&fixture.name).unwrap()["state"], "STOPPED");
    }
}

#[test]
#[ignore = "administrator; unique self-hosted service with SCM restart actions"]
fn native_uninstall_holds_when_a_failed_start_is_in_progress() {
    let fixture = Fixture::new("remove", Duration::from_millis(1500));
    fixture.start();
    wait_for(|| fixture.starts() >= 1, "first start");
    run(ServiceCommand::Uninstall(ServiceNameArg {
        service_name: fixture.name.clone(),
    }))
    .expect("uninstall during a failed start");
    assert_eq!(query(&fixture.name).unwrap()["exists"], false);
    fixture.assert_no_restart();
}

/// A client stuck before readiness accepts no stop control. An explicit
/// disconnect must still end it instead of leaving the network blocked.
#[test]
#[ignore = "administrator; unique self-hosted service with SCM restart actions"]
fn native_disconnect_ends_a_start_that_never_finishes() {
    let fixture = Fixture::new("stuck", Duration::from_secs(50));
    fixture.start();
    wait_for(|| fixture.starts() >= 1, "first start");
    let begin = Instant::now();
    disable_then_stop(&fixture.name).expect("disconnect of a stuck start");
    assert!(begin.elapsed() < Duration::from_secs(30));
    assert_eq!(query(&fixture.name).unwrap()["state"], "STOPPED");
    assert!(image_is_released(&fixture.exe));
    fixture.assert_no_restart();
}

fn image_is_released(exe: &Path) -> bool {
    // A running image refuses a writable open.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if fs::OpenOptions::new().write(true).open(exe).is_ok() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(100));
    }
}
