//! Manual-start test service using the production adapter backend.
use crate::{aegis_tun::AegisTun, packet};
use std::{
    io,
    path::PathBuf,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows_sys::{
    core::PWSTR,
    Win32::{
        Foundation::ERROR_SERVICE_SPECIFIC_ERROR,
        NetworkManagement::{IpHelper::ConvertInterfaceLuidToIndex, Ndis::NET_LUID_LH},
        System::Services::*,
    },
};

static STOP: AtomicBool = AtomicBool::new(false);
const NAME: &str = "AegisTunProbe";
const ADAPTER: &str = "AEGIS-driver-test";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

pub fn dispatch() -> io::Result<()> {
    let mut name = wide(NAME);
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
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

unsafe extern "system" fn control(
    code: u32,
    _: u32,
    _: *mut std::ffi::c_void,
    _: *mut std::ffi::c_void,
) -> u32 {
    if code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN {
        STOP.store(true, Ordering::Release);
    }
    0
}

fn report(handle: SERVICE_STATUS_HANDLE, state: u32, error: bool) -> io::Result<()> {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: if error {
            ERROR_SERVICE_SPECIFIC_ERROR
        } else {
            0
        },
        dwServiceSpecificExitCode: u32::from(error),
        dwCheckPoint: u32::from(state == SERVICE_START_PENDING),
        dwWaitHint: if state == SERVICE_START_PENDING {
            45_000
        } else {
            0
        },
    };
    if unsafe { SetServiceStatus(handle, &status) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

unsafe extern "system" fn service_main(_: u32, _: *mut PWSTR) {
    let name = wide(NAME);
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), ptr::null_mut()) };
    if handle.is_null() {
        return;
    }
    let result = report(handle, SERVICE_START_PENDING, false)
        .and_then(|()| run(|| report(handle, SERVICE_RUNNING, false)));
    // The service manager keeps only a number; the guest scripts need the reason.
    if let (Err(error), Some(directory)) = (&result, std::env::args().nth(2)) {
        let _ = std::fs::write(
            PathBuf::from(directory).join("error.txt"),
            error.to_string(),
        );
    }
    let _ = report(handle, SERVICE_STOPPED, result.is_err());
}

pub fn console() -> io::Result<()> {
    run(|| Ok(()))
}

fn run(ready: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    let directory = PathBuf::from(
        std::env::args()
            .nth(2)
            .ok_or_else(|| io::Error::other("Нужен существующий каталог попытки"))?,
    );
    if !directory.is_dir() {
        return Err(io::Error::other("Каталог попытки не найден"));
    }
    let mut tun = AegisTun::open(ADAPTER, 1280)?;
    let mut index = 0;
    let error =
        unsafe { ConvertInterfaceLuidToIndex(&NET_LUID_LH { Value: tun.luid }, &mut index) };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    std::fs::write(
        directory.join("ready.json"),
        format!(
            "{{\"luid\":{},\"index\":{},\"pid\":{}}}",
            tun.luid,
            index,
            std::process::id()
        ),
    )?;
    ready()?;
    let result = exchange(&mut tun);
    let (full, invalid) = tun.send_drops();
    std::fs::write(
        directory.join("stopped.json"),
        format!(
            "{{\"ok\":{},\"full\":{},\"invalid\":{}}}",
            result.is_ok(),
            full,
            invalid
        ),
    )?;
    result
}

fn exchange(tun: &mut AegisTun) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(900);
    while !STOP.load(Ordering::Acquire) && Instant::now() < deadline {
        if let Some(packet) = tun.receive()? {
            if let Some(reply) = packet::reply(&packet) {
                match tun.send(&reply) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => return Err(error),
                }
            }
        } else {
            tun.wait_readable(Duration::from_millis(10))?;
        }
    }
    Ok(())
}
