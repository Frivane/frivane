//! Win32 side of the stop loop in `halt.rs`.
use super::halt::{Control, Phase, Request};
use super::{status, Handle, SERVICE_WIN32_OWN_PROCESS};
use std::{
    io, mem,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr, thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_DEBUG_NAME,
        SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    },
    System::{
        Services::*,
        Threading::{
            GetCurrentProcess, OpenProcess, OpenProcessToken, TerminateProcess,
            WaitForSingleObject, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        },
    },
};

pub(super) struct Service<'a> {
    handle: &'a Handle,
    started: Instant,
    process: Option<(u32, OwnedHandle)>,
}

impl<'a> Service<'a> {
    pub(super) fn new(handle: &'a Handle) -> Self {
        Self {
            handle,
            started: Instant::now(),
            process: None,
        }
    }

    /// Keep a handle to the process behind this state. SERVICE_STOPPED is
    /// reported before ServiceMain returns, so without it an uninstall could
    /// race the still-mapped executable. The second status query proves that
    /// the opened PID was this service's and not a reused one. A shared
    /// process is never waited for or ended.
    fn retain(&mut self, snapshot: &SERVICE_STATUS_PROCESS) -> io::Result<()> {
        let pid = snapshot.dwProcessId;
        if pid == 0
            || snapshot.dwServiceType & SERVICE_WIN32_OWN_PROCESS == 0
            || self
                .process
                .as_ref()
                .is_some_and(|(known, _)| *known == pid)
        {
            return Ok(());
        }
        let opened = match open_process(pid, PROCESS_SYNCHRONIZE) {
            Ok(opened) => opened,
            Err(error) if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) => {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        if status(self.handle)?.dwProcessId == pid {
            self.process = Some((pid, opened));
        }
        Ok(())
    }
}

impl Control for Service<'_> {
    fn phase(&mut self) -> io::Result<Phase> {
        let snapshot = status(self.handle)?;
        self.retain(&snapshot)?;
        Ok(match snapshot.dwCurrentState {
            SERVICE_STOPPED => Phase::Stopped,
            SERVICE_START_PENDING => Phase::Starting,
            SERVICE_STOP_PENDING => Phase::Stopping,
            _ => Phase::Active,
        })
    }

    fn request_stop(&mut self) -> io::Result<Request> {
        let mut reply = SERVICE_STATUS::default();
        if unsafe { ControlService(self.handle.0, SERVICE_CONTROL_STOP, &mut reply) } != 0 {
            return Ok(Request::Delivered);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error().map(|code| code as u32) {
            Some(
                ERROR_SERVICE_NOT_ACTIVE
                | ERROR_SERVICE_CANNOT_ACCEPT_CTRL
                | ERROR_SERVICE_REQUEST_TIMEOUT,
            ) => Ok(Request::Refused),
            _ => Err(error),
        }
    }

    fn process_remains(&mut self) -> io::Result<bool> {
        let Some((_, process)) = &self.process else {
            return Ok(false);
        };
        match unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } {
            WAIT_OBJECT_0 => Ok(false),
            WAIT_TIMEOUT => Ok(true),
            _ => Err(io::Error::last_os_error()),
        }
    }

    fn terminate(&mut self) -> io::Result<()> {
        let Some((pid, _)) = &self.process else {
            return Ok(());
        };
        // Administrators may wait for a LocalSystem process but need the debug
        // privilege, which they hold disabled, to end it. The retained handle
        // keeps the PID from being reused between the two opens.
        enable_debug_privilege()?;
        let ended = open_process(*pid, PROCESS_TERMINATE).and_then(|process| {
            if unsafe { TerminateProcess(process.as_raw_handle(), 1) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
        // It may have exited by itself meanwhile.
        if ended.is_err() && !self.process_remains()? {
            return Ok(());
        }
        ended
    }

    fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    fn pause(&mut self) {
        thread::sleep(Duration::from_millis(100));
    }
}

fn open_process(pid: u32, access: u32) -> io::Result<OwnedHandle> {
    let raw = unsafe { OpenProcess(access, 0, pid) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn enable_debug_privilege() -> io::Result<()> {
    let mut raw = ptr::null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut raw,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut luid = LUID::default();
    if unsafe { LookupPrivilegeValueW(ptr::null(), SE_DEBUG_NAME, &mut luid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // Success with ERROR_NOT_ALL_ASSIGNED means the token lacks the privilege.
    let adjusted = unsafe {
        AdjustTokenPrivileges(
            token.as_raw_handle(),
            0,
            &privileges,
            mem::size_of_val(&privileges) as u32,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    let error = io::Error::last_os_error();
    if adjusted == 0 || error.raw_os_error() != Some(ERROR_SUCCESS as i32) {
        return Err(error);
    }
    Ok(())
}
