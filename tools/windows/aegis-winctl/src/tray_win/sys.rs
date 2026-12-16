//! One Win32 call (or a short fixed sequence) per function. No decisions:
//! those are in `crate::tray`.

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::{mem, ptr};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, GlobalFree, ERROR_ALREADY_EXISTS, ERROR_SERVICE_DOES_NOT_EXIST,
    HANDLE, HWND, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;
use windows_sys::Win32::System::Com::{
    CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{
    GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_SZ,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatusEx,
    QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
    SERVICE_AUTO_START, SERVICE_DISABLED, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    SERVICE_STATUS_PROCESS,
};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, GetExitCodeProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR,
    OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX,
};
use windows_sys::Win32::UI::HiDpi::{GetDpiForSystem, GetDpiForWindow, GetSystemMetricsForDpi};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIconFromResourceEx, DestroyIcon, FindWindowW, MessageBoxW, SystemParametersInfoW, HICON,
    IDYES, LR_DEFAULTCOLOR, MB_DEFBUTTON2, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK,
    MB_SETFOREGROUND, MB_YESNO, SM_CXICON, SM_CXSMICON, SPI_GETHIGHCONTRAST, SW_HIDE,
};

use crate::tray::command::{self, Outcome};
use crate::tray::icon::{self, Tint};
use crate::tray::status::{Probe, ServiceSnapshot, Start};

/// NUL-terminated UTF-16.
pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

pub(crate) fn wide_os(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(Some(0)).collect()
}

/// UTF-16 up to the first NUL.
pub(crate) fn from_wide(units: &[u16]) -> String {
    let end = units
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

struct Service(SC_HANDLE);

impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: a handle this module opened and owns.
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

fn open_service(name: &str, access: u32) -> Result<Service, u32> {
    // SAFETY: local machine, default database.
    let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        // SAFETY: no preconditions.
        return Err(unsafe { GetLastError() });
    }
    let manager = Service(manager);
    let name = wide(name);
    // SAFETY: open manager handle, NUL-terminated name.
    let service = unsafe { OpenServiceW(manager.0, name.as_ptr(), access) };
    if service.is_null() {
        // SAFETY: no preconditions.
        return Err(unsafe { GetLastError() });
    }
    Ok(Service(service))
}

/// The same SCM query as `aegis-winctl service status` (`service::query`).
pub(crate) fn query_service(name: &str) -> Probe {
    let service = match open_service(name, SERVICE_QUERY_STATUS) {
        Ok(service) => service,
        Err(ERROR_SERVICE_DOES_NOT_EXIST) => return Probe::Service(ServiceSnapshot::default()),
        Err(_) => return Probe::Failed,
    };
    let mut status: SERVICE_STATUS_PROCESS = unsafe { mem::zeroed() };
    let mut needed = 0u32;
    // SAFETY: `status` is writable and its size is passed.
    let ok = unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return Probe::Failed;
    }
    Probe::Service(ServiceSnapshot {
        exists: true,
        state_code: status.dwCurrentState,
        win32_exit_code: status.dwWin32ExitCode,
        service_exit_code: status.dwServiceSpecificExitCode,
        pid: status.dwProcessId,
    })
}

/// The service's own word about its link, with the clock it is dated by.
pub(crate) fn link_record() -> Option<(aegis_core::link_state::Record, u64)> {
    use aegis_core::windows_tunnel::link_record;
    Some((link_record::read()?, link_record::uptime_ms()))
}

/// What SCM tells every user about the registered service.
pub(crate) struct ServiceConfig {
    /// `lpBinaryPathName`.
    pub(crate) command: String,
    pub(crate) start: Start,
}

pub(crate) fn service_config(name: &str) -> Option<ServiceConfig> {
    let service = open_service(name, SERVICE_QUERY_CONFIG).ok()?;
    let mut size = 0u32;
    // SAFETY: a size query with no buffer.
    unsafe {
        QueryServiceConfigW(service.0, ptr::null_mut(), 0, &mut size);
    }
    if size == 0 || size > 65536 {
        return None;
    }
    let mut storage = vec![0usize; (size as usize).div_ceil(mem::size_of::<usize>())];
    let config = storage.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    // SAFETY: `storage` is at least `size` bytes and pointer-aligned.
    if unsafe { QueryServiceConfigW(service.0, config, size, &mut size) } == 0 {
        return None;
    }
    // SAFETY: filled by the call above.
    let (binary, start_type) = unsafe { ((*config).lpBinaryPathName, (*config).dwStartType) };
    let start = storage.as_ptr() as usize;
    let end = start + storage.len() * mem::size_of::<usize>();
    if binary.is_null() || (binary as usize) < start || (binary as usize) >= end {
        return None;
    }
    let mut length = 0usize;
    // SAFETY: every read stays inside `storage`.
    while (binary as usize) + (length + 1) * 2 <= end && unsafe { *binary.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: `length` units inside `storage`.
    let units = unsafe { std::slice::from_raw_parts(binary, length) };
    Some(ServiceConfig {
        command: String::from_utf16_lossy(units),
        start: match start_type {
            SERVICE_AUTO_START => Start::Itself,
            SERVICE_DISABLED => Start::Disabled,
            _ => Start::Other,
        },
    })
}

/// Persistent and boot-time AEGIS block filters, as `client doctor` counts
/// them; `None` when Windows does not let this user look.
pub(crate) fn persistent_blocks() -> Option<usize> {
    aegis_core::windows_tunnel::firewall::inspect(None)
        .ok()
        .map(|status| status.persistent_blocks + status.boot_blocks)
}

/// Held for the life of the process: a second aegis-tray in the same
/// session finds it and quits.
pub(crate) struct Instance(HANDLE);

impl Drop for Instance {
    fn drop(&mut self) {
        // SAFETY: the mutex handle this process created.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub(crate) fn single_instance() -> Option<Instance> {
    let name = wide("Local\\AEGIS.Tray.v1");
    // SAFETY: default security, NUL-terminated name.
    let handle = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return None;
    }
    // SAFETY: no preconditions.
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        // SAFETY: the handle just returned.
        unsafe {
            CloseHandle(handle);
        }
        return None;
    }
    Some(Instance(handle))
}

/// Start `exe args` through UAC (`runas`), hidden, and wait for it. Runs on
/// a worker thread: the wait blocks.
pub(crate) fn run_elevated(exe: &Path, args: &[OsString], timeout_ms: u32) -> Outcome {
    let Some(parameters) = command::parameters(args) else {
        return Outcome::StartFailed(87);
    };
    // SAFETY: once per worker thread; balanced below.
    let com = unsafe {
        CoInitializeEx(
            ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        )
    };
    let verb = wide("runas");
    let file = wide_os(exe.as_os_str());
    let parameters = wide(&parameters);
    let directory = exe.parent().map(|dir| wide_os(dir.as_os_str()));
    let mut info: SHELLEXECUTEINFOW = unsafe { mem::zeroed() };
    info.cbSize = mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = parameters.as_ptr();
    info.lpDirectory = directory.as_ref().map_or(ptr::null(), |dir| dir.as_ptr());
    info.nShow = SW_HIDE;
    // SAFETY: every pointer in `info` outlives the call.
    let started = unsafe { ShellExecuteExW(&mut info) } != 0;
    let outcome = if !started {
        // SAFETY: no preconditions.
        command::outcome_from_start_error(unsafe { GetLastError() })
    } else if info.hProcess.is_null() {
        Outcome::StartFailed(0)
    } else {
        // SAFETY: the process handle SEE_MASK_NOCLOSEPROCESS returned.
        let waited = unsafe { WaitForSingleObject(info.hProcess, timeout_ms) };
        let outcome = if waited == WAIT_OBJECT_0 {
            let mut code = 0u32;
            // SAFETY: same handle, writable code.
            if unsafe { GetExitCodeProcess(info.hProcess, &mut code) } == 0 {
                // SAFETY: no preconditions.
                Outcome::StartFailed(unsafe { GetLastError() })
            } else {
                command::outcome_from_exit(code)
            }
        } else if waited == WAIT_TIMEOUT {
            Outcome::TimedOut
        } else {
            // SAFETY: no preconditions.
            Outcome::StartFailed(unsafe { GetLastError() })
        };
        // SAFETY: the handle is ours to close.
        unsafe {
            CloseHandle(info.hProcess);
        }
        outcome
    };
    if com >= 0 {
        // SAFETY: balances the successful CoInitializeEx above.
        unsafe { CoUninitialize() };
    }
    outcome
}

/// The standard Open dialog. `filter` pairs are (description, pattern).
pub(crate) fn open_file(owner: HWND, title: &str, filter: &[(&str, &str)]) -> Option<PathBuf> {
    let mut filter_units: Vec<u16> = Vec::new();
    for (name, pattern) in filter {
        filter_units.extend(name.encode_utf16());
        filter_units.push(0);
        filter_units.extend(pattern.encode_utf16());
        filter_units.push(0);
    }
    filter_units.push(0);
    let title = wide(title);
    let mut buffer = vec![0u16; 32768];
    let mut dialog: OPENFILENAMEW = unsafe { mem::zeroed() };
    dialog.lStructSize = mem::size_of::<OPENFILENAMEW>() as u32;
    dialog.hwndOwner = owner;
    dialog.lpstrFilter = filter_units.as_ptr();
    dialog.lpstrFile = buffer.as_mut_ptr();
    dialog.nMaxFile = buffer.len() as u32;
    dialog.lpstrTitle = title.as_ptr();
    dialog.Flags =
        OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_HIDEREADONLY;
    // SAFETY: every pointer in `dialog` outlives the modal call.
    if unsafe { GetOpenFileNameW(&mut dialog) } == 0 {
        return None;
    }
    let text = from_wide(&buffer);
    (!text.is_empty()).then(|| PathBuf::from(text))
}

/// Put text on the clipboard as CF_UNICODETEXT.
/// The clipboard's text, for a hash the person copied. It is not logged.
pub(crate) fn paste_text(owner: HWND) -> Option<String> {
    const LIMIT: usize = 4096;
    // SAFETY: plain clipboard sequence; the memory stays the clipboard's and is
    // read inside its own size while it is locked.
    unsafe {
        if OpenClipboard(owner) == 0 {
            return None;
        }
        let memory = GetClipboardData(u32::from(CF_UNICODETEXT));
        let source = if memory.is_null() {
            ptr::null()
        } else {
            GlobalLock(memory).cast::<u16>().cast_const()
        };
        let text = (!source.is_null()).then(|| {
            let length = (GlobalSize(memory) / 2).min(LIMIT);
            let units = std::slice::from_raw_parts(source, length);
            let end = units.iter().position(|unit| *unit == 0).unwrap_or(length);
            let text = String::from_utf16_lossy(&units[..end]);
            GlobalUnlock(memory);
            text
        });
        CloseClipboard();
        text
    }
}

pub(crate) fn copy_text(owner: HWND, text: &str) -> bool {
    let units = wide(text);
    let bytes = units.len() * 2;
    // SAFETY: plain clipboard sequence; the memory goes to the clipboard on
    // success and is freed on failure.
    unsafe {
        if OpenClipboard(owner) == 0 {
            return false;
        }
        EmptyClipboard();
        let memory = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if memory.is_null() {
            CloseClipboard();
            return false;
        }
        let target = GlobalLock(memory).cast::<u16>();
        if target.is_null() {
            GlobalFree(memory);
            CloseClipboard();
            return false;
        }
        ptr::copy_nonoverlapping(units.as_ptr(), target, units.len());
        GlobalUnlock(memory);
        let placed = !SetClipboardData(u32::from(CF_UNICODETEXT), memory).is_null();
        if !placed {
            GlobalFree(memory);
        }
        CloseClipboard();
        placed
    }
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: a key this module opened.
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

fn open_key(root: HKEY, path: &str, access: u32) -> Option<Key> {
    let path = wide(path);
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: NUL-terminated path, writable key.
    if unsafe { RegOpenKeyExW(root, path.as_ptr(), 0, access, &mut key) } != 0 {
        return None;
    }
    Some(Key(key))
}

fn query_string(key: &Key, name: &str) -> Option<String> {
    let name = wide(name);
    let mut kind = 0u32;
    let mut size = 0u32;
    // SAFETY: a size query.
    if unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            ptr::null(),
            &mut kind,
            ptr::null_mut(),
            &mut size,
        )
    } != 0
        || kind != REG_SZ
        || size > 65536
    {
        return None;
    }
    let mut units = vec![0u16; (size as usize).div_ceil(2) + 1];
    let mut size = (units.len() * 2) as u32;
    // SAFETY: `units` holds `size` bytes.
    if unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            ptr::null(),
            &mut kind,
            units.as_mut_ptr().cast(),
            &mut size,
        )
    } != 0
    {
        return None;
    }
    Some(from_wide(&units))
}

fn query_dword(key: &Key, name: &str) -> Option<u32> {
    let name = wide(name);
    let mut kind = 0u32;
    let mut value = 0u32;
    let mut size = 4u32;
    // SAFETY: a 4-byte buffer for a REG_DWORD.
    let ok = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            ptr::null(),
            &mut kind,
            (&mut value as *mut u32).cast(),
            &mut size,
        )
    } == 0;
    (ok && kind == REG_DWORD && size == 4).then_some(value)
}

/// The autostart value under HKCU\...\Run, if any.
pub(crate) fn autostart_value() -> Option<String> {
    let key = open_key(
        HKEY_CURRENT_USER,
        crate::tray::autostart::RUN_KEY,
        KEY_QUERY_VALUE,
    )?;
    query_string(&key, crate::tray::autostart::VALUE_NAME)
}

/// Write (`Some`) or remove (`None`) the autostart value.
pub(crate) fn set_autostart(value: Option<&str>) -> bool {
    let Some(key) = open_key(
        HKEY_CURRENT_USER,
        crate::tray::autostart::RUN_KEY,
        KEY_SET_VALUE,
    ) else {
        return false;
    };
    let name = wide(crate::tray::autostart::VALUE_NAME);
    match value {
        Some(value) => {
            let data = wide(value);
            // SAFETY: REG_SZ bytes including the terminating NUL.
            let result = unsafe {
                RegSetValueExW(
                    key.0,
                    name.as_ptr(),
                    0,
                    REG_SZ,
                    data.as_ptr().cast(),
                    (data.len() * 2) as u32,
                )
            };
            result == 0
        }
        // SAFETY: NUL-terminated value name.
        None => {
            let result = unsafe { RegDeleteValueW(key.0, name.as_ptr()) };
            result == 0 || result == windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND
        }
    }
}

/// Windows version numbers from the registry (`GetVersionExW` lies to an
/// unmanifested program).
pub(crate) fn windows_version() -> Option<(u32, u32, u32)> {
    let key = open_key(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        KEY_QUERY_VALUE,
    )?;
    let major = query_dword(&key, "CurrentMajorVersionNumber")?;
    let minor = query_dword(&key, "CurrentMinorVersionNumber")?;
    let build = query_string(&key, "CurrentBuildNumber")?
        .trim()
        .parse()
        .ok()?;
    Some((major, minor, build))
}

pub(crate) fn ui_langid() -> u16 {
    // SAFETY: no preconditions.
    unsafe { GetUserDefaultUILanguage() }
}

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Info,
    Error,
}

pub(crate) fn message(owner: HWND, title: &str, text: &str, kind: Kind) {
    let icon = match kind {
        Kind::Info => MB_ICONINFORMATION,
        Kind::Error => MB_ICONERROR,
    };
    let title = wide(title);
    let text = wide(text);
    // SAFETY: NUL-terminated strings, modal call.
    unsafe {
        MessageBoxW(
            owner,
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | icon | MB_SETFOREGROUND,
        );
    }
}

pub(crate) fn ask(owner: HWND, title: &str, text: &str) -> bool {
    let title = wide(title);
    let text = wide(text);
    // SAFETY: NUL-terminated strings, modal call.
    unsafe {
        MessageBoxW(
            owner,
            text.as_ptr(),
            title.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_SETFOREGROUND | MB_DEFBUTTON2,
        ) == IDYES
    }
}

/// Icon sizes at `dpi`: title bars and the tray, then the taskbar.
pub(crate) fn small_icon(dpi: i32) -> i32 {
    // SAFETY: no preconditions.
    unsafe { GetSystemMetricsForDpi(SM_CXSMICON, dpi as u32) }
}

pub(crate) fn large_icon(dpi: i32) -> i32 {
    // SAFETY: no preconditions.
    unsafe { GetSystemMetricsForDpi(SM_CXICON, dpi as u32) }
}

/// The scale of the monitor with the notification area.
pub(crate) fn taskbar_dpi() -> i32 {
    let class = wide("Shell_TrayWnd");
    // SAFETY: NUL-terminated class name; without Explorer the handle is null
    // and the primary monitor's scale is used.
    let dpi = unsafe {
        let taskbar = FindWindowW(class.as_ptr(), ptr::null());
        match GetDpiForWindow(taskbar) {
            0 => GetDpiForSystem(),
            dpi => dpi,
        }
    };
    dpi as i32
}

pub(crate) fn destroy_icon(icon: HICON) {
    if !icon.is_null() {
        // SAFETY: an icon of `make_icon` nothing shows any more.
        unsafe {
            DestroyIcon(icon);
        }
    }
}

/// The person chose a high-contrast theme: only system colours are used.
pub(crate) fn high_contrast() -> bool {
    let mut info: HIGHCONTRASTW = unsafe { mem::zeroed() };
    info.cbSize = mem::size_of::<HIGHCONTRASTW>() as u32;
    let target = (&mut info as *mut HIGHCONTRASTW).cast();
    // SAFETY: a writable structure with its size set.
    let known = unsafe { SystemParametersInfoW(SPI_GETHIGHCONTRAST, info.cbSize, target, 0) } != 0;
    known && info.dwFlags & HCF_HIGHCONTRASTON != 0
}

/// Load the controls the manifest asks for.
pub(crate) fn init_controls() {
    let request = INITCOMMONCONTROLSEX {
        dwSize: mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
        dwICC: ICC_STANDARD_CLASSES,
    };
    // SAFETY: a filled request; a failure leaves the plain controls.
    unsafe {
        InitCommonControlsEx(&request);
    }
}

/// The Frivane icon of `size` pixels, tinted for the state.
pub(crate) fn make_icon(tint: Tint, size: i32) -> HICON {
    let size = size.clamp(16, 64) as u32;
    let Ok(entries) = icon::parse(icon::TRAY_ICO) else {
        return ptr::null_mut();
    };
    let Some(entry) = icon::pick(&entries, size) else {
        return ptr::null_mut();
    };
    let bytes = icon::tinted(entry.bytes, tint);
    // SAFETY: one icon image (BITMAPINFOHEADER + pixels + mask) of
    // `bytes.len()` bytes, format version 3.
    unsafe {
        CreateIconFromResourceEx(
            bytes.as_ptr(),
            bytes.len() as u32,
            1,
            0x0003_0000,
            size as i32,
            size as i32,
            LR_DEFAULTCOLOR,
        )
    }
}

/// `%ProgramData%` and `%LOCALAPPDATA%`.
pub(crate) fn program_data() -> Option<PathBuf> {
    std::env::var_os("ProgramData").map(PathBuf::from)
}

pub(crate) fn local_app_data() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
}
