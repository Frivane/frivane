//! The service's link state where the notification-area window can read it: one
//! volatile registry value. Windows lets ordinary users read `HKLM\\SOFTWARE`
//! and only administrators and the system write it, so the window needs no
//! rights and no other program can forge the state. The value is gone after a
//! restart of Windows and holds no address, name or key.
use crate::link_state::Record;
use std::{io, ptr};
use windows_sys::Win32::System::{
    Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegGetValueW, RegSetValueExW, HKEY,
        HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_OPTION_VOLATILE, REG_SZ, RRF_RT_REG_SZ,
    },
    SystemInformation::GetTickCount64,
};

const KEY: &str = "SOFTWARE\\AEGIS-ClientState";
const VALUE: &str = "Link";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn check(code: u32) -> io::Result<()> {
    match code {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

/// Milliseconds since Windows started, sleep included.
pub fn uptime_ms() -> u64 {
    // SAFETY: no arguments, cannot fail.
    unsafe { GetTickCount64() }
}

pub fn write(record: &Record) -> io::Result<()> {
    struct Key(HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: a key opened below.
            unsafe { RegCloseKey(self.0) };
        }
    }
    let (path, name, text) = (wide(KEY), wide(VALUE), wide(&record.encode()));
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: NUL-terminated strings, a writable key handle.
    check(unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_VOLATILE,
            KEY_SET_VALUE,
            ptr::null(),
            &mut key,
            ptr::null_mut(),
        )
    })?;
    let key = Key(key);
    // SAFETY: an open key and `text` with its terminating NUL.
    check(unsafe {
        RegSetValueExW(
            key.0,
            name.as_ptr(),
            0,
            REG_SZ,
            text.as_ptr().cast(),
            (text.len() * 2) as u32,
        )
    })
}

pub fn read() -> Option<Record> {
    let (path, name) = (wide(KEY), wide(VALUE));
    let mut text = [0u16; 128];
    let mut bytes = std::mem::size_of_val(&text) as u32;
    // SAFETY: `text` holds `bytes` bytes; the call always ends it with a NUL.
    check(unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            text.as_mut_ptr().cast(),
            &mut bytes,
        )
    })
    .ok()?;
    let end = text.iter().position(|unit| *unit == 0)?;
    Record::decode(&String::from_utf16(&text[..end]).ok()?)
}

/// Forgets the state; a missing one is fine.
pub fn clear() -> io::Result<()> {
    let path = wide(KEY);
    // SAFETY: a NUL-terminated path to a key without subkeys.
    match check(unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, path.as_ptr()) }) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}
