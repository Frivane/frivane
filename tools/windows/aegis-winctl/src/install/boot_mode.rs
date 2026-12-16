//! Windows test mode: the only state in which this kit's test-signed tunnel
//! driver loads. Read-only. Nothing here changes boot settings; a person who
//! chose the own driver turns test mode on themselves (Windows guide, section
//! "Own driver (test mode)").
use super::*;
use std::ptr;
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS},
    System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ},
};

const CONTROL: &str = "SYSTEM\\CurrentControlSet\\Control";
const SECURE_BOOT: &str = "SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State";

/// Refuse, before the first change, a kit whose driver this Windows will not
/// load. There is no fallback to another adapter.
pub(super) fn require(driver_files: &BTreeMap<String, Vec<u8>>) -> Result<(), WinctlError> {
    if driver_files.is_empty() || active()? {
        return Ok(());
    }
    Err(WinctlError::TestModeRequired)
}

/// Test signing in the options this Windows booted with, and no Secure Boot
/// (with Secure Boot on, Windows ignores test signing).
fn active() -> Result<bool, WinctlError> {
    let options = read_string(CONTROL, "SystemStartOptions")?.unwrap_or_default();
    let secure_boot = read_dword(SECURE_BOOT, "UEFISecureBootEnabled")?.unwrap_or(0);
    Ok(test_signing_booted(&options) && secure_boot == 0)
}

/// Boot options as Windows records them, for example
/// " TESTSIGNING  NOEXECUTE=OPTIN".
fn test_signing_booted(options: &str) -> bool {
    options
        .split_ascii_whitespace()
        .any(|option| option.eq_ignore_ascii_case("TESTSIGNING"))
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn read_string(key: &str, value: &str) -> Result<Option<String>, WinctlError> {
    let (key, value) = (wide(key), wide(value));
    let mut text = [0u16; 512];
    let mut bytes = std::mem::size_of_val(&text) as u32;
    // SAFETY: `text` holds `bytes` bytes; the call ends a string with a NUL
    // or fails without writing past the buffer.
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            text.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    match code {
        ERROR_SUCCESS => {
            let end = text
                .iter()
                .position(|unit| *unit == 0)
                .unwrap_or(text.len());
            Ok(Some(String::from_utf16_lossy(&text[..end])))
        }
        ERROR_FILE_NOT_FOUND => Ok(None),
        code => Err(std::io::Error::from_raw_os_error(code as i32).into()),
    }
}

fn read_dword(key: &str, value: &str) -> Result<Option<u32>, WinctlError> {
    let (key, value) = (wide(key), wide(value));
    let mut data = 0u32;
    let mut bytes = std::mem::size_of::<u32>() as u32;
    // SAFETY: `data` is a writable DWORD of `bytes` bytes.
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            (&mut data as *mut u32).cast(),
            &mut bytes,
        )
    };
    match code {
        ERROR_SUCCESS => Ok(Some(data)),
        ERROR_FILE_NOT_FOUND => Ok(None),
        code => Err(std::io::Error::from_raw_os_error(code as i32).into()),
    }
}

#[cfg(test)]
mod tests {
    use super::test_signing_booted;

    #[test]
    fn test_signing_is_one_whole_boot_option() {
        assert!(test_signing_booted(" TESTSIGNING  NOEXECUTE=OPTIN"));
        assert!(test_signing_booted(" NOEXECUTE=OPTIN  testsigning"));
        assert!(!test_signing_booted(" NOEXECUTE=OPTIN"));
        assert!(!test_signing_booted(""));
        assert!(!test_signing_booted(" NOTESTSIGNING"));
    }
}
