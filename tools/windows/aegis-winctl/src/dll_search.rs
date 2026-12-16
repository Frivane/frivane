//! DLL search of aegis-winctl. The tray starts winctl as administrator from a
//! kit the person unpacked, often in Downloads, where any program of theirs
//! can put a DLL next to it. Review 0354: winctl never limited the search,
//! so such a DLL would load with administrator rights. `main` calls
//! [`restrict`] first: every DLL loaded after it (by winctl or by the system
//! code it calls, such as the setup, shell and trust APIs) comes from
//! System32 only. The static imports of the executable are bound by the
//! loader before `main` runs; for them the MSVC link sets the image's
//! `DependentLoadFlags` to the same System32-only search (build.rs).

/// Search System32 only for every later DLL load of this process.
#[cfg(windows)]
pub(crate) fn restrict() -> std::io::Result<()> {
    use windows_sys::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    // SAFETY: no pointers; changes only this process's DLL search order.
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// `DependentLoadFlags` of a PE32+ image's load configuration, if any.
    fn dependent_load_flags(image: &[u8]) -> Option<u16> {
        let u16_at = |at: usize| Some(u16::from_le_bytes(image.get(at..at + 2)?.try_into().ok()?));
        let u32_at = |at: usize| Some(u32::from_le_bytes(image.get(at..at + 4)?.try_into().ok()?));
        let header = u32_at(0x3c)? as usize;
        if image.get(header..header + 4)? != b"PE\0\0" {
            return None;
        }
        let sections = u16_at(header + 6)? as usize;
        let optional = header + 24;
        if u16_at(optional)? != 0x20b {
            return None;
        }
        let rva = u32_at(optional + 112 + 8 * 10)?;
        if rva == 0 {
            return None;
        }
        let table = optional + u16_at(header + 20)? as usize;
        (0..sections).find_map(|index| {
            let section = table + 40 * index;
            let (size, address) = (u32_at(section + 8)?, u32_at(section + 12)?);
            let raw = u32_at(section + 20)?;
            (address..address.checked_add(size)?)
                .contains(&rva)
                .then(|| u16_at((rva - address + raw) as usize + 0x4e))?
        })
    }

    fn image(flags: u16) -> Vec<u8> {
        let mut image = vec![0u8; 0x400];
        image[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        image[0x40..0x44].copy_from_slice(b"PE\0\0");
        image[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
        image[0x54..0x56].copy_from_slice(&0xf0u16.to_le_bytes());
        let optional = 0x58;
        image[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        let directory = optional + 112 + 8 * 10;
        image[directory..directory + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        let section = optional + 0xf0;
        for (at, value) in [(8, 0x1000u32), (12, 0x1000), (16, 0x200), (20, 0x200)] {
            image[section + at..section + at + 4].copy_from_slice(&value.to_le_bytes());
        }
        image[0x200 + 0x4e..0x200 + 0x50].copy_from_slice(&flags.to_le_bytes());
        image
    }

    #[test]
    fn the_load_configuration_flag_is_read_where_windows_reads_it() {
        assert_eq!(dependent_load_flags(&image(0x800)), Some(0x800));
        assert_eq!(dependent_load_flags(&image(0)), Some(0));
        let mut without = image(0x800);
        without[0x58 + 112 + 80..0x58 + 112 + 84].fill(0);
        assert_eq!(dependent_load_flags(&without), None);
        assert_eq!(dependent_load_flags(b"MZ"), None);
    }

    /// The MSVC-linked winctl CI builds (AEGIS_TEST_WINCTL) binds its static
    /// imports from System32 only.
    #[cfg(all(windows, target_env = "msvc"))]
    #[test]
    #[ignore = "needs AEGIS_TEST_WINCTL, the built aegis-winctl.exe"]
    fn the_built_winctl_takes_its_static_imports_from_system32() {
        let path = std::env::var_os("AEGIS_TEST_WINCTL").expect("AEGIS_TEST_WINCTL");
        let image = std::fs::read(path).unwrap();
        assert_eq!(dependent_load_flags(&image), Some(0x800));
    }

    /// The limit comes before anything else `main` does.
    #[test]
    fn main_limits_the_dll_search_first() {
        let source = include_str!("main.rs");
        let body = source
            .split_once("fn main() {")
            .expect("winctl main")
            .1
            .trim_start();
        assert!(
            body.starts_with("#[cfg(windows)]\n    if let Err(error) = dll_search::restrict() {"),
            "{}",
            &body[..body.len().min(160)]
        );
    }

    /// A file beside the executable is no longer found by name: the load
    /// fails with "module not found" (126), not with "bad image" (193), which
    /// is what loading the planted non-DLL would report.
    #[cfg(windows)]
    #[test]
    fn a_dll_beside_the_executable_is_not_found_after_the_limit() {
        use windows_sys::Win32::System::LibraryLoader::LoadLibraryExW;
        let dir = std::env::current_exe().unwrap();
        let planted = dir.parent().unwrap().join("aegis-dll-search-probe.dll");
        std::fs::write(&planted, b"not a DLL").unwrap();
        super::restrict().expect("SetDefaultDllDirectories");
        let name: Vec<u16> = "aegis-dll-search-probe.dll\0".encode_utf16().collect();
        // SAFETY: a NUL-terminated name; nothing is loaded on failure.
        let module = unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), 0) };
        let error = std::io::Error::last_os_error().raw_os_error();
        let _ = std::fs::remove_file(&planted);
        assert!(module.is_null());
        assert_eq!(error, Some(126), "the planted file was not even looked at");
        let system: Vec<u16> = "version.dll\0".encode_utf16().collect();
        // SAFETY: as above; a System32 DLL still loads and is freed at once.
        let module = unsafe { LoadLibraryExW(system.as_ptr(), std::ptr::null_mut(), 0) };
        assert!(!module.is_null());
        unsafe { windows_sys::Win32::Foundation::FreeLibrary(module) };
    }
}
