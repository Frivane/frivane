#[cfg(target_os = "linux")]
#[path = "process_surface_linux.rs"]
mod linux;

/// Apply a cosmetic title after the caller has consumed its CLI arguments.
///
/// On Linux this names the calling thread and replaces the original argv
/// storage, so callers must not read `std::env::args*` afterward or concurrently.
/// The client invokes it on the process leader before accepting connections.
/// Executable paths, environments and service identities are not changed.
pub fn apply_process_alias(alias: &str) -> std::io::Result<()> {
    let sanitized = alias.trim();
    if sanitized.is_empty() {
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        linux::apply(sanitized)
    }

    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;

        let truncated = truncate_alias(sanitized, 63);
        let c_alias = CString::new(truncated)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "process_alias"))?;
        let rc = unsafe { libc::pthread_setname_np(c_alias.as_ptr()) };
        if rc != 0 {
            Err(std::io::Error::from_raw_os_error(rc))
        } else {
            Ok(())
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = sanitized;
        Ok(())
    }
}

#[cfg(any(target_os = "macos", test))]
fn truncate_alias(alias: &str, max_len: usize) -> String {
    alias.chars().take(max_len).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_alias_respects_bound() {
        assert_eq!(truncate_alias("abcdefghijklmnop", 8), "abcdefgh");
    }
}
