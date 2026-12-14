//! Linux file operations whose libc exports differ between target runtimes.

#[cfg(not(target_env = "musl"))]
pub use libc::renameat2;

/// Invoke the kernel operation without requiring a musl `renameat2` export.
/// The result and errno come directly from libc's syscall wrapper.
///
/// # Safety
/// Both paths must point to valid NUL-terminated strings for this call.
#[cfg(target_env = "musl")]
pub unsafe fn renameat2(
    old_dir: libc::c_int,
    old_path: *const libc::c_char,
    new_dir: libc::c_int,
    new_path: *const libc::c_char,
    flags: libc::c_uint,
) -> libc::c_int {
    unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            old_dir,
            old_path,
            new_dir,
            new_path,
            flags,
        ) as libc::c_int
    }
}

#[cfg(test)]
mod tests;
