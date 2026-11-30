//! Darwin ACLs can grant write even when POSIX mode is readonly: refuse them.
use std::{fs::File, io};

#[cfg(target_os = "macos")]
pub(super) fn no_acl(file: &File) -> io::Result<()> {
    use std::ffi::c_void;
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn acl_get_fd_np(fd: libc::c_int, kind: libc::c_int) -> *mut c_void;
        fn acl_free(acl: *mut c_void) -> libc::c_int;
    }
    // SDK sys/acl.h: ACL_TYPE_EXTENDED=0x100. ENOENT is no extended ACL;
    // unsupported/read errors refuse instead of assuming mode bits suffice.
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), 0x100) };
    if acl.is_null() {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(error);
    }
    // SAFETY: the ACL object was allocated by acl_get_fd_np and is freed once.
    unsafe {
        acl_free(acl);
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "extended ACL not admitted",
    ))
}

#[cfg(not(target_os = "macos"))]
pub(super) fn no_acl(_file: &File) -> io::Result<()> {
    // Non-Darwin code is compiled only by Unix fixture tests. POSIX ACL write
    // grants require a group-mask write bit, already refused by mode checks.
    Ok(())
}
