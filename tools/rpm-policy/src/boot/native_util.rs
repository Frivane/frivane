use crate::{Error, Result};
use std::{fs::File, io::Read, os::unix::fs::MetadataExt};

pub(crate) fn nonce() -> Result<String> {
    let mut bytes = [0u8; 32];
    let mut offset = 0;
    while offset < bytes.len() {
        let n = unsafe {
            libc::getrandom(bytes[offset..].as_mut_ptr().cast(), bytes.len() - offset, 0)
        };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(Error::Io);
        }
        if n == 0 {
            return Err(Error::Io);
        }
        offset += n as usize;
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

pub(crate) fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
pub(crate) fn kernel(s: &str) -> bool {
    !s.is_empty()
        && s.len() < 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
}

pub(crate) fn self_bytes() -> Result<Vec<u8>> {
    let mut f = File::open("/proc/self/exe")?;
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.gid() != 0 || m.mode() & 0o7022 != 0 || m.len() > 16 << 20
    {
        return Err(Error::Ownership);
    }
    let mut bytes = Vec::new();
    f.by_ref().take((16 << 20) + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != m.len() {
        return Err(Error::Changed);
    }
    if bytes.get(..7) != Some(b"\x7fELF\x02\x01\x01") || bytes.get(18..20) != Some(&[62, 0]) {
        return Err(Error::Boot);
    }
    let offset = u64::from_le_bytes(
        bytes
            .get(32..40)
            .ok_or(Error::Boot)?
            .try_into()
            .map_err(|_| Error::Boot)?,
    ) as usize;
    let size = u16::from_le_bytes(
        bytes
            .get(54..56)
            .ok_or(Error::Boot)?
            .try_into()
            .map_err(|_| Error::Boot)?,
    ) as usize;
    let count = u16::from_le_bytes(
        bytes
            .get(56..58)
            .ok_or(Error::Boot)?
            .try_into()
            .map_err(|_| Error::Boot)?,
    ) as usize;
    if size != 56 || count > 128 {
        return Err(Error::Boot);
    }
    for i in 0..count {
        let p = offset.checked_add(i * size).ok_or(Error::Limit)?;
        let tag = u32::from_le_bytes(
            bytes
                .get(p..p.checked_add(4).ok_or(Error::Limit)?)
                .ok_or(Error::Boot)?
                .try_into()
                .map_err(|_| Error::Boot)?,
        );
        if tag == 3 {
            return Err(Error::Boot);
        }
    }
    Ok(bytes)
}

pub(crate) fn uname() -> Result<String> {
    let mut u = std::mem::MaybeUninit::<libc::utsname>::uninit();
    if unsafe { libc::uname(u.as_mut_ptr()) } != 0 {
        return Err(Error::Io);
    }
    let u = unsafe { u.assume_init() };
    let s = unsafe { std::ffi::CStr::from_ptr(u.release.as_ptr()) }
        .to_str()
        .map_err(|_| Error::Format)?
        .to_string();
    if !kernel(&s) {
        return Err(Error::Boot);
    }
    Ok(s)
}

pub(crate) fn proc_text(path: &str, maximum: u64) -> Result<String> {
    let mut b = Vec::new();
    File::open(path)?.take(maximum + 1).read_to_end(&mut b)?;
    if b.len() as u64 > maximum {
        return Err(Error::Limit);
    }
    String::from_utf8(b)
        .map(|s| s.trim().into())
        .map_err(|_| Error::Format)
}

pub(crate) fn boot_id() -> Result<String> {
    let s = proc_text("/proc/sys/kernel/random/boot_id", 64)?;
    if !super::uuid(&s) {
        return Err(Error::Boot);
    }
    Ok(s)
}
