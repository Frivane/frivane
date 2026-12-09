//! Cosmetic Linux title changes. No privilege, executable or service changes.
use std::{ffi::CString, fs, io, os::unix::fs::FileExt};

pub(super) fn apply(alias: &str) -> io::Result<()> {
    validate_alias(alias)?;
    let name = CString::new(alias).map_err(|_| invalid_alias())?;
    // PR_SET_NAME names the calling thread. The client's block_on startup
    // calls this on the process leader before opening the SOCKS listener.
    let rc = unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr(), 0, 0, 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    replace_command_line(alias)
}

fn invalid_alias() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "process_alias_invalid")
}

fn validate_alias(alias: &str) -> io::Result<()> {
    let lower = alias.to_ascii_lowercase();
    if alias.is_empty()
        || alias.len() > 15
        || !alias
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        || ["aegis", "frivane", "vpn", "proxy"]
            .iter()
            .any(|word| lower.contains(*word))
    {
        return Err(invalid_alias());
    }
    Ok(())
}

fn invalid_region() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "process_title_region_unavailable",
    )
}

fn argument_region(stat: &str) -> io::Result<(u64, usize)> {
    // comm (field 2) may itself contain spaces and parentheses. The fields
    // after its last ')' begin at state (field 3); argv bounds are 48 and 49.
    let (_, rest) = stat.rsplit_once(')').ok_or_else(invalid_region)?;
    let mut fields = rest.split_whitespace().skip(45);
    let start: u64 = fields
        .next()
        .and_then(|value| value.parse().ok())
        .ok_or_else(invalid_region)?;
    let end: u64 = fields
        .next()
        .and_then(|value| value.parse().ok())
        .ok_or_else(invalid_region)?;
    let len = end
        .checked_sub(start)
        .and_then(|len| usize::try_from(len).ok())
        .ok_or_else(invalid_region)?;
    if start == 0 || len == 0 || len > 8 * 1024 * 1024 {
        return Err(invalid_region());
    }
    Ok((start, len))
}

fn replace_command_line(alias: &str) -> io::Result<()> {
    let stat = fs::read_to_string("/proc/self/stat")?;
    let (start, len) = argument_region(&stat)?;
    // Never extend into environment strings or rely on argv storage from a
    // particular libc. Keep the final NUL so procfs never scans into environ.
    if alias.len() >= len {
        return Err(invalid_region());
    }
    let mut title = vec![0; len];
    title[..alias.len()].copy_from_slice(alias.as_bytes());
    // /proc/self/mem accesses only this process. pwrite avoids raw Rust
    // pointers into the initial stack. A restricted procfs/LSM may refuse it;
    // report that refusal through the existing startup warning, without root
    // fallback, re-exec, copying a binary or changing system configuration.
    let memory = fs::OpenOptions::new().write(true).open("/proc/self/mem")?;
    memory.write_all_at(&title, start)
}

#[cfg(test)]
#[path = "process_surface_linux_tests.rs"]
mod tests;
