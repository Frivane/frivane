//! Adopt only the original, already held InstallLock OFD. An independent open
//! of the same inode is never upgraded into removal authority.
use crate::{
    files::{identity, Root},
    lease::LOCKS,
    need,
};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::MetadataExt;

pub(crate) fn exclusive(file: &File) -> io::Result<()> {
    let mut text = String::new();
    File::open(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?
        .take(4097)
        .read_to_string(&mut text)?;
    exclusive_text(&text, &file.metadata()?)
}

pub(crate) fn exclusive_text(text: &str, metadata: &std::fs::Metadata) -> io::Result<()> {
    need(text.len() <= 4096 && text.is_ascii())?;
    let rows = text
        .lines()
        .filter(|line| line.starts_with("lock:"))
        .map(|line| line.split_ascii_whitespace().collect::<Vec<_>>())
        .collect::<Vec<_>>();
    need(rows.len() == 1)?;
    let row = &rows[0];
    need(
        row.len() == 9
            && row[0] == "lock:"
            && row[2..5] == ["FLOCK", "ADVISORY", "WRITE"]
            && row[7..] == ["0", "EOF"]
            && row[1]
                .strip_suffix(':')
                .and_then(|value| value.parse::<u64>().ok())
                .is_some_and(|value| value > 0)
            && row[5].parse::<u32>().is_ok(),
    )?;
    let identity = row[6].split(':').collect::<Vec<_>>();
    need(identity.len() == 3)?;
    need(
        u64::from_str_radix(identity[0], 16).ok() == Some(libc::major(metadata.dev()).into())
            && u64::from_str_radix(identity[1], 16).ok()
                == Some(libc::minor(metadata.dev()).into())
            && identity[2].parse::<u64>().ok() == Some(metadata.ino()),
    )
}

pub(crate) fn install(root: &Root, raw: RawFd) -> io::Result<File> {
    need(raw >= 3)?;
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    need(flags >= 0 && flags & libc::O_PATH == 0 && flags & libc::O_ACCMODE != 3)?;
    let copy = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(copy) };
    exclusive(&file)?;
    root.trusted(&file.metadata()?, false)?;
    let named = root.open(LOCKS[0])?;
    need(identity(&file.metadata()?) == identity(&named.metadata()?))?;
    // If nobody holds the lock this independent probe succeeds: refuse. If
    // another OFD holds it, the following operation on the supplied OFD fails.
    need(unsafe { libc::flock(named.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == -1)?;
    need(io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK))?;
    need(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0)?;
    Ok(file)
}
