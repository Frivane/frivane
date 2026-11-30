//! Authenticate only the pinned helper or its pinned admission child. Waiting
//! grants no inverse permission and never publishes a healthy assessment.
mod process;
mod proof;

use super::owner::Owner;
use crate::{
    files::{identity, Root},
    need, refused, state,
};
use process::Process;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::time::{Duration, Instant};

pub(super) fn parent(root: &Root) -> io::Result<()> {
    let owner = Owner::load(root)?;
    let parent = Process::open(root, unsafe { libc::getppid() })?;
    proof::helper(root, &parent, owner.helper_hash()?)?;
    proof::locks(root, &parent)?;
    parent.stable()?;
    let after = Owner::load(root)?;
    need(after.binding == owner.binding && after.pin == owner.pin)
}

pub(super) fn find(root: &Root) -> io::Result<bool> {
    let before = state::snapshot(root)?;
    let owner = Owner::load(root)?;
    let pin = owner.pin.as_ref().ok_or_else(refused)?;
    let source = owner.helper_hash()?;
    let mut count = 0;
    for entry in std::fs::read_dir("/proc")? {
        let name = entry?.file_name();
        let Some(pid) = name.to_str().and_then(|name| name.parse::<i32>().ok()) else {
            continue;
        };
        count += 1;
        need(count <= 4096)?;
        let Ok(process) = Process::open(root, pid) else {
            continue;
        };
        let helper = proof::helper(root, &process, source).is_ok();
        let native = if helper {
            false
        } else {
            process.native(&pin.binary_sha256).is_ok()
                && Process::open(root, process.parent)
                    .is_ok_and(|parent| proof::helper(root, &parent, source).is_ok())
        };
        if !(helper || native) || proof::locks(root, &process).is_err() {
            continue;
        }
        process.stable()?;
        let after = Owner::load(root)?;
        need(
            after.binding == owner.binding
                && after.pin == owner.pin
                && state::snapshot(root)? == before,
        )?;
        return Ok(true);
    }
    Ok(false)
}

pub(super) fn wait_with(root: &Root, descriptor: RawFd, budget: Duration) -> io::Result<bool> {
    need(descriptor >= 3 && budget <= Duration::from_secs(100))?;
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
    need(flags >= 0 && flags & (libc::O_ACCMODE | libc::O_PATH) == 0)?;
    let raw = unsafe { libc::fcntl(descriptor, libc::F_DUPFD_CLOEXEC, 3) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(raw) };
    root.trusted(&file.metadata()?, false)?;
    let original = identity(&file.metadata()?);
    let deadline = Instant::now() + budget;
    let mut recognized = false;
    loop {
        need(original == identity(&root.open(crate::lease::LOCKS[1])?.metadata()?))?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            need(original == identity(&root.open(crate::lease::LOCKS[1])?.metadata()?))?;
            return Ok(true);
        }
        need(io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK))?;
        let active = find(root)?;
        if !active {
            // Exit can race the proc walk. Only actual ownership of the
            // original OFD permits the next assessment in that case.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                need(original == identity(&root.open(crate::lease::LOCKS[1])?.metadata()?))?;
                return Ok(true);
            }
            need(!recognized)?;
            return Ok(false);
        }
        recognized = true;
        need(Instant::now() < deadline)?;
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests;
