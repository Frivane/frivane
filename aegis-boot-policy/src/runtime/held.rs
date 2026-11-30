//! A repeatable check of the three OFDs and guard identity received from admission. This check
//! does not replace the initial sealed-runtime execution and SCM_RIGHTS packet.
use super::{digest, owner::Owner};
use crate::{
    actors::Observer,
    files::{identity, Root},
    lease::LOCKS,
    need, refused, state,
};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};

fn duplicate(raw: RawFd, install: bool) -> io::Result<File> {
    need(raw >= 3)?;
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    need(
        flags >= 0
            && flags & libc::O_PATH == 0
            && flags & libc::O_ACCMODE != 3
            && (install || flags & libc::O_ACCMODE == libc::O_RDONLY),
    )?;
    let copy = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(copy) })
    }
}

fn revalidate(root: &Root, files: &[File]) -> io::Result<()> {
    need(files.len() == 3)?;
    for (file, path) in files.iter().zip(LOCKS) {
        crate::inherited::exclusive(file)?;
        root.trusted(&file.metadata()?, false)?;
        let named = root.open(path)?;
        need(identity(&file.metadata()?) == identity(&named.metadata()?))?;
        // An independent OFD must still contend with the received one.
        need(unsafe { libc::flock(named.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == -1)?;
        need(io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK))?;
        // The received OFD itself must be the holder, not a different process.
        need(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0)?;
    }
    Ok(())
}

fn revalidate_guard(root: &Root, guard: &File) -> io::Result<()> {
    root.trusted(&guard.metadata()?, false)?;
    need(identity(&guard.metadata()?) == identity(&root.open(state::GUARD)?.metadata()?))
}

pub(super) fn recheck_with(
    root: &Root,
    observer: &mut impl Observer,
    raw: [RawFd; 4],
    expected: Option<&str>,
) -> io::Result<String> {
    let files: [File; 4] = raw
        .into_iter()
        .enumerate()
        .map(|(index, fd)| duplicate(fd, index == 0))
        .collect::<io::Result<Vec<_>>>()?
        .try_into()
        .map_err(|_| refused())?;
    revalidate(root, &files[..3])?;
    revalidate_guard(root, &files[3])?;
    let before = state::snapshot(root)?;
    let owner = Owner::load(root)?;
    let pin = owner.pin.ok_or_else(refused)?;
    crate::actors::observe(observer)?;
    need(state::snapshot(root)? == before)?;
    let after = Owner::load(root)?;
    need(
        after.raw == owner.raw && after.binding == owner.binding && after.pin == Some(pin.clone()),
    )?;
    revalidate(root, &files[..3])?;
    revalidate_guard(root, &files[3])?;
    let inodes = files[..3]
        .iter()
        .map(|file| file.metadata().map(|metadata| identity(&metadata)))
        .collect::<io::Result<Vec<_>>>()?;
    let token = digest(&serde_json::to_vec(&(
        "aegis_boot_policy_held_v1",
        owner.binding,
        pin,
        identity(&files[3].metadata()?),
        before.guard,
        inodes,
    ))?);
    if let Some(value) = expected {
        need(super::owner::hash_text(value) && value == token)?;
    }
    Ok(token)
}
