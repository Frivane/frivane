use crate::{
    files::{identity, Root},
    need, refused, PROTOCOL,
};
use std::fs::File;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

pub(crate) const LOCKS: &[&str; 3] = &[
    "/run/aegis-auto-install.lock",
    "/var/lib/aegis-install/client/device-guard.conf.lock",
    "/var/lib/aegis-install/initrd-policy.lock",
];

/// The role's DHCP pin and monitor take the guard lock briefly every few
/// seconds. Another installer or initrd transaction is refused at once.
const GUARD_WAIT: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 30_000 });

pub(crate) struct Locks([File; 3]);

fn take(file: &File, wait: Duration) -> io::Result<()> {
    let until = Instant::now() + wait;
    while unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        need(io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK))?;
        need(Instant::now() < until)?;
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

/// The volatile mutex is born after every boot, like the installer's own.
/// O_EXCL keeps one inode: the loser of a creation race opens the winner's.
pub(crate) fn volatile(root: &Root, logical: &str) -> io::Result<File> {
    let absent = |error: &io::Error, kind| error.kind() == kind;
    match root.open(logical) {
        Err(error) if absent(&error, io::ErrorKind::NotFound) => {}
        found => return found,
    }
    let (parent, leaf) = root.parent(logical)?;
    let name = std::ffi::CString::new(leaf).map_err(|_| refused())?;
    let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags, 0o600) };
    if raw < 0 {
        let error = io::Error::last_os_error();
        need(absent(&error, io::ErrorKind::AlreadyExists))?;
        return root.open(logical);
    }
    let file = unsafe { File::from_raw_fd(raw) };
    need(unsafe { libc::fchmod(raw, 0o600) } == 0)?;
    Ok(file)
}

fn duplicate(raw: RawFd) -> io::Result<OwnedFd> {
    need(raw >= 3)?;
    let fd = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

pub(crate) fn channel(raw: RawFd) -> io::Result<OwnedFd> {
    need(raw >= 3)?;
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
    need(flags >= 0 && unsafe { libc::fcntl(raw, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == 0)?;
    let fd = duplicate(raw)?;
    let raw = fd.as_raw_fd();
    let mut kind: i32 = 0;
    let mut length = size_of::<i32>() as libc::socklen_t;
    need(
        unsafe {
            libc::getsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut kind as *mut i32).cast(),
                &mut length,
            )
        } == 0
            && length as usize == size_of::<i32>()
            && kind == libc::SOCK_SEQPACKET,
    )?;
    let mut address: libc::sockaddr_un = unsafe { zeroed() };
    length = size_of::<libc::sockaddr_un>() as libc::socklen_t;
    need(
        unsafe {
            libc::getpeername(
                raw,
                (&mut address as *mut libc::sockaddr_un).cast(),
                &mut length,
            )
        } == 0
            && address.sun_family as i32 == libc::AF_UNIX
            && length as usize == size_of::<libc::sa_family_t>(),
    )?;
    let mut credentials: libc::ucred = unsafe { zeroed() };
    length = size_of::<libc::ucred>() as libc::socklen_t;
    need(
        unsafe {
            libc::getsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut credentials as *mut libc::ucred).cast(),
                &mut length,
            )
        } == 0
            && length as usize == size_of::<libc::ucred>()
            && credentials.uid == 0
            && credentials.gid == 0,
    )?;
    Ok(fd)
}

impl Locks {
    pub(crate) fn raw_fds(&self) -> [RawFd; 3] {
        self.0.each_ref().map(AsRawFd::as_raw_fd)
    }

    pub(crate) fn acquire(root: &Root) -> io::Result<Self> {
        Self::acquire_with_install(root, None)
    }

    pub(crate) fn acquire_with_install(root: &Root, inherited: Option<RawFd>) -> io::Result<Self> {
        let mut files = Vec::new();
        for (index, path) in LOCKS.iter().enumerate() {
            if let (0, Some(raw)) = (index, inherited) {
                files.push(crate::inherited::install(root, raw)?);
                continue;
            }
            let file = if index == 0 {
                volatile(root, path)?
            } else {
                root.open(path)?
            };
            take(
                &file,
                if index == 1 {
                    GUARD_WAIT
                } else {
                    Duration::ZERO
                },
            )?;
            files.push(file);
        }
        let locks = Self(files.try_into().map_err(|_| refused())?);
        locks.revalidate(root)?;
        Ok(locks)
    }

    pub(crate) fn revalidate(&self, root: &Root) -> io::Result<()> {
        for (file, path) in self.0.iter().zip(LOCKS) {
            let held = file.metadata()?;
            root.trusted(&held, false)?;
            let named = root.open(path)?;
            need(identity(&held) == identity(&named.metadata()?))?;
            // Independent OFD must contend. Never unlock the held OFD.
            need(unsafe { libc::flock(named.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0)?;
            need(io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK))?;
        }
        Ok(())
    }

    pub(crate) fn send(&self, channel: &OwnedFd) -> io::Result<()> {
        self.send_payload(channel, PROTOCOL.as_bytes(), None)
    }

    pub(crate) fn send_bound(
        &self,
        channel: &OwnedFd,
        token: &str,
        guard: &File,
    ) -> io::Result<()> {
        need(token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()))?;
        let payload = format!("{PROTOCOL}\n{token}");
        self.send_payload(channel, payload.as_bytes(), Some(guard.as_raw_fd()))
    }

    fn send_payload(
        &self,
        channel: &OwnedFd,
        payload: &[u8],
        guard: Option<RawFd>,
    ) -> io::Result<()> {
        let mut vector = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast(),
            iov_len: payload.len(),
        };
        // Aligned storage; CMSG_SPACE accounts for the payload's trailing padding.
        let count = 3 + usize::from(guard.is_some());
        let space = unsafe { libc::CMSG_SPACE((count * size_of::<RawFd>()) as u32) } as usize;
        let mut control = vec![0usize; space.div_ceil(size_of::<usize>())];
        let mut message: libc::msghdr = unsafe { zeroed() };
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = space as _;
        unsafe {
            let header = libc::CMSG_FIRSTHDR(&message);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN((count * size_of::<RawFd>()) as u32) as _;
            let descriptors = libc::CMSG_DATA(header).cast::<RawFd>();
            for (index, file) in self.0.iter().enumerate() {
                descriptors.add(index).write(file.as_raw_fd());
            }
            if let Some(guard) = guard {
                descriptors.add(3).write(guard);
            }
            need(
                libc::sendmsg(
                    channel.as_raw_fd(),
                    &message,
                    libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                ) == payload.len() as isize,
            )
        }
    }
}
