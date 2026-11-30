//! Keep the sender's original OFDs until the receiver has installed its copies.
//! A final reply prevents an older sender from masquerading as this handshake.
use super::owner::hash_text;
use crate::{need, refused};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

fn frame(prefix: &str, token: &str) -> io::Result<Vec<u8>> {
    need(hash_text(token))?;
    Ok(format!("{prefix}\n{token}").into_bytes())
}

pub(super) fn acknowledge(channel: &OwnedFd, token: &str, budget: Duration) -> io::Result<()> {
    need(budget <= Duration::from_secs(90))?;
    let expected = frame("aegis-boot-policy-received-v1", token)?;
    let deadline = Instant::now().checked_add(budget).ok_or_else(refused)?;
    loop {
        let now = Instant::now();
        need(now < deadline)?;
        let timeout = (deadline - now).as_nanos().div_ceil(1_000_000) as i32;
        let mut poll = libc::pollfd {
            fd: channel.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let status = unsafe { libc::poll(&mut poll, 1, timeout) };
        if status < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        need(
            status == 1
                && poll.revents & libc::POLLIN != 0
                && poll.revents & (libc::POLLERR | libc::POLLNVAL) == 0,
        )?;
        let mut bytes = [0u8; 128];
        let mut vector = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        // No ancillary payload is admitted. Linux discards and closes rights
        // that do not fit a zero-length control buffer; MSG_CTRUNC refuses it.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        let count = unsafe {
            libc::recvmsg(
                channel.as_raw_fd(),
                &mut message,
                libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
            )
        };
        need(
            count == expected.len() as isize
                && message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) == 0
                && bytes[..expected.len()] == expected,
        )?;
        return Ok(());
    }
}

pub(super) fn confirm(channel: &OwnedFd, token: &str) -> io::Result<()> {
    let packet = frame("aegis-boot-policy-held-v1", token)?;
    need(
        unsafe {
            libc::send(
                channel.as_raw_fd(),
                packet.as_ptr().cast(),
                packet.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        } == packet.len() as isize,
    )
}
