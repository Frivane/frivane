//! One bounded message with optional `SCM_RIGHTS` descriptors.
//!
//! Every received descriptor becomes an [`OwnedFd`] before any check, so a
//! refused message (extra, unexpected or truncated descriptors) closes them.

use std::io;
use std::mem::{size_of, size_of_val, zeroed};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

/// Upper bound accepted from a peer; admission requires exactly 0 or 1.
pub const MAX_DESCRIPTORS: usize = 4;
const CONTROL_WORDS: usize = 16;

#[derive(Debug)]
pub struct Received {
    pub payload: Vec<u8>,
    pub descriptors: Vec<OwnedFd>,
    /// Payload or control data was truncated, or a foreign control message arrived.
    pub truncated: bool,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
const SEND_FLAGS: libc::c_int = libc::MSG_NOSIGNAL;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const SEND_FLAGS: libc::c_int = 0;
#[cfg(any(target_os = "linux", target_os = "android"))]
const RECEIVE_FLAGS: libc::c_int = libc::MSG_CMSG_CLOEXEC;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const RECEIVE_FLAGS: libc::c_int = 0;

pub fn send(
    socket: BorrowedFd<'_>,
    payload: &[u8],
    descriptor: Option<BorrowedFd<'_>>,
) -> io::Result<()> {
    match descriptor {
        Some(descriptor) => send_many(socket, payload, &[descriptor]),
        None => send_many(socket, payload, &[]),
    }
}

pub fn send_many(
    socket: BorrowedFd<'_>,
    payload: &[u8],
    descriptors: &[BorrowedFd<'_>],
) -> io::Result<()> {
    if descriptors.len() > MAX_DESCRIPTORS || payload.is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut control = [0u64; CONTROL_WORDS];
    let mut vector = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    // SAFETY: msghdr is plain data; every pointer set below outlives sendmsg.
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_iov = &raw mut vector;
    message.msg_iovlen = 1 as _;
    if !descriptors.is_empty() {
        let data = (descriptors.len() * size_of::<libc::c_int>()) as libc::c_uint;
        #[allow(unused_unsafe)]
        // SAFETY: CMSG_SPACE/CMSG_LEN only compute sizes.
        let (space, length) = unsafe { (libc::CMSG_SPACE(data), libc::CMSG_LEN(data)) };
        if space as usize > size_of_val(&control) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = space as _;
        // SAFETY: the control buffer is aligned, zeroed and large enough for
        // one SCM_RIGHTS header carrying `descriptors.len()` integers.
        unsafe {
            let header = libc::CMSG_FIRSTHDR(&raw const message);
            if header.is_null() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = length as _;
            let target = libc::CMSG_DATA(header).cast::<libc::c_int>();
            for (index, descriptor) in descriptors.iter().enumerate() {
                std::ptr::write_unaligned(target.add(index), descriptor.as_raw_fd());
            }
        }
    }
    loop {
        // SAFETY: socket is a live borrowed descriptor and message is valid.
        let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &raw const message, SEND_FLAGS) };
        if sent < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        return if sent as usize == payload.len() {
            Ok(())
        } else {
            Err(io::ErrorKind::WriteZero.into())
        };
    }
}

pub fn receive(socket: BorrowedFd<'_>, capacity: usize) -> io::Result<Received> {
    if capacity == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut payload = vec![0u8; capacity];
    let mut control = [0u64; CONTROL_WORDS];
    let mut vector = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    // SAFETY: msghdr is plain data; every pointer set below outlives recvmsg.
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_iov = &raw mut vector;
    message.msg_iovlen = 1 as _;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of_val(&control) as _;
    let received = loop {
        // SAFETY: socket is a live borrowed descriptor and message is valid.
        let received =
            unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, RECEIVE_FLAGS) };
        if received < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        break received as usize;
    };
    let mut descriptors = Vec::new();
    let mut foreign = false;
    #[allow(unused_unsafe)]
    // SAFETY: CMSG_LEN only computes a size.
    let minimum = unsafe { libc::CMSG_LEN(0) } as usize;
    // SAFETY: the kernel filled `control` up to msg_controllen; the CMSG
    // iterators stay inside it and every integer is read unaligned.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&raw const message);
        while !header.is_null() {
            let entry = &*header;
            let length = entry.cmsg_len as usize;
            if entry.cmsg_level == libc::SOL_SOCKET
                && entry.cmsg_type == libc::SCM_RIGHTS
                && length >= minimum
            {
                let data = libc::CMSG_DATA(header).cast::<libc::c_int>();
                for index in 0..(length - minimum) / size_of::<libc::c_int>() {
                    let raw = std::ptr::read_unaligned(data.add(index));
                    if raw >= 0 {
                        descriptors.push(OwnedFd::from_raw_fd(raw));
                    }
                }
                foreign |= !(length - minimum).is_multiple_of(size_of::<libc::c_int>());
            } else {
                foreign = true;
            }
            header = libc::CMSG_NXTHDR(&raw const message, header);
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    for descriptor in &descriptors {
        // SAFETY: descriptor is owned and live.
        if unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let truncated = foreign || message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0;
    payload.truncate(received.min(capacity));
    Ok(Received {
        payload,
        descriptors,
        truncated,
    })
}
