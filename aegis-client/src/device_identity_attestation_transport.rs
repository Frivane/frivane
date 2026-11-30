//! Linux-only qualification transport: inherited sealed public config + local IPC.
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    mem,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::{fs::FileExt, fs::MetadataExt},
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) const MAX_FRAME: usize = 2048;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    pub schema: String,
    pub channel_fd: i32,
    pub peer_pid: i32,
    pub peer_uid: u32,
    pub peer_gid: u32,
    pub plan_sha256: String,
    pub attempt_nonce: String,
    pub challenge: String,
    pub predecessor_profile_sha256: String,
    pub successor_profile_sha256: String,
    pub not_before_unix_secs: u64,
    pub not_after_unix_secs: u64,
}

pub(super) fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn duplicate(fd: i32) -> Result<OwnedFd> {
    ensure!((3..1_048_576).contains(&fd), "qualification descriptor");
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    ensure!(copy >= 0, "qualification descriptor duplicate");
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

impl Config {
    pub fn validate(&self, observed: u64) -> Result<()> {
        ensure!(
            self.schema == "aegis_qualification_completion_config_v0" && self.peer_pid > 0,
            "qualification context"
        );
        for value in [
            &self.plan_sha256,
            &self.attempt_nonce,
            &self.challenge,
            &self.predecessor_profile_sha256,
            &self.successor_profile_sha256,
        ] {
            ensure!(
                value.len() == 64
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    && value.bytes().any(|b| b != b'0'),
                "qualification digest"
            );
        }
        ensure!(
            self.not_before_unix_secs <= observed
                && observed < self.not_after_unix_secs
                && self
                    .not_after_unix_secs
                    .saturating_sub(self.not_before_unix_secs)
                    <= 3600,
            "qualification context expired"
        );
        Ok(())
    }

    pub fn from_sealed_fd(fd: i32) -> Result<Self> {
        let file = File::from(duplicate(fd)?);
        let metadata = file.metadata()?;
        let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
        let required =
            libc::F_SEAL_SEAL | libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK;
        ensure!(
            metadata.is_file()
                && metadata.nlink() == 0
                && (1..=4096).contains(&metadata.len())
                && metadata.mode() & 0o022 == 0
                && metadata.uid() == unsafe { libc::geteuid() }
                && seals >= 0
                && seals & required == required,
            "qualification sealed context"
        );
        let mut bytes = [0u8; 4097];
        let count = file.read_at(&mut bytes, 0)?;
        ensure!(count as u64 == metadata.len(), "qualification context size");
        let config: Self = serde_json::from_slice(&bytes[..count])?;
        config.validate(now()?)?;
        Ok(config)
    }
}

pub(super) struct Channel {
    socket: OwnedFd,
    peer: OwnedFd,
    owner_pid: u32,
}

fn option(fd: i32, name: i32) -> Result<i32> {
    let mut value: i32 = 0;
    let mut len = mem::size_of::<i32>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            name,
            (&mut value as *mut i32).cast(),
            &mut len,
        )
    };
    ensure!(
        result == 0 && len as usize == mem::size_of::<i32>(),
        "qualification socket option"
    );
    Ok(value)
}

impl Channel {
    pub fn new(config: &Config) -> Result<Self> {
        config.validate(now()?)?;
        let socket = duplicate(config.channel_fd)?;
        let fd = socket.as_raw_fd();
        ensure!(
            option(fd, libc::SO_DOMAIN)? == libc::AF_UNIX
                && option(fd, libc::SO_TYPE)? == libc::SOCK_SEQPACKET,
            "qualification local channel"
        );
        let mut peer: libc::ucred = unsafe { mem::zeroed() };
        let mut len = mem::size_of::<libc::ucred>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        ensure!(
            result == 0
                && len as usize == mem::size_of::<libc::ucred>()
                && peer.pid == config.peer_pid
                && peer.uid == config.peer_uid
                && peer.gid == config.peer_gid,
            "qualification peer"
        );
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, peer.pid, 0) };
        ensure!(pidfd >= 0, "qualification peer pidfd");
        Ok(Self {
            socket,
            peer: unsafe { OwnedFd::from_raw_fd(pidfd as i32) },
            owner_pid: std::process::id(),
        })
    }

    pub fn send(&self, bytes: &[u8]) -> Result<()> {
        ensure!(
            std::process::id() == self.owner_pid,
            "qualification channel inherited across fork"
        );
        ensure!(
            !bytes.is_empty() && bytes.len() <= MAX_FRAME,
            "qualification frame bound"
        );
        let mut peer = libc::pollfd {
            fd: self.peer.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        ensure!(
            unsafe { libc::poll(&mut peer, 1, 0) } == 0,
            "qualification peer departed"
        );
        let sent = unsafe {
            libc::send(
                self.socket.as_raw_fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        ensure!(sent == bytes.len() as isize, "qualification evidence lost");
        Ok(())
    }
}

#[cfg(test)]
#[path = "device_identity_attestation_transport_tests.rs"]
mod tests;
