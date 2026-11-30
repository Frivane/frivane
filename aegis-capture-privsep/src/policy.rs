//! Pure admission decisions shared by the capture owner and the worker.
//!
//! Kernel facts (peer credentials, lstat metadata, cgroup text, TUN flags)
//! are read by thin platform wrappers and judged here, so every refusal is
//! testable without privileges.

use crate::wire::{decode_message, Grant, IfName, Message, Refusal};
use crate::GRANT_SOCKET;
use std::ffi::OsStr;
use std::fmt;
use std::net::Ipv6Addr;
use std::path::PathBuf;

/// `include/uapi/linux/if_tun.h` flag bits reported by `TUNGETIFF`.
pub const IFF_TUN: u16 = 0x0001;
pub const IFF_TAP: u16 = 0x0002;
pub const IFF_NO_PI: u16 = 0x1000;

const MAX_CGROUP_TEXT: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    HelperIdentity,
    WorkerIdentity,
    WorkerCgroup,
    RuntimeDirectory,
    GrantSocket,
    GenerationFile,
    Generation,
    StaleGeneration,
    InterfaceMismatch,
    DescriptorCount,
    MissingPin,
    TunIdentity,
    HelperExited,
    Malformed,
    Refused(Refusal),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::HelperIdentity => "capture owner is not a root peer",
            Self::WorkerIdentity => "peer is not the unprivileged worker account",
            Self::WorkerCgroup => "peer is not in the worker service cgroup",
            Self::RuntimeDirectory => "capture runtime directory custody changed",
            Self::GrantSocket => "capture grant socket custody changed",
            Self::GenerationFile => "capture generation file custody changed",
            Self::Generation => "capture generation is malformed",
            Self::StaleGeneration => "capture grant names another owner generation",
            Self::InterfaceMismatch => "capture grant names another interface",
            Self::DescriptorCount => "capture grant must carry exactly one descriptor",
            Self::MissingPin => "a required relay exclude is not pinned off the capture",
            Self::TunIdentity => "granted descriptor is not the named TUN device",
            Self::HelperExited => "capture owner exited during the grant",
            Self::Malformed => "capture grant reply is malformed",
            Self::Refused(refusal) => {
                return write!(formatter, "capture owner refused: {refusal:?}")
            }
        };
        formatter.write_str(text)
    }
}

impl std::error::Error for PolicyError {}

/// Kernel UNIX-socket peer credentials (`SO_PEERCRED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// The dedicated worker account resolved by the owner at startup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkerIdentity {
    pub uid: u32,
    pub gid: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind {
    Directory,
    Socket,
    Regular,
    Symlink,
    Other,
}

/// `lstat` facts of one path component; a symlink is never followed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeMeta {
    pub kind: NodeKind,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub nlink: u64,
}

#[cfg(unix)]
impl NodeMeta {
    /// Build from `std::fs::symlink_metadata`; callers must not pass followed metadata.
    pub fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let kind = metadata.file_type();
        let kind = if kind.is_symlink() {
            NodeKind::Symlink
        } else if kind.is_dir() {
            NodeKind::Directory
        } else if kind.is_socket() {
            NodeKind::Socket
        } else if kind.is_file() {
            NodeKind::Regular
        } else {
            NodeKind::Other
        };
        Self {
            kind,
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.mode(),
            nlink: metadata.nlink(),
        }
    }
}

/// The worker admits only a root owner that is not PID 1.
pub fn admit_helper_peer(peer: &PeerCred) -> Result<(), PolicyError> {
    if peer.uid == 0 && peer.pid > 1 {
        Ok(())
    } else {
        Err(PolicyError::HelperIdentity)
    }
}

pub fn admit_worker_identity(worker: &WorkerIdentity) -> Result<(), PolicyError> {
    if worker.uid != 0 && worker.gid != 0 {
        Ok(())
    } else {
        Err(PolicyError::WorkerIdentity)
    }
}

/// The owner admits only the configured non-root worker uid/gid.
pub fn admit_worker_peer(peer: &PeerCred, worker: &WorkerIdentity) -> Result<(), PolicyError> {
    admit_worker_identity(worker)?;
    if peer.pid > 1 && peer.uid == worker.uid && peer.gid == worker.gid {
        Ok(())
    } else {
        Err(PolicyError::WorkerIdentity)
    }
}

/// `/proc/<pid>/cgroup`: exactly one unified-hierarchy line naming the exact
/// worker service cgroup. Legacy controller lines are ignored.
pub fn admit_worker_cgroup(text: &str, unit: &str) -> Result<(), PolicyError> {
    if text.len() > MAX_CGROUP_TEXT {
        return Err(PolicyError::WorkerCgroup);
    }
    let expected = format!("/system.slice/{unit}");
    let unified: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("0::"))
        .collect();
    if unified.len() == 1 && unified[0] == expected {
        Ok(())
    } else {
        Err(PolicyError::WorkerCgroup)
    }
}

/// The owner's systemd `RuntimeDirectory`: root:<worker group> 0710.
pub fn admit_runtime_dir(node: &NodeMeta, worker_gid: u32) -> Result<(), PolicyError> {
    owned(node, NodeKind::Directory, worker_gid, 0o710, None)
        .then_some(())
        .ok_or(PolicyError::RuntimeDirectory)
}

/// The owner's listening socket: root:<worker group> 0660, one link.
pub fn admit_grant_socket(node: &NodeMeta, worker_gid: u32) -> Result<(), PolicyError> {
    owned(node, NodeKind::Socket, worker_gid, 0o660, Some(1))
        .then_some(())
        .ok_or(PolicyError::GrantSocket)
}

/// The published generation: root:<worker group> 0640, one link.
pub fn admit_generation_file(node: &NodeMeta, worker_gid: u32) -> Result<(), PolicyError> {
    owned(node, NodeKind::Regular, worker_gid, 0o640, Some(1))
        .then_some(())
        .ok_or(PolicyError::GenerationFile)
}

fn owned(node: &NodeMeta, kind: NodeKind, gid: u32, mode: u32, nlink: Option<u64>) -> bool {
    gid != 0
        && node.kind == kind
        && node.uid == 0
        && node.gid == gid
        && node.mode & 0o7777 == mode
        && nlink.is_none_or(|count| node.nlink == count)
}

/// Sixteen lowercase hexadecimal digits and a newline; zero is refused.
pub fn parse_generation(bytes: &[u8]) -> Result<u64, PolicyError> {
    if bytes.len() != 17
        || bytes[16] != b'\n'
        || !bytes[..16]
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err(PolicyError::Generation);
    }
    let text = std::str::from_utf8(&bytes[..16]).map_err(|_| PolicyError::Generation)?;
    match u64::from_str_radix(text, 16) {
        Ok(0) | Err(_) => Err(PolicyError::Generation),
        Ok(value) => Ok(value),
    }
}

pub fn render_generation(generation: u64) -> String {
    format!("{generation:016x}\n")
}

/// Owner-side decision for one worker frame: no descriptors, not truncated,
/// one exact frame of the current generation and the owned interface.
pub fn decide_message(
    bytes: &[u8],
    truncated: bool,
    descriptors: usize,
    generation: u64,
    ifname: &IfName,
) -> Result<Message, Refusal> {
    if truncated || descriptors != 0 {
        return Err(Refusal::Malformed);
    }
    let message = decode_message(bytes).map_err(|_| Refusal::Malformed)?;
    let named = match &message {
        Message::Request(request) => {
            if request.ifname != *ifname {
                return Err(Refusal::Malformed);
            }
            request.generation
        }
        Message::Origin(query) => query.generation,
    };
    if named != generation {
        return Err(Refusal::Stale);
    }
    Ok(message)
}

/// Worker-side decision for a decoded grant and the descriptors it carried.
pub fn admit_grant(
    grant: &Grant,
    generation: u64,
    ifname: &IfName,
    required: &[Ipv6Addr],
    descriptors: usize,
) -> Result<(), PolicyError> {
    if descriptors != 1 {
        return Err(PolicyError::DescriptorCount);
    }
    if grant.generation != generation {
        return Err(PolicyError::StaleGeneration);
    }
    if grant.ifname != *ifname {
        return Err(PolicyError::InterfaceMismatch);
    }
    if required
        .iter()
        .any(|address| !grant.pinned.contains(address))
    {
        return Err(PolicyError::MissingPin);
    }
    Ok(())
}

/// `TUNGETIFF` result: the named layer-3 TUN without packet information.
pub fn admit_tun_identity(name: &[u8], flags: u16, expected: &IfName) -> Result<(), PolicyError> {
    let named = IfName::from_field(name).map_err(|_| PolicyError::TunIdentity)?;
    if named == *expected && flags & IFF_TUN != 0 && flags & IFF_TAP == 0 && flags & IFF_NO_PI != 0
    {
        Ok(())
    } else {
        Err(PolicyError::TunIdentity)
    }
}

/// The worker's opt-in setting: absent, or exactly the fixed owner socket.
pub fn admit_grant_socket_setting(value: Option<&OsStr>) -> Result<Option<PathBuf>, PolicyError> {
    match value {
        None => Ok(None),
        Some(value) if value == OsStr::new(GRANT_SOCKET) => Ok(Some(PathBuf::from(GRANT_SOCKET))),
        Some(_) => Err(PolicyError::GrantSocket),
    }
}

/// Liveness of one process that obtained a grant (a pidfd on Linux).
pub trait Liveness {
    fn alive(&self) -> bool;
}

/// At most one live worker process holds the capture descriptor. A dead
/// holder (worker restart) releases the slot; a second live requester is busy.
pub struct GrantLedger<L> {
    holder: Option<L>,
}

impl<L: Liveness> Default for GrantLedger<L> {
    fn default() -> Self {
        Self::new()
    }
}

impl<L: Liveness> GrantLedger<L> {
    pub fn new() -> Self {
        Self { holder: None }
    }

    pub fn admit(&mut self, candidate: L) -> Result<(), Refusal> {
        if self.holder_alive() {
            return Err(Refusal::Busy);
        }
        self.holder = Some(candidate);
        Ok(())
    }

    pub fn holder_alive(&self) -> bool {
        self.holder.as_ref().is_some_and(Liveness::alive)
    }
}
