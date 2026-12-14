//! Complete anonymous files before publication; verify both sides of every move.
use super::{authority::Check, error, io, need, Result};
use crate::files::{generation, identity, openat, Root};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Stamp {
    pub device: u64,
    pub inode: u64,
}
impl Stamp {
    pub(super) fn of(file: &File) -> Result<Self> {
        let meta = io(file.metadata(), "policy_metadata")?;
        Ok(Self {
            device: meta.dev(),
            inode: meta.ino(),
        })
    }
}
pub(super) struct Proof {
    pub file: File,
    pub bytes: Vec<u8>,
    pub hash: String,
    pub stamp: Stamp,
    pub mode: u32,
    version: (u64, u64, u64, i64, i64, i64, i64),
}
pub(super) struct Store {
    pub root: Root,
}

pub(super) fn nonce() -> Result<String> {
    let mut bytes = [0u8; 32];
    need(
        unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), 0) }
            == bytes.len() as isize,
        "policy_random",
    )?;
    Ok(bytes.iter().map(|x| format!("{x:02x}")).collect())
}
fn name(value: &str) -> Result<CString> {
    io(CString::new(value), "policy_path")
}

impl Store {
    pub(super) fn system() -> Result<Self> {
        Ok(Self {
            root: io(Root::system(), "policy_root")?,
        })
    }
    pub(super) fn read(&self, path: &str, maximum: u64, mode: Option<u32>) -> Result<Proof> {
        let (parent, leaf) = io(self.root.parent(path), "policy_parent")?;
        let file = io(
            openat(
                parent.as_raw_fd(),
                leaf,
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            ),
            "policy_open",
        )?;
        let meta = io(file.metadata(), "policy_metadata")?;
        let actual = meta.mode() & 0o7777;
        need(
            mode.is_none_or(|expected| expected == actual)
                && actual & 0o7022 == 0
                && meta.len() <= maximum,
            "policy_metadata",
        )?;
        io(self.root.trusted_mode(&meta, actual), "policy_metadata")?;
        let mut bytes = Vec::new();
        io(
            (&file).take(maximum + 1).read_to_end(&mut bytes),
            "policy_read",
        )?;
        let stamp = Stamp::of(&file)?;
        let proof = Proof {
            hash: super::super::sources::digest(&bytes),
            file,
            bytes,
            stamp,
            mode: actual,
            version: generation(&meta),
        };
        need(proof.bytes.len() as u64 == meta.len(), "policy_changed")?;
        self.revalidate(path, &proof)?;
        Ok(proof)
    }
    fn revalidate(&self, path: &str, proof: &Proof) -> Result<()> {
        let (parent, leaf) = io(self.root.parent(path), "policy_parent")?;
        let named = io(
            openat(
                parent.as_raw_fd(),
                leaf,
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            ),
            "policy_open",
        )?;
        let meta = io(named.metadata(), "policy_metadata")?;
        io(self.root.trusted_mode(&meta, proof.mode), "policy_metadata")?;
        need(
            proof.version == generation(&meta)
                && proof.version == generation(&io(proof.file.metadata(), "policy_metadata")?),
            "policy_changed",
        )
    }
    fn directory(&self, path: &str, directory: &File) -> Result<()> {
        let (current, _) = io(self.root.parent(path), "policy_parent")?;
        need(
            identity(&io(current.metadata(), "policy_metadata")?)
                == identity(&io(directory.metadata(), "policy_metadata")?),
            "policy_parent_changed",
        )
    }
    pub(super) fn absent(&self, path: &str) -> Result<bool> {
        io(self.root.absent(path), "policy_path")
    }
    pub(super) fn mkdir(&self, path: &str, mode: u32, authority: &impl Check) -> Result<()> {
        let (parent, leaf) = io(self.root.parent(path), "policy_parent")?;
        let cname = name(leaf)?;
        authority.check(&self.root)?;
        self.directory(path, &parent)?;
        let created = unsafe { libc::mkdirat(parent.as_raw_fd(), cname.as_ptr(), mode) } == 0;
        if !created {
            need(
                std::io::Error::last_os_error().kind() == std::io::ErrorKind::AlreadyExists,
                "policy_mkdir",
            )?;
        }
        let directory = io(
            openat(
                parent.as_raw_fd(),
                leaf,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            ),
            "policy_mkdir",
        )?;
        if created {
            need(
                unsafe { libc::fchmod(directory.as_raw_fd(), mode) } == 0,
                "policy_metadata",
            )?;
        }
        let meta = io(directory.metadata(), "policy_metadata")?;
        io(self.root.trusted(&meta, true), "policy_metadata")?;
        need(meta.mode() & 0o7777 == mode, "policy_metadata")?;
        authority.check(&self.root)?;
        self.directory(path, &parent)?;
        io(parent.sync_all(), "policy_sync")
    }
    pub(super) fn prepare(
        &self,
        path: &str,
        bytes: &[u8],
        mode: u32,
        authority: &impl Check,
    ) -> Result<File> {
        need(!bytes.is_empty() && bytes.len() <= 128 << 20, "policy_size")?;
        let (parent, _) = io(self.root.parent(path), "policy_parent")?;
        authority.check(&self.root)?;
        self.directory(path, &parent)?;
        let raw = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                c".".as_ptr(),
                libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
                0o600,
            )
        };
        need(raw >= 0, "policy_anonymous_file")?;
        let mut file = unsafe { File::from_raw_fd(raw) };
        authority.check(&self.root)?;
        need(unsafe { libc::fchmod(raw, mode) } == 0, "policy_metadata")?;
        authority.check(&self.root)?;
        io(file.write_all(bytes), "policy_write")?;
        authority.check(&self.root)?;
        io(file.sync_all(), "policy_sync")?;
        need(
            io(file.metadata(), "policy_metadata")?.nlink() == 0,
            "policy_metadata",
        )?;
        Ok(file)
    }
    pub(super) fn link(&self, file: &File, path: &str, authority: &impl Check) -> Result<()> {
        let (parent, leaf) = io(self.root.parent(path), "policy_parent")?;
        let leaf = name(leaf)?;
        authority.check(&self.root)?;
        self.directory(path, &parent)?;
        let result = unsafe {
            libc::linkat(
                file.as_raw_fd(),
                c"".as_ptr(),
                parent.as_raw_fd(),
                leaf.as_ptr(),
                libc::AT_EMPTY_PATH,
            )
        };
        // Non-root filesystem fixtures lack CAP_DAC_READ_SEARCH. The documented
        // proc-fd spelling exercises the same anonymous inode in tests only.
        #[cfg(test)]
        let result = if result < 0 && self.root.owner_ids() != (0, 0) {
            let source = name(&format!("/proc/self/fd/{}", file.as_raw_fd()))?;
            unsafe {
                libc::linkat(
                    libc::AT_FDCWD,
                    source.as_ptr(),
                    parent.as_raw_fd(),
                    leaf.as_ptr(),
                    libc::AT_SYMLINK_FOLLOW,
                )
            }
        } else {
            result
        };
        need(result == 0, "policy_link")?;
        authority.check(&self.root)?;
        self.directory(path, &parent)?;
        io(parent.sync_all(), "policy_sync")
    }
    pub(super) fn exchange(
        &self,
        path: &str,
        temporary: &str,
        authority: &impl Check,
    ) -> Result<()> {
        let old = self.read(path, 128 << 20, None)?;
        let new = self.read(temporary, 128 << 20, None)?;
        let (parent, leaf) = io(self.root.parent(path), "policy_parent")?;
        let (other, other_leaf) = io(self.root.parent(temporary), "policy_parent")?;
        need(
            identity(&io(parent.metadata(), "policy_metadata")?)
                == identity(&io(other.metadata(), "policy_metadata")?),
            "policy_parent",
        )?;
        let (leaf, other_leaf) = (name(leaf)?, name(other_leaf)?);
        authority.check(&self.root)?;
        self.directory(path, &parent)?;
        self.directory(temporary, &other)?;
        self.revalidate(path, &old)?;
        self.revalidate(temporary, &new)?;
        need(
            unsafe {
                crate::linux_fs::renameat2(
                    parent.as_raw_fd(),
                    leaf.as_ptr(),
                    parent.as_raw_fd(),
                    other_leaf.as_ptr(),
                    libc::RENAME_EXCHANGE,
                )
            } == 0,
            "policy_exchange",
        )?;
        need(
            self.read(temporary, 128 << 20, Some(old.mode))?.stamp == old.stamp
                && self.read(path, 128 << 20, Some(new.mode))?.stamp == new.stamp,
            "policy_exchange_race",
        )?;
        authority.check(&self.root)?;
        self.directory(path, &parent)?;
        io(parent.sync_all(), "policy_sync")
    }
    pub(super) fn rename(
        &self,
        path: &str,
        temporary: &str,
        expected: &Proof,
        authority: &impl Check,
    ) -> Result<()> {
        let (parent, leaf) = io(self.root.parent(path), "policy_parent")?;
        let (other, other_leaf) = io(self.root.parent(temporary), "policy_parent")?;
        need(
            identity(&io(parent.metadata(), "policy_metadata")?)
                == identity(&io(other.metadata(), "policy_metadata")?),
            "policy_parent",
        )?;
        let (leaf, other_leaf) = (name(leaf)?, name(other_leaf)?);
        authority.check(&self.root)?;
        self.directory(path, &parent)?;
        self.directory(temporary, &other)?;
        self.revalidate(path, expected)?;
        need(
            unsafe {
                crate::linux_fs::renameat2(
                    parent.as_raw_fd(),
                    leaf.as_ptr(),
                    parent.as_raw_fd(),
                    other_leaf.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            } == 0,
            "policy_quarantine",
        )?;
        need(
            self.read(temporary, 128 << 20, Some(expected.mode))?.stamp == expected.stamp,
            "policy_quarantine_race",
        )?;
        authority.check(&self.root)?;
        self.directory(path, &parent)?;
        io(parent.sync_all(), "policy_sync")
    }
    pub(super) fn remove(
        &self,
        path: &str,
        stamp: Stamp,
        hash: &str,
        mode: u32,
        authority: &impl Check,
    ) -> Result<()> {
        let proof = self.read(path, 128 << 20, Some(mode))?;
        need(
            proof.stamp == stamp && proof.hash == hash,
            "policy_foreign_file",
        )?;
        let (parent, leaf) = io(self.root.parent(path), "policy_parent")?;
        let leaf = name(leaf)?;
        authority.check(&self.root)?;
        self.directory(path, &parent)?;
        self.revalidate(path, &proof)?;
        need(
            unsafe { libc::unlinkat(parent.as_raw_fd(), leaf.as_ptr(), 0) } == 0,
            "policy_unlink",
        )?;
        authority.check(&self.root)?;
        self.directory(path, &parent)?;
        io(parent.sync_all(), "policy_sync")
    }
    pub(super) fn rmdir(&self, path: &str, authority: &impl Check) -> Result<()> {
        if self.absent(path)? {
            return Ok(());
        }
        let (parent, leaf) = io(self.root.parent(path), "policy_parent")?;
        let directory = io(
            openat(
                parent.as_raw_fd(),
                leaf,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            ),
            "policy_metadata",
        )?;
        let metadata = io(directory.metadata(), "policy_metadata")?;
        io(self.root.trusted(&metadata, true), "policy_metadata")?;
        need(
            metadata.mode() & 0o7777 == 0o755
                && io(self.root.names(path), "policy_directory")?.is_empty(),
            "policy_foreign_file",
        )?;
        let name = name(leaf)?;
        authority.check(&self.root)?;
        self.directory(path, &parent)?;
        let current = io(
            openat(
                parent.as_raw_fd(),
                leaf,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            ),
            "policy_metadata",
        )?;
        need(
            identity(&metadata) == identity(&io(current.metadata(), "policy_metadata")?),
            "policy_changed",
        )?;
        need(
            unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } == 0,
            "policy_rmdir",
        )?;
        authority.check(&self.root)?;
        self.directory(path, &parent)?;
        io(parent.sync_all(), "policy_sync")
    }
    pub(super) fn atomic(
        &self,
        path: &str,
        bytes: &[u8],
        mode: u32,
        expected: Option<&str>,
        authority: &impl Check,
    ) -> Result<()> {
        if self.absent(path)? {
            need(expected.is_none(), "policy_target_changed")?;
            let file = self.prepare(path, bytes, mode, authority)?;
            return self.link(&file, path, authority);
        }
        let old = self.read(path, 128 << 20, Some(mode))?;
        if old.bytes == bytes {
            return Ok(());
        }
        need(expected == Some(old.hash.as_str()), "policy_foreign_file")?;
        let file = self.prepare(path, bytes, mode, authority)?;
        let parent = path.rsplit_once('/').ok_or_else(|| error("policy_path"))?.0;
        let temporary = format!("{parent}/.d13-metadata-{}", nonce()?);
        self.link(&file, &temporary, authority)?;
        let current = self.read(path, 128 << 20, Some(mode))?;
        need(
            current.stamp == old.stamp && current.hash == old.hash,
            "policy_target_changed",
        )?;
        self.exchange(path, &temporary, authority)?;
        self.remove(&temporary, old.stamp, &old.hash, mode, authority)
    }
}
