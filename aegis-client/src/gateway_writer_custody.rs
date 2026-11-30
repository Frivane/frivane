//! Fixed installed inputs. No symlink, broad write grant or file adoption.
use anyhow::{ensure, Result};
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

#[path = "gateway_writer_mounts.rs"]
mod mounts;

#[derive(Clone)]
pub(super) struct Snapshot {
    device: u64,
    inode: u64,
    mounts: String,
}

impl Snapshot {
    pub(super) fn same_directory(&self, other: &Self) -> bool {
        self.device == other.device && self.inode == other.inode && self.mounts == other.mounts
    }

    pub(super) fn key(&self) -> (u64, u64) {
        (self.device, self.inode)
    }
}

fn ancestry(path: &Path, owner: u32, anchor: &Path) -> Result<()> {
    ensure!(
        path.is_absolute() && path.starts_with(anchor) && path.canonicalize()? == path,
        "gateway writer path is aliased"
    );
    for ancestor in path.ancestors().take_while(|p| p.starts_with(anchor)) {
        let row = fs::symlink_metadata(ancestor)?;
        ensure!(
            row.is_dir() && row.uid() == owner && row.mode() & 0o022 == 0,
            "gateway writer directory custody refused"
        );
    }
    Ok(())
}

pub(super) fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    read_as(path, limit, 0, Path::new("/"))
}

fn read_as(path: &Path, limit: u64, owner: u32, anchor: &Path) -> Result<Vec<u8>> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("gateway source has no parent"))?;
    ancestry(parent, owner, anchor)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let before = file.metadata()?;
    ensure!(
        before.is_file()
            && before.uid() == owner
            && before.nlink() == 1
            && before.mode() & 0o022 == 0
            && before.len() <= limit,
        "gateway source custody refused"
    );
    let mut bytes = Vec::new();
    file.by_ref().take(limit + 1).read_to_end(&mut bytes)?;
    let stamp = |m: &fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    ensure!(
        bytes.len() as u64 <= limit
            && stamp(&before) == stamp(&file.metadata()?)
            && stamp(&before) == stamp(&fs::symlink_metadata(path)?),
        "gateway source generation changed"
    );
    Ok(bytes)
}

fn mount_bytes() -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open("/proc/self/mountinfo")?
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub(super) fn directory(path: &Path) -> Result<Snapshot> {
    let before = mounts::generation(path, &mount_bytes()?)?;
    let (device, inode) = scan_directory(path, 0, Path::new("/"))?;
    ensure!(
        mounts::generation(path, &mount_bytes()?)? == before,
        "identity mounts changed during scan"
    );
    Ok(Snapshot {
        device,
        inode,
        mounts: before,
    })
}

fn scan_directory(path: &Path, owner: u32, anchor: &Path) -> Result<(u64, u64)> {
    ancestry(path, owner, anchor)?;
    let held = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let before = held.metadata()?;
    ensure!(
        before.mode() & 0o7777 == 0o700,
        "identity directory must be0700"
    );
    let names: BTreeSet<_> = fs::read_dir(path)?
        .take(13) // Twelve allowed names; the thirteenth necessarily refuses.
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<std::io::Result<_>>()?;
    roster(&names)?;
    for name in &names {
        use std::{
            ffi::CString,
            os::fd::{AsRawFd, FromRawFd},
        };
        let name = CString::new(name.as_encoded_bytes())?;
        let fd = unsafe {
            libc::openat(
                held.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        ensure!(fd >= 0, "identity member open refused");
        let file = unsafe { fs::File::from_raw_fd(fd) };
        let row = file.metadata()?;
        ensure!(
            row.is_file()
                && row.uid() == owner
                && row.nlink() == 1
                && row.mode() & 0o7777 == 0o600
                && row.len() <= 1024 * 1024,
            "identity member custody refused"
        );
    }
    let stamp = |m: &fs::Metadata| (m.dev(), m.ino(), m.ctime(), m.ctime_nsec());
    ensure!(
        stamp(&before) == stamp(&held.metadata()?)
            && stamp(&before) == stamp(&fs::symlink_metadata(path)?),
        "identity generation changed during scan"
    );
    Ok((before.dev(), before.ino()))
}

fn roster(names: &BTreeSet<std::ffi::OsString>) -> Result<()> {
    let allowed = [
        ".lock",
        "identity.json",
        "device-ca.pem",
        "device.key",
        "device.csr",
        "device.pem",
        "online-request.json",
        "online-response.json",
        "online-completed.json",
        "online-profile-migration.json",
        "bundle-profile.sha256",
        "bundle-profile.sha256.b14-write",
    ];
    ensure!(
        names
            .iter()
            .all(|name| name.to_str().is_some_and(|n| allowed.contains(&n))),
        "identity roster has foreign members"
    );
    for required in [
        "identity.json",
        "device.key",
        "device.pem",
        "bundle-profile.sha256",
    ] {
        ensure!(
            names.contains(std::ffi::OsStr::new(required)),
            "identity roster is incomplete"
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "gateway_writer_custody_tests.rs"]
mod tests;
