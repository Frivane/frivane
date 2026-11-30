//! Administrative custody only. Its source digest must come from the already
//! authenticated release caller, never from hashing an untrusted candidate.
pub(crate) mod elf;
mod execute;
mod held;
mod io;
mod owner;
mod receipt;
mod writer;

use crate::{
    files::{generation, Root},
    need, refused, state,
};
use owner::Owner;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self as stdio, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::FileExt;

const VAULT: &str = "/var/lib/aegis-install/boot-backup/removal-runtime";
const MAX_ELF: u64 = 512 << 20;

fn hex(raw: &[u8]) -> String {
    raw.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn digest(raw: &[u8]) -> String {
    hex(&Sha256::digest(raw))
}

fn source_metadata(file: &File) -> stdio::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    // Release bytes may belong to the downloading administrator. Their
    // authority is the caller's authenticated digest, not this file's UID.
    need(meta.is_file() && meta.mode() & 0o7022 == 0 && meta.nlink() == 1)
}

fn hash(file: &File) -> stdio::Result<String> {
    let before = file.metadata()?;
    need(before.len() > 0 && before.len() <= MAX_ELF)?;
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 1 << 20];
    let mut offset = 0;
    while offset < before.len() {
        let count = (before.len() - offset).min(buffer.len() as u64) as usize;
        file.read_exact_at(&mut buffer[..count], offset)?;
        hash.update(&buffer[..count]);
        #[cfg(test)]
        tests::source_step();
        offset += count as u64;
    }
    need(generation(&before) == generation(&file.metadata()?))?;
    Ok(hex(&hash.finalize()))
}

fn copy(source: &File, destination: &mut File) -> stdio::Result<()> {
    let before = source.metadata()?;
    need(before.len() > 0 && before.len() <= MAX_ELF)?;
    let mut buffer = vec![0; 1 << 20];
    let mut offset = 0;
    while offset < before.len() {
        let count = (before.len() - offset).min(buffer.len() as u64) as usize;
        source.read_exact_at(&mut buffer[..count], offset)?;
        destination.write_all(&buffer[..count])?;
        #[cfg(test)]
        tests::source_step();
        offset += count as u64;
    }
    need(generation(&before) == generation(&source.metadata()?))
}

fn privileged() -> stdio::Result<Root> {
    need(unsafe { libc::geteuid() } == 0 && unsafe { libc::getegid() } == 0)?;
    Root::system()
}

/// Explicit transition of a checked legacy owner. The first executable and
/// both expected digests must already be authenticated by the release caller.
pub fn provision(
    source_fd: RawFd,
    binary_sha256: &str,
    owner_sha256: &str,
    opt_in: bool,
) -> stdio::Result<()> {
    need(opt_in)?;
    provision_with(
        &privileged()?,
        source_fd,
        binary_sha256,
        owner_sha256,
        false,
        |_| Ok(()),
    )
}

/// Restore only the owner's existing digest from an offline authenticated FD.
pub fn restore(source_fd: RawFd, owner_sha256: &str, opt_in: bool) -> stdio::Result<()> {
    need(opt_in)?;
    let root = privileged()?;
    let owner = Owner::load(&root)?;
    let pin = owner.pin.ok_or_else(refused)?;
    provision_with(
        &root,
        source_fd,
        &pin.binary_sha256,
        owner_sha256,
        true,
        |_| Ok(()),
    )
}

fn provision_with(
    root: &Root,
    source_fd: RawFd,
    expected: &str,
    owner_sha256: &str,
    restore: bool,
    mut boundary: impl FnMut(&str) -> stdio::Result<()>,
) -> stdio::Result<()> {
    need(owner::hash_text(expected) && owner::hash_text(owner_sha256))?;
    let lock = io::lock(root)?;
    let owner = Owner::load(root)?;
    need(digest(&owner.raw) == owner_sha256 && (!restore || owner.pin.is_some()))?;
    let source = io::duplicate(source_fd)?;
    source_metadata(&source)?;
    need(hash(&source)? == expected)?;
    let abi = elf::inspect(&source)?;
    execute::Prepared::seal(&source, expected)?.probe()?;
    let updated = owner.bind(expected, abi)?;
    boundary("validated")?;
    let directory = io::mkdir(root, VAULT)?;
    boundary("directory")?;
    let path = format!("{VAULT}/{expected}.elf");
    let mut replacement = None;
    let publish = if root.absent(&path)? {
        true
    } else {
        let existing = root.open_mode(&path, 0o500)?;
        let before = existing.metadata()?;
        let good = hash(&existing).is_ok_and(|hash| hash == expected)
            && elf::inspect(&existing).is_ok_and(|found| found == abi);
        need(good || restore)?;
        if !good {
            replacement = Some(before);
        }
        !good
    };
    if publish {
        publish_binary(
            root,
            &directory,
            &source,
            expected,
            replacement.as_ref(),
            &mut boundary,
        )?;
    }
    directory.revalidate(root)?;
    io::revalidate_lock(root, &lock)?;
    need(root.read(state::MANIFEST, 4 << 20)? == owner.raw)?;
    boundary("before-owner")?;
    if owner.pin.is_none() {
        io::save_owner(root, &owner.raw, &updated)?;
    }
    boundary("owner-published")?;
    Ok(())
}

fn publish_binary(
    root: &Root,
    directory: &io::Directory,
    source: &File,
    expected: &str,
    replacement: Option<&std::fs::Metadata>,
    boundary: &mut impl FnMut(&str) -> stdio::Result<()>,
) -> stdio::Result<()> {
    let mut temporary = io::Temporary::create(&directory.file, 0o500)?;
    copy(source, &mut temporary.file)?;
    #[cfg(test)]
    tests::internal_step("binary-written");
    source_metadata(source)?;
    need(
        hash(&temporary.file)? == expected && elf::inspect(&temporary.file)? == elf::Abi::host()?,
    )?;
    temporary.file.sync_all()?;
    #[cfg(test)]
    tests::internal_step("binary-file-synced");
    boundary("binary-durable")?;
    directory.revalidate(root)?;
    if let Some(before) = replacement {
        let current = root.open_mode(&format!("{VAULT}/{expected}.elf"), 0o500)?;
        need(generation(before) == generation(&current.metadata()?))?;
    }
    temporary.publish(&format!("{expected}.elf"), replacement.is_some())?;
    boundary("binary-published")
}

fn checked(root: &Root) -> stdio::Result<execute::Prepared> {
    let owner = Owner::load(root)?;
    let pin = owner.pin.ok_or_else(refused)?;
    let path = format!("{VAULT}/{}.elf", pin.binary_sha256);
    let (directory, _) = root.parent(&path)?;
    use std::os::unix::fs::MetadataExt;
    need(directory.metadata()?.mode() & 0o7777 == 0o700)?;
    let file = root.open_mode(&path, 0o500)?;
    need(hash(&file)? == pin.binary_sha256 && elf::inspect(&file)? == pin.abi)?;
    let prepared = execute::Prepared::seal(&file, &pin.binary_sha256)?;
    prepared.probe()?;
    need(Owner::load(root)?.pin == Some(pin))?;
    Ok(prepared)
}

/// Read-only verification; neither a successful exit nor a hash grants inverse.
pub fn verify() -> stdio::Result<()> {
    checked(&privileged()?).map(|_| ())
}

/// Preflight the authenticated release descriptor before apply changes initrd.
pub fn probe_source(source_fd: RawFd, expected: &str) -> stdio::Result<()> {
    need(unsafe { libc::geteuid() } == 0 && unsafe { libc::getegid() } == 0)?;
    probe_source_with(source_fd, expected)
}

fn probe_source_with(source_fd: RawFd, expected: &str) -> stdio::Result<()> {
    need(owner::hash_text(expected))?;
    let source = io::duplicate(source_fd)?;
    source_metadata(&source)?;
    need(hash(&source)? == expected)?;
    elf::inspect(&source)?;
    execute::Prepared::seal(&source, expected)?.probe()
}

/// Execute the same sealed, authenticated FD with fixed admission arguments.
pub fn exec_admission(channel_fd: RawFd) -> stdio::Result<()> {
    let root = privileged()?;
    let channel = crate::lease::channel(channel_fd)?;
    let prepared = checked(&root)?;
    prepared.exec_admission(channel.as_raw_fd())
}

/// Entered only by the sealed runtime. The packet binds the initial guard
/// generation to the transferred OFDs for every later inverse recheck.
pub fn admit_bound(channel_fd: RawFd, inherited_install: Option<RawFd>) -> stdio::Result<()> {
    let root = privileged()?;
    let channel = crate::lease::channel(channel_fd)?;
    admit_bound_with(
        &root,
        &mut crate::actors::Systemd::new(),
        &channel,
        inherited_install,
    )
}

fn admit_bound_with(
    root: &Root,
    observer: &mut impl crate::actors::Observer,
    channel: &std::os::fd::OwnedFd,
    inherited_install: Option<RawFd>,
) -> stdio::Result<()> {
    let guard = root.open(state::GUARD)?;
    let locks = crate::lease::Locks::acquire_with_install(root, inherited_install)?;
    let [install, guard_lock, initrd] = locks.raw_fds();
    let token = held::recheck_with(
        root,
        observer,
        [install, guard_lock, initrd, guard.as_raw_fd()],
        None,
    )?;
    need(
        crate::files::identity(&guard.metadata()?)
            == crate::files::identity(&root.open(state::GUARD)?.metadata()?),
    )?;
    locks.send_bound(channel, &token, &guard)?;
    receipt::acknowledge(channel, &token, std::time::Duration::from_secs(90))?;
    held::recheck_with(
        root,
        observer,
        [install, guard_lock, initrd, guard.as_raw_fd()],
        Some(&token),
    )?;
    receipt::confirm(channel, &token)
}

/// Recheck an already accepted SCM_RIGHTS lease before an inverse step.
/// A successful result alone never grants the initial removal admission.
pub fn recheck_held(fds: [RawFd; 4], expected: &str) -> stdio::Result<()> {
    let root = privileged()?;
    held::recheck_with(
        &root,
        &mut crate::actors::Systemd::new(),
        fds,
        Some(expected),
    )
    .map(|_| ())
}

/// Wait only for an authenticated removal writer, taking the caller's original
/// guard OFD when it becomes free. False leaves legacy writer handling intact.
pub fn wait_native_writer(guard_fd: RawFd) -> stdio::Result<bool> {
    writer::wait_with(
        &privileged()?,
        guard_fd,
        std::time::Duration::from_secs(100),
    )
}

#[cfg(test)]
mod tests;

/// The profile child receives only its authenticated parent's original lease.
pub(crate) fn delegated_inverse(fds: [RawFd; 4], expected: &str) -> stdio::Result<()> {
    let root = privileged()?;
    writer::parent(&root)?;
    held::recheck_with(
        &root,
        &mut crate::actors::Systemd::new(),
        fds,
        Some(expected),
    )?;
    writer::parent(&root)
}

pub(crate) fn unique_owner_json(raw: &[u8]) -> stdio::Result<serde_json::Value> {
    owner::unique(raw)
}
