//! The last gate checks installed ownership; its marker is published only once.
use super::{
    io, need, owned,
    owner::{Owner, MANIFEST},
    Result,
};
use crate::debian13::{host::Host, sources::digest};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;

/// Publish writes the boot marker. Resume continues an unfinished phase of
/// this owner and leaves the marker absent, so verify --boot refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BootContinuation {
    Publish,
    Resume,
}

pub(super) fn publishes_boot_marker(phase: &str, pending: bool) -> bool {
    matches!(phase, "awaiting_reboot" | "active") && !pending
}

/// Own image and owner, or a refusal. A removal may already have unlinked
/// its files; a present file with other bytes is a substitution.
pub(super) fn continuation(
    owner: &Owner,
    nonce: &str,
    program: &str,
    kernel: &str,
    mut file: impl FnMut(&str) -> Result<Option<Vec<u8>>>,
) -> Result<BootContinuation> {
    let own_image = owner.program_sha256 == program
        && owner.kernel == kernel
        && owner
            .images
            .get(&owner.kernel)
            .is_some_and(|image| image.nonce == nonce);
    need(own_image, "policy_boot_identity")?;
    let removal = matches!(owner.phase.as_str(), "rolling_back" | "uninstalling");
    let building = owner.phase == "building";
    let settled = publishes_boot_marker(owner.phase.as_str(), owner.pending.is_some());
    need(removal || building || settled, "policy_boot_identity")?;
    for (path, hash) in &owner.owned {
        match file(path)? {
            None => need(removal, "policy_owned_changed")?,
            Some(bytes) => need(digest(&bytes) == *hash, "policy_owned_changed")?,
        }
    }
    if settled {
        Ok(BootContinuation::Publish)
    } else {
        Ok(BootContinuation::Resume)
    }
}

pub(super) fn check(host: &mut Host, nonce: &str) -> Result<BootContinuation> {
    if host.absent(MANIFEST)? {
        return Ok(BootContinuation::Publish);
    } // private qualification archive
    let owner = Owner::parse(&host.read(MANIFEST, 4 << 20, 0o600)?)?;
    let program = host.receipt.program_sha256.clone();
    let kernel = host.receipt.kernel.clone();
    let decision = continuation(&owner, nonce, &program, &kernel, |path| {
        if host.absent(path)? {
            Ok(None)
        } else {
            Ok(Some(host.read(path, 32 << 20, owned::mode(path)?)?))
        }
    })?;
    super::host::boot_inputs(host, &owner)?;
    Ok(decision)
}

pub(super) fn owner_installed(root: &crate::files::Root) -> Result<bool> {
    // During initramfs the installed owner is on the real root at /root.
    // The initramfs root itself has no copy. Either location counts.
    for path in [MANIFEST, &format!("/root{MANIFEST}")] {
        if !io(root.absent(path), "policy_boot_identity")? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn publish(nonce: &str) -> Result<()> {
    let root = io(crate::files::Root::system(), "policy_boot_identity")?;
    // A private qualification archive has no installed owner and must not
    // publish a boot marker or require PID 1.
    if !owner_installed(&root)? {
        return Ok(());
    }
    crate::debian13::archive::generation(nonce)?;
    need(unsafe { libc::getppid() } == 1, "policy_boot_identity")?;
    let path = "/run/aegis-initrd-id";
    need(
        io(root.absent(path), "policy_boot_identity")?,
        "policy_boot_identity",
    )?;
    let (parent, _) = io(root.parent(path), "policy_boot_identity")?;
    let raw = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c".".as_ptr(),
            libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
            0o644,
        )
    };
    need(raw >= 0, "policy_boot_identity")?;
    let mut file = unsafe { std::fs::File::from_raw_fd(raw) };
    io(
        file.write_all((nonce.to_owned() + "\n").as_bytes()),
        "policy_boot_identity",
    )?;
    need(
        unsafe { libc::fchmod(raw, 0o644) } == 0,
        "policy_boot_identity",
    )?;
    io(file.sync_all(), "policy_boot_identity")?;
    let (current, _) = io(root.parent(path), "policy_boot_identity")?;
    need(
        crate::files::identity(&io(current.metadata(), "policy_boot_identity")?)
            == crate::files::identity(&io(parent.metadata(), "policy_boot_identity")?)
            && io(file.metadata(), "policy_boot_identity")?.nlink() == 0,
        "policy_boot_identity",
    )?;
    need(
        unsafe {
            libc::linkat(
                raw,
                c"".as_ptr(),
                parent.as_raw_fd(),
                c"aegis-initrd-id".as_ptr(),
                libc::AT_EMPTY_PATH,
            )
        } == 0,
        "policy_boot_identity",
    )?;
    io(parent.sync_all(), "policy_boot_identity")
}
