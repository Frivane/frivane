//! Closed inventory names, authorization, and conservative descriptor admission.
use anyhow::{ensure, Context, Result};
use std::fs;

pub(super) const MAX_FILES: usize = 16384;

pub(super) fn authorize(dry_run: bool, apply: bool, uid: u32) -> Result<()> {
    ensure!(uid == 0, "private registry maintenance requires owner/root");
    ensure!(
        dry_run != apply,
        "choose exactly one of --dry-run or --apply"
    );
    Ok(())
}

pub(super) fn hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn private_name(name: &str) -> bool {
    [
        "registry.json.pending",
        "registry.json.issuance.pending",
        "registry.json.owner-history.json",
    ]
    .contains(&name)
        || name
            .strip_prefix("registry.json.enrollment-cancel-")
            .and_then(|s| s.strip_suffix(".json"))
            .is_some_and(|id| aegis_core::secure_channel::registry::validate_device_id(id).is_ok())
}

pub(super) fn receipt_directory(name: &str) -> bool {
    name.strip_prefix("registry.json.issuance-receipts")
        .is_some_and(|s| s.is_empty() || s.strip_prefix('-').is_some_and(hex64))
}

pub(super) fn inventory_limit(count: usize) -> Result<()> {
    ensure!(
        count <= MAX_FILES,
        "private registry inventory exceeds {MAX_FILES}; no modes changed"
    );
    Ok(())
}

pub(super) fn budget(files: usize, soft: u128, open: usize) -> Result<()> {
    ensure!((files as u128) + (open as u128) + 8 <= soft,
        "private registry descriptor limit: {files} files + {open} open + 8 reserve exceeds soft RLIMIT_NOFILE {soft}; no modes changed; raise the soft limit for this approved owner run and retry the entire batch");
    Ok(())
}

pub(super) fn descriptors(files: usize) -> Result<()> {
    #[cfg(test)]
    if let Some((soft, open)) = super::tests::descriptor_limit() {
        return budget(files, soft, open);
    }
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    ensure!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0,
        "private registry descriptor limit unavailable; no modes changed"
    );
    let directory = fs::read_dir("/proc/self/fd")
        .or_else(|_| fs::read_dir("/dev/fd"))
        .context("cannot count registry maintenance descriptors; no modes changed")?;
    let open = directory
        .collect::<std::io::Result<Vec<_>>>()
        .context("cannot count descriptors; no modes changed")?
        .len();
    budget(files, limit.rlim_cur.into(), open)
}
