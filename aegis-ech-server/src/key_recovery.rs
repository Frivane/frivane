//! Diagnose legacy link/unlink crash leftovers without deleting another writer's files.
use crate::key_directory::{same, Directory};
use anyhow::{bail, Context, Result};
use std::ffi::CStr;

pub(crate) fn reject_aliases(dir: &Directory, name: &CStr, expected: &libc::stat) -> Result<()> {
    if expected.st_mode & libc::S_IFMT != libc::S_IFREG || expected.st_nlink <= 1 {
        return Ok(());
    }
    let mut aliases = Vec::new();
    for candidate in dir.names().with_context(|| {
        format!(
            "inspect interrupted ECH publication for {name:?}, {} links",
            expected.st_nlink
        )
    })? {
        if candidate.as_bytes().starts_with(b".ech-tmp-")
            && dir
                .inspect(&candidate)?
                .is_some_and(|stat| same(&stat, expected))
        {
            aliases.push(format!("{candidate:?}"));
        }
    }
    aliases.sort();
    if !aliases.is_empty() {
        bail!(
            "ECH interrupted publication: {name:?} has {} links; same-inode temporary entries: {}. Stop ECH writers, verify dev/ino without following symlinks, remove only these temporary aliases, then retry",
            expected.st_nlink,
            aliases.join(", ")
        );
    }
    bail!("ECH entry {name:?} requires one hard link; found {} and no recognized interrupted-publication alias", expected.st_nlink)
}
