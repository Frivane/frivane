//! Read-only diagnostics after an atomic step; never attempt a reverse mutation.
use crate::key_directory::{same, Directory};
use std::ffi::{CStr, CString, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

fn quoted(path: &Path) -> String {
    // Bash ANSI-C quoting preserves non-UTF8 names and shell metacharacters.
    let bytes = path.as_os_str().as_bytes();
    let mut result = String::from("$'");
    for byte in bytes {
        match byte {
            b'\'' => result.push_str("\\'"),
            b'\\' => result.push_str("\\\\"),
            0x20..=0x7e => result.push(char::from(*byte)),
            _ => result.push_str(&format!("\\{byte:03o}")),
        }
    }
    result.push('\'');
    result
}

fn identity(stat: &libc::stat) -> String {
    format!(
        "dev={} ino={} nlink={}",
        stat.st_dev, stat.st_ino, stat.st_nlink
    )
}

fn generation(label: &str, stat: &libc::stat, names: &[CString]) -> String {
    format!(
        "{label} dev={} ino={} at {names:?}",
        stat.st_dev, stat.st_ino
    )
}

fn recovery(dir: &Directory, destination: &CStr, new: &[CString]) -> String {
    let target = dir.path().join(OsStr::from_bytes(destination.to_bytes()));
    if new.iter().any(|name| name.as_c_str() == destination) {
        return format!(
            "new generation is already at the destination; verify the listed inode, then run: aegis-provision ech show --key-file {} (for a lock, retry the original issue/rotate instead)",
            quoted(&target)
        );
    }
    let Some(source) = new.first() else {
        return "new generation has no observed name in this directory; inspect externally moved files/backups by dev/ino; do not retry issue or delete any generation".into();
    };
    let source = dir.path().join(OsStr::from_bytes(source.to_bytes()));
    // A fresh directory avoids overwriting any earlier quarantine. These are
    // instructions only; the operator must first stop writers and verify inodes.
    format!(
        "after inode verification, run in bash: (set -e; umask 077; q=$(mktemp -d {}); if [ -e {} ] || [ -L {} ]; then mv -i -- {} \"$q/entry\"; fi; mv -i -- {} {}; printf 'Quarantine: %s\\n' \"$q\") ; then verify with aegis-provision ech show --key-file {} (for a lock, retry the original issue/rotate)",
        quoted(&dir.path().join(".ech-recovery-XXXXXXXX")), quoted(&target), quoted(&target),
        quoted(&target), quoted(&source), quoted(&target), quoted(&target)
    )
}

pub(crate) fn diagnose(
    dir: &Directory,
    destination: &CStr,
    new: &libc::stat,
    previous: Option<&libc::stat>,
    error: anyhow::Error,
) -> anyhow::Error {
    // This also disables Drop cleanup of the newly published writer lock.
    dir.preserve();
    let mut new_names = Vec::new();
    let mut previous_names = Vec::new();
    let mut entries = Vec::new();
    let mut names = match dir.names() {
        Ok(names) => names,
        Err(scan) => return anyhow::anyhow!(
            "ECH inode mismatch; stopped, no rollback or cleanup: {error:#}; directory {:?}; destination {destination:?}; new generation {}; previous generation {:?}; enumeration failed: {scan:#}. Recovery: stop all writers and inspect this directory by dev/ino before moving any file",
            dir.path(), identity(new), previous.map(identity)
        ),
    };
    if !names.iter().any(|name| name.as_c_str() == destination) {
        names.push(destination.to_owned());
    }
    names.sort();
    for name in names {
        if name.as_bytes() == b"." || name.as_bytes() == b".." {
            continue;
        }
        let state = match dir.inspect(&name) {
            Ok(Some(stat)) => {
                let label = if same(&stat, new) {
                    new_names.push(name.clone());
                    "new generation"
                } else if previous.is_some_and(|prior| same(&stat, prior)) {
                    previous_names.push(name.clone());
                    "previous generation"
                } else {
                    "other inode"
                };
                format!("{label} {} mode={:o}", identity(&stat), stat.st_mode)
            }
            Ok(None) => "absent".into(),
            Err(scan) => format!("inspection failed: {scan}"),
        };
        entries.push(format!("{name:?}: {state}"));
    }
    let prior = previous.map(|stat| generation("previous generation", stat, &previous_names));
    let directory = dir
        .status()
        .map(|stat| identity(&stat))
        .unwrap_or_else(|error| format!("inspection failed: {error}"));
    anyhow::anyhow!(
        "ECH inode mismatch; stopped, no rollback or cleanup: {error:#}. Directory {:?} ({directory}); destination {destination:?}. {}; {}. Observed entries (without following symlinks): {}. Recovery: stop all ECH writers, verify directory and listed dev/ino, owner, mode 0600 and nlink=1; {}. Retain every generation and quarantine until recovery is verified. Empty generation-name lists mean no name was observed, possibly moved/unlinked by the external writer; this snapshot is not a guarantee against further same-UID mutation",
        dir.path(), generation("new generation", new, &new_names),
        prior.unwrap_or_else(|| "no previous generation".into()), entries.join("; "),
        recovery(dir, destination, &new_names)
    )
}
