//! Exact legal data carried by the signed server ELF, never a Python runtime.
//!
//! Publication is additive and content-addressed. Root/operator-owned parents
//! are trusted against the same UID; this is not isolation from a hostile root.
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
};

#[cfg(unix)]
mod storage;
#[cfg(test)]
mod tests;

const DOCUMENTS: [(&str, &[u8]); 4] = [
    ("LICENSE-MIT", include_bytes!("../../../LICENSE-MIT")),
    ("LICENSE-APACHE", include_bytes!("../../../LICENSE-APACHE")),
    ("NOTICE", include_bytes!("../../../NOTICE")),
    (
        "THIRD-PARTY-NOTICES",
        include_bytes!("../../../THIRD-PARTY-NOTICES"),
    ),
];

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "legal document publication refused",
    )
}

fn identity(documents: &[(&str, &[u8])]) -> io::Result<String> {
    let expected: BTreeSet<_> = DOCUMENTS.iter().map(|(name, _)| *name).collect();
    if documents.len() != expected.len()
        || documents
            .iter()
            .map(|(name, _)| *name)
            .collect::<BTreeSet<_>>()
            != expected
    {
        return Err(refused());
    }
    let mut total = 0usize;
    let mut ordered = documents.to_vec();
    ordered.sort_unstable_by_key(|(name, _)| *name);
    let mut digest = Sha256::new();
    digest.update(b"aegis-own-rust-legal-v1\0");
    for (name, data) in ordered {
        total = total.checked_add(data.len()).ok_or_else(refused)?;
        if data.is_empty() || total > 4 * 1024 * 1024 {
            return Err(refused());
        }
        digest.update((name.len() as u64).to_le_bytes());
        digest.update(name.as_bytes());
        digest.update((data.len() as u64).to_le_bytes());
        digest.update(data);
    }
    Ok(hex::encode(digest.finalize()))
}

#[cfg(unix)]
fn publish_to(base: &Path, documents: &[(&str, &[u8])]) -> io::Result<PathBuf> {
    let digest = identity(documents)?; // validate every input before mutation
    storage::checked_directory(base, false)?;
    let parent = base.join("aegis-server");
    storage::checked_directory(&parent, true)?;
    let target = parent.join(format!("own-server-{digest}"));
    storage::checked_directory(&target, true)?;
    for entry in std::fs::read_dir(&target)? {
        let name = entry?.file_name();
        if !documents
            .iter()
            .any(|(expected, _)| name.as_os_str() == std::ffi::OsStr::new(*expected))
        {
            return Err(refused());
        }
    }
    let present = documents
        .iter()
        .map(|(name, data)| storage::verify_existing(&target.join(name), data))
        .collect::<io::Result<Vec<_>>>()?;
    for ((name, data), exists) in documents.iter().zip(present) {
        if !exists {
            storage::publish_new(&target.join(name), data)?;
        }
    }
    std::fs::File::open(&target)?.sync_all()?;
    Ok(target)
}

/// The existing own-server installer calls this only after authenticating and
/// installing the ELF. There is no caller-selected output path in the CLI.
pub fn install() -> io::Result<()> {
    // SAFETY: geteuid has no pointer arguments or side effects.
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "legal publication requires root",
        ));
    }
    publish_to(Path::new("/usr/share/doc"), &DOCUMENTS).map(|_| ())
}
