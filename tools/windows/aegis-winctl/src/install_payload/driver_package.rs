//! Exchange of the aegis-tun driver package between installed versions.
//!
//! Windows keeps one adapter node per tunnel name and picks a package by its
//! version, not by its bytes. Two AEGIS packages side by side would therefore
//! leave the choice to Windows. Exactly one is kept, and a step that fails
//! puts the previous one back. The Windows calls live in `install/driver.rs`.
use crate::WinctlError;
use std::{collections::BTreeMap, path::PathBuf};

/// The three package files by name, each with its SHA-256.
pub(crate) type Files = BTreeMap<String, String>;
pub(crate) const INF: &str = "aegis-tun.inf";
pub(crate) const NAMES: [&str; 3] = ["aegis-tun.cat", INF, "aegis-tun.sys"];

pub(crate) struct Published {
    /// The name Windows gave the package, such as `oem12.inf`.
    pub name: String,
    pub files: Files,
}

#[derive(Clone)]
pub(crate) struct Source {
    /// Only the Windows calls read the path.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub inf: PathBuf,
    pub files: Files,
}

/// Each change reports whether Windows asked for a restart to finish it.
pub(crate) trait Store {
    /// Whether Windows trusts the signature. Changes nothing.
    fn verify(&mut self, source: &Source) -> Result<(), WinctlError>;
    fn published(&mut self) -> Result<Vec<Published>, WinctlError>;
    /// Adapter nodes of this driver, including those of a stopped tunnel.
    fn nodes(&mut self) -> Result<Vec<String>, WinctlError>;
    fn remove_node(&mut self, id: &str) -> Result<bool, WinctlError>;
    fn add(&mut self, source: &Source) -> Result<bool, WinctlError>;
    fn delete(&mut self, name: &str) -> Result<bool, WinctlError>;
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Change {
    pub changed: bool,
    pub reboot_required: bool,
}

fn refused(message: String) -> WinctlError {
    WinctlError::ArtifactValidation(message)
}

fn is(source: Option<&Source>, package: &Published) -> bool {
    source.is_some_and(|source| source.files == package.files)
}

/// Refuse a replacement that cannot succeed. Nothing changes here, so a switch
/// asks this before it stops the service that is still working.
pub(crate) fn preflight(
    store: &mut impl Store,
    from: Option<&Source>,
    to: Option<&Source>,
) -> Result<Vec<Published>, WinctlError> {
    let present = store.published()?;
    if let Some(foreign) = present.iter().find(|p| !is(from, p) && !is(to, p)) {
        return Err(refused(format!(
            "another aegis-tun driver package is installed as {}; remove it before this command",
            foreign.name
        )));
    }
    if let Some(to) = to.filter(|_| !settled(&present, to)) {
        store.verify(to)?;
    }
    Ok(present)
}

/// Make `to` the only AEGIS package. `from` is what the previous version
/// installed; a package that belongs to neither was put there by hand and is
/// left alone.
pub(crate) fn replace(
    store: &mut impl Store,
    from: Option<&Source>,
    to: Option<&Source>,
) -> Result<Change, WinctlError> {
    let present = preflight(store, from, to)?;
    if settled(&present, to) {
        return Ok(Change::default());
    }
    let restore = from.filter(|_| present.iter().any(|package| is(from, package)));
    exchange(store, to).map_err(|error| match put_back(store, restore) {
        Ok(()) => refused(format!(
            "tunnel driver was not changed: {error}; the previous state was restored"
        )),
        Err(second) => refused(format!(
            "tunnel driver was not changed: {error}; restoring the previous state failed: {second}"
        )),
    })
}

fn settled(present: &[Published], to: Option<&Source>) -> bool {
    present.len() == usize::from(to.is_some())
        && present
            .iter()
            .all(|package| to.is_some_and(|to| to.files == package.files))
}

/// An adapter node alone is no loss: the next tunnel start creates it again.
fn put_back(store: &mut impl Store, restore: Option<&Source>) -> Result<(), WinctlError> {
    if !settled(&store.published()?, restore) {
        exchange(store, restore)?;
    }
    Ok(())
}

/// Remove only the package this version installed.
pub(crate) fn remove(store: &mut impl Store, own: &Source) -> Result<Change, WinctlError> {
    if !store.published()?.iter().any(|p| p.files == own.files) {
        return Ok(Change::default());
    }
    let mut change = Change {
        changed: true,
        reboot_required: remove_nodes(store)?,
    };
    for package in store.published()? {
        if package.files == own.files {
            change.reboot_required |= store.delete(&package.name)?;
        }
    }
    if store.published()?.iter().any(|p| p.files == own.files) {
        return Err(refused(
            "Windows kept the tunnel driver package; restart and repeat this command".into(),
        ));
    }
    Ok(change)
}

/// Windows leaves the adapter node, its interface and its saved addresses
/// behind when only the package is deleted, so nodes always go first.
fn remove_nodes(store: &mut impl Store) -> Result<bool, WinctlError> {
    let mut reboot = false;
    for id in store.nodes()? {
        reboot |= store.remove_node(&id)?;
    }
    if let Some(id) = store.nodes()?.first() {
        return Err(refused(format!("Windows kept the adapter node {id}")));
    }
    Ok(reboot)
}

/// The new package goes in before the old one leaves. A package that Windows
/// refuses then costs nothing: the old one was never touched.
///
/// Windows knows a package by its INF. When only the driver file differs, it
/// reports success and silently keeps the old package. Then the old one has to
/// leave first, and a failure puts it back.
fn exchange(store: &mut impl Store, to: Option<&Source>) -> Result<Change, WinctlError> {
    let wanted = |package: &Published| to.is_some_and(|to| to.files == package.files);
    let mut change = Change {
        changed: true,
        reboot_required: remove_nodes(store)?,
    };
    if let Some(source) = to {
        if !store.published()?.iter().any(wanted) {
            change.reboot_required |= store.add(source)?;
        }
        let present = store.published()?;
        if !present.is_empty() && !present.iter().any(wanted) {
            for package in present {
                change.reboot_required |= store.delete(&package.name)?;
            }
            change.reboot_required |= store.add(source)?;
        }
        if !store.published()?.iter().any(wanted) {
            return Err(refused(
                "Windows did not publish the tunnel driver package".into(),
            ));
        }
    }
    for package in store.published()? {
        if !wanted(&package) {
            change.reboot_required |= store.delete(&package.name)?;
        }
    }
    if !settled(&store.published()?, to) {
        return Err(refused(
            "Windows kept a replaced tunnel driver package".into(),
        ));
    }
    Ok(change)
}

#[cfg(test)]
#[path = "driver_package_tests.rs"]
mod tests;
