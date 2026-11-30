//! Populate missing ELF dependencies from held, publisher-verified host sources.
use super::{elf, roles, Entry, Host};
use crate::debian13::error::{need, refuse, Result};
use crate::debian13::publisher;
use std::collections::{BTreeMap, BTreeSet};

fn include(host: &mut Host, entries: &mut BTreeMap<String, Entry>, path: &str) -> Result<String> {
    let mut path = publisher::canonical(path)?;
    let mut seen = BTreeSet::new();
    loop {
        need(
            seen.len() < 32 && seen.insert(path.clone()),
            "archive_alias",
        )?;
        let name = path.trim_start_matches('/');
        need(roles::regular(name), "archive_dependency")?;
        let pin = publisher::catalog()
            .files
            .get(&path)
            .ok_or_else(|| refuse("archive_dependency"))?;
        let bytes = host.source(&path)?;
        if pin.kind == "file" {
            entries
                .entry(name.into())
                .or_insert_with(|| Entry::file(name, pin.mode, bytes.to_vec()));
            return Ok(name.into());
        }
        entries
            .entry(name.into())
            .or_insert_with(|| Entry::link(name, &pin.target));
        path = publisher::link_target(&path, &pin.target)?;
    }
}

pub(super) fn complete(host: &mut Host, entries: &mut BTreeMap<String, Entry>) -> Result<()> {
    let mut pending: Vec<_> = entries
        .values()
        .filter(|entry| {
            entry.kind() == 0o100000
                && !entry.name.starts_with("usr/lib/modules/")
                && entry.data.starts_with(b"\x7fELF")
        })
        .map(|entry| entry.name.clone())
        .collect();
    let mut seen = BTreeSet::new();
    while let Some(name) = pending.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        need(seen.len() <= 1024, "archive_dependency")?;
        let identity = elf::identity(&entries[&name].data)?;
        if let Some(interpreter) = identity.interpreter {
            pending.push(include(host, entries, &interpreter)?);
        }
        for needed in identity.needed {
            let candidates: Vec<_> = [
                "/usr/lib/x86_64-linux-gnu",
                "/usr/lib/x86_64-linux-gnu/systemd",
                "/usr/lib",
            ]
            .iter()
            .map(|directory| format!("{directory}/{needed}"))
            .filter(|path| publisher::catalog().files.contains_key(path))
            .collect();
            need(candidates.len() == 1, "archive_dependency_ambiguous")?;
            pending.push(include(host, entries, &candidates[0])?);
        }
    }
    Ok(())
}
