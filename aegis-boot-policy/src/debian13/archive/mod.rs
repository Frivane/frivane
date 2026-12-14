//! Полный закрытый профиль: каждый лист имеет роль, источник и замыкание.
mod dependencies;
pub(crate) mod elf;
pub(crate) mod newc;
mod parent;
mod roles;

use super::error::{need, refuse, Result};
use super::{host::Host, modules, publisher, sources::digest};
use newc::Entry;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const GATE: &str = "usr/bin/aegis-debian13";
pub const IDENTITY: &str = "etc/aegis-debian13-id.json";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageIdentity {
    pub schema: String,
    pub profile: String,
    pub kernel: String,
    pub generation: String,
    pub gate_sha256: String,
    pub publisher_release_sha256: String,
    pub publisher_security_release_sha256: String,
    pub publisher_editions_sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct VerifiedArchive {
    pub schema: &'static str,
    pub profile: &'static str,
    pub kernel: String,
    pub generation: String,
    pub image_sha256: String,
    pub leaves: usize,
    pub installed_acceptance: bool,
}

pub(crate) fn generation(value: &str) -> Result<()> {
    need(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "archive_identity",
    )
}

pub(crate) fn decode(host: &mut Host, raw: &[u8]) -> Result<BTreeMap<String, Entry>> {
    need(raw.len() <= 128 << 20, "archive_bound")?;
    let mut position = 0;
    let mut all = Vec::new();
    let mut compressed = false;
    while position < raw.len() {
        let padding = raw[position..].iter().take_while(|b| **b == 0).count();
        need(padding <= 4096, "archive_padding")?;
        position += padding;
        if position == raw.len() {
            break;
        }
        if raw[position..].starts_with(b"070701") || raw[position..].starts_with(b"070702") {
            let (entries, end) = newc::parse_one(raw, position)?;
            all.extend(entries);
            position = end;
        } else if raw[position..].starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            need(!compressed, "archive_compression")?;
            let decoded = super::tool::run(
                host,
                "zstd",
                &["-d", "-q", "-c", "--no-progress", "-M64MB"],
                &raw[position..],
                newc::MAX_BYTES,
            )?;
            let mut offset = 0;
            while offset < decoded.len() {
                let padding = decoded[offset..].iter().take_while(|b| **b == 0).count();
                need(padding <= 4096, "archive_padding")?;
                offset += padding;
                if offset == decoded.len() {
                    break;
                }
                let (entries, end) = newc::parse_one(&decoded, offset)?;
                all.extend(entries);
                offset = end;
            }
            compressed = true;
            position = raw.len();
        } else {
            return Err(refuse("archive_compression"));
        }
        need(all.len() <= newc::MAX_ENTRIES, "archive_bound")?;
    }
    need(!all.is_empty(), "archive_empty")?;
    newc::merge(all)
}

fn canonical_entries(entries: BTreeMap<String, Entry>) -> Result<BTreeMap<String, Entry>> {
    let mut result = BTreeMap::new();
    for (_, mut entry) in entries {
        if matches!(entry.name.as_str(), "bin" | "sbin" | "lib" | "lib64") {
            if entry.kind() == 0o040000 {
                continue;
            }
            let expected = format!("usr/{}", entry.name);
            need(
                entry.kind() == 0o120000 && entry.data == expected.as_bytes(),
                "archive_alias",
            )?;
            result.insert(entry.name.clone(), entry);
            continue;
        }
        let name = publisher::canonical(&format!("/{}", entry.name))?
            .trim_start_matches('/')
            .to_owned();
        entry.name = name.clone();
        if let Some(previous) = result.get(&name) {
            let previous: &Entry = previous;
            need(
                previous.mode == entry.mode && previous.data == entry.data,
                "archive_duplicate",
            )?;
        } else {
            result.insert(name, entry);
        }
    }
    for (name, target) in [
        ("bin", "usr/bin"),
        ("sbin", "usr/sbin"),
        ("lib", "usr/lib"),
        ("lib64", "usr/lib64"),
    ] {
        result.insert(name.into(), Entry::link(name, target));
    }
    Ok(result)
}

fn regular_source(host: &mut Host, entry: &Entry) -> Result<()> {
    need(
        entry.links == 1 || entry.name.starts_with("usr/bin/"),
        "archive_hardlink",
    )?;
    let candidates = roles::candidates(&entry.name);
    for source in candidates {
        if publisher::catalog().files.contains_key(&source) {
            let pin = host.source_pin(&source)?;
            if pin.kind == "file"
                && pin.sha256 == digest(&entry.data)
                && pin.size == entry.data.len() as u64
            {
                need(entry.mode & 0o7777 == pin.mode & 0o777, "archive_metadata")?;
                let bytes = host.source(&source)?;
                need(bytes.as_ref() == entry.data, "archive_source")?;
                return Ok(());
            }
        }
    }
    Err(refuse("archive_source"))
}

fn alias_source(host: &mut Host, entry: &Entry) -> Result<()> {
    need(entry.mode == 0o120777 && entry.links == 1, "archive_alias")?;
    let target = std::str::from_utf8(&entry.data).map_err(|_| refuse("archive_alias"))?;
    if roles::generated_link(&entry.name, target) {
        return Ok(());
    }
    let pin = publisher::catalog()
        .files
        .get(&format!("/{}", entry.name))
        .ok_or_else(|| refuse("archive_alias"))?;
    need(pin.kind == "link" && pin.target == target, "archive_alias")?;
    host.source(&pin.path)?;
    Ok(())
}

fn orders(entries: &BTreeMap<String, Entry>) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut result = BTreeMap::new();
    for stage in [
        "init-top",
        "init-premount",
        "init-bottom",
        "local-top",
        "local-premount",
        "local-block",
        "local-bottom",
        "panic",
    ] {
        let prefix = format!("scripts/{stage}/");
        let mut names: Vec<_> = entries
            .keys()
            .filter(|name| {
                name.starts_with(&prefix)
                    && !name.ends_with("/ORDER")
                    && entries[*name].kind() != 0o040000
            })
            .cloned()
            .collect();
        need(
            names.iter().all(|name| roles::script(name)),
            "archive_stage",
        )?;
        // Единственные обязательные зависимости опубликованных стадий.
        names.sort_by_key(|name| {
            (
                if name.ends_with("/all_generic_ide") {
                    0
                } else if name.ends_with("/blacklist") {
                    1
                } else {
                    2
                },
                name.clone(),
            )
        });
        let mut body = String::new();
        for name in names {
            body.push_str(&format!(
                "/{name} \"$@\"\n[ -e /conf/param.conf ] && . /conf/param.conf\n"
            ));
        }
        if !body.is_empty() {
            result.insert(format!("{prefix}ORDER"), body.into_bytes());
        }
    }
    Ok(result)
}

fn payloads(
    host: &mut Host,
    kernel: &str,
    nonce: &str,
    gate: &[u8],
) -> Result<BTreeMap<String, Entry>> {
    generation(nonce)?;
    let init = host.source("/usr/share/initramfs-tools/init")?;
    let functions = host.source("/usr/share/initramfs-tools/scripts/functions")?;
    let prepared = super::boot::prepare_init(&init, &functions, nonce)
        .map_err(|_| refuse("archive_parent"))?;
    let text = String::from_utf8(prepared.bytes)
        .map_err(|_| refuse("archive_parent"))?
        .replace(
            "/usr/bin/bash -p /usr/lib/aegis/initrd-cmdline-classic.sh",
            "/usr/bin/aegis-debian13 gate-cmdline",
        )
        .replace(
            "/usr/bin/bash -p /usr/lib/aegis/initrd-cloud-classic.sh",
            &format!("/usr/bin/aegis-debian13 gate-late --generation {nonce}"),
        );
    let text = parent::close_fallback(text)?;
    let functions =
        super::boot::prepare_functions(&functions).map_err(|_| refuse("archive_parent"))?;
    let identity = ImageIdentity {
        schema: super::host::PROTOCOL.into(),
        profile: super::PROFILE.into(),
        kernel: kernel.into(),
        generation: nonce.into(),
        gate_sha256: digest(gate),
        publisher_release_sha256: publisher::catalog().release_sha256.clone(),
        publisher_security_release_sha256: publisher::catalog().security_release_sha256.clone(),
        publisher_editions_sha256: publisher::catalog().editions_sha256.clone(),
    };
    let id = serde_json::to_vec(&identity).map_err(|_| refuse("archive_identity"))?;
    Ok(BTreeMap::from([
        ("init".into(), Entry::file("init", 0o755, text.into_bytes())),
        (
            "scripts/functions".into(),
            Entry::file("scripts/functions", 0o644, functions),
        ),
        (IDENTITY.into(), Entry::file(IDENTITY, 0o644, id)),
        (GATE.into(), Entry::file(GATE, 0o755, gate.to_vec())),
    ]))
}

fn check_directories(entries: &BTreeMap<String, Entry>) -> Result<()> {
    let mut allowed: BTreeSet<String> = [
        "dev",
        "proc",
        "sys",
        "run",
        "tmp",
        "root",
        "var",
        "var/lib",
        "conf",
        "conf/conf.d",
    ]
    .iter()
    .map(|value| (*value).into())
    .collect();
    for entry in entries.values().filter(|entry| entry.kind() != 0o040000) {
        let mut name = entry.name.as_str();
        while let Some((parent, _)) = name.rsplit_once('/') {
            allowed.insert(parent.into());
            name = parent;
        }
    }
    for entry in entries.values().filter(|entry| entry.kind() == 0o040000) {
        need(
            allowed.contains(&entry.name) && entry.mode == 0o040755,
            "archive_directory",
        )?;
    }
    Ok(())
}

fn expected(
    host: &mut Host,
    entries: &BTreeMap<String, Entry>,
    kernel: &str,
    nonce: &str,
    gate: &[u8],
) -> Result<BTreeMap<String, Entry>> {
    let mut result = payloads(host, kernel, nonce, gate)?;
    let module_prefix = modules::prefix(kernel)?;
    let module_set = modules::selected(kernel, entries.keys().map(String::as_str))?;
    for (relative, body) in modules::indices(kernel, &module_set)? {
        let name = format!("{}{relative}", module_prefix.trim_start_matches('/'));
        result.insert(name.clone(), Entry::file(&name, 0o644, body));
    }
    for (name, body) in orders(entries)? {
        result.insert(name.clone(), Entry::file(&name, 0o644, body));
    }
    let configuration = host.source("/etc/initramfs-tools/initramfs.conf")?;
    result.insert(
        "conf/initramfs.conf".into(),
        Entry::file("conf/initramfs.conf", 0o644, configuration.to_vec()),
    );
    result.insert(
        "conf/arch.conf".into(),
        Entry::file("conf/arch.conf", 0o644, b"DPKG_ARCH=amd64\n".to_vec()),
    );
    for name in ["etc/fstab", "conf/modules"] {
        result.insert(name.into(), Entry::file(name, 0o644, Vec::new()));
    }
    Ok(result)
}

fn verify_leaf(
    host: &mut Host,
    entry: &Entry,
    expected: &BTreeMap<String, Entry>,
    module_prefix: &str,
) -> Result<()> {
    need(
        entry.uid == 0 && entry.gid == 0 && entry.links == 1,
        "archive_metadata",
    )?;
    need(!roles::network(&entry.name), "archive_network_role")?;
    if entry.kind() == 0o040000 {
        return Ok(());
    }
    if let Some(known) = expected.get(&entry.name) {
        return need(
            entry.mode == known.mode && entry.data == known.data,
            "archive_generated_bytes",
        );
    }
    if entry.name.starts_with(module_prefix) {
        need(
            publisher::catalog()
                .modules
                .contains_key(&format!("/{}", entry.name)),
            "archive_module_unreviewed",
        )?;
        return regular_source(host, entry);
    }
    if entry.kind() == 0o120000 {
        need(
            roles::regular(&entry.name)
                || matches!(
                    entry.name.as_str(),
                    "bin" | "sbin" | "lib" | "lib64" | "etc/mtab"
                ),
            "archive_role_unreviewed",
        )?;
        return alias_source(host, entry);
    }
    need(
        entry.kind() == 0o100000 && (roles::regular(&entry.name) || roles::script(&entry.name)),
        "archive_role_unreviewed",
    )?;
    regular_source(host, entry)
}

const COMMANDS: &[&str] = &[
    "mount", "umount", "mkdir", "cat", "chmod", "chroot", "ln", "readlink", "grep", "cut", "sed",
    "sort", "uname", "kill", "mknod", "rm", "mv", "cp",
];

fn complete_commands(host: &mut Host, entries: &mut BTreeMap<String, Entry>) -> Result<()> {
    for name in COMMANDS {
        let name = format!("usr/bin/{name}");
        if entries.contains_key(&name) {
            continue;
        }
        let path = format!("/{name}");
        let pin = publisher::catalog()
            .files
            .get(&path)
            .ok_or_else(|| refuse("archive_required_role"))?;
        need(pin.kind == "file", "archive_required_role")?;
        let bytes = host.source(&path)?;
        entries.insert(name.clone(), Entry::file(&name, pin.mode, bytes.to_vec()));
    }
    Ok(())
}

fn required(entries: &BTreeMap<String, Entry>) -> Result<()> {
    for name in [
        "scripts/functions",
        "scripts/local",
        "scripts/init-top/udev",
        "scripts/init-bottom/udev",
        "usr/bin/sh",
        "usr/bin/sleep",
        "usr/bin/udevadm",
        "usr/bin/kmod",
        "usr/lib/systemd/systemd-udevd",
        "usr/sbin/modprobe",
        "usr/bin/fstype",
    ] {
        need(entries.contains_key(name), "archive_required_role")?;
    }
    need(
        entries.contains_key("usr/bin/blkid") || entries.contains_key("usr/sbin/blkid"),
        "archive_required_role",
    )?;
    need(
        entries.contains_key("usr/bin/run-init"),
        "archive_required_role",
    )?;
    for name in COMMANDS {
        need(
            entries.contains_key(&format!("usr/bin/{name}")),
            "archive_required_role",
        )?;
    }
    Ok(())
}

pub(crate) fn verify(
    host: &mut Host,
    entries: &BTreeMap<String, Entry>,
    kernel: &str,
    nonce: &str,
    gate: &[u8],
) -> Result<()> {
    let expected = expected(host, entries, kernel, nonce, gate)?;
    let module_prefix = modules::prefix(kernel)?;
    for entry in entries.values() {
        verify_leaf(
            host,
            entry,
            &expected,
            module_prefix.trim_start_matches('/'),
        )?;
    }
    for name in expected.keys() {
        need(entries.contains_key(name), "archive_required_role")?;
    }
    required(entries)?;
    check_directories(entries)?;
    for entry in entries
        .values()
        .filter(|entry| entry.kind() == 0o120000 && entry.name != "etc/mtab")
    {
        if matches!(entry.name.as_str(), "bin" | "sbin" | "lib" | "lib64") {
            continue;
        }
        elf::resolve(entries, &entry.name)?;
    }
    elf::verify(entries)?;
    host.finish()
}

pub(crate) fn prepare(
    host: &mut Host,
    entries: BTreeMap<String, Entry>,
    kernel: &str,
    nonce: &str,
    gate: &[u8],
) -> Result<BTreeMap<String, Entry>> {
    let mut entries = canonical_entries(entries)?;
    let prefix = modules::prefix(kernel)?;
    entries.retain(|name, entry| {
        !roles::network(name)
            && !matches!(
                name.as_str(),
                "etc/ld.so.cache"
                    | "etc/ld.so.conf"
                    | "etc/ld.so.conf.d/libc.conf"
                    | "etc/ld.so.conf.d/x86_64-linux-gnu.conf"
                    | "usr/lib/udev/hwdb.bin"
            )
            && (!name.starts_with(prefix.trim_start_matches('/'))
                || !name.contains(".ko")
                || modules::local(name))
            && !(name.starts_with(prefix.trim_start_matches('/')) && !name.contains(".ko"))
            && !(name.starts_with("scripts/") && name.ends_with("/ORDER"))
            && entry.kind() != 0o040000
    });
    let module_set = modules::closure(
        kernel,
        modules::selected(kernel, entries.keys().map(String::as_str))?,
    )?;
    for module in module_set.values() {
        let name = module.path.trim_start_matches('/');
        if !entries.contains_key(name) {
            let bytes = host.source(&module.path)?;
            let pin = &publisher::catalog().files[&module.path];
            entries.insert(name.into(), Entry::file(name, pin.mode, bytes.to_vec()));
        }
    }
    for (relative, body) in modules::indices(kernel, &module_set)? {
        let name = format!("{}{relative}", prefix.trim_start_matches('/'));
        entries.insert(name.clone(), Entry::file(&name, 0o644, body));
    }
    entries.extend(payloads(host, kernel, nonce, gate)?);
    complete_commands(host, &mut entries)?;
    dependencies::complete(host, &mut entries)?;
    for (name, body) in orders(&entries)? {
        entries.insert(name.clone(), Entry::file(&name, 0o644, body));
    }
    entries.insert(
        "conf/arch.conf".into(),
        Entry::file("conf/arch.conf", 0o644, b"DPKG_ARCH=amd64\n".to_vec()),
    );
    for name in ["etc/fstab", "conf/modules"] {
        entries.insert(name.into(), Entry::file(name, 0o644, Vec::new()));
    }
    for entry in entries
        .values_mut()
        .filter(|entry| entry.kind() == 0o100000)
    {
        entry.links = 1;
        entry.mode &= !0o7000;
    }
    let mut directories = BTreeSet::new();
    for name in entries.keys() {
        let mut name = name.as_str();
        while let Some((parent, _)) = name.rsplit_once('/') {
            directories.insert(parent.to_owned());
            name = parent;
        }
    }
    for name in [
        "dev",
        "proc",
        "sys",
        "run",
        "tmp",
        "root",
        "var",
        "var/lib",
        "conf/conf.d",
    ] {
        directories.insert(name.into());
    }
    for name in directories {
        entries.entry(name.clone()).or_insert(Entry {
            mode: 0o040755,
            ..Entry::file(&name, 0, Vec::new())
        });
    }
    verify(host, &entries, kernel, nonce, gate)?;
    Ok(entries)
}

#[cfg(test)]
#[path = "../tests/archive_tests.rs"]
mod tests;
