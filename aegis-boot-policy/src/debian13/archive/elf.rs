//! ELF64 и полное замыкание через проверенные роли, без запуска загрузчика.
use super::super::error::{need, refuse, Result};
use super::super::publisher;
use super::newc::Entry;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default)]
pub(crate) struct Identity {
    pub needed: Vec<String>,
    pub interpreter: Option<String>,
    pub(crate) soname: Option<String>,
    pub search: Vec<String>,
}

fn part(raw: &[u8], offset: u64, size: u64) -> Result<&[u8]> {
    let end = offset
        .checked_add(size)
        .ok_or_else(|| refuse("archive_elf"))?;
    need(end <= raw.len() as u64, "archive_elf")?;
    Ok(&raw[offset as usize..end as usize])
}
fn u16le(raw: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        part(raw, offset as u64, 2)?.try_into().expect("width"),
    ))
}
fn u32le(raw: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        part(raw, offset as u64, 4)?.try_into().expect("width"),
    ))
}
fn u64le(raw: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        part(raw, offset as u64, 8)?.try_into().expect("width"),
    ))
}
fn string(table: &[u8], offset: u64) -> Result<String> {
    need(offset < table.len() as u64, "archive_elf")?;
    let raw = &table[offset as usize..];
    let end = raw
        .iter()
        .take(4097)
        .position(|b| *b == 0)
        .ok_or_else(|| refuse("archive_elf"))?;
    need(end > 0 && end <= 4096, "archive_elf")?;
    Ok(std::str::from_utf8(&raw[..end])
        .map_err(|_| refuse("archive_elf"))?
        .to_owned())
}

pub(crate) fn identity(raw: &[u8]) -> Result<Identity> {
    need(
        raw.len() >= 64
            && raw[..7] == *b"\x7fELF\x02\x01\x01"
            && u16le(raw, 18)? == 62
            && matches!(u16le(raw, 16)?, 2 | 3)
            && u16le(raw, 52)? == 64
            && u16le(raw, 54)? == 56,
        "archive_elf",
    )?;
    let count = u16le(raw, 56)? as u64;
    let offset = u64le(raw, 32)?;
    need((1..=128).contains(&count), "archive_elf")?;
    let mut loads = Vec::new();
    let mut dynamic = None;
    let mut result = Identity::default();
    for index in 0..count {
        let segment = part(
            raw,
            offset
                .checked_add(index * 56)
                .ok_or_else(|| refuse("archive_elf"))?,
            56,
        )?;
        let kind = u32le(segment, 0)?;
        let start = u64le(segment, 8)?;
        let size = u64le(segment, 32)?;
        part(raw, start, size)?;
        if kind == 1 {
            loads.push((u64le(segment, 16)?, start, size));
        }
        if kind == 2 {
            need(
                dynamic.is_none() && size > 0 && size <= 65536 && size.is_multiple_of(16),
                "archive_elf",
            )?;
            dynamic = Some(part(raw, start, size)?);
        }
        if kind == 3 {
            need(result.interpreter.is_none() && size <= 4096, "archive_elf")?;
            result.interpreter = Some(string(part(raw, start, size)?, 0)?);
        }
    }
    if let Some(dynamic) = dynamic {
        parse_dynamic(raw, dynamic, &loads, &mut result)?;
    }
    Ok(result)
}

fn parse_dynamic(
    raw: &[u8],
    dynamic: &[u8],
    loads: &[(u64, u64, u64)],
    result: &mut Identity,
) -> Result<()> {
    let mut table = None;
    let mut length = None;
    let mut strings = Vec::new();
    let mut terminated = false;
    for field in dynamic.chunks_exact(16) {
        let (tag, value) = (u64le(field, 0)?, u64le(field, 8)?);
        if tag == 0 {
            terminated = true;
            break;
        }
        match tag {
            5 => {
                need(table.replace(value).is_none(), "archive_elf")?;
            }
            10 => {
                need(length.replace(value).is_none(), "archive_elf")?;
            }
            1 | 14 | 15 | 29 => strings.push((tag, value)),
            0x6ffffefb | 0x6ffffefc | 0x7ffffffd | 0x7fffffff => {
                return Err(refuse("archive_elf_loader_extension"))
            }
            0x6ffffffb => {
                need(value & 0x00000800 == 0, "archive_elf")?;
            }
            _ => {}
        }
    }
    need(terminated, "archive_elf")?;
    if strings.is_empty() {
        return Ok(());
    }
    let (address, size) = (
        table.ok_or_else(|| refuse("archive_elf"))?,
        length.ok_or_else(|| refuse("archive_elf"))?,
    );
    need(size > 0 && size <= 2 << 20, "archive_elf")?;
    let offsets: Vec<_> = loads
        .iter()
        .filter_map(|(base, offset, span)| {
            address
                .checked_sub(*base)
                .filter(|delta| delta.checked_add(size).is_some_and(|end| end <= *span))
                .and_then(|delta| offset.checked_add(delta))
        })
        .collect();
    need(offsets.len() == 1, "archive_elf")?;
    let table = part(raw, offsets[0], size)?;
    for (tag, offset) in strings {
        let value = string(table, offset)?;
        match tag {
            1 => {
                need(
                    !value.contains('/')
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b)),
                    "archive_elf",
                )?;
                result.needed.push(value);
            }
            14 => {
                need(result.soname.replace(value).is_none(), "archive_elf")?;
            }
            _ => result.search.extend(value.split(':').map(str::to_owned)),
        }
    }
    Ok(())
}

pub(crate) fn resolve<'a>(entries: &'a BTreeMap<String, Entry>, name: &str) -> Result<&'a Entry> {
    let mut name = name.trim_start_matches('/').to_owned();
    let mut seen = BTreeSet::new();
    for _ in 0..32 {
        need(seen.insert(name.clone()), "archive_alias")?;
        let entry = entries
            .get(&name)
            .ok_or_else(|| refuse("archive_dependency"))?;
        if entry.kind() != 0o120000 {
            need(entry.kind() == 0o100000, "archive_dependency")?;
            return Ok(entry);
        }
        let target = std::str::from_utf8(&entry.data).map_err(|_| refuse("archive_alias"))?;
        name = publisher::link_target(&format!("/{name}"), target)?
            .trim_start_matches('/')
            .to_owned();
    }
    Err(refuse("archive_alias"))
}

/// Проверяет все ELF и все DT_NEEDED; отсутствие cache не даёт права на fallback.
pub(crate) fn verify(entries: &BTreeMap<String, Entry>) -> Result<()> {
    for entry in entries.values().filter(|entry| {
        entry.kind() == 0o100000
            && entry.data.starts_with(b"\x7fELF")
            && !publisher::catalog()
                .modules
                .contains_key(&format!("/{}", entry.name))
    }) {
        let elf = identity(&entry.data)?;
        if let Some(interpreter) = &elf.interpreter {
            let canonical = publisher::canonical(interpreter)?;
            need(
                canonical == "/usr/lib64/ld-linux-x86-64.so.2"
                    || canonical.starts_with("/usr/lib/klibc-") && canonical.ends_with(".so"),
                "archive_interpreter",
            )?;
            resolve(entries, canonical.trim_start_matches('/'))?;
        }
        let mut directories = vec![
            "/usr/lib/x86_64-linux-gnu".to_owned(),
            "/usr/lib".to_owned(),
        ];
        for path in &elf.search {
            let origin = format!("/{}", entry.name.rsplit_once('/').map_or("", |item| item.0));
            let expanded = path
                .replace("${ORIGIN}", &origin)
                .replace("$ORIGIN", &origin);
            need(
                expanded.starts_with('/') && !expanded.contains('$'),
                "archive_search_path",
            )?;
            let canonical = publisher::link_target("/unused", &expanded)?;
            need(
                canonical.starts_with("/usr/lib/") || canonical == "/usr/lib",
                "archive_search_path",
            )?;
            directories.insert(0, canonical);
        }
        for needed in &elf.needed {
            let mut found = None;
            for directory in &directories {
                let candidate = format!("{directory}/{needed}");
                if entries.contains_key(candidate.trim_start_matches('/')) {
                    let dependency = resolve(entries, &candidate)?;
                    let identity = identity(&dependency.data)?;
                    need(
                        identity.soname.as_deref() == Some(needed.as_str()),
                        "archive_soname",
                    )?;
                    if let Some(previous) = found {
                        need(previous == dependency.name, "archive_dependency_ambiguous")?;
                    }
                    found = Some(dependency.name.clone());
                }
            }
            need(found.is_some(), "archive_dependency")?;
        }
    }
    Ok(())
}

pub(crate) fn executable(bytes: &[u8]) -> Result<()> {
    identity(bytes).map(|_| ())
}
