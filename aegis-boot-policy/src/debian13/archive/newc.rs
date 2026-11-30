//! Строгий newc: границы, CRC, полные группы ссылок и отсутствие специальных узлов.
use super::super::error::{need, refuse, Result};
use std::collections::BTreeMap;

pub(crate) const MAX_BYTES: usize = 256 << 20;
pub(crate) const MAX_ENTRIES: usize = 32768;

#[derive(Clone, Debug)]
pub(crate) struct Entry {
    pub name: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub links: u32,
    pub inode: (u32, u32, u32),
    pub data: Vec<u8>,
}

impl Entry {
    pub fn kind(&self) -> u32 {
        self.mode & 0o170000
    }
    pub fn file(name: &str, mode: u32, data: Vec<u8>) -> Self {
        Self {
            name: name.into(),
            mode: 0o100000 | mode,
            uid: 0,
            gid: 0,
            links: 1,
            inode: (0, 0, 0),
            data,
        }
    }
    pub fn link(name: &str, target: &str) -> Self {
        Self {
            mode: 0o120777,
            ..Self::file(name, 0, target.as_bytes().to_vec())
        }
    }
}

fn field(bytes: &[u8]) -> Result<u32> {
    need(
        bytes.len() == 8 && bytes.iter().all(u8::is_ascii_hexdigit),
        "archive_header",
    )?;
    u32::from_str_radix(
        std::str::from_utf8(bytes).map_err(|_| refuse("archive_header"))?,
        16,
    )
    .map_err(|_| refuse("archive_header"))
}

fn align(value: usize) -> Result<usize> {
    value
        .checked_add(3)
        .map(|value| value & !3)
        .ok_or_else(|| refuse("archive_bound"))
}

fn path(raw: &[u8]) -> Result<String> {
    need(
        raw.last() == Some(&0) && !raw[..raw.len() - 1].contains(&0),
        "archive_path",
    )?;
    let name = std::str::from_utf8(&raw[..raw.len() - 1]).map_err(|_| refuse("archive_path"))?;
    let name = name.strip_prefix("./").unwrap_or(name);
    if name == "." {
        return Ok(String::new());
    }
    need(
        !name.is_empty()
            && !name.starts_with('/')
            && !name.ends_with('/')
            && name
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != ".."),
        "archive_path",
    )?;
    Ok(name.to_owned())
}

/// Возвращает конец ровно одного cpio, чтобы не проглотить следующий сжатый поток.
pub(crate) fn parse_one(raw: &[u8], start: usize) -> Result<(Vec<Entry>, usize)> {
    need(
        raw.len() <= MAX_BYTES && start <= raw.len(),
        "archive_bound",
    )?;
    let mut offset = start;
    let mut result = Vec::new();
    loop {
        need(
            result.len() < MAX_ENTRIES
                && offset.checked_add(110).is_some_and(|end| end <= raw.len()),
            "archive_header",
        )?;
        let header = &raw[offset..offset + 110];
        need(
            matches!(&header[..6], b"070701" | b"070702"),
            "archive_magic",
        )?;
        let values: Vec<_> = header[6..]
            .chunks_exact(8)
            .map(field)
            .collect::<Result<_>>()?;
        let namesize = values[11] as usize;
        let size = values[6] as usize;
        need(
            (1..=4096).contains(&namesize) && size <= MAX_BYTES,
            "archive_bound",
        )?;
        let name_end = offset
            .checked_add(110 + namesize)
            .ok_or_else(|| refuse("archive_bound"))?;
        need(name_end <= raw.len(), "archive_truncated")?;
        let name = path(&raw[offset + 110..name_end])?;
        let body_start = align(name_end)?;
        let body_end = body_start
            .checked_add(size)
            .ok_or_else(|| refuse("archive_bound"))?;
        need(
            body_end <= raw.len() && body_start <= raw.len(),
            "archive_truncated",
        )?;
        need(
            raw[name_end..body_start].iter().all(|b| *b == 0),
            "archive_padding",
        )?;
        let data = &raw[body_start..body_end];
        if &header[..6] == b"070702" {
            need(
                data.iter().fold(0u32, |sum, b| sum.wrapping_add(*b as u32)) == values[12],
                "archive_crc",
            )?;
        } else {
            need(values[12] == 0, "archive_crc")?;
        }
        offset = align(body_end)?;
        need(
            offset <= raw.len() && raw[body_end..offset].iter().all(|b| *b == 0),
            "archive_padding",
        )?;
        if name == "TRAILER!!!" {
            need(
                size == 0 && values[2] == 0 && values[3] == 0,
                "archive_trailer",
            )?;
            return Ok((result, offset));
        }
        need(
            values[2] == 0
                && values[3] == 0
                && values[9] == 0
                && values[10] == 0
                && (1..=4096).contains(&values[4])
                && values[1] & 0o7000 == 0,
            "archive_metadata",
        )?;
        let kind = values[1] & 0o170000;
        need(
            matches!(kind, 0o040000 | 0o100000 | 0o120000),
            "archive_special",
        )?;
        need(kind != 0o040000 || size == 0, "archive_directory")?;
        if name.is_empty() {
            need(kind == 0o040000, "archive_path")?;
            continue;
        }
        result.push(Entry {
            name,
            mode: values[1],
            uid: values[2],
            gid: values[3],
            links: values[4],
            inode: (values[7], values[8], values[0]),
            data: data.to_vec(),
        });
    }
}

pub(crate) fn merge(entries: Vec<Entry>) -> Result<BTreeMap<String, Entry>> {
    let mut result = BTreeMap::new();
    for entry in entries {
        if let Some(before) = result.get(&entry.name) {
            let before: &Entry = before;
            need(
                before.kind() == 0o040000 && entry.kind() == 0o040000 && before.mode == entry.mode,
                "archive_duplicate",
            )?;
        } else {
            result.insert(entry.name.clone(), entry);
        }
    }
    let mut groups = BTreeMap::<_, Vec<String>>::new();
    for entry in result
        .values()
        .filter(|entry| entry.kind() == 0o100000 && entry.links > 1)
    {
        need(
            entry.name.starts_with("usr/bin/") || entry.name.starts_with("bin/"),
            "archive_hardlink",
        )?;
        groups
            .entry(entry.inode)
            .or_default()
            .push(entry.name.clone());
    }
    for names in groups.values() {
        let first = &result[&names[0]];
        need(
            names.len() == first.links as usize && names.len() <= 256,
            "archive_hardlink",
        )?;
        let bodies: Vec<_> = names
            .iter()
            .map(|name| &result[name])
            .filter(|entry| !entry.data.is_empty())
            .collect();
        need(!bodies.is_empty(), "archive_hardlink")?;
        let data = bodies[0].data.clone();
        need(
            names
                .iter()
                .all(|name| result[name].links == first.links && result[name].mode == first.mode)
                && bodies.iter().all(|entry| entry.data == data),
            "archive_hardlink",
        )?;
        for name in names {
            result
                .get_mut(name)
                .expect("known member")
                .data
                .clone_from(&data);
        }
    }
    Ok(result)
}

pub(crate) fn encode(entries: &BTreeMap<String, Entry>) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    for (index, entry) in entries.values().enumerate() {
        write(&mut output, entry, index as u32 + 1)?;
    }
    let trailer = Entry {
        mode: 0,
        ..Entry::file("TRAILER!!!", 0, Vec::new())
    };
    write(&mut output, &trailer, 0)?;
    output.resize(output.len().div_ceil(512) * 512, 0);
    need(output.len() <= MAX_BYTES, "archive_bound")?;
    Ok(output)
}

fn write(output: &mut Vec<u8>, entry: &Entry, inode: u32) -> Result<()> {
    need(
        output.len() + entry.data.len() + entry.name.len() + 128 <= MAX_BYTES,
        "archive_bound",
    )?;
    output.extend_from_slice(format!("070701{inode:08x}{:08x}{:08x}{:08x}0000000100000000{:08x}00000000000000000000000000000000{:08x}00000000",
        entry.mode, entry.uid, entry.gid, entry.data.len(), entry.name.len() + 1).as_bytes());
    output.extend_from_slice(entry.name.as_bytes());
    output.push(0);
    output.resize(align(output.len())?, 0);
    output.extend_from_slice(&entry.data);
    output.resize(align(output.len())?, 0);
    Ok(())
}
