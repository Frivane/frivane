use crate::{Error, Result};
use std::collections::BTreeSet;

#[derive(Debug)]
pub struct Entry<'a> {
    pub path: String,
    pub mode: u32,
    pub data: &'a [u8],
}

pub(crate) fn device(path: &str) -> Option<(u32, u32, u32)> {
    match path {
        "/dev/console" => Some((5, 1, 0o020600)),
        "/dev/kmsg" => Some((1, 11, 0o020644)),
        "/dev/null" => Some((1, 3, 0o020644)),
        "/dev/random" => Some((1, 8, 0o020644)),
        "/dev/urandom" => Some((1, 9, 0o020644)),
        _ => None,
    }
}

fn hex(bytes: &[u8], index: usize) -> Result<u32> {
    let text = std::str::from_utf8(
        bytes
            .get(6 + index * 8..14 + index * 8)
            .ok_or(Error::Format)?,
    )
    .map_err(|_| Error::Format)?;
    u32::from_str_radix(text, 16).map_err(|_| Error::Format)
}
fn align(n: usize) -> Result<usize> {
    n.checked_add(3).map(|n| n & !3).ok_or(Error::Limit)
}

pub fn parse(bytes: &[u8]) -> Result<Vec<Entry<'_>>> {
    if bytes.len() > 512 << 20 {
        return Err(Error::Limit);
    }
    let mut offset = 0;
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    let mut trailer = false;
    let mut count = 0;
    while offset < bytes.len() {
        if bytes[offset] == 0 {
            let start = offset;
            while offset < bytes.len() && bytes[offset] == 0 {
                offset += 1;
                if offset - start > 4096 {
                    return Err(Error::Limit);
                }
            }
            continue;
        }
        count += 1;
        if count > 30000 {
            return Err(Error::Limit);
        }
        let header = bytes.get(offset..offset + 110).ok_or(Error::Format)?;
        if !matches!(&header[..6], b"070701" | b"070702") {
            return Err(Error::Format);
        }
        let mode = hex(header, 1)?;
        let size = hex(header, 6)? as usize;
        let name_size = hex(header, 11)? as usize;
        if name_size == 0 || name_size > 4096 || size > 128 << 20 || result.len() > 30000 {
            return Err(Error::Limit);
        }
        let start = offset + 110;
        let name = bytes.get(start..start + name_size).ok_or(Error::Format)?;
        if name.last() != Some(&0) || name[..name.len() - 1].contains(&0) {
            return Err(Error::Format);
        }
        let raw = std::str::from_utf8(&name[..name.len() - 1]).map_err(|_| Error::Format)?;
        let content = align(start + name_size)?;
        let data = bytes
            .get(content..content.checked_add(size).ok_or(Error::Limit)?)
            .ok_or(Error::Format)?;
        offset = align(content + size)?;
        if offset > bytes.len() {
            return Err(Error::Format);
        }
        if raw == "TRAILER!!!" {
            if size != 0 {
                return Err(Error::Format);
            }
            trailer = true;
            continue;
        }
        trailer = false;
        if hex(header, 2)? != 0 || hex(header, 3)? != 0 {
            return Err(Error::Ownership);
        }
        if mode & 0o170000 == 0o100000 && hex(header, 4)? != 1 {
            return Err(Error::Boot);
        }
        if header[..6] == *b"070702" {
            if data.iter().fold(0u32, |n, b| n.wrapping_add(u32::from(*b))) != hex(header, 12)? {
                return Err(Error::Digest);
            }
        } else if hex(header, 12)? != 0 {
            return Err(Error::Format);
        }
        let name = raw.strip_prefix("./").unwrap_or(raw);
        if matches!(name, "." | "") {
            if mode & 0o170000 != 0o040000 {
                return Err(Error::Format);
            }
            continue;
        }
        let path = format!("/{name}");
        if !crate::package::canonical_path(&path) || !seen.insert(path.clone()) {
            return Err(Error::Format);
        }
        if mode & 0o170000 == 0o020000 {
            let expected = device(&path).ok_or(Error::Boot)?;
            let raw_console = path == "/dev/console" && mode == 0o020644;
            if (hex(header, 9)?, hex(header, 10)?) != (expected.0, expected.1)
                || (mode != expected.2 && !raw_console)
                || size != 0
            {
                return Err(Error::Boot);
            }
        } else if hex(header, 9)? != 0 || hex(header, 10)? != 0 {
            return Err(Error::Boot);
        }
        result.push(Entry { path, mode, data });
    }
    if !trailer || result.is_empty() {
        return Err(Error::Format);
    }
    Ok(result)
}
