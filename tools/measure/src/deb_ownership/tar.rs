//! Чтение заголовков, включая PAX/GNU; файловая система не распаковывается.
use super::{error, numbers::decimal, Result};
use std::collections::BTreeMap;
use std::io::{self, Read};

fn text(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn number(bytes: &[u8]) -> Result<i128> {
    if matches!(bytes.first(), Some(0x80 | 0xff)) {
        let mut value = if bytes[0] == 0xff { -1_i128 } else { 0 };
        for byte in &bytes[1..] {
            value = value
                .checked_mul(256)
                .and_then(|v| v.checked_add(i128::from(*byte)))
                .ok_or("invalid header")?;
        }
        return Ok(value);
    }
    let value = text(bytes);
    let value = value.trim();
    if value.is_empty() {
        return Ok(0);
    }
    i128::from_str_radix(value, 8).map_err(|_| "invalid header".into())
}

fn header<R: Read>(reader: &mut R) -> Result<Option<[u8; 512]>> {
    let mut block = [0; 512];
    let mut size = 0;
    while size < 512 {
        let count = reader.read(&mut block[size..]).map_err(error)?;
        if count == 0 {
            if size == 0 {
                return Err("empty header".into());
            }
            return Err("truncated header".into());
        }
        size += count;
    }
    if block == [0; 512] {
        return Ok(None);
    }
    let checksum = number(&block[148..156])?;
    let unsigned: i128 = block
        .iter()
        .enumerate()
        .map(|(index, byte)| {
            if (148..156).contains(&index) {
                32
            } else {
                i128::from(*byte)
            }
        })
        .sum();
    let signed: i128 = block
        .iter()
        .enumerate()
        .map(|(index, byte)| {
            if (148..156).contains(&index) {
                32
            } else {
                i128::from(*byte as i8)
            }
        })
        .sum();
    if checksum != unsigned && checksum != signed {
        return Err("bad checksum".into());
    }
    Ok(Some(block))
}

fn skip<R: Read>(reader: &mut R, size: u64) -> Result<()> {
    let copied = io::copy(&mut reader.take(size), &mut io::sink()).map_err(error)?;
    if copied != size {
        return Err("unexpected end of data".into());
    }
    Ok(())
}

fn payload<R: Read>(reader: &mut R, size: u64) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    reader.take(size).read_to_end(&mut bytes).map_err(error)?;
    if bytes.len() as u64 != size {
        return Err("unexpected end of data".into());
    }
    skip(reader, (512 - size % 512) % 512)?;
    Ok(bytes)
}

fn pax(bytes: &[u8], values: &mut BTreeMap<String, String>) -> Result<()> {
    let mut position = 0;
    while position < bytes.len() {
        let remaining = &bytes[position..];
        if remaining[0] == 0 {
            break;
        }
        let space = remaining
            .iter()
            .position(|byte| *byte == b' ')
            .ok_or("invalid header")?;
        let length: usize = String::from_utf8_lossy(&remaining[..space])
            .parse()
            .map_err(|_| "invalid header")?;
        if length < 5
            || length > remaining.len()
            || length <= space + 2
            || remaining[length - 1] != b'\n'
        {
            return Err("invalid header".into());
        }
        let pair = &remaining[space + 1..length - 1];
        if let Some(equal) = pair.iter().position(|byte| *byte == b'=') {
            if equal == 0 {
                return Err("invalid header".into());
            }
            values.insert(
                String::from_utf8_lossy(&pair[..equal]).into_owned(),
                String::from_utf8_lossy(&pair[equal + 1..]).into_owned(),
            );
        } else {
            return Err("invalid header".into());
        }
        position += length;
    }
    Ok(())
}

fn effective_number(values: &BTreeMap<String, String>, key: &str, bytes: &[u8]) -> Result<i128> {
    Ok(match values.get(key) {
        Some(value) => decimal(value),
        None => number(bytes)?,
    })
}

struct Entry {
    name: String,
    uid: i128,
    gid: i128,
    size: u64,
    stored: u64,
    directory: bool,
    mode: i128,
}

fn entry(
    block: &[u8; 512],
    values: &BTreeMap<String, String>,
    long_name: Option<String>,
) -> Result<Entry> {
    let kind = block[156];
    let mut name = long_name.unwrap_or_else(|| text(&block[..100]));
    if &block[257..263] == b"ustar\0" {
        let prefix = text(&block[345..500]);
        if !prefix.is_empty() {
            name = format!("{prefix}/{name}");
        }
    }
    if let Some(path) = values.get("path") {
        name = path.clone();
    }
    let stored = effective_number(values, "size", &block[124..136])?;
    let size = if kind == b'S' {
        number(&block[483..495])?
    } else if let Some(size) = values
        .get("GNU.sparse.realsize")
        .or_else(|| values.get("GNU.sparse.size"))
    {
        decimal(size)
    } else {
        stored
    };
    if let Some(path) = values.get("GNU.sparse.name") {
        name = path.clone();
    }
    let directory = kind == b'5' || (kind == 0 && name.ends_with('/'));
    if directory {
        name = name.trim_end_matches('/').to_owned();
    }
    Ok(Entry {
        name,
        uid: effective_number(values, "uid", &block[108..116])?,
        gid: effective_number(values, "gid", &block[116..124])?,
        size: u64::try_from(size).unwrap_or(u64::MAX),
        // tarfile skips payload only for regular/unknown types, not links/dirs.
        stored: if b"123456".contains(&kind) {
            0
        } else {
            u64::try_from(stored).map_err(error)?
        },
        directory,
        mode: number(&block[100..108])?,
    })
}

pub(super) fn verify<R: Read>(reader: &mut R, archive: &str) -> Result<()> {
    let mut global = BTreeMap::new();
    let mut local = BTreeMap::new();
    let mut long_name = None;
    let mut count = 0;
    let mut expanded = 0_u64;
    let mut seen = false;
    let mut pending = false;
    loop {
        let block = match header(reader) {
            Ok(Some(block)) => block,
            Ok(None) if pending => return Err("end of file header".into()),
            Ok(None) => break,
            Err(message) if message == "empty header" && !seen => return Err("empty file".into()),
            Err(message)
                if count > 0
                    && !pending
                    && matches!(
                        message.as_str(),
                        "empty header" | "truncated header" | "bad checksum" | "invalid header"
                    ) =>
            {
                break
            }
            Err(message) => return Err(message),
        };
        seen = true;
        let kind = block[156];
        if b"xgXLK".contains(&kind) {
            let size = u64::try_from(number(&block[124..136])?).map_err(error)?;
            let bytes = payload(reader, size)?;
            pending = true;
            match kind {
                b'g' => pax(&bytes, &mut global)?,
                b'x' | b'X' => pax(&bytes, &mut local)?,
                b'L' => long_name = Some(text(&bytes)),
                _ => {}
            }
            continue;
        }
        let mut values = global.clone();
        values.append(&mut local);
        let entry = match entry(&block, &values, long_name.take()) {
            Ok(entry) => entry,
            Err(message) if message == "invalid header" && count > 0 && !pending => break,
            Err(message) => return Err(message),
        };
        pending = false;
        count += 1;
        if count > 10000 {
            return Err(format!("{archive}: too many members"));
        }
        expanded = expanded.saturating_add(entry.size);
        if expanded > 1024 * super::MIB {
            return Err(format!("{archive}: expanded members exceed 1 GiB"));
        }
        if entry.uid != 0 || entry.gid != 0 {
            return Err(format!("{archive}: non-root owner: {}", entry.name));
        }
        if entry.directory && entry.mode & 0o022 != 0 {
            return Err(format!("{archive}: writable directory: {}", entry.name));
        }
        if kind == b'S' {
            let mut extended = block[482] != 0;
            while extended {
                let mut extension = [0; 512];
                reader.read_exact(&mut extension).map_err(error)?;
                extended = extension[504] != 0;
            }
        }
        skip(
            reader,
            entry
                .stored
                .saturating_add((512 - entry.stored % 512) % 512),
        )?;
    }
    if count == 0 {
        return Err(format!("{archive}: empty archive"));
    }
    Ok(())
}
