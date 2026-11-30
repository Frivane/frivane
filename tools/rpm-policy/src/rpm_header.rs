//! Ограниченный RPM v4: единственная неизменяемая область и точные типы тегов.
use crate::{Error, Result};
use std::collections::BTreeMap;

#[derive(Debug)]
struct Tag {
    kind: u32,
    count: usize,
    offset: usize,
    end: usize,
}

#[derive(Debug)]
pub struct Header<'a> {
    raw: &'a [u8],
    store: &'a [u8],
    tags: BTreeMap<u32, Tag>,
}

fn number(bytes: &[u8], offset: usize) -> Result<u32> {
    let slice = bytes
        .get(offset..offset.checked_add(4).ok_or(Error::Limit)?)
        .ok_or(Error::Format)?;
    Ok(u32::from_be_bytes(
        slice.try_into().map_err(|_| Error::Format)?,
    ))
}

impl<'a> Header<'a> {
    pub fn parse(bytes: &'a [u8], region_tag: u32) -> Result<(Self, usize)> {
        if bytes.get(..8) != Some(b"\x8e\xad\xe8\x01\0\0\0\0") {
            return Err(Error::Format);
        }
        let count = number(bytes, 8)? as usize;
        let size = number(bytes, 12)? as usize;
        if count == 0 || count > 20000 || size > 16 << 20 {
            return Err(Error::Limit);
        }
        let start = 16 + count * 16;
        let end = start.checked_add(size).ok_or(Error::Limit)?;
        let raw = bytes.get(..end).ok_or(Error::Format)?;
        let store = bytes.get(start..end).ok_or(Error::Format)?;
        let mut tags = BTreeMap::new();
        for i in 0..count {
            let base = 16 + i * 16;
            let tag = number(raw, base)?;
            let kind = number(raw, base + 4)?;
            let offset = number(raw, base + 8)? as usize;
            let items = number(raw, base + 12)? as usize;
            // The pinned Alma kernel-core uses 24070 uint32 DEPENDSDICT entries.
            // This unused dependency dictionary is not a file table or executable data.
            let maximum = if tag == 1145 && kind == 4 {
                32768
            } else {
                20000
            };
            if items > maximum && kind != 7 {
                return Err(Error::Limit);
            }
            let tail = store.get(offset..).ok_or(Error::Format)?;
            let length = value_length(kind, items, tail)?;
            let value_end = offset.checked_add(length).ok_or(Error::Limit)?;
            if value_end > size
                || tags
                    .insert(
                        tag,
                        Tag {
                            kind,
                            count: items,
                            offset,
                            end: value_end,
                        },
                    )
                    .is_some()
            {
                return Err(Error::Format);
            }
            if i == 0 && tag != region_tag {
                return Err(Error::Format);
            }
        }
        let region = tags.get(&region_tag).ok_or(Error::Format)?;
        if region.kind != 7 || region.count != 16 || region.end != size {
            return Err(Error::Format);
        }
        let trailer = &store[region.offset..region.end];
        if number(trailer, 0)? != region_tag
            || number(trailer, 4)? != 7
            || number(trailer, 8)? as i32 != -(count as i32 * 16)
            || number(trailer, 12)? != 16
        {
            return Err(Error::Format);
        }
        if tags
            .iter()
            .any(|(tag, value)| *tag != region_tag && value.end > region.offset)
        {
            return Err(Error::Format);
        }
        Ok((Self { raw, store, tags }, end))
    }

    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }

    pub fn binary(&self, tag: u32) -> Result<&'a [u8]> {
        let row = self.tags.get(&tag).ok_or(Error::Format)?;
        if row.kind != 7 {
            return Err(Error::Format);
        }
        Ok(&self.store[row.offset..row.end])
    }

    pub fn strings(&self, tag: u32) -> Result<Vec<&'a str>> {
        let row = self.tags.get(&tag).ok_or(Error::Format)?;
        if !matches!(row.kind, 6 | 8 | 9) {
            return Err(Error::Format);
        }
        let data = &self.store[row.offset..row.end];
        data.split(|c| *c == 0)
            .take(row.count)
            .map(|s| std::str::from_utf8(s).map_err(|_| Error::Format))
            .collect()
    }

    pub fn string(&self, tag: u32) -> Result<&'a str> {
        let rows = self.strings(tag)?;
        if rows.len() != 1 {
            return Err(Error::Format);
        }
        Ok(rows[0])
    }

    pub fn integers(&self, tag: u32, width: usize) -> Result<Vec<u32>> {
        let row = self.tags.get(&tag).ok_or(Error::Format)?;
        if !matches!((row.kind, width), (3, 2) | (4, 4)) {
            return Err(Error::Format);
        }
        Ok(self.store[row.offset..row.end]
            .chunks_exact(width)
            .map(|s| s.iter().fold(0, |n, b| (n << 8) | u32::from(*b)))
            .collect())
    }

    pub fn optional_integer(&self, tag: u32, default: u32) -> Result<u32> {
        if !self.tags.contains_key(&tag) {
            return Ok(default);
        }
        let values = self.integers(tag, 4)?;
        if values.len() != 1 {
            return Err(Error::Format);
        }
        Ok(values[0])
    }
}

fn value_length(kind: u32, count: usize, data: &[u8]) -> Result<usize> {
    if count == 0 {
        return Err(Error::Format);
    }
    match kind {
        1 | 2 | 7 => Ok(count),
        3 => count.checked_mul(2).ok_or(Error::Limit),
        4 => count.checked_mul(4).ok_or(Error::Limit),
        5 => count.checked_mul(8).ok_or(Error::Limit),
        6 | 8 | 9 => {
            if kind == 6 && count != 1 {
                return Err(Error::Format);
            }
            let mut offset = 0;
            for _ in 0..count {
                offset += data
                    .get(offset..)
                    .ok_or(Error::Format)?
                    .iter()
                    .position(|c| *c == 0)
                    .ok_or(Error::Format)?
                    + 1;
            }
            Ok(offset)
        }
        _ => Err(Error::Format),
    }
}

pub struct Envelope<'a> {
    pub signature: Header<'a>,
    pub header: Header<'a>,
    pub payload: &'a [u8],
}

impl<'a> Envelope<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > 128 << 20 || bytes.get(..5) != Some(b"\xed\xab\xee\xdb\x03") {
            return Err(Error::Format);
        }
        let (signature, size) = Header::parse(bytes.get(96..).ok_or(Error::Format)?, 62)?;
        let offset = (96 + size + 7) & !7;
        if bytes
            .get(96 + size..offset)
            .ok_or(Error::Format)?
            .iter()
            .any(|c| *c != 0)
        {
            return Err(Error::Format);
        }
        let (header, size) = Header::parse(bytes.get(offset..).ok_or(Error::Format)?, 63)?;
        let payload = bytes
            .get(offset + size..)
            .filter(|b| !b.is_empty())
            .ok_or(Error::Format)?;
        Ok(Self {
            signature,
            header,
            payload,
        })
    }
}
