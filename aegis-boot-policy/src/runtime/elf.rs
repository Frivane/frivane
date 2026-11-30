use crate::{need, refused};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Abi {
    LinuxGnuAarch64,
    LinuxGnuX86_64,
}

impl Abi {
    pub(crate) fn host() -> io::Result<Self> {
        match std::env::consts::ARCH {
            "aarch64" => Ok(Self::LinuxGnuAarch64),
            "x86_64" => Ok(Self::LinuxGnuX86_64),
            _ => Err(refused()),
        }
    }
    fn machine(self) -> u16 {
        match self {
            Self::LinuxGnuAarch64 => 183,
            Self::LinuxGnuX86_64 => 62,
        }
    }
    fn interpreter(self) -> &'static [u8] {
        match self {
            Self::LinuxGnuAarch64 => b"/lib/ld-linux-aarch64.so.1\0",
            Self::LinuxGnuX86_64 => b"/lib64/ld-linux-x86-64.so.2\0",
        }
    }
    /// The loader itself is a NEEDED entry of every linked glibc client.
    fn loader(self) -> &'static [u8] {
        match self {
            Self::LinuxGnuAarch64 => b"ld-linux-aarch64.so.1",
            Self::LinuxGnuX86_64 => b"ld-linux-x86-64.so.2",
        }
    }
}

fn bytes<const N: usize>(file: &File, offset: u64) -> io::Result<[u8; N]> {
    let mut value = [0; N];
    file.read_exact_at(&mut value, offset)?;
    Ok(value)
}

fn u16le(raw: &[u8]) -> u16 {
    u16::from_le_bytes(raw.try_into().expect("fixed ELF field"))
}
fn u32le(raw: &[u8]) -> u32 {
    u32::from_le_bytes(raw.try_into().expect("fixed ELF field"))
}
fn u64le(raw: &[u8]) -> u64 {
    u64::from_le_bytes(raw.try_into().expect("fixed ELF field"))
}

fn bounded(start: u64, size: u64, length: u64) -> io::Result<()> {
    need(start.checked_add(size).is_some_and(|end| end <= length))
}

#[derive(Clone)]
struct Segment {
    kind: u32,
    flags: u32,
    offset: u64,
    address: u64,
    size: u64,
    memory: u64,
}

fn segments(file: &File, header: &[u8; 64], length: u64) -> io::Result<Vec<Segment>> {
    let count = u16le(&header[56..58]) as u64;
    let offset = u64le(&header[32..40]);
    need((1..=128).contains(&count) && u16le(&header[54..56]) == 56)?;
    bounded(offset, count * 56, length)?;
    let mut result = Vec::new();
    for index in 0..count {
        let raw = bytes::<56>(file, offset + index * 56)?;
        let segment = Segment {
            kind: u32le(&raw[..4]),
            flags: u32le(&raw[4..8]),
            offset: u64le(&raw[8..16]),
            address: u64le(&raw[16..24]),
            size: u64le(&raw[32..40]),
            memory: u64le(&raw[40..48]),
        };
        bounded(segment.offset, segment.size, length)?;
        need(segment.address.checked_add(segment.memory).is_some())?;
        if segment.kind == 1 {
            need(segment.memory >= segment.size)?;
        }
        if segment.kind == 0x6474e551 {
            need(segment.flags & 1 == 0)?;
        }
        result.push(segment);
    }
    Ok(result)
}

const LIBRARIES: &[&[u8]] = &[
    b"libc.so.6",
    b"libgcc_s.so.1",
    b"libm.so.6",
    b"libpthread.so.0",
    b"librt.so.1",
    b"libdl.so.2",
    b"libstdc++.so.6",
];

fn dependencies(file: &File, all: &[Segment], dynamic: &Segment, abi: Abi) -> io::Result<bool> {
    need(dynamic.size > 0 && dynamic.size <= 65536 && dynamic.size.is_multiple_of(16))?;
    let mut table = None;
    let mut table_size = None;
    let mut needed = Vec::new();
    let mut terminated = false;
    for index in 0..dynamic.size / 16 {
        let raw = bytes::<16>(file, dynamic.offset + index * 16)?;
        let tag = u64le(&raw[..8]);
        let value = u64le(&raw[8..]);
        match tag {
            0 => {
                terminated = true;
                break;
            }
            1 => {
                need(needed.len() < 32)?;
                needed.push(value);
            }
            5 => {
                need(table.replace(value).is_none())?;
            }
            10 => {
                need(table_size.replace(value).is_none())?;
            }
            15 | 29 | 0x6ffffefb | 0x6ffffefc | 0x7ffffffd | 0x7fffffff => return Err(refused()),
            _ => {}
        }
    }
    need(terminated)?;
    if needed.is_empty() {
        return Ok(false);
    }
    let address = table.ok_or_else(refused)?;
    let size = table_size.ok_or_else(refused)?;
    need(size > 0 && size <= 1 << 20)?;
    let maps = all
        .iter()
        .filter(|s| {
            s.kind == 1
                && address >= s.address
                && address
                    .checked_add(size)
                    .is_some_and(|end| end <= s.address + s.size)
        })
        .collect::<Vec<_>>();
    need(maps.len() == 1)?;
    let offset = maps[0].offset + (address - maps[0].address);
    let mut seen = std::collections::BTreeSet::new();
    for name in needed {
        need(name < size)?;
        let mut raw = vec![0; 256.min((size - name) as usize)];
        file.read_exact_at(&mut raw, offset + name)?;
        let end = raw.iter().position(|byte| *byte == 0).ok_or_else(refused)?;
        let library = &raw[..end];
        need(
            (LIBRARIES.contains(&library) || library == abi.loader())
                && seen.insert(library.to_vec()),
        )?;
    }
    Ok(true)
}

pub(super) fn inspect(file: &File) -> io::Result<Abi> {
    let length = file.metadata()?.len();
    need((64..=super::MAX_ELF).contains(&length))?;
    let header = bytes::<64>(file, 0)?;
    let abi = Abi::host()?;
    need(
        &header[..4] == b"\x7fELF"
            && header[4..7] == [2, 1, 1]
            && matches!(header[7], 0 | 3)
            && header[8] == 0
            && matches!(u16le(&header[16..18]), 2 | 3)
            && u16le(&header[18..20]) == abi.machine()
            && u32le(&header[20..24]) == 1
            && u16le(&header[52..54]) == 64,
    )?;
    let all = segments(file, &header, length)?;
    let entry = u64le(&header[24..32]);
    need(all.iter().any(|s| {
        s.kind == 1
            && s.flags & 1 != 0
            && s.size > 0
            && entry >= s.address
            && entry < s.address + s.memory
    }))?;
    let interpreters = all.iter().filter(|s| s.kind == 3).collect::<Vec<_>>();
    let dynamics = all.iter().filter(|s| s.kind == 2).collect::<Vec<_>>();
    need(interpreters.len() <= 1 && dynamics.len() <= 1)?;
    if let Some(segment) = interpreters.first() {
        need(segment.size == abi.interpreter().len() as u64)?;
        let mut raw = vec![0; segment.size as usize];
        file.read_exact_at(&mut raw, segment.offset)?;
        need(raw == abi.interpreter())?;
    }
    if let Some(dynamic) = dynamics.first() {
        need(!dependencies(file, &all, dynamic, abi)? || interpreters.len() == 1)?;
    } else {
        need(interpreters.is_empty())?;
    }
    Ok(abi)
}
