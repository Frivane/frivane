//! Canonical newc output. Packing is not authorization to publish an initramfs.
use crate::{package::canonical_path, Error, Result};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub path: String,
    pub mode: u32,
    pub data: Vec<u8>,
}

fn append(out: &mut Vec<u8>, name: &str, mode: u32, data: &[u8], inode: u32) -> Result<()> {
    if out
        .len()
        .saturating_add(data.len())
        .saturating_add(name.len() + 120)
        > 128 << 20
    {
        return Err(Error::Limit);
    }
    let (major, minor) = if mode & 0o170000 == 0o020000 {
        let (major, minor, _) = super::cpio::device(&format!("/{name}")).ok_or(Error::Boot)?;
        (major, minor)
    } else {
        (0, 0)
    };
    let fields = [
        inode,
        mode,
        0,
        0,
        1,
        0,
        data.len() as u32,
        0,
        0,
        major,
        minor,
        name.len() as u32 + 1,
        0,
    ];
    out.extend_from_slice(b"070701");
    for field in fields {
        out.extend_from_slice(format!("{field:08x}").as_bytes());
    }
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out.extend_from_slice(data);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    Ok(())
}

pub fn encode(nodes: &[Node]) -> Result<Vec<u8>> {
    if nodes.is_empty() || nodes.len() > 30000 {
        return Err(Error::Limit);
    }
    let mut paths = BTreeSet::new();
    let mut ordered: Vec<_> = nodes.iter().collect();
    ordered.sort_by(|a, b| a.path.cmp(&b.path));
    let mut out = Vec::new();
    for (i, node) in ordered.iter().enumerate() {
        if !canonical_path(&node.path) || !paths.insert(&node.path) || node.data.len() > 128 << 20 {
            return Err(Error::Format);
        }
        match node.mode & 0o170000 {
            0o040000 if node.data.is_empty() => (),
            0o100000 => (),
            0o120000 if node.data.len() <= 4096 && !node.data.contains(&0) => (),
            0o020000
                if node.data.is_empty()
                    && super::cpio::device(&node.path).is_some_and(|(_, _, m)| m == node.mode) => {}
            _ => return Err(Error::Boot),
        }
        append(
            &mut out,
            &node.path[1..],
            node.mode,
            &node.data,
            i as u32 + 1,
        )?;
    }
    append(&mut out, "TRAILER!!!", 0, &[], nodes.len() as u32 + 1)?;
    Ok(out)
}
