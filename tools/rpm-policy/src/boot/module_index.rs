//! Emit kmod's version-2.1 ASCII radix index, without consuming input pointers.
//! Format reference: https://github.com/kmod-project/kmod/blob/v28/libkmod/libkmod-index.c
use crate::{Error, Result};
use std::collections::BTreeMap;

#[derive(Default)]
struct Trie {
    children: BTreeMap<u8, usize>,
    values: Vec<(u32, String)>,
}

pub(crate) fn encode(rows: &[(String, String)]) -> Result<Vec<u8>> {
    if rows.len() > 20000 {
        return Err(Error::Limit);
    }
    let mut nodes = vec![Trie::default()];
    let mut total = 0usize;
    for (priority, (key, value)) in rows.iter().enumerate() {
        total = total
            .checked_add(key.len() + value.len())
            .ok_or(Error::Limit)?;
        if total > 4 << 20
            || key.is_empty()
            || key.len() > 4096
            || value.len() > 4096
            || !key
                .bytes()
                .chain(value.bytes())
                .all(|b| b > 0 && b < 128 && b != b'\n' && b != b'\r')
        {
            return Err(Error::Format);
        }
        let mut node = 0;
        for c in key.bytes() {
            let next = if let Some(&n) = nodes[node].children.get(&c) {
                n
            } else {
                if nodes.len() >= 200000 {
                    return Err(Error::Limit);
                }
                let n = nodes.len();
                nodes.push(Trie::default());
                nodes[node].children.insert(c, n);
                n
            };
            node = next;
        }
        nodes[node].values.push((priority as u32, value.clone()));
    }
    let mut out = Vec::new();
    for n in [0xb007f457u32, 0x00020001, 0] {
        out.extend_from_slice(&n.to_be_bytes());
    }
    if rows.is_empty() {
        return Ok(out);
    }
    let mut offsets = vec![0u32; nodes.len()];
    for i in (0..nodes.len()).rev() {
        let node = &nodes[i];
        let mut offset = out.len() as u32;
        if !node.children.is_empty() {
            offset |= 0x20000000;
            let first = *node.children.first_key_value().ok_or(Error::Format)?.0;
            let last = *node.children.last_key_value().ok_or(Error::Format)?.0;
            out.extend_from_slice(&[first, last]);
            for c in first..=last {
                let child = node.children.get(&c).map(|n| offsets[*n]).unwrap_or(0);
                out.extend_from_slice(&child.to_be_bytes());
            }
        }
        if !node.values.is_empty() {
            offset |= 0x40000000;
            out.extend_from_slice(&(node.values.len() as u32).to_be_bytes());
            for (priority, value) in &node.values {
                out.extend_from_slice(&priority.to_be_bytes());
                out.extend_from_slice(value.as_bytes());
                out.push(0);
            }
        }
        if out.len() > 8 << 20 {
            return Err(Error::Limit);
        }
        offsets[i] = offset;
    }
    out[8..12].copy_from_slice(&offsets[0].to_be_bytes());
    Ok(out)
}

#[cfg(test)]
#[path = "module_index_tests.rs"]
mod tests;
