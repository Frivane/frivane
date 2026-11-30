//! Закрытый writer формата kmod index v2.1: big endian, trie и значения с приоритетом.
//! Формат: kmod v34, libkmod/libkmod-index.c. Входы берутся только из каталога издателя.
use super::super::error::{need, Result};
use std::collections::BTreeMap;

#[derive(Default)]
struct Node {
    children: BTreeMap<u8, Node>,
    values: Vec<(u32, String)>,
}

pub(super) fn encode(values: &BTreeMap<String, Vec<(u32, String)>>) -> Result<Vec<u8>> {
    let mut root = Node::default();
    for (key, values) in values {
        need(
            !key.is_empty() && key.len() <= 4096 && key.bytes().all(|b| b > 0 && b < 128),
            "archive_module_index",
        )?;
        let mut node = &mut root;
        for byte in key.bytes() {
            node = node.children.entry(byte).or_default();
        }
        need(
            values.len() <= 4096
                && values.iter().all(|(_, value)| {
                    value.len() <= 16384 && value.bytes().all(|b| b > 0 && b < 128)
                }),
            "archive_module_index",
        )?;
        node.values = values.clone();
        node.values.sort();
    }
    let mut output = Vec::from([0xb0, 0x07, 0xf4, 0x57, 0, 2, 0, 1, 0, 0, 0, 0]);
    if values.is_empty() {
        return Ok(output);
    }
    let offset = write(&root, &mut output, 0)?;
    output[8..12].copy_from_slice(&offset.to_be_bytes());
    Ok(output)
}

fn write(mut node: &Node, output: &mut Vec<u8>, depth: usize) -> Result<u32> {
    need(
        depth <= 4096 && output.len() < 16 << 20,
        "archive_module_index",
    )?;
    let mut prefix = Vec::new();
    while node.values.is_empty() && node.children.len() == 1 {
        let (byte, child) = node.children.first_key_value().expect("one child");
        prefix.push(*byte);
        node = child;
    }
    let mut children = BTreeMap::new();
    for (byte, child) in &node.children {
        children.insert(*byte, write(child, output, depth + prefix.len() + 1)?);
    }
    let mut offset = output.len() as u32;
    if !prefix.is_empty() {
        offset |= 0x80000000;
        output.extend(prefix);
        output.push(0);
    }
    if let (Some((first, _)), Some((last, _))) =
        (children.first_key_value(), children.last_key_value())
    {
        offset |= 0x20000000;
        output.extend([*first, *last]);
        for byte in *first..=*last {
            output.extend(children.get(&byte).copied().unwrap_or(0).to_be_bytes());
        }
    }
    if !node.values.is_empty() {
        offset |= 0x40000000;
        output.extend((node.values.len() as u32).to_be_bytes());
        for (priority, value) in &node.values {
            output.extend(priority.to_be_bytes());
            output.extend(value.as_bytes());
            output.push(0);
        }
    }
    Ok(offset)
}
