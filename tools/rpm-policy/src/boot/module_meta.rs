//! Closed metadata recipe: only signed archive modules and signed kernel builtins.
use super::{module_index, pack::Node};
use crate::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

const GENERATED: &[&str] = &[
    "modules.dep",
    "modules.dep.bin",
    "modules.alias",
    "modules.alias.bin",
    "modules.symbols",
    "modules.symbols.bin",
    "modules.softdep",
    "modules.devname",
    "modules.order",
    "modules.builtin.bin",
    "modules.builtin.alias.bin",
];

pub(crate) fn generated(path: &str, kernel: &str) -> bool {
    path.strip_prefix(&format!("/usr/lib/modules/{kernel}/"))
        .is_some_and(|s| GENERATED.contains(&s))
}

fn text(nodes: &BTreeMap<String, Node>, path: &str) -> Result<String> {
    let n = nodes.get(path).ok_or(Error::Boot)?;
    if n.data.len() > 1 << 20 || n.data.contains(&0) {
        return Err(Error::Limit);
    }
    String::from_utf8(n.data.clone()).map_err(|_| Error::Format)
}

fn module(path: &str) -> Result<String> {
    let p = path.strip_suffix(".xz").unwrap_or(path);
    let p = p.strip_suffix(".ko").ok_or(Error::Boot)?;
    let name = p.rsplit('/').next().ok_or(Error::Boot)?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err(Error::Boot);
    }
    Ok(name.replace('-', "_"))
}

fn dependencies(
    input: &str,
    modules: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, Vec<String>>> {
    let mut rows: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in input
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let (path, deps) = line.split_once(':').ok_or(Error::Boot)?;
        if !modules.contains_key(path) {
            return Err(Error::Boot);
        }
        let deps: Vec<String> = deps.split_whitespace().map(String::from).collect();
        if deps.len() > 128
            || deps.iter().any(|p| !modules.contains_key(p))
            || rows.insert(path.into(), deps).is_some()
        {
            return Err(Error::Boot);
        }
    }
    if rows.len() != modules.len() {
        return Err(Error::Boot);
    }
    let mut ready = BTreeSet::new();
    while ready.len() < rows.len() {
        let previous = ready.len();
        for (p, deps) in &rows {
            if deps.iter().all(|d| ready.contains(d)) {
                ready.insert(p.clone());
            }
        }
        if ready.len() == previous {
            return Err(Error::Boot);
        }
    }
    Ok(rows)
}

// kmod normalizes '-' outside wildcard character ranges before index lookup.
// Reference: kmod v28 shared/util.c alias_normalize; no input pointers are used.
pub(super) fn normalize_alias(alias: &str) -> Result<String> {
    let mut range = false;
    let mut out = String::new();
    for c in alias.chars() {
        if !range && c == ']' {
            return Err(Error::Boot);
        }
        match c {
            '[' if !range => range = true,
            ']' => range = false,
            _ => (),
        }
        out.push(if c == '-' && !range { '_' } else { c });
    }
    if range {
        return Err(Error::Boot);
    }
    Ok(out)
}

fn aliases(input: &str, names: &BTreeSet<String>) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for line in input
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let row: Vec<_> = line.split_whitespace().collect();
        if row.len() != 3
            || row[0] != "alias"
            || row[1].len() > 4096
            || !row[1].bytes().all(|b| b > 32 && b < 127 && b != b'\\')
        {
            return Err(Error::Boot);
        }
        let name = row[2].replace('-', "_");
        if !names.contains(&name) {
            return Err(Error::Boot);
        }
        out.push((normalize_alias(row[1])?, name));
        if out.len() > 20000 {
            return Err(Error::Limit);
        }
    }
    Ok(out)
}

pub(crate) fn derive(nodes: &BTreeMap<String, Node>, kernel: &str) -> Result<Vec<Node>> {
    let prefix = format!("/usr/lib/modules/{kernel}/");
    let mut modules = BTreeMap::new();
    let mut names = BTreeSet::new();
    for node in nodes.values() {
        if let Some(path) = node.path.strip_prefix(&prefix) {
            if path.ends_with(".ko.xz") || path.ends_with(".ko") {
                let name = module(path)?;
                if !names.insert(name.clone()) {
                    return Err(Error::Boot);
                }
                modules.insert(path.into(), name);
            }
        }
    }
    if modules.len() > 2048 || !names.contains("xfs") || !names.contains("virtio_blk") {
        return Err(Error::Boot);
    }
    let builtins = text(nodes, &format!("{prefix}modules.builtin"))?;
    let mut builtin_rows = Vec::new();
    for path in builtins.lines().filter(|s| !s.is_empty()) {
        if !path.starts_with("kernel/") {
            return Err(Error::Boot);
        }
        let name = module(path)?;
        names.insert(name.clone());
        builtin_rows.push((name, String::new()));
    }
    let deps = dependencies(&text(nodes, &format!("{prefix}modules.dep"))?, &modules)?;
    let mut dep_rows = Vec::new();
    let mut dep_text = String::new();
    for (path, values) in &deps {
        let value = format!(
            "{path}:{}",
            if values.is_empty() {
                String::new()
            } else {
                format!(" {}", values.join(" "))
            }
        );
        dep_text.push_str(&value);
        dep_text.push('\n');
        dep_rows.push((modules[path].clone(), value));
    }
    let mut generated = BTreeMap::new();
    generated.insert("modules.dep", dep_text.into_bytes());
    generated.insert("modules.dep.bin", module_index::encode(&dep_rows)?);
    for (plain, binary) in [
        ("modules.alias", "modules.alias.bin"),
        ("modules.symbols", "modules.symbols.bin"),
    ] {
        let rows = aliases(&text(nodes, &format!("{prefix}{plain}"))?, &names)?;
        let text = rows
            .iter()
            .map(|(k, v)| format!("alias {k} {v}\n"))
            .collect::<String>();
        generated.insert(plain, text.into_bytes());
        generated.insert(binary, module_index::encode(&rows)?);
    }
    generated.insert("modules.builtin.bin", module_index::encode(&builtin_rows)?);
    generated.insert("modules.builtin.alias.bin", module_index::encode(&[])?);
    generated.insert(
        "modules.order",
        modules
            .keys()
            .map(|p| format!("{p}\n"))
            .collect::<String>()
            .into_bytes(),
    );
    generated.insert("modules.softdep", Vec::new());
    generated.insert("modules.devname", Vec::new());
    Ok(generated
        .into_iter()
        .map(|(p, data)| Node {
            path: format!("{prefix}{p}"),
            mode: 0o100644,
            data,
        })
        .collect())
}

#[cfg(test)]
#[path = "module_meta_tests.rs"]
mod tests;
