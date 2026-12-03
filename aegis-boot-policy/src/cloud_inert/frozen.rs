//! Private ELF closure for the late gate. No ldd, candidate loader or rootfs code.
//! The whole-image factory must authenticate these payloads and its parent init.
//! A root-owned, self-declared manifest alone is never host admission evidence.
use super::{digest, need, source_digest, Result};
use crate::debian13::{archive::elf, reader::Reader};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const DIRECTORY: &str = "/usr/lib/aegis/cloud-inert";
pub(super) const PROGRAM: &str = "/usr/lib/aegis/cloud-inert/aegis-debian13";
pub(super) const LOADER: &str = "/usr/lib/aegis/cloud-inert/lib/ld-linux-x86-64.so.2";
pub(super) const MANIFEST: &str = "/etc/aegis-cloud-inert-closure.json";
const LIBRARY: &str = "/usr/lib/aegis/cloud-inert/lib";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Closure {
    pub schema: String,
    pub source_sha256: String,
    pub files: BTreeMap<String, String>,
}

#[derive(Serialize)]
pub(super) struct Plan {
    pub closure: Closure,
    /// Factory input only; never included in the carried manifest or boot marker.
    pub sources: BTreeMap<String, String>,
    #[serde(skip)]
    pub sizes: BTreeMap<String, u64>,
}

fn read(reader: &mut Reader, path: &str) -> Result<Vec<u8>> {
    reader
        .read_any_mode(path, 32 << 20)
        .map(|pair| pair.0)
        .map_err(|_| "closure_read")
}

fn identity(raw: &[u8]) -> Result<elf::Identity> {
    let value = elf::identity(raw).map_err(|_| "closure_elf")?;
    need(value.search.is_empty(), "closure_search_path")?;
    Ok(value)
}

fn leaf(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b))
}

fn canonical(path: &str) -> Result<String> {
    std::fs::canonicalize(path)
        .map_err(|_| "closure_source")?
        .to_str()
        .map(String::from)
        .ok_or("closure_source")
}

pub(super) fn plan() -> Result<Plan> {
    need(unsafe { libc::geteuid() } == 0, "root_required")?;
    let executable = std::env::current_exe().map_err(|_| "closure_source")?;
    let executable = executable.to_str().ok_or("closure_source")?;
    let executable = canonical(executable)?;
    let mut reader = Reader::boot().map_err(|_| "closure_read")?;
    need(
        reader
            .absent("/etc/ld.so.preload")
            .map_err(|_| "closure_read")?,
        "closure_preload",
    )?;
    let mut bytes = BTreeMap::new();
    let mut sources = BTreeMap::new();
    let raw = read(&mut reader, &executable)?;
    let program = identity(&raw)?;
    let interpreter = program.interpreter.ok_or("closure_dynamic_required")?;
    need(
        matches!(
            interpreter.as_str(),
            "/lib64/ld-linux-x86-64.so.2" | "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
        ),
        "closure_interpreter",
    )?;
    sources.insert(PROGRAM.into(), executable);
    bytes.insert(PROGRAM.into(), raw);
    let loader = canonical(&interpreter)?;
    sources.insert(LOADER.into(), loader.clone());
    bytes.insert(LOADER.into(), read(&mut reader, &loader)?);
    let mut pending = program.needed;
    pending.extend(identity(&bytes[LOADER])?.needed);
    let mut seen = BTreeSet::new();
    while let Some(name) = pending.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        if name == "ld-linux-x86-64.so.2" {
            continue;
        }
        need(leaf(&name) && seen.len() <= 16, "closure_bound")?;
        let mut candidates = BTreeSet::new();
        for directory in ["/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu"] {
            let path = format!("{directory}/{name}");
            if let Ok(path) = canonical(&path) {
                candidates.insert(path);
            }
        }
        need(candidates.len() == 1, "closure_dependency_ambiguous")?;
        let path = candidates.pop_first().ok_or("closure_dependency")?;
        let raw = read(&mut reader, &path)?;
        let parsed = identity(&raw)?;
        need(parsed.soname.as_deref() == Some(&name), "closure_soname")?;
        pending.extend(parsed.needed);
        let destination = format!("{LIBRARY}/{name}");
        sources.insert(destination.clone(), path);
        bytes.insert(destination, raw);
    }
    validate_graph(&bytes)?;
    reader.revalidate().map_err(|_| "closure_changed")?;
    Ok(Plan {
        sizes: bytes
            .iter()
            .map(|(path, raw)| (path.clone(), raw.len() as u64))
            .collect(),
        closure: Closure {
            schema: "aegis_cloud_inert_closure_v1".into(),
            source_sha256: source_digest(),
            files: bytes
                .iter()
                .map(|(path, raw)| (path.clone(), digest(raw)))
                .collect(),
        },
        sources,
    })
}

fn validate_graph(bytes: &BTreeMap<String, Vec<u8>>) -> Result<()> {
    need(
        bytes.len() >= 2
            && bytes.len() <= 18
            && bytes.contains_key(PROGRAM)
            && bytes.contains_key(LOADER),
        "closure_roles",
    )?;
    let mut reached = BTreeSet::new();
    let mut pending = vec![PROGRAM.to_owned(), LOADER.to_owned()];
    while let Some(path) = pending.pop() {
        if !reached.insert(path.clone()) {
            continue;
        }
        let parsed = identity(bytes.get(&path).ok_or("closure_dependency")?)?;
        if path == PROGRAM {
            need(
                parsed.interpreter.as_deref().is_some_and(|p| {
                    matches!(
                        p,
                        "/lib64/ld-linux-x86-64.so.2"
                            | "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
                    )
                }),
                "closure_interpreter",
            )?;
        } else if let Some(interpreter) = parsed.interpreter {
            // glibc's shared libc also carries PT_INTERP for its diagnostic
            // executable entry. It must name the same frozen loader ABI.
            need(
                path != LOADER
                    && matches!(
                        interpreter.as_str(),
                        "/lib64/ld-linux-x86-64.so.2"
                            | "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
                    ),
                "closure_interpreter",
            )?;
        }
        for name in parsed.needed {
            need(leaf(&name), "closure_dependency")?;
            let target = format!("{LIBRARY}/{name}");
            let dependency = identity(bytes.get(&target).ok_or("closure_dependency")?)?;
            need(
                dependency.soname.as_deref() == Some(&name),
                "closure_soname",
            )?;
            pending.push(target);
        }
    }
    need(reached.len() == bytes.len(), "closure_extra_role")
}

#[cfg(test)]
#[path = "frozen_tests.rs"]
mod tests;

pub(super) fn verify(reader: &mut Reader) -> Result<(Closure, String)> {
    let raw = reader
        .read(MANIFEST, 65536, 0o644)
        .map_err(|_| "closure_manifest")?;
    let closure: Closure = super::decode(&raw)?;
    need(
        closure.schema == "aegis_cloud_inert_closure_v1"
            && closure.source_sha256 == source_digest()
            && closure.files.len() <= 18,
        "closure_manifest",
    )?;
    let names = reader
        .names(DIRECTORY)
        .map_err(|_| "closure_read")?
        .ok_or("closure_roles")?;
    let mut expected = vec!["aegis-debian13".to_owned()];
    if closure
        .files
        .keys()
        .any(|name| name.starts_with(&format!("{LIBRARY}/")))
    {
        expected.push("lib".into());
    }
    expected.sort();
    need(names == expected, "closure_extra_role")?;
    let mut bytes = BTreeMap::new();
    let mut libraries = Vec::new();
    for (path, hash) in &closure.files {
        need(
            path == PROGRAM
                || path == LOADER
                || path.strip_prefix(&format!("{LIBRARY}/")).is_some_and(leaf),
            "closure_roles",
        )?;
        let raw = reader
            .read(path, 32 << 20, 0o755)
            .map_err(|_| "closure_read")?;
        need(digest(&raw) == *hash, "closure_hash")?;
        if let Some(name) = path.strip_prefix(&format!("{LIBRARY}/")) {
            libraries.push(name.to_owned());
        }
        bytes.insert(path.clone(), raw);
    }
    libraries.sort();
    if !libraries.is_empty() {
        need(
            reader.names(LIBRARY).map_err(|_| "closure_read")? == Some(libraries),
            "closure_extra_role",
        )?;
    }
    validate_graph(&bytes)?;
    // Both mechanisms affect even an explicitly invoked loader. No preload or
    // audit variables may reach the trusted parent invocation.
    need(
        reader
            .absent("/etc/ld.so.preload")
            .map_err(|_| "closure_read")?,
        "closure_preload",
    )?;
    reader.revalidate().map_err(|_| "closure_changed")?;
    let hash = digest(&serde_json::to_vec(&closure).map_err(|_| "closure_manifest")?);
    Ok((closure, hash))
}

pub(super) fn parent_invocation(classic: bool, nonce: &str) -> Result<String> {
    need(super::boot::hex(nonce), "image_nonce")?;
    let action = if classic { "gate-classic" } else { "gate" };
    // The parent must unset loader variables BEFORE executing even this loader.
    // A caller cannot treat inspection rc0 as this strict gate's success.
    Ok(format!(
        "{LOADER} --inhibit-cache --library-path {LIBRARY} {PROGRAM} cloud-inert {action} {nonce}"
    ))
}

pub(super) fn parent_fragment(classic: bool, nonce: &str) -> Result<String> {
    let command = parent_invocation(classic, nonce)?;
    let root_check = if classic {
        "[ \"${rootmnt}\" = /root ]"
    } else {
        "[ -d /sysroot ]"
    };
    // Kept as factory output until the full archive's roles and exact stock
    // parent continuation have been qualified. Never run as an init-bottom child.
    Ok(format!(
        r#"
# AEGIS native late gate: insert in the verified parent before /run is moved.
aegis_cloud_native_hold() {{
    while :; do /bin/sleep 3600 || :; done
}}
unset LD_AUDIT LD_PRELOAD LD_LIBRARY_PATH LD_DEBUG LD_DEBUG_OUTPUT LD_PROFILE LD_PROFILE_OUTPUT LD_ORIGIN_PATH LD_USE_LOAD_BIAS LD_ASSUME_KERNEL LD_BIND_NOW LD_BIND_NOT LD_DYNAMIC_WEAK LD_SHOW_AUXV LD_TRACE_LOADED_OBJECTS LD_VERBOSE LD_WARN LD_HWCAP_MASK LD_PREFER_MAP_32BIT_EXEC GCONV_PATH GLIBC_TUNABLES LOCPATH NLSPATH || aegis_cloud_native_hold
if ! {root_check} || ! {command}; then
    aegis_cloud_native_hold
fi
"#
    ))
}
