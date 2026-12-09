//! License texts for the dependency graph selected by the delivery builder.

use super::*;

#[cfg(test)]
#[path = "public_client_notices_tests.rs"]
mod tests;

fn shipping_dependency(dep: &Value) -> Result<bool> {
    let kinds = dep["dep_kinds"]
        .as_array()
        .ok_or("notice dependency kinds absent")?;
    check(!kinds.is_empty(), "notice dependency kinds empty")?;
    let mut retained = false;
    for kind in kinds {
        let kind = kind.get("kind").ok_or("notice dependency kind absent")?;
        check(
            kind.is_null() || matches!(kind.as_str(), Some("build" | "dev")),
            "notice dependency kind unknown",
        )?;
        retained |= kind != "dev";
    }
    Ok(retained)
}

pub(super) fn notices(root: &Path, triple: &str) -> Result<Vec<u8>> {
    notices_for_roots(
        root,
        triple,
        &["aegis-client"],
        "AEGIS client — third-party license notices\n\n",
    )
}
pub(crate) fn research_notices(root: &Path, triple: &str) -> Result<Vec<u8>> {
    notices_for_roots(
        root,
        triple,
        &["aegis-measure", "aegis-transport-lab"],
        "AEGIS private research operators — third-party license notices\n\n",
    )
}
fn notices_for_roots(root: &Path, triple: &str, roots: &[&str], title: &str) -> Result<Vec<u8>> {
    // Build-side operation only. License texts are carried in the client archive.
    let output = Command::new("cargo")
        .current_dir(root)
        .args([
            "metadata",
            "--locked",
            "--format-version=1",
            "--filter-platform",
            triple,
            "--features",
            "aegis-client/raw-socket,aegis-client/chrome-like-tls,aegis-client/chrome-like-quic",
        ])
        .output()?;
    check(
        output.status.success(),
        "cannot collect dependency license notices",
    )?;
    let meta: Value = serde_json::from_slice(&output.stdout)?;
    notices_from_metadata(root, &meta, roots, title)
}

// Explicit audited leaves, not a recursive third-party source crawl. Unknown
// ring versions/sources require notice-policy review before packaging.
pub(super) fn ring_notice_leaves(
    package: &Value,
    base: &Path,
) -> Result<BTreeMap<PathBuf, Vec<u8>>> {
    if package["name"] != "ring" {
        return Ok(BTreeMap::new());
    }
    check(
        package["version"] == "0.17.14"
            && package["source"] == "registry+https://github.com/rust-lang/crates.io-index",
        "ring notice policy requires reviewed version and registry source",
    )?;
    let base_meta = fs::symlink_metadata(base)?;
    check(
        base_meta.is_dir() && !base_meta.file_type().is_symlink(),
        "ring package directory must be a regular directory",
    )?;
    let canonical_base = fs::canonicalize(base)?;
    let mut leaves = BTreeMap::new();
    for leaf in [
        "third_party/fiat/LICENSE",
        "src/polyfill/once_cell/LICENSE-MIT",
    ] {
        let mut path = base.to_path_buf();
        let components: Vec<_> = Path::new(leaf).components().collect();
        for (index, component) in components.iter().enumerate() {
            let Component::Normal(component) = component else {
                return Err("invalid fixed ring notice path".into());
            };
            path.push(component);
            let meta = fs::symlink_metadata(&path)?;
            check(
                !meta.file_type().is_symlink(),
                "ring notice links forbidden",
            )?;
            if index + 1 == components.len() {
                check(
                    meta.is_file() && meta.len() > 0 && meta.len() <= 65536,
                    "ring notice must be bounded regular text",
                )?;
            } else {
                check(meta.is_dir(), "ring notice parent must be directory")?;
            }
        }
        check(
            fs::canonicalize(&path)?.starts_with(&canonical_base),
            "ring notice escapes reviewed package",
        )?;
        // Keep these bounded, validated bytes for rendering; do not reopen
        // nested notices through the generic wider top-level reader.
        let bytes = read_scoped_notice(&canonical_base, Path::new(leaf), 65536)?;
        check(!bytes.is_empty(), "ring notice must not be empty")?;
        std::str::from_utf8(&bytes)?;
        leaves.insert(path, bytes);
    }
    Ok(leaves)
}

pub(super) fn notices_from_metadata(
    root: &Path,
    meta: &Value,
    roots: &[&str],
    title: &str,
) -> Result<Vec<u8>> {
    let reviewed_root = fs::canonicalize(root)?;
    let metadata_root = fs::canonicalize(Path::new(text(meta, "workspace_root")?))?;
    check(
        metadata_root == reviewed_root,
        "notice metadata workspace differs from reviewed root",
    )?;
    let workspace_members = meta["workspace_members"]
        .as_array()
        .ok_or("missing cargo workspace members")?;
    let packages = meta["packages"]
        .as_array()
        .ok_or("missing cargo packages")?;
    let nodes = meta["resolve"]["nodes"]
        .as_array()
        .ok_or("missing cargo dependency graph")?;
    let mut ids = BTreeSet::new();
    let mut pending = Vec::new();
    for name in roots {
        let package = packages
            .iter()
            .find(|p| p["name"] == *name)
            .ok_or("notice root missing")?;
        pending.push(text(package, "id")?.to_string());
    }
    while let Some(id) = pending.pop() {
        if !ids.insert(id.clone()) {
            continue;
        }
        check(
            packages.iter().any(|package| package["id"] == id),
            "notice dependency package missing",
        )?;
        let node = nodes
            .iter()
            .find(|node| node["id"] == id)
            .ok_or("notice dependency graph node missing")?;
        for dep in node["deps"].as_array().ok_or("missing dependency edges")? {
            // Metadata resolves workspace test dependencies too. Keep the same
            // normal/build closure as the shipping inventory; a dev-only edge
            // does not put its package into the delivered client.
            if shipping_dependency(dep)? {
                pending.push(text(dep, "pkg")?.to_string());
            }
        }
    }
    let mut output = String::from(title);
    for package in packages
        .iter()
        .filter(|p| p["id"].as_str().is_some_and(|id| ids.contains(id)))
    {
        output.push_str(&format!(
            "\n{} {} — {}\n",
            text(package, "name")?,
            text(package, "version")?,
            package["license"]
                .as_str()
                .unwrap_or("see included license file")
        ));
        let manifest = Path::new(text(package, "manifest_path")?);
        let base = manifest.parent().ok_or("missing package directory")?;
        let canonical_base = fs::canonicalize(base)?;
        let mut candidates = BTreeSet::new();
        let mut workspace_candidates = BTreeSet::new();
        // Cargo resolves an inherited license expression but does not move its
        // source text into each member directory. Only verified local members
        // that inherit the reviewed workspace license may use its fixed leaves.
        let member = workspace_members.iter().any(|id| id == &package["id"]);
        if member && package["source"].is_null() {
            let canonical_manifest = fs::canonicalize(manifest)?;
            if canonical_manifest.starts_with(&reviewed_root) {
                let bytes = read_scoped_notice(
                    &reviewed_root,
                    canonical_manifest.strip_prefix(&reviewed_root)?,
                    512 * 1024,
                )?;
                let member_manifest: toml::Value = toml::from_str(std::str::from_utf8(&bytes)?)?;
                if member_manifest
                    .get("package")
                    .and_then(|p| p.get("license"))
                    .and_then(|license| license.get("workspace"))
                    .and_then(toml::Value::as_bool)
                    == Some(true)
                {
                    for leaf in ["LICENSE-MIT", "LICENSE-APACHE", "NOTICE"] {
                        let path = reviewed_root.join(leaf);
                        check(path.is_file(), "workspace license or notice text missing")?;
                        let canonical_text = fs::canonicalize(&path)?;
                        check(
                            canonical_text.parent() == Some(reviewed_root.as_path()),
                            "workspace notice text escapes reviewed root",
                        )?;
                        candidates.insert(path);
                        workspace_candidates.insert(canonical_text);
                    }
                }
            }
        }
        if let Some(file) = package["license_file"].as_str() {
            check(
                !file.is_empty()
                    && Path::new(file)
                        .components()
                        .all(|component| matches!(component, Component::Normal(_))),
                "license_file must be a package-relative path",
            )?;
            candidates.insert(base.join(file));
        }
        for entry in fs::read_dir(base)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_uppercase();
            if entry.file_type()?.is_file()
                && ["LICENSE", "COPYING", "NOTICE", "COPYRIGHT"]
                    .iter()
                    .any(|p| name.starts_with(p))
            {
                candidates.insert(entry.path());
            }
        }
        let nested = ring_notice_leaves(package, base)?;
        candidates.extend(nested.keys().cloned());
        for path in candidates {
            let canonical_text = fs::canonicalize(&path)?;
            check(
                canonical_text.starts_with(&canonical_base)
                    || workspace_candidates.contains(&canonical_text),
                "notice text escapes package directory",
            )?;
            let bytes = if let Some(bytes) = nested.get(&path) {
                bytes.clone()
            } else if workspace_candidates.contains(&canonical_text) {
                read_scoped_notice(
                    &reviewed_root,
                    path.strip_prefix(&reviewed_root)?,
                    512 * 1024,
                )?
            } else {
                read_scoped_notice(&canonical_base, path.strip_prefix(base)?, 512 * 1024)?
            };
            output.push_str(std::str::from_utf8(&bytes)?);
            output.push('\n');
        }
    }
    check(
        output.len() < 8 * 1024 * 1024,
        "license notices exceed expected bounds",
    )?;
    Ok(output.into_bytes())
}
