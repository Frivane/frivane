//! Bind the native executable and retained helper bytes to the selected bundle.
use super::{error, io, need, owned, store::Store, Result};
use crate::debian13::sources::digest;

pub(super) fn verify(root: &str, program: &[u8]) -> Result<()> {
    need(
        root.starts_with('/') && !root.ends_with('/') && root.len() < 4096,
        "policy_release",
    )?;
    let store = Store::system()?;
    let manifest = store.read(&format!("{root}/bundle.manifest.json"), 4 << 20, None)?;
    let value = io(
        crate::runtime::unique_owner_json(&manifest.bytes),
        "policy_release",
    )?;
    let name = "bin/aegis-debian13";
    let files = value["files"]
        .as_array()
        .ok_or_else(|| error("policy_release"))?;
    need(
        value["schema"] == "aegis_release_bundle_manifest_v2"
            && files
                .iter()
                .filter(|file| file.as_str() == Some(name))
                .count()
                == 1,
        "policy_release",
    )?;
    let sums = store.read(&format!("{root}/SHA256SUMS"), 4 << 20, None)?;
    let text = std::str::from_utf8(&sums.bytes).map_err(|_| error("policy_release"))?;
    let expected = format!("{}  {name}", digest(program));
    need(
        text.lines()
            .filter(|line| line.ends_with("  bin/aegis-debian13"))
            .collect::<Vec<_>>()
            == [expected.as_str()],
        "policy_release",
    )?;
    let binary = store.read(&format!("{root}/{name}"), 32 << 20, Some(0o755))?;
    need(binary.bytes == program, "policy_release")?;
    for (target, (bytes, _mode)) in owned::metadata(&digest(program))? {
        if !target.starts_with(owned::DIRECTORY) {
            continue;
        }
        let leaf = target
            .rsplit('/')
            .next()
            .ok_or_else(|| error("policy_release"))?;
        need(
            store
                .read(&format!("{root}/scripts/lib/{leaf}"), 4 << 20, None)?
                .bytes
                == bytes,
            "policy_release_helpers",
        )?;
    }
    Ok(())
}
