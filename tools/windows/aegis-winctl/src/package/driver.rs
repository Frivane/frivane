//! Unsigned kit that also carries the aegis-tun driver package.
//!
//! An x64 client also runs on ARM64 Windows, and that system loads only an
//! ARM64 driver, so the kit holds both. Windows itself checks the catalog
//! signature when the package is added; this module pins the exact bytes.
use super::*;

pub(crate) const SCHEMA: u32 = 19;
pub(crate) const LEAVES: [&str; 6] = [
    "driver-arm64-aegis-tun.cat",
    "driver-arm64-aegis-tun.inf",
    "driver-arm64-aegis-tun.sys",
    "driver-x64-aegis-tun.cat",
    "driver-x64-aegis-tun.inf",
    "driver-x64-aegis-tun.sys",
];
/// Directory names written by `build-driver.ps1` and the kit prefix of each.
const SOURCES: [(&str, &str, PeMachine); 2] = [
    ("ARM64", "arm64", PeMachine::Arm64),
    ("x64", "x64", PeMachine::X64),
];
const PART: u64 = 16 * 1024 * 1024;
const README: &str = "\nTunnel driver test kit: aegis-tun packages for ARM64 and x64 Windows are included.\nThey carry a test signature only. Windows accepts them solely on a machine whose\nowner already trusts that test certificate and has enabled test signing. This kit\nchanges neither setting. client install adds the matching package, client uninstall\nremoves the adapter node and then the package.\n";

pub(super) fn validate(files: &BTreeMap<String, Vec<u8>>) -> Result<(), WinctlError> {
    for (_, prefix, machine) in SOURCES {
        let part = |extension: &str| {
            files
                .get(&format!("driver-{prefix}-aegis-tun.{extension}"))
                .ok_or_else(invalid)
        };
        verify_pe(part("sys")?, machine)?;
        let inf = std::str::from_utf8(part("inf")?).map_err(|_| invalid())?;
        // A DER catalog starts with a SEQUENCE. An empty one means that the
        // package was never signed.
        if part("cat")?.first() != Some(&0x30)
            || !inf.contains("AEGIS\\TUN")
            || !inf.contains("CatalogFile = aegis-tun.cat")
        {
            return Err(invalid());
        }
    }
    Ok(())
}

pub(super) fn read(directory: &Path) -> Result<BTreeMap<String, Vec<u8>>, WinctlError> {
    let mut files = BTreeMap::new();
    for (source, prefix, _) in SOURCES {
        for extension in ["cat", "inf", "sys"] {
            let path = directory
                .join(source)
                .join(format!("aegis-tun.{extension}"));
            files.insert(
                format!("driver-{prefix}-aegis-tun.{extension}"),
                read_regular(&path, PART)?,
            );
        }
    }
    validate(&files)?;
    Ok(files)
}

pub(super) fn included(schema: u32) -> bool {
    matches!(
        schema,
        SCHEMA | desktop::DRIVER_SCHEMA | desktop::GNU_DRIVER_SCHEMA
    )
}

/// Both packages and the README that says so.
pub(super) fn add(
    files: &mut BTreeMap<String, Vec<u8>>,
    directory: &Path,
) -> Result<(), WinctlError> {
    files.extend(read(directory)?);
    let readme = files.remove("README.txt").ok_or_else(invalid)?;
    let readme = String::from_utf8(readme).map_err(|_| invalid())?;
    let mut readme = readme.replace(
        "This kit does not contain\na kernel driver.",
        "This kit contains\na test-signed kernel driver.",
    );
    readme.push_str(README);
    files.insert("README.txt".into(), readme.into_bytes());
    Ok(())
}

/// Extend an already verified client-only kit.
pub(super) fn extend(
    (mut files, mut manifest): (BTreeMap<String, Vec<u8>>, Manifest),
    driver: &Path,
    output: &Path,
) -> Result<Value, WinctlError> {
    add(&mut files, driver)?;
    manifest.schema = SCHEMA;
    let pin = write_kit(output, files, manifest)?;
    Ok(
        json!({"ok":true,"package":output,"manifest_sha256":pin,"signed_release":false,
        "client_only":true,"driver_included":true,"driver_signature":"test"}),
    )
}

/// The package for this Windows, under the file names its INF refers to.
#[cfg(windows)]
pub(crate) fn select(
    files: &BTreeMap<String, Vec<u8>>,
    prefix: &str,
) -> Result<BTreeMap<String, Vec<u8>>, WinctlError> {
    crate::install_payload::driver_package::NAMES
        .iter()
        .map(|name| {
            let bytes = files
                .get(&format!("driver-{prefix}-{name}"))
                .ok_or_else(invalid)?;
            Ok((name.to_string(), bytes.clone()))
        })
        .collect()
}

#[cfg(test)]
pub(super) mod tests;
