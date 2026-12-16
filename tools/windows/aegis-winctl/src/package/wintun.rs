//! Desktop kit with Wintun 0.14.1, the default full-tunnel adapter.
//!
//! WireGuard LLC signs wintun.dll and Microsoft signs the driver inside it,
//! so it loads with Secure Boot on and without test mode. Only the amd64 DLL
//! of the release downloaded from wintun.net/builds is accepted, byte for
//! byte, together with its Prebuilt Binaries License exactly as published.
//! An x64 client on ARM64 Windows is not covered by this adapter.
use super::*;

pub(crate) const SCHEMA: u32 = 21;
pub(crate) const DLL: &str = "wintun.dll";
pub(crate) const LICENSE: &str = "WINTUN-LICENSE.txt";
/// wintun-0.14.1.zip (sha256 07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51):
/// `wintun/bin/amd64/wintun.dll` and `wintun/LICENSE.txt`.
pub(crate) const DLL_SHA256: &str =
    "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
pub(crate) const LICENSE_SHA256: &str =
    "183adac21e7d96c508c8fd34d394b7b6708bc81564ad1bad61ab66143a008cd2";
pub(crate) const LEAVES: [&str; 2] = [LICENSE, DLL];
const README: &str = "\nWintun kit: wintun.dll 0.14.1 (amd64), signed by WireGuard LLC, carries the\nWintun driver signed by Microsoft. It loads on x64 Windows 11 with Secure Boot\non; nothing is switched off. WINTUN-LICENSE.txt is its license. The client uses\nWintun only; it never falls back to another adapter.\n";

pub(super) fn included(schema: u32) -> bool {
    schema == SCHEMA
}

pub(super) fn validate(
    files: &BTreeMap<String, Vec<u8>>,
    machine: PeMachine,
) -> Result<(), WinctlError> {
    let dll = files.get(DLL).ok_or_else(invalid)?;
    let license = files.get(LICENSE).ok_or_else(invalid)?;
    if machine != PeMachine::X64 || hash(dll) != DLL_SHA256 || hash(license) != LICENSE_SHA256 {
        return Err(invalid());
    }
    verify_pe(dll, PeMachine::X64)
}

/// `directory` is the `wintun` folder of the unpacked release archive.
pub(super) fn add(
    files: &mut BTreeMap<String, Vec<u8>>,
    directory: &Path,
) -> Result<(), WinctlError> {
    files.insert(
        DLL.into(),
        read_regular(
            &directory.join("bin").join("amd64").join(DLL),
            2 * 1024 * 1024,
        )?,
    );
    files.insert(
        LICENSE.into(),
        read_regular(&directory.join("LICENSE.txt"), 65536)?,
    );
    validate(files, PeMachine::X64)?;
    let readme = files.remove("README.txt").ok_or_else(invalid)?;
    let readme = String::from_utf8(readme).map_err(|_| invalid())?;
    const OWN_DRIVER: &str = "A windows_tunnel\nconfiguration selects the aegis-tun adapter. This kit does not contain\na kernel driver. Windows loads that adapter only after Microsoft attestation\nsigning, so a normal PC cannot load it from this archive.";
    // The base README must say what this kit replaces, or it would contradict it.
    if !readme.contains(OWN_DRIVER) {
        return Err(invalid());
    }
    let mut readme = readme.replace(
        OWN_DRIVER,
        "A windows_tunnel\nconfiguration selects the Wintun adapter of this kit.",
    );
    readme.push_str(README);
    files.insert("README.txt".into(), readme.into_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_pinned_amd64_release_and_its_license_pass() {
        let mut files = BTreeMap::new();
        files.insert(DLL.to_string(), b"MZ not the release".to_vec());
        files.insert(LICENSE.to_string(), b"Prebuilt Binaries License".to_vec());
        assert!(validate(&files, PeMachine::X64).is_err());
        files.remove(DLL);
        assert!(validate(&files, PeMachine::X64).is_err());
        assert!(included(SCHEMA) && !included(desktop::DRIVER_SCHEMA));
        assert_eq!(LEAVES, ["WINTUN-LICENSE.txt", "wintun.dll"]);
    }
}
