//! Unsigned desktop kit. Existing wire schemas retain their exact file sets.
use super::*;

pub(crate) const SCHEMA: u32 = 18;
/// The same set plus the aegis-tun packages of `driver`: the kit from which
/// the tray can install a working system tunnel.
pub(crate) const DRIVER_SCHEMA: u32 = 20;
/// DRIVER_SCHEMA built with the GNU toolchain: adds its runtime notices.
/// The aegis-tun opt-in kit (Windows test mode).
pub(crate) const GNU_DRIVER_SCHEMA: u32 = 22;
pub(crate) const EXTRAS: [&str; 4] = [
    "aegis-tray.exe",
    "own-server-aarch64.aegis",
    "own-server-x86_64.aegis",
    "own-server.pub",
];
#[cfg(any(windows, test))]
pub(crate) const INSTALLED_NAMES: &[&str] = &[
    "aegis-client.exe",
    "aegis-tray.exe",
    "aegis-winctl.exe",
    "own-server-aarch64.aegis",
    "own-server-x86_64.aegis",
    "own-server.pub",
];
/// INSTALLED_NAMES of the Wintun kit: the DLL sits next to aegis-client.exe.
#[cfg(any(windows, test))]
pub(crate) const WINTUN_INSTALLED_NAMES: &[&str] = &[
    "aegis-client.exe",
    "aegis-tray.exe",
    "aegis-winctl.exe",
    "own-server-aarch64.aegis",
    "own-server-x86_64.aegis",
    "own-server.pub",
    "wintun.dll",
];

#[derive(Args)]
pub(super) struct BuildArgs {
    #[arg(long)]
    client: PathBuf,
    #[arg(long)]
    winctl: PathBuf,
    /// Directory containing exactly the tray, two own-server packages and public key to include.
    #[arg(long)]
    desktop: PathBuf,
    /// Output of build-driver.ps1 with ARM64 and x64 test-signed packages.
    #[arg(long, conflicts_with = "wintun")]
    driver: Option<PathBuf>,
    /// The `wintun` folder of the unpacked wintun-0.14.1.zip from wintun.net.
    #[arg(long, requires = "gnu_runtime")]
    wintun: Option<PathBuf>,
    /// The executables were built for x86_64-pc-windows-gnu: add the notices
    /// of the runtime that toolchain links into them.
    #[arg(long)]
    gnu_runtime: bool,
    #[arg(long)]
    output: PathBuf,
    #[arg(long)]
    source_commit: String,
}

pub(super) fn included(schema: u32) -> bool {
    matches!(
        schema,
        SCHEMA | DRIVER_SCHEMA | GNU_DRIVER_SCHEMA | wintun::SCHEMA
    )
}

fn public_key(bytes: &[u8]) -> Result<[u8; 32], WinctlError> {
    if bytes.len() == 32 {
        return bytes.try_into().map_err(|_| invalid());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?.trim();
    if text.len() != 64 || !text.is_ascii() {
        return Err(invalid());
    }
    let mut key = [0; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(|_| invalid())?;
    }
    Ok(key)
}

pub(super) fn validate(files: &BTreeMap<String, Vec<u8>>) -> Result<(), WinctlError> {
    let key = public_key(files.get("own-server.pub").ok_or_else(invalid)?)?;
    for arch in ["x86_64", "aarch64"] {
        let package = files
            .get(&format!("own-server-{arch}.aegis"))
            .ok_or_else(invalid)?;
        let checked = aegis_provision::verify_package(package, &key).map_err(|_| invalid())?;
        if checked.manifest.arch != arch {
            return Err(invalid());
        }
    }
    Ok(())
}

pub(super) fn build(args: BuildArgs) -> Result<Value, WinctlError> {
    let stage = tempfile::tempdir()?;
    let base = stage.path().join("client");
    let built = super::build(&args.client, &args.winctl, &base, args.source_commit)?;
    let (mut files, mut manifest) = verify_with_policy(
        &base,
        built["manifest_sha256"].as_str().ok_or_else(invalid)?,
        None,
    )?;
    for name in EXTRAS {
        let limit = if name == "own-server.pub" {
            4096
        } else {
            MAX_BINARY
        };
        files.insert(name.into(), read_regular(&args.desktop.join(name), limit)?);
    }
    verify_pe(
        &files["aegis-tray.exe"],
        PeMachine::from_platform(&manifest.platform)?,
    )?;
    validate(&files)?;
    let readme = files.get_mut("README.txt").ok_or_else(invalid)?;
    readme.extend_from_slice(
        b"\nDesktop test kit: aegis-tray.exe and authenticated own-server packages are included.\nNo publisher Authenticode signature is included.\nQuit the tray before uninstall. User identities and own-server data are preserved.\n",
    );
    manifest.schema = match (&args.wintun, &args.driver, args.gnu_runtime) {
        (Some(directory), None, true) => {
            wintun::add(&mut files, directory)?;
            wintun::SCHEMA
        }
        (None, Some(directory), gnu) => {
            driver::add(&mut files, directory)?;
            if gnu {
                GNU_DRIVER_SCHEMA
            } else {
                DRIVER_SCHEMA
            }
        }
        (None, None, false) => {
            readme.extend_from_slice(b"No kernel driver is included.\n");
            SCHEMA
        }
        _ => return Err(invalid()),
    };
    if args.gnu_runtime {
        files.insert(GNU_RUNTIME_NOTICE.0.into(), GNU_RUNTIME_NOTICE.1.to_vec());
    }
    let schema = manifest.schema;
    let pin = write_kit(&args.output, files, manifest)?;
    Ok(
        json!({"ok":true,"package":args.output,"manifest_sha256":pin,
        "signed_release":false,"desktop":true,"driver_included":args.driver.is_some(),
        "wintun_included":args.wintun.is_some(),"schema":schema}),
    )
}

#[cfg(test)]
mod tests;
