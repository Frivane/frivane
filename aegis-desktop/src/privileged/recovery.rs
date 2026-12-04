//! Keep a usable, fixed-path uninstall action after dpkg removes the dependent
//! desktop package. All retained bytes come from root-owned installed files.
use crate::{secure::Directory, Result, HELPER, RECOVERY, RECOVERY_HELPER};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

const POLICY: &str = "/usr/share/polkit-1/actions/dev.aegis.desktop.recovery.policy";
const MENU: &str = "/usr/share/applications/dev.aegis.desktop.recovery.desktop";

pub fn prepare() -> Result<()> {
    Directory::open(Path::new(RECOVERY), 0, true)?;
    for (source, target) in [
        (
            "/usr/bin/aegis-desktop",
            format!("{RECOVERY}/aegis-desktop"),
        ),
        (HELPER, RECOVERY_HELPER.to_owned()),
    ] {
        let bytes = read_owned(Path::new(source), 32 << 20, 0o755)?;
        publish(Path::new(&target), &bytes, 0o755)?;
    }
    fs::set_permissions(RECOVERY, fs::Permissions::from_mode(0o755))?;
    let policy = include_str!("../../packaging/dev.aegis.desktop.policy")
        .replace(HELPER, RECOVERY_HELPER)
        .replace(
            "id=\"dev.aegis.desktop.",
            "id=\"dev.aegis.desktop.recovery.",
        );
    publish(Path::new(POLICY), policy.as_bytes(), 0o644)?;
    publish(
        Path::new(MENU),
        include_bytes!("../../packaging/recovery.desktop"),
        0o644,
    )?;
    Ok(())
}

fn publish(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    Directory::open(path.parent().ok_or("missing parent")?, 0, false)?;
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
    {
        Ok(mut file) => {
            file.write_all(bytes)?;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
            file.sync_all()?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if read_owned(path, 32 << 20, mode)? != bytes {
                return Err("retained recovery bytes differ; removal refused".into());
            }
        }
        Err(e) => return Err(e.into()),
    }
    fs::File::open(path.parent().ok_or("missing parent")?)?.sync_all()?;
    Ok(())
}

fn read_owned(path: &Path, limit: usize, mode: u32) -> Result<Vec<u8>> {
    Directory::open(path.parent().ok_or("missing parent")?, 0, false)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.nlink() != 1
        || meta.mode() & 0o777 != mode
        || meta.len() > limit as u64
    {
        return Err("unsafe recovery custody".into());
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err("recovery file oversized".into());
    }
    Ok(bytes)
}

pub fn cleanup() -> Result<()> {
    Directory::open(Path::new(RECOVERY), 0, false)?;
    for path in [
        POLICY,
        MENU,
        RECOVERY_HELPER,
        "/usr/lib/aegis-desktop-recovery/aegis-desktop",
    ] {
        read_owned(
            Path::new(path),
            32 << 20,
            if path == POLICY || path == MENU {
                0o644
            } else {
                0o755
            },
        )?;
    }
    for path in [
        POLICY,
        MENU,
        RECOVERY_HELPER,
        "/usr/lib/aegis-desktop-recovery/aegis-desktop",
    ] {
        fs::remove_file(path)?;
    }
    fs::remove_dir(RECOVERY)?;
    Ok(())
}
