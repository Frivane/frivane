use super::process;
use crate::{secure::Directory, Result, RELEASE, STATE};
use std::os::unix::fs::MetadataExt;
use std::{fs, path::Path};

pub fn prepare() -> Result<()> {
    if Path::new(RELEASE).exists() {
        Directory::open(Path::new(RELEASE), 0, false)?;
        return Ok(());
    }
    let archive = "/usr/share/aegis-desktop/release.tar.gz";
    Directory::open(Path::new("/usr/share/aegis-desktop"), 0, false)?;
    let m = fs::symlink_metadata(archive)?;
    if !m.is_file()
        || m.uid() != 0
        || m.nlink() != 1
        || m.mode() & 0o022 != 0
        || m.len() > 512 << 20
    {
        return Err("unsafe desktop administrative archive".into());
    }
    let staging = format!("{STATE}/release.pending");
    if Path::new(&staging).exists() {
        Directory::open(Path::new(&staging), 0, false)?;
        fs::remove_dir_all(&staging)?;
    }
    Directory::open(Path::new(&staging), 0, true)?;
    // Only the root-owned archive built with an all-regular-files roster is
    // extracted. Caller stdin, paths and environment never enter this command.
    process::run(
        "/usr/bin/tar",
        &[
            "--extract",
            "--gzip",
            "--file",
            archive,
            "--directory",
            &staging,
            "--no-same-owner",
            "--no-same-permissions",
        ],
    )?;
    fs::rename(&staging, RELEASE)?;
    fs::File::open(STATE)?.sync_all()?;
    Ok(())
}
