use aegis_desktop::{invitation::MAX_BYTES, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(PartialEq, Eq, Serialize, Deserialize)]
struct Source {
    path: PathBuf,
    digest: String,
    device: u64,
    inode: u64,
}

fn config() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or("HOME missing")?;
    let path = PathBuf::from(home).join(".config/aegis-desktop");
    fs::create_dir_all(&path)?;
    let m = fs::symlink_metadata(&path)?;
    // SAFETY: getuid has no preconditions.
    if !m.is_dir() || m.uid() != unsafe { libc::getuid() } {
        return Err("unsafe application directory".into());
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

pub fn invitation(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    // SAFETY: getuid has no preconditions.
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != unsafe { libc::getuid() }
        || meta.len() > MAX_BYTES as u64
    {
        return Err("unsafe invitation file".into());
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    let mut raw = Zeroizing::new(Vec::new());
    (&mut file)
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut raw)?;
    aegis_desktop::invitation::parse(&raw)?;
    let source = Source {
        path: fs::canonicalize(path)?,
        digest: format!("{:x}", Sha256::digest(&raw)),
        device: meta.dev(),
        inode: meta.ino(),
    };
    let ticket = config()?.join("source.json");
    if ticket.exists() {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&ticket)?;
        let previous: Source = serde_json::from_reader(file.take(16384))?;
        if previous != source {
            return Err("a different invitation is already staged; resume setup".into());
        }
        return Ok(raw);
    }
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(ticket)?;
    serde_json::to_writer(&mut out, &source)?;
    out.sync_all()?;
    Ok(raw)
}

pub fn consumed() -> Result<()> {
    let ticket = config()?.join("source.json");
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&ticket)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let source: Source = serde_json::from_reader(file.take(16384))?;
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&source.path)
    {
        Ok(file) => {
            let m = file.metadata()?;
            if !m.is_file() || m.dev() != source.device || m.ino() != source.inode {
                return Err("invitation source changed; remove it manually".into());
            }
            let mut raw = Zeroizing::new(Vec::new());
            file.take(MAX_BYTES as u64 + 1).read_to_end(&mut raw)?;
            if format!("{:x}", Sha256::digest(&raw)) != source.digest {
                return Err("invitation source changed; remove it manually".into());
            }
            fs::remove_file(source.path)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    fs::remove_file(ticket)?;
    Ok(())
}

pub fn autostart(enabled: bool) -> Result<()> {
    let home = PathBuf::from(std::env::var_os("HOME").ok_or("HOME missing")?);
    let directory = home.join(".config/autostart");
    fs::create_dir_all(&directory)?;
    let path = directory.join("aegis-desktop-setup.desktop");
    if enabled {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut f) => {
                use std::io::Write;
                f.write_all(include_bytes!("../../packaging/autostart.desktop"))?;
                f.sync_all()?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if fs::read(&path)? != include_bytes!("../../packaging/autostart.desktop") {
                    return Err("autostart entry differs".into());
                }
            }
            Err(e) => return Err(e.into()),
        }
    } else if path.exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}

pub fn save_diagnostics(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

pub fn lock() -> Result<File> {
    use std::os::fd::AsRawFd;
    let path = config()?.join("lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err("invalid application lock".into());
    }
    // SAFETY: valid descriptor, dropping it releases this nonblocking lock.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("Frivane is already open".into());
    }
    Ok(file)
}

pub fn removed() -> Result<()> {
    autostart(false)?;
    let directory = config()?;
    for name in ["source.json", "lock"] {
        let path = directory.join(name);
        match fs::remove_file(path) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    fs::remove_dir(directory)?;
    Ok(())
}
