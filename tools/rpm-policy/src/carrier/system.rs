//! Host facts the scriptlet cannot invent: OS, helper inode, and the RPM lock.
use super::{
    cli::Invocation,
    machine::{transition, Outcome, Record, Request},
    store::{self, Halt, Ledger},
};
use crate::{database, sha256, Error, Result};
use std::{
    fs::File,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub struct Helper {
    pub sha256: String,
    pub dev: u64,
    pub ino: u64,
}

pub fn admits(text: &str, arch: &str) -> bool {
    if arch != "x86_64" || text.len() > 4096 {
        return false;
    }
    let mut id = false;
    let mut version = false;
    for line in text.lines() {
        if line.len() > 256 {
            return false;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = unquote(value.trim());
        if key == "ID" {
            id = value == "almalinux";
        } else if key == "VERSION_ID" {
            version = value == "9.8";
        }
    }
    id && version
}

pub fn read_os_release(etc: &Path) -> Result<String> {
    let listed = etc.join("os-release");
    let meta = std::fs::symlink_metadata(&listed)?;
    let path = if meta.file_type().is_symlink() {
        allowed_target(etc, &std::fs::read_link(&listed)?)?
    } else if meta.is_file() {
        listed
    } else {
        return Err(Error::Ownership);
    };
    read_limited(&path, 4096)
}

pub fn inspect_helper(path: &Path, uid: u32, gid: u32) -> Result<Helper> {
    let bytes = database::stable_bytes(path, 32 << 20)?;
    let meta = std::fs::symlink_metadata(path)?;
    if bytes.is_empty()
        || !meta.is_file()
        || meta.file_type().is_symlink()
        || meta.nlink() != 1
        || meta.uid() != uid
        || meta.gid() != gid
        || meta.mode() & 0o7000 != 0
        || meta.mode() & 0o022 != 0
        || meta.mode() & 0o100 == 0
    {
        return Err(Error::Ownership);
    }
    Ok(Helper {
        sha256: sha256(&bytes),
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

pub fn require_self(helper: &Helper) -> Result<()> {
    let meta = File::open("/proc/self/exe")?.metadata()?;
    if meta.dev() != helper.dev || meta.ino() != helper.ino {
        return Err(Error::Ownership);
    }
    Ok(())
}

pub fn rpm_lock_held() -> Result<bool> {
    let path = Path::new("/var/lib/rpm/.rpm.lock");
    let meta = std::fs::symlink_metadata(path).map_err(|_| Error::Lock)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(Error::Lock);
    }
    let text = std::fs::read_to_string("/proc/locks")?;
    if text.len() > 1 << 20 {
        return Err(Error::Limit);
    }
    let device = (libc::major(meta.dev()), libc::minor(meta.dev()));
    Ok(text
        .lines()
        .any(|line| lock_line_matches(line, device, meta.ino())))
}

pub fn lock_line_matches(line: &str, device: (u32, u32), inode: u64) -> bool {
    let fields: Vec<_> = line.split_whitespace().collect();
    if fields.len() != 8
        || fields[1..4] != ["POSIX", "ADVISORY", "WRITE"]
        || fields[6..8] != ["0", "EOF"]
    {
        return false;
    }
    let key: Vec<_> = fields[5].split(':').collect();
    key.len() == 3
        && u32::from_str_radix(key[0], 16) == Ok(device.0)
        && u32::from_str_radix(key[1], 16) == Ok(device.1)
        && key[2].parse::<u64>() == Ok(inode)
}

pub fn apply(invocation: &Invocation) -> Result<Record> {
    let helper = inspect_helper(Path::new(&invocation.helper), 0, 0)?;
    require_self(&helper)?;
    let held = rpm_lock_held()?;
    store::ensure_dir(Path::new("/var/lib"), "aegis-install", 0, 0)?;
    let mut ledger = Ledger::open(&store::store_path(), 0, 0, true)?;
    let request = Request {
        step: invocation.step,
        count: invocation.count,
        package: &invocation.package,
        prior_deny: invocation.prior_deny,
        helper_sha256: &helper.sha256,
        lock_held: held,
    };
    match transition(ledger.record(), &request)? {
        Outcome::Keep(record) => Ok(record),
        Outcome::Store(record) => {
            ledger.commit(&record, &mut Halt::new(None))?;
            Ok(record)
        }
    }
}

pub fn current_record() -> Result<Record> {
    store::ensure_dir(Path::new("/var/lib"), "aegis-install", 0, 0)?;
    let ledger = store::Ledger::open(&store::store_path(), 0, 0, true)?;
    ledger.record().cloned().ok_or(Error::Ownership)
}

pub fn status(record: &Record) -> String {
    serde_json::json!({
        "schema": "aegis_alma_carrier_v1",
        "generation": record.generation,
        "phase": record.phase,
        "intent": record.intent,
        "services_enabled": record.services_enabled,
        "deny_generation": record.deny_generation,
        "full_mode_acceptance": false,
    })
    .to_string()
}

pub fn run(args: &[String]) -> std::result::Result<(), i32> {
    let text = match read_os_release(Path::new("/etc")) {
        Ok(text) => text,
        Err(error) => return Err(refuse(error)),
    };
    if !admits(&text, std::env::consts::ARCH) {
        return Err(69);
    }
    if args.first().is_some_and(|arg| arg == "host") {
        return match crate::client_policy::host::firewalld_remains(args) {
            Ok(()) => {
                println!("firewalld_remains=true");
                Ok(())
            }
            Err(error) => Err(refuse(error)),
        };
    }
    if args.first().is_some_and(|arg| arg == "policy") {
        return match crate::client_policy::host::apply(args) {
            Ok(()) => Ok(()),
            Err(error) => Err(refuse(error)),
        };
    }
    let invocation = match super::parse(args) {
        Ok(invocation) => invocation,
        Err(error) => return Err(refuse(error)),
    };
    match apply(&invocation) {
        Ok(record) => {
            println!("{}", status(&record));
            Ok(())
        }
        Err(error) => Err(refuse(error)),
    }
}

fn refuse(error: Error) -> i32 {
    eprintln!("aegis_alma_carrier_refused reason={error}");
    78
}

fn unquote(value: &str) -> &str {
    let bytes = value.as_bytes();
    if bytes.len() >= 2
        && (bytes[0] == b'"' || bytes[0] == b'\'')
        && bytes[0] == bytes[bytes.len() - 1]
    {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

fn allowed_target(etc: &Path, target: &Path) -> Result<PathBuf> {
    if target == Path::new("../usr/lib/os-release") {
        return Ok(etc
            .parent()
            .ok_or(Error::Ownership)?
            .join("usr/lib/os-release"));
    }
    if target == Path::new("/usr/lib/os-release") && etc == Path::new("/etc") {
        return Ok(PathBuf::from("/usr/lib/os-release"));
    }
    Err(Error::Ownership)
}

fn read_limited(path: &Path, max: u64) -> Result<String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let before = file.metadata()?;
    if !before.is_file() || before.len() > max {
        return Err(Error::Ownership);
    }
    let mut bytes = Vec::new();
    file.by_ref().take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != before.len() || file.metadata()?.ino() != before.ino() {
        return Err(Error::Changed);
    }
    String::from_utf8(bytes).map_err(|_| Error::Format)
}

#[cfg(test)]
#[path = "system_tests.rs"]
mod tests;
