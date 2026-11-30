//! Private unpredictable W0 IPC. `--socket` names an exclusive admission report.
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "private IPC admission refused",
    )
}
fn stamp(row: &fs::Metadata) -> String {
    super::helper_provenance::token(row)
}

fn socket_path_bound(path: &Path) -> io::Result<()> {
    if path.as_os_str().as_encoded_bytes().len() > 103 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "private IPC socket path exceeds 103-byte limit",
        ));
    }
    Ok(())
}

fn private_directory(path: &Path, owner: u32) -> io::Result<fs::Metadata> {
    if !path.is_absolute()
        || path.components().count() > 64
        || path.components().any(|p| matches!(p, Component::ParentDir))
    {
        return Err(refused());
    }
    let row = fs::symlink_metadata(path)?;
    let held = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    super::acl_admission::no_acl(&held)?;
    if stamp(&held.metadata()?) != stamp(&row) {
        return Err(refused());
    }
    if !row.is_dir() || row.uid() != owner || row.mode() & 0o7777 != 0o700 {
        return Err(refused());
    }
    for ancestor in path.ancestors().skip(1) {
        let parent = fs::symlink_metadata(ancestor)?;
        let held = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(ancestor)?;
        super::acl_admission::no_acl(&held)?;
        if stamp(&held.metadata()?) != stamp(&parent) {
            return Err(refused());
        }
        let sticky_root = parent.uid() == 0 && parent.mode() & 0o1000 != 0;
        if !parent.is_dir()
            || (parent.uid() != 0 && parent.uid() != owner)
            || (parent.mode() & 0o022 != 0 && !sticky_root)
        {
            return Err(refused());
        }
    }
    Ok(row)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Admission {
    version: u8,
    uid: u32,
    pid: i32,
    socket: PathBuf,
}

pub(super) struct SessionListener {
    pub(super) listener: UnixListener,
    report: PathBuf,
    socket: PathBuf,
    directory: PathBuf,
    report_stamp: Option<String>,
    socket_stamp: String,
}

impl SessionListener {
    pub(super) fn bind(report: &Path, owner: u32) -> io::Result<Self> {
        let parent = report.parent().ok_or_else(refused)?;
        if parent.components().count() >= 64 {
            return Err(refused());
        }
        if owner == 0 || report.file_name() != Some(std::ffi::OsStr::new("admission.json")) {
            return Err(refused());
        }
        private_directory(parent, owner)?;
        if report.symlink_metadata().is_ok() {
            return Err(refused());
        }
        let mut random = [0u8; 16];
        // SAFETY: getentropy fills exactly this live16-byte buffer or refuses.
        if unsafe { libc::getentropy(random.as_mut_ptr().cast(), random.len()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let name = random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let directory = parent.join(format!("u{name}"));
        let socket = directory.join("s");
        socket_path_bound(&socket)?;
        fs::DirBuilder::new().mode(0o700).create(&directory)?;
        let listener = UnixListener::bind(&socket)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
        let mut session = Self {
            listener,
            report: report.to_owned(),
            socket: socket.clone(),
            directory,
            report_stamp: None,
            socket_stamp: stamp(&fs::symlink_metadata(&socket)?),
        };
        let row = Admission {
            version: 1,
            uid: owner,
            pid: std::process::id() as i32,
            socket,
        };
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(report)?;
        file.write_all(&serde_json::to_vec(&row).map_err(|_| refused())?)?;
        file.sync_all()?;
        session.report_stamp = Some(stamp(&file.metadata()?));
        Ok(session)
    }
}

fn read_report(report: &Path, owner: u32, pid: i32) -> io::Result<PathBuf> {
    let parent = report.parent().ok_or_else(refused)?;
    private_directory(parent, owner)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(report)?;
    let before = file.metadata()?;
    super::acl_admission::no_acl(&file)?;
    if !before.is_file()
        || before.uid() != owner
        || before.mode() & 0o7777 != 0o600
        || before.nlink() != 1
        || before.len() > 4096
    {
        return Err(refused());
    }
    if before.len() == 0 {
        return Err(io::Error::from(io::ErrorKind::WouldBlock));
    }
    let mut raw = Vec::new();
    (&file).take(4097).read_to_end(&mut raw)?;
    if raw.len() > 4096
        || stamp(&file.metadata()?) != stamp(&before)
        || stamp(&fs::symlink_metadata(report)?) != stamp(&before)
    {
        return Err(refused());
    }
    let admission: Admission = serde_json::from_slice(&raw).map_err(|_| refused())?;
    if owner == 0
        || pid <= 0
        || admission.version != 1
        || admission.uid != owner
        || admission.pid != pid
    {
        return Err(refused());
    }
    let directory = admission.socket.parent().ok_or_else(refused)?;
    let name = directory
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(refused)?;
    if directory.parent() != Some(parent)
        || admission.socket.file_name() != Some(std::ffi::OsStr::new("s"))
        || name.len() != 33
        || !name.starts_with('u')
        || !name.as_bytes()[1..].iter().all(u8::is_ascii_hexdigit)
    {
        return Err(refused());
    }
    socket_path_bound(&admission.socket)?;
    private_directory(directory, owner)?;
    let row = fs::symlink_metadata(&admission.socket)?;
    if !row.file_type().is_socket() || row.uid() != owner || row.mode() & 0o7777 != 0o600 {
        return Err(refused());
    }
    Ok(admission.socket)
}

pub(super) fn connect(report: &Path, owner: u32, pid: i32) -> io::Result<UnixStream> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match read_report(report, owner, pid).and_then(UnixStream::connect) {
            Ok(stream) => return Ok(stream),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::WouldBlock
                ) && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(20))
            }
            Err(e) => return Err(e),
        }
    }
}

impl Drop for SessionListener {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.socket).is_ok_and(|m| stamp(&m) == self.socket_stamp) {
            let _ = fs::remove_file(&self.socket);
        }
        if let Some(expected) = &self.report_stamp {
            if fs::symlink_metadata(&self.report).is_ok_and(|m| stamp(&m) == *expected) {
                let _ = fs::remove_file(&self.report);
            }
        }
        let _ = fs::remove_dir(&self.directory); // Only the unique directory, never recursive.
    }
}

#[cfg(test)]
#[path = "private_ipc_length_tests.rs"]
mod length_tests;
#[cfg(test)]
#[path = "private_ipc_tests.rs"]
mod tests;
