//! Непрерывная блокировка RPM и readback каждого неизменяемого файла.
#[cfg(target_os = "linux")]
use crate::admission;
use crate::{
    command,
    package::{canonical_path, VerifiedPackage},
    sha256, Error, Result,
};
#[cfg(target_os = "linux")]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub struct DatabaseLease {
    #[cfg(target_os = "linux")]
    lock: File,
    #[cfg(target_os = "linux")]
    path: PathBuf,
    root: PathBuf,
    cookie: String,
    #[cfg(target_os = "linux")]
    identity: (u64, u64),
    #[cfg(target_os = "linux")]
    pid: u32,
}

pub fn stable_bytes(path: &Path, maximum: u64) -> Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path)?;
    let before = file.metadata()?;
    if !before.is_file() || before.len() > maximum {
        return Err(Error::Limit);
    }
    let mut bytes = Vec::new();
    file.by_ref().take(maximum + 1).read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if bytes.len() as u64 != before.len()
        || !same(&before, &after)
        || !same(&after, &fs::symlink_metadata(path)?)
    {
        return Err(Error::Changed);
    }
    Ok(bytes)
}

fn same(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (
            a.dev(),
            a.ino(),
            a.len(),
            a.mtime(),
            a.mtime_nsec(),
            a.ctime(),
            a.ctime_nsec(),
            a.mode(),
            a.uid(),
            a.gid(),
        ) == (
            b.dev(),
            b.ino(),
            b.len(),
            b.mtime(),
            b.mtime_nsec(),
            b.ctime(),
            b.ctime_nsec(),
            b.mode(),
            b.uid(),
            b.gid(),
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}

fn root_path(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for p in path.ancestors() {
            let m = p.symlink_metadata()?;
            if m.file_type().is_symlink() || m.uid() != 0 || m.mode() & 0o6022 != 0 {
                return Err(Error::Ownership);
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(Error::Ownership)
    }
}

fn query(root: &Path, args: &[&str]) -> Result<Vec<u8>> {
    root_path(Path::new("/usr/lib/rpm/rpmrc"))?;
    root_path(Path::new("/usr/lib/rpm/macros"))?;
    command::run(
        Command::new("/usr/bin/rpm")
            .args([
                "--rcfile",
                "/usr/lib/rpm/rpmrc",
                "--macros",
                "/usr/lib/rpm/macros",
            ])
            .arg("--noplugins")
            .arg("--dbpath")
            .arg(root)
            .args(args),
        4 << 20,
        Duration::from_secs(10),
    )
}

fn cookie(root: &Path) -> Result<String> {
    let bytes = query(
        root,
        &[
            "-qa",
            "--queryformat",
            "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{INSTALLTID}\n",
        ],
    )?;
    let mut lines: Vec<_> = bytes.split(|b| *b == b'\n').collect();
    lines.sort_unstable();
    let mut framed = Vec::new();
    for line in lines {
        framed.extend_from_slice(&(line.len() as u64).to_be_bytes());
        framed.extend_from_slice(line);
    }
    Ok(sha256(&framed))
}

impl DatabaseLease {
    #[cfg(target_os = "linux")]
    pub(crate) fn package_names(&self) -> Result<std::collections::BTreeSet<String>> {
        self.check_lock()?;
        let bytes = query(&self.root, &["-qa", "--queryformat", "%{NAME}\n"])?;
        let text = std::str::from_utf8(&bytes).map_err(|_| Error::Format)?;
        let mut names = std::collections::BTreeSet::new();
        for n in text.lines() {
            if n.is_empty()
                || n.len() > 256
                || !n
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
            {
                return Err(Error::Format);
            }
            names.insert(n.into());
        }
        self.check_lock()?;
        Ok(names)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn identity_matches(&self, expected: &crate::package::Identity) -> Result<()> {
        self.check_lock()?;
        let bytes = query(
            &self.root,
            &[
                "-q",
                &expected.name,
                "--queryformat",
                "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n",
            ],
        )?;
        if bytes != format!("{}\n", expected.query_row()).as_bytes() {
            return Err(Error::Ownership);
        }
        self.check_lock()
    }

    #[cfg(target_os = "linux")]
    pub fn acquire(root: &Path, lock: &Path) -> Result<Self> {
        use std::os::{
            fd::AsRawFd,
            unix::fs::{MetadataExt, OpenOptionsExt},
        };
        // Пути приходят из просмотренного профиля, не из пользовательских макросов.
        if !matches!(
            root.to_str(),
            Some("/var/lib/rpm" | "/usr/lib/sysimage/rpm")
        ) || lock != root.join(".rpm.lock")
        {
            return Err(Error::Lock);
        }
        root_path(root)?;
        root_path(lock)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(lock)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(Error::Lock);
        }
        let held = libc::flock {
            l_type: libc::F_WRLCK as i16,
            l_whence: libc::SEEK_SET as i16,
            l_start: 0,
            l_len: 0,
            l_pid: 0,
        };
        // SAFETY: fd принадлежит File, структура живёт до возврата fcntl.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &held) } != 0 {
            return Err(Error::Lock);
        }
        let mut lease = Self {
            lock: file,
            path: lock.into(),
            root: root.into(),
            cookie: String::new(),
            identity: (meta.dev(), meta.ino()),
            pid: std::process::id(),
        };
        lease.check_lock()?;
        lease.cookie = cookie(root)?;
        Ok(lease)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn acquire(_: &Path, _: &Path) -> Result<Self> {
        Err(Error::Lock)
    }

    #[cfg(target_os = "linux")]
    pub fn check_lock(&self) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        if self.pid != std::process::id() {
            return Err(Error::Lock);
        }
        root_path(&self.path)?;
        let opened = self.lock.metadata()?;
        let named = self.path.symlink_metadata()?;
        if (opened.dev(), opened.ino()) != self.identity || !same(&opened, &named) {
            return Err(Error::Changed);
        }
        let device = (libc::major(opened.dev()), libc::minor(opened.dev()));
        let locks = fs::read_to_string("/proc/locks")?;
        if locks.len() > 1 << 20
            || !locks
                .lines()
                .any(|line| admission::matching_proc_lock(line, self.pid, device, opened.ino()))
        {
            return Err(Error::Lock);
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    pub fn check_lock(&self) -> Result<()> {
        Err(Error::Lock)
    }

    pub fn verify_installed(
        &self,
        package: &VerifiedPackage,
        required: &[&str],
    ) -> Result<InstalledOrigin<'_>> {
        use std::collections::BTreeSet;
        self.check_lock()?;
        if required.is_empty() || required.iter().collect::<BTreeSet<_>>().len() != required.len() {
            return Err(Error::Format);
        }
        let expected = package.identity().query_row();
        for path in required {
            if !canonical_path(path) {
                return Err(Error::Format);
            }
            let record = package
                .files()
                .iter()
                .find(|f| f.path == *path)
                .ok_or(Error::Ownership)?;
            if record.flags & 64 != 0
                || record.user != "root"
                || record.group != "root"
                || record.mode & 0o170000 != 0o100000
                || record.mode & 0o7022 != 0
                || !record.link.is_empty()
            {
                return Err(Error::Ownership);
            }
            let owners = query(
                &self.root,
                &[
                    "-qf",
                    path,
                    "--queryformat",
                    "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n",
                ],
            )?;
            if owners != format!("{expected}\n").as_bytes() {
                return Err(Error::Ownership);
            }
            root_path(Path::new(path))?;
            let bytes = stable_bytes(Path::new(path), 128 << 20)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let m = fs::symlink_metadata(path)?;
                if m.gid() != 0 || m.mode() & 0o177777 != record.mode {
                    return Err(Error::Ownership);
                }
            }
            if sha256(&bytes) != record.sha256 {
                return Err(Error::Digest);
            }
        }
        self.check_lock()?;
        if cookie(&self.root)? != self.cookie {
            return Err(Error::Changed);
        }
        Ok(InstalledOrigin {
            lease: self,
            package_sha256: package.artifact_sha256().into(),
            cookie: self.cookie.clone(),
            files: required.len(),
        })
    }
}

pub struct InstalledOrigin<'a> {
    lease: &'a DatabaseLease,
    package_sha256: String,
    cookie: String,
    files: usize,
}
impl InstalledOrigin<'_> {
    pub fn check_lease(&self) -> Result<()> {
        self.lease.check_lock()
    }
    pub fn package_sha256(&self) -> &str {
        &self.package_sha256
    }
    pub fn cookie(&self) -> &str {
        &self.cookie
    }
    pub fn files(&self) -> usize {
        self.files
    }
}
