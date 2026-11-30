use crate::{
    files::{identity, Root},
    need, refused,
};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub(super) fn read(path: impl AsRef<Path>, maximum: usize) -> io::Result<Vec<u8>> {
    let mut raw = Vec::new();
    File::open(path)?
        .take((maximum + 1) as u64)
        .read_to_end(&mut raw)?;
    need(raw.len() <= maximum)?;
    Ok(raw)
}

fn stat(pid: i32) -> io::Result<(i32, u64)> {
    let raw = String::from_utf8(read(format!("/proc/{pid}/stat"), 8192)?).map_err(|_| refused())?;
    let (_, rest) = raw.rsplit_once(") ").ok_or_else(refused)?;
    let fields = rest.split_ascii_whitespace().collect::<Vec<_>>();
    need(fields.len() >= 20 && fields[0] != "Z")?;
    Ok((
        fields[1].parse().map_err(|_| refused())?,
        fields[19].parse().map_err(|_| refused())?,
    ))
}

pub(super) struct Process {
    pub pid: i32,
    pub parent: i32,
    pub arguments: Vec<String>,
    started: u64,
    pidfd: File,
}

impl Process {
    pub fn open(root: &Root, pid: i32) -> io::Result<Self> {
        need(pid > 1)?;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let pidfd = unsafe { File::from_raw_fd(raw) };
        let (parent, started) = stat(pid)?;
        let status = String::from_utf8(read(format!("/proc/{pid}/status"), 16384)?)
            .map_err(|_| refused())?;
        for (label, expected) in [("Uid:", root.owner_ids().0), ("Gid:", root.owner_ids().1)] {
            let rows = status
                .lines()
                .filter(|line| line.starts_with(label))
                .collect::<Vec<_>>();
            need(rows.len() == 1)?;
            let values = rows[0].split_ascii_whitespace().skip(1).collect::<Vec<_>>();
            need(
                values.len() == 4
                    && values
                        .iter()
                        .all(|value| value.parse::<u32>().ok() == Some(expected)),
            )?;
        }
        let reference = "/proc/1/ns/net";
        // The non-root fixture cannot dereference PID1's namespace. Its own
        // namespace is the explicit stand-in; production always compares PID1.
        #[cfg(test)]
        let reference = if root.owner_ids() != (0, 0) {
            "/proc/self/ns/net"
        } else {
            reference
        };
        need(fs::metadata(format!("/proc/{pid}/ns/net"))?.ino() == fs::metadata(reference)?.ino())?;
        let raw = read(format!("/proc/{pid}/cmdline"), 8192)?;
        need(raw.ends_with(&[0]))?;
        let arguments = raw[..raw.len() - 1]
            .split(|byte| *byte == 0)
            .map(|value| String::from_utf8(value.to_vec()).map_err(|_| refused()))
            .collect::<io::Result<Vec<_>>>()?;
        let process = Self {
            pid,
            parent,
            arguments,
            started,
            pidfd,
        };
        process.stable()?;
        Ok(process)
    }

    pub fn path(&self, tail: &str) -> PathBuf {
        PathBuf::from(format!("/proc/{}/{}", self.pid, tail))
    }

    pub fn stable(&self) -> io::Result<()> {
        let mut poll = libc::pollfd {
            fd: self.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        need(
            unsafe { libc::poll(&mut poll, 1, 0) } == 0
                && stat(self.pid)? == (self.parent, self.started),
        )
    }

    pub fn helper_path(&self) -> io::Result<&str> {
        // The existing installed unit is the authority for the shared
        // interpreter and isolation flags. This command never starts it.
        let unit =
            include_str!("../../../../packaging/systemd/aegis-foreign-policy-monitor.service");
        let launch = unit
            .lines()
            .filter_map(|line| line.strip_prefix("ExecStart="))
            .collect::<Vec<_>>();
        need(launch.len() == 1)?;
        let launch = launch[0].split_ascii_whitespace().collect::<Vec<_>>();
        need(launch.len() == 4 && launch[1..3] == ["-I", "-B"])?;
        let args = &self.arguments;
        need(
            args.len() >= 5
                && args[..3] == launch[..3]
                && matches!(args[4].as_str(), "uninstall" | "rollback"),
        )?;
        let path = Path::new(&args[3]);
        need(
            path.is_absolute()
                && path
                    .file_name()
                    .is_some_and(|name| name == "aegis_initrd_policy.py")
                && args[3]
                    .split('/')
                    .skip(1)
                    .all(|part| !part.is_empty() && part != "." && part != ".."),
        )?;
        let mut rest = &args[5..];
        let mut seen = std::collections::BTreeSet::new();
        while !rest.is_empty() {
            need(seen.insert(rest[0].as_str()))?;
            match rest[0].as_str() {
                "--opt-in" => rest = &rest[1..],
                "--backend" => {
                    need(rest.get(1).is_some_and(|value| value == "classic"))?;
                    rest = &rest[2..];
                }
                "--inherited-install-fd" => {
                    need(
                        rest.get(1)
                            .and_then(|value| value.parse::<i32>().ok())
                            .is_some_and(|fd| fd >= 3),
                    )?;
                    rest = &rest[2..];
                }
                _ => return Err(refused()),
            }
        }
        let canonical = fs::canonicalize(launch[0])?;
        let system = Root::system()?.open_mode(canonical.to_str().ok_or_else(refused)?, 0o755)?;
        let actual = File::open(self.path("exe"))?;
        need(identity(&system.metadata()?) == identity(&actual.metadata()?))?;
        Ok(&args[3])
    }

    pub fn native(&self, expected: &str) -> io::Result<()> {
        let args = &self.arguments;
        need(
            matches!(args.len(), 6 | 8)
                && args[1..4] == ["profile", "boot-policy-removal", "admit-bound"]
                && args[4] == "--channel-fd"
                && args[5].parse::<i32>().is_ok_and(|fd| fd >= 3)
                && args[0]
                    .strip_prefix("/proc/self/fd/")
                    .and_then(|value| value.parse::<i32>().ok())
                    .is_some_and(|fd| fd >= 3),
        )?;
        if args.len() == 8 {
            need(
                args[6] == "--inherited-install-fd"
                    && args[7].parse::<i32>().is_ok_and(|fd| fd >= 3),
            )?;
        }
        let image = File::open(self.path("exe"))?;
        let seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        need(
            unsafe { libc::fcntl(image.as_raw_fd(), libc::F_GET_SEALS) } == seals
                && super::super::hash(&image)? == expected,
        )?;
        self.stable()
    }
}
