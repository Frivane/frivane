//! An RPM rename runs the old package's final erase hooks. Remember the
//! administrator's choices before those hooks disable and stop the unit.
#[cfg(target_os = "linux")]
mod linux {
    use std::fs::{self, OpenOptions};
    use std::io::{self, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Path;
    use std::process::Command;

    fn systemctl(action: &str, unit: &str) -> io::Result<bool> {
        let status = Command::new("/usr/bin/systemctl")
            .args([action, "--quiet", unit])
            .status()?;
        match (action, status.code()) {
            (_, Some(0)) => Ok(true),
            ("is-active", Some(3 | 4)) | ("is-enabled", Some(1 | 4)) => Ok(false),
            _ => Err(io::Error::other(format!("{action} {unit} failed"))),
        }
    }

    fn same_root() -> io::Result<bool> {
        let root = fs::metadata("/")?;
        let init = fs::metadata("/proc/1/root")?;
        Ok(root.dev() == init.dev() && root.ino() == init.ino())
    }

    pub fn run() -> io::Result<()> {
        let args: Vec<_> = std::env::args().skip(1).collect();
        let [action, package] = args.as_slice() else {
            return Err(io::Error::other("expected operation and predecessor"));
        };
        if !matches!(package.as_str(), "aegis-server" | "aegis-client") {
            return Err(io::Error::other("unknown predecessor"));
        }
        if !Path::new("/run/systemd/system").is_dir() || !same_root()? {
            return Ok(());
        }
        let root = fs::symlink_metadata("/run")?;
        if !root.is_dir() || root.uid() != 0 || root.mode() & 0o022 != 0 {
            return Err(io::Error::other("untrusted runtime directory"));
        }
        let unit = format!("{package}.service");
        let path = format!("/run/frivane-{package}-rename");
        match action.as_str() {
            "save" => {
                let enabled = systemctl("is-enabled", &unit)?;
                let active = systemctl("is-active", &unit)?;
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)?;
                file.write_all(&[enabled as u8, active as u8])
            }
            "restore" => {
                let info = fs::symlink_metadata(&path)?;
                if !info.is_file()
                    || info.uid() != 0
                    || info.mode() & 0o077 != 0
                    || info.nlink() != 1
                    || info.len() != 2
                {
                    return Err(io::Error::other("untrusted unit state"));
                }
                let state = fs::read(&path)?;
                if state[0] == 1 {
                    systemctl("enable", &unit)?;
                }
                if state[1] == 1 {
                    systemctl("start", &unit)?;
                }
                fs::remove_file(path)
            }
            _ => Err(io::Error::other("unknown migration operation")),
        }
    }
}

fn main() -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    return linux::run();
    #[cfg(not(target_os = "linux"))]
    Err(std::io::Error::other("RPM migration requires Linux"))
}
