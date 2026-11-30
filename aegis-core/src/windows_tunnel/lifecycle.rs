//! Exclusive machine-wide tunnel ownership and durable crash cleanup intent.
//! The journal model and recovery rules are in [`crate::windows_route_journal`].
use super::network::IpHelper;
use crate::windows_route_journal::{recover, release_then_unblock};
pub use crate::windows_route_journal::{Journal, LeftRoute, Recovery, Route, RouteRelease};
use std::{
    io,
    path::{Path, PathBuf},
    ptr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{Foundation::*, System::Threading::*};

/// How long an explicit disconnect or uninstall waits for a stopping service
/// or another recovery to release the machine mutex.
pub const DISCONNECT_MUTEX_WAIT: Duration = Duration::from_secs(15);

pub struct Exclusive(HANDLE);
impl Exclusive {
    pub fn acquire() -> io::Result<Self> {
        Self::acquire_within(Duration::ZERO)
    }

    pub fn acquire_within(wait: Duration) -> io::Result<Self> {
        let name: Vec<u16> = "Global\\AEGIS.FullTunnel.v1"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let handle = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let result = Self(handle);
        let milliseconds = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX - 1);
        let code = unsafe { WaitForSingleObject(result.0, milliseconds) };
        if code != WAIT_OBJECT_0 && code != WAIT_ABANDONED {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "an AEGIS tunnel or recovery is already active",
            ));
        }
        Ok(result)
    }
}
impl Drop for Exclusive {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
    }
}

pub fn journal_path(config: &Path) -> PathBuf {
    config.with_extension("tunnel-state.json")
}

fn read(path: &Path) -> io::Result<Journal> {
    let bytes = crate::secret_file::read_config(path, 131072)?;
    Journal::parse(&bytes)
}

fn write(path: &Path, journal: &Journal, replace: bool) -> io::Result<()> {
    let bytes = journal.to_bytes()?;
    if path
        .parent()
        .is_some_and(|parent| crate::windows_file::trusted_system_directory(parent).is_ok())
    {
        // Recovery may be run by an administrator, then read by SYSTEM. The
        // last writer's SID must not become the protected journal owner.
        crate::windows_file::atomic_write_machine_private(path, &bytes, replace)
    } else {
        crate::windows_file::atomic_write_private(path, &bytes, replace, false)
    }
}

/// Start an empty journal before any route creation. Caller holds Exclusive.
pub fn prepare(path: &Path) -> io::Result<()> {
    write(path, &Journal::fresh(), false)
}

/// Persist an intent immediately before native route creation. The returned
/// route carries this preparation's generation and is the row to install.
pub fn begin_route(path: &Path, route: Route) -> io::Result<Route> {
    let mut journal = read(path)?;
    let owned = journal.begin(route)?;
    write(path, &journal, true)?;
    Ok(owned)
}

/// Call only after NetworkGuard::add returned success for this pending route.
pub fn commit_route(path: &Path) -> io::Result<()> {
    let mut journal = read(path)?;
    journal.commit()?;
    write(path, &journal, true)
}

/// The caller must hold Exclusive and have stopped the service first. A failed
/// step keeps the journal so a second recovery can finish the operation. A row
/// that is not proven to be this install's is left in place and reported; it
/// never makes recovery refuse. A schema 2 journal is read and recovered.
pub fn recover_routes(path: &Path) -> io::Result<Recovery> {
    let mut journal = match read(path) {
        Ok(journal) => journal,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Recovery::default()),
        Err(e) => return Err(e),
    };
    let recovery = recover(&mut journal, &mut IpHelper, |journal| {
        write(path, journal, true)
    })?;
    std::fs::remove_file(path)?;
    Ok(recovery)
}

/// Move a journal whose content was refused next to itself, keeping its bytes
/// and protection for inspection, so a later connect can prepare a new one.
pub fn quarantine(path: &Path) -> io::Result<PathBuf> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let mut name = path
        .file_stem()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?
        .to_os_string();
    name.push(format!(".refused-{stamp}-{}.json", std::process::id()));
    let target = path.with_file_name(name);
    if target.try_exists()? {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    std::fs::rename(path, &target)?;
    Ok(target)
}

/// Explicit `tunnel disconnect`, `client disconnect`, `client uninstall` and
/// an abandoned version switch: recover routes, then always run `unblock`
/// (the caller's WFP removal), even when recovery failed or the mutex stayed
/// busy. A plain service stop or a crash never comes here, so the persistent
/// block still protects those cases.
pub fn disconnect<T>(
    path: &Path,
    unblock: impl FnOnce() -> io::Result<T>,
) -> (RouteRelease, io::Result<T>) {
    let exclusive = Exclusive::acquire_within(DISCONNECT_MUTEX_WAIT);
    let result = release_then_unblock(
        || match &exclusive {
            Ok(_) => recover_routes(path),
            Err(error) => Err(io::Error::new(error.kind(), error.to_string())),
        },
        || quarantine(path),
        unblock,
    );
    drop(exclusive);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_journal_is_quarantined_and_a_missing_one_recovers_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let path = journal_path(&temp.path().join("aegis.toml"));
        assert_eq!(recover_routes(&path).unwrap(), Recovery::default());
        crate::windows_file::atomic_write_private(&path, b"{\"schema\":3", false, false).unwrap();
        assert_eq!(
            recover_routes(&path).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let moved = quarantine(&path).unwrap();
        assert!(!path.exists());
        assert_eq!(std::fs::read(&moved).unwrap(), b"{\"schema\":3");
        assert!(moved
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("aegis.tunnel-state.refused-"));
        assert_eq!(recover_routes(&path).unwrap(), Recovery::default());
    }

    #[test]
    fn empty_schema_two_journal_recovers_and_is_removed() {
        let temp = tempfile::tempdir().unwrap();
        let path = journal_path(&temp.path().join("aegis.toml"));
        crate::windows_file::atomic_write_private(
            &path,
            br#"{"schema":2,"routes":[],"pending":null,"removing":null}"#,
            false,
            false,
        )
        .unwrap();
        let recovery = recover_routes(&path).unwrap();
        assert!(recovery.legacy_schema);
        assert!(!path.exists());
    }
}
