use super::*;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};

pub(super) struct Store {
    settings: Settings,
    journal: Option<Journal>,
    _lock: File,
}

impl Drop for Store {
    fn drop(&mut self) {
        // flock is one lock with a reference per dup or fork. close releases
        // it only with the last reference, so a child that has not exec'd
        // keeps the owner after this file is closed (FD_CLOEXEC runs at exec).
        // Unlocking here drops that shared lock as this owner goes away.
        // A live store still takes the lock with try_lock and refuses a second.
        let _ = self._lock.unlock();
    }
}

pub(super) fn committed_package_state() -> io::Result<()> {
    let bytes = read(Path::new("/var/lib/aegis-own/state.json"), 0, false)?.ok_or_else(refused)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| refused())?;
    if value["schema"] != "aegis-own-v1"
        || value["registry_format"] != aegis_own_server_policy::manifest::GUARDED_FORMAT
        || !value["build_number"].as_u64().is_some_and(|n| n > 0)
    {
        return Err(refused());
    }
    Ok(())
}

impl Store {
    pub(super) fn open(settings: &Settings) -> io::Result<Self> {
        if !settings.plan_file.is_absolute()
            || !settings.state_file.is_absolute()
            || settings.plan_file == settings.state_file
        {
            return Err(refused());
        }
        let parent = aegis_core::secret_file::trusted_parent(&settings.state_file)?;
        use std::os::unix::fs::MetadataExt;
        if fs::metadata(parent)?.mode() & 0o7777 != 0o700 {
            return Err(refused());
        }
        let lock_path = settings.state_file.with_extension("lock");
        if lock_path == settings.plan_file || lock_path == settings.state_file {
            return Err(refused());
        }
        let lock = private_options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        check(&lock.metadata()?, unsafe { libc::geteuid() }, true, 0)?;
        lock.try_lock()
            .map_err(|_| io::Error::other("route state owner already active"))?;
        let mut opened = Self {
            settings: settings.clone(),
            journal: None,
            _lock: lock,
        };
        opened.journal = read(&settings.state_file, unsafe { libc::geteuid() }, true)?
            .map(|bytes| serde_json::from_slice::<Journal>(&bytes).map_err(|_| refused()))
            .transpose()?;
        Ok(opened)
    }

    pub(super) fn tick(&mut self, monotonic: Instant) -> io::Result<View> {
        self.tick_with_clock(monotonic, 0, clock::sample)
    }

    pub(super) fn tick_with_clock(
        &mut self,
        monotonic: Instant,
        plan_owner: u32,
        sample: impl FnOnce() -> io::Result<clock::Sample>,
    ) -> io::Result<View> {
        let raw = read(&self.settings.plan_file, plan_owner, false)?;
        let Some(raw) = raw else {
            if self.journal.is_some() {
                return Err(refused());
            }
            return Ok(View {
                primary: self.settings.predecessor_path.clone(),
                alias: None,
                plan: String::new(),
                deadline: monotonic,
                checked: monotonic,
                valid: true,
            });
        };
        let plan: Plan = serde_json::from_slice(&raw).map_err(|_| refused())?;
        if plan.alias != self.settings.predecessor_path {
            return Err(refused());
        }
        plan.model()?;
        let digest = hex::encode(Sha256::digest(&raw));
        let mut journal = self.journal.clone().unwrap_or_else(|| Journal {
            schema: "aegis.own-server.route-runtime.v1".into(),
            plan_sha256: digest.clone(),
            last_wall: plan.activated_at,
            last_boot_secs: plan.activation_boot_secs,
            dirty: false,
            retired: false,
        });
        if journal.schema != "aegis.own-server.route-runtime.v1" || journal.plan_sha256 != digest {
            return Err(refused());
        }
        let mut dirty = journal.clone();
        dirty.dirty = true;
        self.write(&dirty)?;
        self.journal = Some(dirty);
        // Persist in-flight before sampling/decision; a crash or failed final
        // write leaves a dirty record that retires alias at the next startup.
        let view = decide(&plan, &mut journal, sample()?, monotonic)?;
        self.write(&journal)?;
        self.journal = Some(journal);
        Ok(view)
    }

    fn write(&self, journal: &Journal) -> io::Result<()> {
        let parent = aegis_core::secret_file::trusted_parent(&self.settings.state_file)?;
        let mut stage = tempfile::NamedTempFile::new_in(&parent)?;
        use std::os::unix::fs::PermissionsExt;
        stage
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        stage.write_all(&serde_json::to_vec(journal).map_err(io::Error::other)?)?;
        stage.as_file().sync_all()?;
        stage
            .persist(&self.settings.state_file)
            .map_err(|e| e.error)?;
        aegis_core::secret_file::sync_directory(&parent)
    }
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    options
}

fn check(m: &fs::Metadata, owner: u32, private: bool, limit: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = m.mode() & 0o7777;
        if m.uid() != owner
            || m.nlink() != 1
            || if private {
                mode != 0o600
            } else {
                !matches!(mode, 0o600 | 0o640 | 0o644)
            }
        {
            return Err(refused());
        }
    }
    #[cfg(not(unix))]
    let _ = (owner, private);
    if !m.is_file() || m.len() > limit {
        return Err(refused());
    }
    Ok(())
}

fn read(path: &Path, owner: u32, private: bool) -> io::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        _ => {}
    }
    aegis_core::secret_file::trusted_read_parent(path)?;
    let mut file = private_options().read(true).open(path)?;
    let before = file.metadata()?;
    check(&before, owner, private, 8192)?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut file).take(8193).read_to_end(&mut bytes)?;
    if bytes.len() > 8192 || before.len() != file.metadata()?.len() {
        return Err(refused());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let stamp = |m: &fs::Metadata| {
            (
                m.dev(),
                m.ino(),
                m.len(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
            )
        };
        if stamp(&before) != stamp(&file.metadata()?)
            || stamp(&before) != stamp(&fs::symlink_metadata(path)?)
        {
            return Err(refused());
        }
    }
    Ok(Some(bytes))
}
