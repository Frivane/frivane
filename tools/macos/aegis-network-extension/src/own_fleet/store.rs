//! Host and provider keep independent private copies in their own App Group.
//! A provider's copy is authoritative; only authorized XPC can mutate it.
use super::record::{self, refused};
use aegis_client::own_fleet::{Binding, State};
use std::{
    ffi::CString,
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
};

pub(crate) const DIRECTORY: &str = "own-fleet";
const TRUST: &str = "trust.json";
const STATE: &str = "state.json";
const MAX_TRUST: usize =
    4096 + 2 * aegis_core::mldsa65::PUBLIC_KEY_LEN + b",\"mldsa65_key\":\"\"".len();
const MAX_STATE: usize = 256 * 1024;

pub(crate) struct Store {
    parent: crate::app_group::HeldContainer,
    directory: File,
    uid: u32,
    _lock: File,
    writable: bool,
}

/// After a committed identity import: remove a list bound to another identity.
/// A list of the same identity stays, and so does a record that cannot be
/// read, because nothing proves whose it is.
pub(crate) fn drop_other_identity(container: &Path, uid: u32, profile: &str) -> io::Result<()> {
    if Store::open(container, uid, false)?.is_some() {
        Store::open(container, uid, true)?
            .ok_or_else(refused)?
            .without_other_identity(profile)?;
    }
    Ok(())
}

/// `state` was read whole (`Store::read`: both records agree and the list's
/// signature verifies) and is bound to a bundle other than `profile`.
pub(crate) fn other_identity(state: &State, profile: &str) -> bool {
    state.binding.profile_sha256 != profile
}

impl Store {
    pub(crate) fn open(container: &Path, uid: u32, create: bool) -> io::Result<Option<Self>> {
        let parent = crate::app_group::HeldContainer::open(container, uid)?;
        if create {
            let name = CString::new(DIRECTORY).map_err(|_| refused())?;
            // SAFETY: fixed leaf below held container.
            if unsafe { libc::mkdirat(parent.file().as_raw_fd(), name.as_ptr(), 0o700) } != 0
                && io::Error::last_os_error().kind() != io::ErrorKind::AlreadyExists
            {
                return Err(refused());
            }
        }
        let directory = match record::open(
            parent.file(),
            DIRECTORY,
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
        ) {
            Err(error) if !create && error.kind() == io::ErrorKind::NotFound => return Ok(None),
            other => other?,
        };
        let lock = record::open(
            &directory,
            ".lock",
            libc::O_RDWR | if create { libc::O_CREAT } else { 0 },
            0o600,
        )?;
        record::private(&lock, uid)?;
        // SAFETY: held private lock descriptor; nonblocking to keep updates
        // from waiting behind a live provider generation or another host.
        if unsafe {
            libc::flock(
                lock.as_raw_fd(),
                (if create { libc::LOCK_EX } else { libc::LOCK_SH }) | libc::LOCK_NB,
            )
        } != 0
        {
            return Err(refused());
        }
        let store = Self {
            parent,
            directory,
            uid,
            _lock: lock,
            writable: create,
        };
        store.revalidate()?;
        Ok(Some(store))
    }

    pub(crate) fn revalidate(&self) -> io::Result<()> {
        self.parent.revalidate_identity()?;
        let meta = self.directory.metadata()?;
        let named = record::open(
            self.parent.file(),
            DIRECTORY,
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
        )?
        .metadata()?;
        if !meta.is_dir()
            || meta.uid() != self.uid
            || meta.mode() & 0o7777 != 0o700
            || meta.dev() != named.dev()
            || meta.ino() != named.ino()
            || meta.mode() != named.mode()
        {
            return Err(refused());
        }
        Ok(())
    }

    pub(crate) fn read(&self) -> io::Result<Option<State>> {
        self.revalidate()?;
        let trust = record::read(&self.directory, TRUST, self.uid, MAX_TRUST)?;
        let state = record::read(&self.directory, STATE, self.uid, MAX_STATE)?;
        let result = match (trust, state) {
            (None, None) => None,
            (Some(trust), Some(state)) => {
                let binding: Binding = serde_json::from_slice(&trust).map_err(|_| refused())?;
                let state: State = serde_json::from_slice(&state).map_err(|_| refused())?;
                super::HeldFleet::admit(
                    &binding,
                    state.clone(),
                    state.checkpoint.last_seen_unix_secs,
                )
                .map_err(|_| refused())?;
                Some(self.with_success(state)?)
            }
            _ => return Err(refused()),
        };
        self.revalidate()?;
        Ok(result)
    }

    /// This store without a list of another identity: that list leaves the
    /// container in one rename and an empty store takes its place, so a crash
    /// in between leaves no list. Revision and trust of the same identity's
    /// list are never reset here.
    pub(crate) fn without_other_identity(self, profile: &str) -> io::Result<Self> {
        if !self.writable {
            return Err(refused());
        }
        if !self
            .read()?
            .is_some_and(|state| other_identity(&state, profile))
        {
            return Ok(self);
        }
        let name = CString::new(DIRECTORY).map_err(|_| refused())?;
        crate::identity_import::retire_directory(&self.parent, &name, &self.directory)
            .map_err(|_| refused())?;
        let (container, uid) = (self.parent.path().to_owned(), self.uid);
        drop(self);
        Self::open(&container, uid, true)?.ok_or_else(refused)
    }

    fn with_success(&self, mut state: State) -> io::Result<State> {
        let Some(bytes) = record::read(&self.directory, "success.json", self.uid, 4096)? else {
            return Ok(state);
        };
        let success: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| refused())?;
        if success["revision"].as_u64() == Some(state.checkpoint.revision)
            && success["manifest"].as_str() == Some(&state.checkpoint.manifest_sha256)
        {
            let at = success["at"].as_u64().ok_or_else(refused)?;
            if at >= state.checkpoint.last_seen_unix_secs {
                state
                    .succeeded(success["server"].as_str().ok_or_else(refused)?, at)
                    .map_err(|_| refused())?;
            }
        }
        Ok(state)
    }

    pub(crate) fn remember(&self, id: &str, now: u64) -> io::Result<()> {
        let lock = record::open(
            &self.directory,
            ".success-lock",
            libc::O_RDWR | libc::O_CREAT,
            0o600,
        )?;
        record::private(&lock, self.uid)?;
        // SAFETY: this operation owns the private descriptor; Drop releases it.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(refused());
        }
        let mut state = self.read()?.ok_or_else(refused)?;
        state.succeeded(id, now).map_err(|_| refused())?;
        let bytes = serde_json::to_vec(&serde_json::json!({"revision": state.checkpoint.revision, "manifest": state.checkpoint.manifest_sha256, "server": id, "at": now})).map_err(|_| refused())?;
        let replace = record::read(&self.directory, "success.json", self.uid, 4096)?.is_some();
        record::publish(&self.directory, "success.json", self.uid, &bytes, replace)
    }

    /// First trust comes only from explicit authenticated owner admission.
    /// A surviving trust marker prevents reinstall after loss of the state.
    #[cfg(test)]
    pub(crate) fn install(&self, binding: Binding, manifest: &[u8], now: u64) -> io::Result<State> {
        if !self.writable || self.read()?.is_some() {
            return Err(refused());
        }
        let state = State::install(binding, manifest, now).map_err(|_| refused())?;
        self.revalidate()?;
        let trust = serde_json::to_vec(&state.binding).map_err(|_| refused())?;
        record::publish(&self.directory, TRUST, self.uid, &trust, false)?;
        self.publish(&state, false)?;
        Ok(state)
    }

    #[cfg(test)]
    pub(crate) fn mutate(
        &self,
        now: u64,
        change: impl FnOnce(&mut State) -> io::Result<()>,
    ) -> io::Result<State> {
        if !self.writable {
            return Err(refused());
        }
        let mut state = self.read()?.ok_or_else(refused)?;
        let binding = state.binding.clone();
        change(&mut state)?;
        super::HeldFleet::admit(&binding, state.clone(), now).map_err(|_| refused())?;
        self.publish(&state, true)?;
        Ok(state)
    }

    pub(crate) fn commit(&self, state: &State) -> io::Result<()> {
        if !self.writable {
            return Err(refused());
        }
        let old = self.read()?;
        let now = state.checkpoint.last_seen_unix_secs;
        state.verify(now).map_err(|_| refused())?;
        if let Some(old) = &old {
            if old.binding != state.binding
                || old.checkpoint.revision > state.checkpoint.revision
                || old.checkpoint.last_seen_unix_secs > now
                || (old.checkpoint.revision == state.checkpoint.revision
                    && old.checkpoint.manifest_sha256 != state.checkpoint.manifest_sha256)
            {
                return Err(refused());
            }
        } else {
            record::publish(
                &self.directory,
                TRUST,
                self.uid,
                &serde_json::to_vec(&state.binding).map_err(|_| refused())?,
                false,
            )?;
        }
        self.publish(state, old.is_some())
    }

    fn publish(&self, state: &State, replace: bool) -> io::Result<()> {
        self.revalidate()?;
        let bytes = serde_json::to_vec(state).map_err(|_| refused())?;
        if bytes.len() > MAX_STATE {
            return Err(refused());
        }
        record::publish(&self.directory, STATE, self.uid, &bytes, replace)?;
        let readback =
            record::read(&self.directory, STATE, self.uid, MAX_STATE)?.ok_or_else(refused)?;
        if readback != bytes {
            return Err(refused());
        }
        self.revalidate()
    }
}
