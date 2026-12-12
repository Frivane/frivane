//! One immutable fleet generation held alongside the identity Store claim.
use super::{
    record::refused,
    store::{other_identity, Store},
};
use aegis_client::own_fleet::State;
use std::{io, path::Path};

pub(crate) struct Capture {
    store: Store,
    profile: String,
    /// Only a list of the held identity.
    state: Option<State>,
    other_identity: bool,
}

impl Capture {
    /// `profile` is the held identity's bundle digest. A list bound to another
    /// identity is absent; one that cannot be read or verified is refused.
    pub(crate) fn open(container: &Path, uid: u32, profile: &str) -> io::Result<Option<Self>> {
        let Some(store) = Store::open(container, uid, false)? else {
            return Ok(None);
        };
        let read = store.read()?;
        let present = read.is_some();
        let state = read.filter(|state| !other_identity(state, profile));
        Ok(Some(Self {
            store,
            profile: profile.to_owned(),
            other_identity: present && state.is_none(),
            state,
        }))
    }

    /// A whole, verified list is present, but for another identity.
    pub(crate) fn other_identity(&self) -> bool {
        self.other_identity
    }

    fn read(&self) -> io::Result<Option<State>> {
        let read = self.store.read()?;
        Ok(read.filter(|state| !other_identity(state, &self.profile)))
    }

    pub(crate) fn state(&self) -> Option<&State> {
        self.state.as_ref()
    }

    pub(crate) fn check_time(&self, now: u64) -> io::Result<()> {
        self.revalidate()?;
        if let Some(state) = self.read()? {
            state.verify(now).map_err(|_| refused())?;
        }
        Ok(())
    }

    pub(crate) fn remember(&self, id: &str, now: u64) -> io::Result<()> {
        self.revalidate()?;
        if self.state.is_none() {
            return Err(refused());
        }
        self.store.remember(id, now)
    }

    pub(crate) fn revalidate(&self) -> io::Result<()> {
        let current = self.read()?;
        match (&current, &self.state) {
            (None, None) => {}
            (Some(current), Some(held))
                if current.binding == held.binding
                    && current.checkpoint.revision == held.checkpoint.revision
                    && current.checkpoint.manifest_sha256 == held.checkpoint.manifest_sha256
                    && current.checkpoint.last_seen_unix_secs
                        >= held.checkpoint.last_seen_unix_secs => {}
            _ => return Err(refused()),
        }
        Ok(())
    }
}
