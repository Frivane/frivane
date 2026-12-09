//! One immutable fleet generation held alongside the identity Store claim.
use super::{record::refused, store::Store};
use aegis_client::own_fleet::State;
use std::{io, path::Path};

pub(crate) struct Capture {
    store: Store,
    state: Option<State>,
}

impl Capture {
    pub(crate) fn open(container: &Path, uid: u32) -> io::Result<Option<Self>> {
        let Some(store) = Store::open(container, uid, false)? else {
            return Ok(None);
        };
        let state = store.read()?;
        Ok(Some(Self { store, state }))
    }

    pub(crate) fn state(&self) -> Option<&State> {
        self.state.as_ref()
    }

    pub(crate) fn check_time(&self, now: u64) -> io::Result<()> {
        self.revalidate()?;
        if let Some(state) = self.store.read()? {
            state.verify(now).map_err(|_| refused())?;
        }
        Ok(())
    }

    pub(crate) fn remember(&self, id: &str, now: u64) -> io::Result<()> {
        self.revalidate()?;
        self.store.remember(id, now)
    }

    pub(crate) fn revalidate(&self) -> io::Result<()> {
        let current = self.store.read()?;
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
