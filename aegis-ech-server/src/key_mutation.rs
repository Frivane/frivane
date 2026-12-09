//! One preparation/publication path for every ECH key writer.
use crate::key_directory::{private, same, status, Directory, Entry};
use anyhow::{ensure, Context, Result};
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::Arc;
use zeroize::Zeroizing;

const MAX_KEY: u64 = 16 * 1024;
const LOCK_MARKER: &[u8] = b"ECH writer lock v1\n";

#[derive(Clone, Copy)]
pub(crate) enum Mode {
    Create,
    Replace,
}

pub(crate) struct Prepared {
    dir: Arc<Directory>,
    destination: CString,
    original: Option<File>,
    expected: Option<libc::stat>,
    lock_name: CString,
    lock_expected: Option<libc::stat>,
    lock: Option<Entry>,
    temporary: CString,
    lock_temporary: CString,
}

fn temporary_name() -> CString {
    CString::new(format!(".ech-tmp-{:032x}", rand::random::<u128>())).expect("ASCII temporary name")
}

fn flock(file: &File) -> Result<()> {
    // SAFETY: flock operates on a live descriptor without taking ownership.
    ensure!(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "ECH key writer is busy"
    );
    Ok(())
}

impl Prepared {
    pub(crate) fn prepare(path: &Path, mode: Mode) -> Result<Self> {
        super::publication::validate_path(path)?;
        let destination = CString::new(
            path.file_name()
                .context("ECH output needs a file name")?
                .as_encoded_bytes(),
        )?;
        let lock_path = path.with_extension("ech-lock");
        let lock_name = CString::new(
            lock_path
                .file_name()
                .context("ECH lock needs a file name")?
                .as_encoded_bytes(),
        )?;
        ensure!(
            lock_name != destination && lock_name.as_bytes() != b"..",
            "invalid ECH lock leaf"
        );
        let dir = Directory::open(path)?;
        let expected = dir.inspect(&destination)?;
        if let Some(stat) = &expected {
            super::key_recovery::reject_aliases(&dir, &destination, stat)?;
        }
        match mode {
            Mode::Create => ensure!(expected.is_none(), "ECH output already exists"),
            Mode::Replace => private(expected.as_ref().context("ECH key file is absent")?)?,
        }
        let lock_expected = dir.inspect(&lock_name)?;
        if let Some(stat) = &lock_expected {
            super::key_recovery::reject_aliases(&dir, &lock_name, stat)?;
            private(stat)?;
        }
        let temporary = temporary_name();
        let lock_temporary = temporary_name();
        ensure!(
            dir.inspect(&temporary)?.is_none() && dir.inspect(&lock_temporary)?.is_none(),
            "ECH temporary name is occupied"
        );
        // The key descriptor is opened before any file can be created. A
        // same-UID substitution after fstatat cannot turn this into a link read.
        #[cfg(test)]
        crate::path_hooks::run("key-open");
        let original = if let Some(stat) = &expected {
            let file = dir.open_file(&destination, libc::O_RDONLY)?;
            let actual = status(&file)?;
            private(&actual)?;
            ensure!(same(stat, &actual), "ECH key changed during open");
            Some(file)
        } else {
            None
        };
        Ok(Self {
            dir,
            destination,
            original,
            expected,
            lock_name,
            lock_expected,
            lock: None,
            temporary,
            lock_temporary,
        })
    }

    fn check_destination(&self) -> Result<()> {
        self.dir.matches(&self.destination, self.expected.as_ref())
    }

    pub(crate) fn acquire(&mut self) -> Result<()> {
        self.check_destination()?;
        #[cfg(test)]
        crate::path_hooks::run("lock-open");
        let lock = if let Some(stat) = &self.lock_expected {
            let lock = Entry::existing(&self.dir, self.lock_name.clone(), stat)?;
            flock(&lock.file)?;
            let mut marker = Vec::new();
            (&lock.file).take(64).read_to_end(&mut marker)?;
            // Legacy releases used an empty sidecar. New locks are published
            // only after their complete marker has been written and synced.
            ensure!(
                marker.is_empty() || marker == LOCK_MARKER,
                "unrecognized ECH lock file"
            );
            lock
        } else {
            #[cfg(test)]
            crate::path_hooks::named("lock-temp-open", &self.lock_temporary);
            let mut staging = Entry::create(&self.dir, self.lock_temporary.clone())?;
            staging.file.write_all(LOCK_MARKER)?;
            staging.file.sync_all()?;
            flock(&staging.file)?;
            self.check_destination()?;
            // Exclusive rename refuses a lock that appeared since inspection.
            #[cfg(test)]
            crate::path_hooks::run("lock-publish");
            staging.publish_new(self.lock_name.clone())?
        };
        self.lock = Some(lock);
        self.lock.as_ref().context("ECH lock is absent")?.check()?;
        self.check_destination()?;
        Ok(())
    }

    pub(crate) fn read(&self) -> Result<Zeroizing<Vec<u8>>> {
        let file = self.original.as_ref().context("ECH key file is absent")?;
        let stat = status(file)?;
        private(&stat)?;
        ensure!(
            stat.st_size >= 0 && stat.st_size as u64 <= MAX_KEY,
            "ECH key file exceeds size limit"
        );
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(MAX_KEY + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= MAX_KEY,
            "ECH key file exceeds size limit"
        );
        Ok(bytes)
    }

    pub(crate) fn publish(mut self, bytes: &[u8]) -> Result<()> {
        let lock = self.lock.as_ref().context("ECH key writer is not locked")?;
        lock.check()?;
        self.check_destination()?;
        #[cfg(test)]
        crate::path_hooks::named("temp-open", &self.temporary);
        let mut temporary = Entry::create(&self.dir, self.temporary.clone())?;
        temporary.file.write_all(bytes)?;
        temporary.file.sync_all()?;
        #[cfg(test)]
        crate::path_hooks::run("publish");
        lock.check()?;
        temporary.check()?;
        self.check_destination()?;
        if let Some(original) = &self.original {
            temporary.replace(self.destination.clone(), original)?;
        } else {
            let mut published = temporary.publish_new(self.destination.clone())?;
            published.keep();
        }
        // Publication is complete: retain the persistent lock even when a
        // directory sync reports an error, so later writers use the same inode.
        self.lock.as_mut().context("ECH lock is absent")?.keep();
        self.dir.sync()?;
        Ok(())
    }
}
