//! Durable owner ledger; a file inode is recorded before atomic publication.
use super::{
    fault::Fault,
    fsops::{Dir, Stamp},
    native_util::{hex64, nonce},
};
use crate::{sha256, Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs::File};

pub(crate) const STORE: &str = "alma-boot";
const MANIFEST: &str = "manifest.json";

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) enum Phase {
    HostObserved,
    Building,
    Ready,
    Armed,
    BootVerified,
    RollingBack,
    RolledBack,
    Removed,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Role {
    Image,
    DropIn,
    Bls,
}
impl Role {
    pub fn target(self, nonce: &str) -> String {
        match self {
            Self::Image => format!("aegis-alma-{nonce}.img"),
            Self::DropIn => format!("99-aegis-alma-{nonce}.conf"),
            Self::Bls => format!("aegis-alma-{nonce}.conf"),
        }
    }
    pub fn retired(self, nonce: &str) -> String {
        format!(".{}-retired", self.target(nonce))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Published {
    pub role: Role,
    pub stamp: Stamp,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Backup {
    pub leaf: String,
    pub stamp: Stamp,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Original {
    pub kernel: String,
    pub initrd: Stamp,
    pub bls_name: String,
    pub bls: Stamp,
    pub saved_entry: String,
    pub boot_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub schema: u32,
    pub store_id: (u64, u64),
    pub generation: u64,
    pub lock: Stamp,
    pub helper: Stamp,
    pub observed_boot: String,
    pub phase: Phase,
    pub nonce: Option<String>,
    pub original: Option<Original>,
    pub files: Vec<Published>,
    pub backups: Vec<Backup>,
    pub candidate_boot: Option<String>,
    pub rollback_boot: Option<String>,
}

fn valid_stamp(s: &Stamp) -> bool {
    s.ino != 0
        && s.mode & 0o170000 == 0o100000
        && s.mode & 0o7022 == 0
        && s.bytes <= 128 << 20
        && hex64(&s.sha256)
}

impl Record {
    pub fn validate(&self, dir: &Dir) -> Result<()> {
        if self.schema != 1
            || self.store_id.1 != dir.id().1
            || self.generation == 0
            || !super::uuid(&self.observed_boot)
            || !valid_stamp(&self.lock)
            || !valid_stamp(&self.helper)
            || self.lock.bytes != 0
            || self.lock.sha256 != sha256(b"")
            || self.lock.mode & 0o777 != 0o600
            || self.helper.mode & 0o777 != 0o700
            || self.files.len() > 3
            || self.backups.len() > 2
        {
            return Err(Error::Ownership);
        }
        if self.nonce.as_deref().is_some_and(|n| !hex64(n)) {
            return Err(Error::Format);
        }
        let roles: BTreeSet<_> = self.files.iter().map(|f| f.role).collect();
        if roles.len() != self.files.len() || self.files.iter().any(|f| !valid_stamp(&f.stamp)) {
            return Err(Error::Format);
        }
        if self.phase == Phase::HostObserved
            && (self.nonce.is_some()
                || self.original.is_some()
                || !self.files.is_empty()
                || !self.backups.is_empty())
        {
            return Err(Error::Format);
        }
        if self.phase != Phase::HostObserved && (self.nonce.is_none() || self.original.is_none()) {
            return Err(Error::Format);
        }
        if let Some(o) = &self.original {
            let suffix = format!("-{}.conf", o.kernel);
            let machine = o.bls_name.strip_suffix(&suffix).ok_or(Error::Format)?;
            if !super::native_util::kernel(&o.kernel)
                || !super::uuid(&o.boot_id)
                || machine.len() != 32
                || !machine.bytes().all(|b| b.is_ascii_hexdigit())
                || o.saved_entry != o.bls_name.strip_suffix(".conf").ok_or(Error::Format)?
                || !valid_stamp(&o.initrd)
                || !valid_stamp(&o.bls)
            {
                return Err(Error::Format);
            }
        }
        for b in &self.backups {
            let s = b.leaf.strip_prefix("backup-").ok_or(Error::Format)?;
            let n = s
                .strip_suffix("-initrd")
                .or_else(|| s.strip_suffix("-bls"))
                .ok_or(Error::Format)?;
            if !hex64(n) || !valid_stamp(&b.stamp) {
                return Err(Error::Format);
            }
        }
        for id in [&self.candidate_boot, &self.rollback_boot]
            .into_iter()
            .flatten()
        {
            if !super::uuid(id) {
                return Err(Error::Format);
            }
        }
        Ok(())
    }
}

pub(crate) struct Journal {
    pub dir: Dir,
    pub record: Record,
    manifest: Stamp,
    _lock: File,
}

impl Journal {
    pub fn create(parent: &Dir, boot: &str, helper: &[u8], fault: &mut Fault) -> Result<Self> {
        if !super::uuid(boot) || helper.is_empty() {
            return Err(Error::Format);
        }
        if !parent.absent(STORE)? {
            return Self::load(parent);
        }
        let temporary = format!(".alma-boot-prepare-{}", nonce()?);
        let d = parent.mkdir(&temporary, fault)?;
        let lock = d.create("lock", b"", 0o600, fault)?;
        let helper = d.create("controller", helper, 0o700, fault)?;
        let record = Record {
            schema: 1,
            store_id: d.id(),
            generation: 1,
            lock,
            helper,
            observed_boot: boot.into(),
            phase: Phase::HostObserved,
            nonce: None,
            original: None,
            files: Vec::new(),
            backups: Vec::new(),
            candidate_boot: None,
            rollback_boot: None,
        };
        let bytes = serde_json::to_vec_pretty(&record).map_err(|_| Error::Format)?;
        d.create(MANIFEST, &bytes, 0o600, fault)?;
        parent.publish_child(&temporary, STORE, d.id(), fault)?;
        Self::load(parent)
    }

    pub fn load(parent: &Dir) -> Result<Self> {
        let d = parent.child(STORE)?;
        let (b, _) = d.read(MANIFEST, 1 << 20)?;
        let record: Record = serde_json::from_slice(&b).map_err(|_| Error::Format)?;
        record.validate(&d)?;
        let lock = d.lock("lock", &record.lock)?;
        let (b, manifest) = d.read(MANIFEST, 1 << 20)?;
        let record: Record = serde_json::from_slice(&b).map_err(|_| Error::Format)?;
        record.validate(&d)?;
        d.matches("lock", &record.lock)?;
        if !matches!(record.phase, Phase::Removed | Phase::HostObserved)
            || !d.absent("controller")?
        {
            d.matches("controller", &record.helper)?;
        }
        Ok(Self {
            dir: d,
            record,
            manifest,
            _lock: lock,
        })
    }

    pub fn save(&mut self, fault: &mut Fault) -> Result<()> {
        self.dir.matches("lock", &self.record.lock)?;
        self.dir.matches(MANIFEST, &self.manifest)?;
        self.reap_journal_temps(fault)?;
        self.record.generation = self.record.generation.checked_add(1).ok_or(Error::Limit)?;
        self.record.validate(&self.dir)?;
        let bytes = serde_json::to_vec_pretty(&self.record).map_err(|_| Error::Format)?;
        let temporary = format!(".journal-{}", nonce()?);
        let new = self.dir.create(&temporary, &bytes, 0o600, fault)?;
        self.dir
            .replace_manifest(&temporary, MANIFEST, &self.manifest, &new, fault)?;
        self.manifest = new;
        Ok(())
    }

    // A kill between link and rename leaves `.journal-<64 hex>`. The next save,
    // still holding the store lock, removes only that private regular file.
    fn reap_journal_temps(&self, fault: &mut Fault) -> Result<()> {
        for entry in std::fs::read_dir(self.dir.path())? {
            let os_name = entry?.file_name();
            let Some(name) = os_name.to_str() else {
                continue;
            };
            let Some(rest) = name.strip_prefix(".journal-") else {
                continue;
            };
            if !super::native_util::hex64(rest) {
                return Err(Error::Ownership);
            }
            let (_, stamp) = self.dir.read(name, 1 << 20)?;
            self.dir.remove(name, &stamp, fault)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "journal_tests.rs"]
mod tests;
