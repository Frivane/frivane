//! Explicit forward-only Unix-mode maintenance; no content/ownership recovery.
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::{
    fs::{self, File, Metadata, OpenOptions, Permissions},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

mod preflight;
use preflight::{hex64, private_name, receipt_directory};
type Stamp = (u64, u64, u64, u64, u32, u32, u32, i64, i64, i64, i64);
struct Entry {
    path: PathBuf,
    before: Metadata,
}
#[derive(Default)]
struct Inventory {
    files: Vec<Entry>,
    directories: Vec<(PathBuf, Metadata)>,
}
struct Custody<'a> {
    root: &'a Path,
    uid: u32,
    owner: &'a dyn Fn(&Path, &Metadata) -> u32,
}
impl Custody<'_> {
    fn error(&self, path: &Path) -> anyhow::Error {
        let relative = path
            .strip_prefix(self.root)
            .unwrap_or(Path::new("<ancestor>"));
        let name = if relative.as_os_str().is_empty() {
            Path::new("<state-directory>")
        } else {
            relative
        };
        anyhow::anyhow!(
            "private registry custody/IO refusal {:?}; forward-only, never restore 0640",
            name
        )
    }
    fn check(&self, path: &Path, valid: bool) -> Result<()> {
        if valid {
            Ok(())
        } else {
            Err(self.error(path))
        }
    }
    fn inspect(&self, path: &Path) -> Result<Metadata> {
        fs::symlink_metadata(path).with_context(|| self.error(path))
    }
    fn open(&self, path: &Path, write: bool) -> Result<File> {
        OpenOptions::new()
            .read(true)
            .write(write)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| self.error(path))
    }
    fn children(&self, directory: &Path) -> Result<Vec<PathBuf>> {
        let mut paths = Vec::new();
        for row in fs::read_dir(directory).with_context(|| self.error(directory))? {
            paths.push(row.with_context(|| self.error(directory))?.path());
            preflight::inventory_limit(paths.len())?;
        }
        paths.sort();
        Ok(paths)
    }
    fn trusted(&self) -> Result<()> {
        self.check(
            self.root,
            self.root.is_absolute()
                && self
                    .root
                    .canonicalize()
                    .with_context(|| self.error(self.root))?
                    == self.root,
        )?;
        for ancestor in self.root.ancestors() {
            let m = self.inspect(ancestor)?;
            let uid = (self.owner)(ancestor, &m);
            let sticky = ancestor != self.root && uid == 0 && m.mode() & 0o1000 != 0;
            let owner = uid == 0 || uid == self.uid;
            self.check(
                ancestor,
                m.is_dir() && owner && (m.mode() & 0o022 == 0 || sticky),
            )?;
        }
        self.check(
            self.root,
            (self.owner)(self.root, &self.inspect(self.root)?) == self.uid,
        )
    }
    fn name<'p>(&self, path: &'p Path) -> Result<&'p str> {
        path.file_name()
            .and_then(|s| s.to_str())
            .context(self.error(path))
    }
    fn add_file(&self, path: PathBuf, files: &mut Vec<Entry>) -> Result<()> {
        let before = self.inspect(&path)?;
        self.check(
            &path,
            regular(&before) && (self.owner)(&path, &before) == self.uid,
        )?;
        files.push(Entry { path, before });
        preflight::inventory_limit(files.len())
    }
    fn inventory(&self) -> Result<Inventory> {
        let mut plan = Inventory::default();
        plan.directories
            .push((self.root.to_owned(), self.inspect(self.root)?));
        for path in self.children(self.root)? {
            let name = self.name(&path)?;
            if private_name(name) {
                self.add_file(path, &mut plan.files)?;
            } else if receipt_directory(name) {
                let m = self.inspect(&path)?;
                self.check(
                    &path,
                    m.is_dir() && (self.owner)(&path, &m) == self.uid && m.mode() & 0o7777 == 0o700,
                )?;
                for receipt in self.children(&path)? {
                    let name = receipt.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                    self.check(
                        &receipt,
                        hex64(name) && receipt.extension().is_some_and(|s| s == "json"),
                    )?;
                    self.add_file(receipt, &mut plan.files)?;
                }
                plan.directories.push((path, m));
            } else {
                let delivered = matches!(
                    name,
                    "registry.json" | "registry.json.floor" | "registry.json.lock"
                );
                self.check(&path, !name.starts_with("registry.json") || delivered)?;
            }
        }
        Ok(plan)
    }
}

fn stamp(m: &Metadata) -> Stamp {
    (
        m.dev(),
        m.ino(),
        m.nlink(),
        m.len(),
        m.uid(),
        m.gid(),
        m.mode(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
fn regular(m: &Metadata) -> bool {
    m.is_file() && m.nlink() == 1 && matches!(m.mode() & 0o7777, 0o600 | 0o640)
}
/// One forward-only step; test builds may inject an I/O fault before or after it.
fn narrow(file: &File) -> std::io::Result<()> {
    #[cfg(test)]
    tests::chmod_fault(false)?;
    file.set_permissions(Permissions::from_mode(0o600))?;
    #[cfg(test)]
    tests::chmod_fault(true)?;
    file.sync_all()
}
fn repair(
    root: &Path,
    apply: bool,
    uid: u32,
    owner: impl Fn(&Path, &Metadata) -> u32,
) -> Result<Value> {
    let c = Custody {
        root,
        uid,
        owner: &owner,
    };
    c.trusted()?;
    let lock_path = root.join("registry.json.lock");
    let m = c.inspect(&lock_path)?;
    c.check(
        &lock_path,
        regular(&m) && owner(&lock_path, &m) == uid && m.len() == 0,
    )?;
    let lock = c.open(&lock_path, true)?;
    let opened = lock.metadata().with_context(|| c.error(&lock_path))?;
    c.check(&lock_path, stamp(&m) == stamp(&opened))?;
    lock.try_lock()
        .map_err(|_| anyhow::anyhow!("{}; writer lock busy/unavailable", c.error(&lock_path)))?;
    c.check(&lock_path, stamp(&m) == stamp(&c.inspect(&lock_path)?))?;
    let plan = c.inventory()?;
    preflight::descriptors(plan.files.len())?;
    let mut held = Vec::new();
    for e in &plan.files {
        let file = c.open(&e.path, false)?;
        let opened = file.metadata().with_context(|| c.error(&e.path))?;
        c.check(&e.path, stamp(&e.before) == stamp(&opened))?;
        held.push(file);
    }
    #[cfg(test)]
    tests::before_recheck();
    for (path, before) in &plan.directories {
        c.check(path, stamp(before) == stamp(&c.inspect(path)?))?;
    }
    for (e, file) in plan.files.iter().zip(&held) {
        let current = file.metadata().with_context(|| c.error(&e.path))?;
        let held = stamp(&e.before) == stamp(&current);
        c.check(
            &e.path,
            held && stamp(&e.before) == stamp(&c.inspect(&e.path)?),
        )?;
    }
    let mut names = Vec::new();
    for e in &plan.files {
        if e.before.mode() & 0o7777 == 0o640 {
            names.push(e.path.strip_prefix(root)?.to_string_lossy().into_owned());
        }
    }
    if apply {
        for (e, file) in plan.files.iter().zip(&held) {
            if e.before.mode() & 0o7777 == 0o640 {
                narrow(file).with_context(|| {
                    format!(
                        "{}; permissions may already be narrowed; retry",
                        c.error(&e.path)
                    )
                })?;
            }
        }
    }
    let changed = if apply { names.clone() } else { Vec::new() };
    let report = json!({"schema":"aegis.own-server.registry-private-repair.v1",
        "action":"repair-registry-private", "dry_run":!apply, "forward_only":true,
        "would_change":names, "changed":changed, "ownership_changed":false});
    Ok(report)
}
pub(super) fn run(dry_run: bool, apply: bool) -> Result<Value> {
    preflight::authorize(dry_run, apply, unsafe { libc::geteuid() })?;
    repair(Path::new("/var/lib/aegis-own"), apply, 0, |_, m| m.uid())
}

#[cfg(test)]
mod tests;
