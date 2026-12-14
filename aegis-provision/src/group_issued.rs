//! Owner side, per group: one group command at a time, and the highest list
//! revisions this center has signed.
//!
//! A revision is reserved here, synced to disk, before its lists are saved or
//! sent to any host. A rerun from an older `--from` would compute the same
//! next revision with other contents (another time, another member set);
//! hosts refuse a second document under a revision they hold, and the group
//! would split. The reservation refuses that rerun instead: the run that
//! signed the revision is finished from its own saved `--out`.
//!
//! The reservation carries the signed plan itself (the files the command
//! writes to its `--out`) in the same atomic write, so no reserved revision is
//! ever left without its bytes: when saving `--out` fails or the command dies
//! before it, `group recover` writes that plan out and the run is finished
//! from there. The plan is dropped once `--out` holds it.
use crate::group_install::GroupError;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

fn fail(what: impl std::fmt::Display) -> GroupError {
    GroupError(what.to_string())
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Floor {
    server_list: u64,
    device_list: u64,
    /// The signed plan of the latest revision while `--out` does not hold it:
    /// relative file name and base64 bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<Vec<(String, String)>>,
}

/// A file a command writes to its `--out`: relative name and bytes.
pub type OutFile = (String, Vec<u8>);

/// `server-list.json`, `ca/fleet-ca-….pem`, `invitation-….json`: one or two
/// plain components, no dot files.
fn out_name_ok(name: &str) -> bool {
    let parts: Vec<&str> = name.split('/').collect();
    parts.len() <= 2
        && parts.iter().all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

/// Writes `files` into the new directory `dir` (made here), each file 0600
/// and synced, then the directories. Sub-directories come first so a file is
/// never written before its directory exists.
pub fn write_files(dir: &Path, files: &[OutFile]) -> Result<(), GroupError> {
    let mut made = Vec::new();
    for (name, _) in files {
        if !out_name_ok(name) {
            return Err(fail(format!("unexpected file name {name}")));
        }
        if let Some((sub, _)) = name.split_once('/') {
            if !made.contains(&sub) {
                std::fs::create_dir(dir.join(sub)).map_err(|e| fail(format!("{sub}: {e}")))?;
                made.push(sub);
            }
        }
    }
    for (name, bytes) in files {
        let path = dir.join(name);
        aegis_core::secret_file::write_private_new(&path, bytes)
            .map_err(|e| fail(format!("{}: {e}", path.display())))?;
    }
    // The parent too: the entry of `dir` must be on disk before the plan is
    // dropped from the reservation.
    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    for sub in made
        .iter()
        .map(|sub| dir.join(sub))
        .chain([dir.to_path_buf(), parent])
    {
        File::open(&sub)
            .and_then(|d| d.sync_all())
            .map_err(|e| fail(format!("{}: {e}", sub.display())))?;
    }
    Ok(())
}

/// Held for the whole command; dropping it releases the group's lock.
pub struct Issued {
    _lock: File,
    directory: PathBuf,
    path: PathBuf,
    floor: Floor,
}

impl Issued {
    /// Takes the group's lock in the owner directory (refused while another
    /// command holds it) and reads the signed revisions.
    pub fn lock(directory: &Path, group: &str) -> Result<Self, GroupError> {
        if group.is_empty()
            || !group
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(fail("group id"));
        }
        let lock_path = directory.join(format!("group-{group}.lock"));
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)
            .map_err(|e| fail(format!("{}: {e}", lock_path.display())))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(fail("another group command runs for this group"))
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(fail(format!("{}: {e}", lock_path.display())))
            }
        }
        let path = directory.join(format!("group-{group}.issued"));
        let floor = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|_| fail(format!("{}: unreadable", path.display())))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Floor::default(),
            Err(error) => return Err(fail(format!("{}: {error}", path.display()))),
        };
        Ok(Self {
            _lock: lock,
            directory: directory.to_path_buf(),
            path,
            floor,
        })
    }

    /// The highest signed revisions `(server list, device list)`; `(0, 0)`
    /// before the first install.
    pub fn latest(&self) -> (u64, u64) {
        (self.floor.server_list, self.floor.device_list)
    }

    /// Refuses while a signed plan waits for `group recover`.
    pub fn check_saved(&self, group: &str) -> Result<(), GroupError> {
        if self.floor.pending.is_some() {
            return Err(fail(format!(
                "lists revision {}/{} of this group were signed but not saved to an --out; \
                 write them with `group recover --group {group} --out <new dir>` and finish \
                 from that directory (`group distribute`, `group remove --resume`)",
                self.floor.server_list, self.floor.device_list
            )));
        }
        Ok(())
    }

    /// A signed plan waits for `group recover`.
    pub fn pending(&self) -> bool {
        self.floor.pending.is_some()
    }

    /// `remove --resume` finishes the latest signed run only: lists of an
    /// older revision would be confirmed by hosts that already hold newer
    /// ones, and a member of the newer list could be wiped.
    pub fn check_resume(&self, group: &str, from: (u64, u64)) -> Result<(), GroupError> {
        self.check_saved(group)?;
        if from != self.latest() {
            return Err(fail(format!(
                "--resume finishes the latest signed lists ({}/{}); --from holds {}/{}",
                self.floor.server_list, self.floor.device_list, from.0, from.1
            )));
        }
        Ok(())
    }

    /// Records that these revisions are signed now, together with their
    /// plan `files`. Both must be above every revision signed before; the
    /// record is on disk when this returns.
    pub fn reserve(
        &mut self,
        server_list: u64,
        device_list: u64,
        files: &[OutFile],
    ) -> Result<(), GroupError> {
        if self.floor.pending.is_some() {
            return Err(fail("a signed plan waits for `group recover`"));
        }
        if files.iter().any(|(name, _)| !out_name_ok(name)) {
            return Err(fail("unexpected plan file name"));
        }
        if server_list <= self.floor.server_list || device_list <= self.floor.device_list {
            return Err(fail(format!(
                "lists revision {server_list}/{device_list} was already signed for this group \
                 (latest {}/{}); finish that run from its --out with `group distribute`, or \
                 start from its lists",
                self.floor.server_list, self.floor.device_list
            )));
        }
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let next = Floor {
            server_list,
            device_list,
            pending: Some(
                files
                    .iter()
                    .map(|(name, bytes)| (name.clone(), b64.encode(bytes)))
                    .collect(),
            ),
        };
        self.write(next)
    }

    /// `--out` holds the plan now; it is dropped from the record.
    pub fn saved(&mut self) -> Result<(), GroupError> {
        let next = Floor {
            pending: None,
            ..self.floor.clone()
        };
        self.write(next)
    }

    /// Writes the signed plan that `--out` never got into the new directory
    /// `out`, then drops it from the record. Returns the file names.
    pub fn recover(&mut self, out: &Path) -> Result<Vec<String>, GroupError> {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let Some(pending) = &self.floor.pending else {
            return Err(fail(
                "no signed plan waits here; every --out holds its lists",
            ));
        };
        let files = pending
            .iter()
            .map(|(name, text)| {
                b64.decode(text)
                    .map(|bytes| (name.clone(), bytes))
                    .map_err(|_| fail("issued: plan unreadable"))
            })
            .collect::<Result<Vec<OutFile>, _>>()?;
        std::fs::create_dir(out).map_err(|e| fail(format!("out: {e}")))?;
        write_files(out, &files)?;
        self.saved()?;
        Ok(files.into_iter().map(|(name, _)| name).collect())
    }

    fn write(&mut self, next: Floor) -> Result<(), GroupError> {
        let bytes = serde_json::to_vec(&next).map_err(|_| fail("issued"))?;
        let tmp = self.path.with_extension("issued.tmp");
        match std::fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(fail(format!("{}: {error}", tmp.display()))),
        }
        aegis_core::secret_file::write_private_new(&tmp, &bytes)
            .map_err(|e| fail(format!("{}: {e}", tmp.display())))?;
        std::fs::rename(&tmp, &self.path)
            .map_err(|e| fail(format!("{}: {e}", self.path.display())))?;
        File::open(&self.directory)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| fail(format!("{}: {e}", self.directory.display())))?;
        self.floor = next;
        Ok(())
    }
}

#[cfg(test)]
#[path = "group_issued_tests.rs"]
mod tests;

/// The command that finishes an install whose hosts are missing their lists.
/// While the plan waits in the reservation (saving `--out` failed), `--out`
/// has no lists: the plan is written to a new directory first.
pub fn retry_distribute_hint(
    directory: &Path,
    group: &str,
    hosts: &Path,
    out: &Path,
    only: &[&str],
    plan_waits: bool,
) -> String {
    let only: String = only.iter().map(|id| format!(" --only {id}")).collect();
    let base = format!("aegis-provision group --directory {}", directory.display());
    if plan_waits {
        format!(
            "{base} recover --group {group} --out <new dir> && {base} distribute --group {group} --hosts {} --from <new dir>{only}",
            hosts.display()
        )
    } else {
        format!(
            "{base} distribute --group {group} --hosts {} --from {}{only}",
            hosts.display(),
            out.display()
        )
    }
}
