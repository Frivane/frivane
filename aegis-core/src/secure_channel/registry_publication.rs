//! Explicit root-pinned non-root writer / read-only publication role.
//! No ambient group trust, environment pin, or neighboring-key discovery.
use serde::Deserialize;
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

const REGISTRY: &str = "/var/lib/aegis-own-registry/registry.json";
const DESCRIPTOR: &str = "/etc/aegis-own/registry-publication.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    schema: String,
    registry: String,
    writer_uid: u32,
    reader_gid: u32,
}

#[derive(Clone, Copy)]
enum RoleFile {
    Delivered,
    Private,
}

struct Facts {
    uid: u32,
    gid: u32,
    mode: u32,
    nlink: u64,
    regular: bool,
}

impl Binding {
    fn valid(&self) -> bool {
        self.schema == "aegis.own-server.registry-publication.v1"
            && self.registry == REGISTRY
            && self.writer_uid != 0
            && self.reader_gid != 0
    }

    fn writer(&self, uid: u32) -> bool {
        self.valid() && uid == self.writer_uid
    }

    fn parent(&self, uid: u32, gid: u32, mode: u32, directory: bool) -> bool {
        self.valid()
            && directory
            && uid == self.writer_uid
            && gid == self.reader_gid
            && mode == 0o2750
    }

    fn allows(&self, file: &Facts, kind: RoleFile, uid: u32, gid: u32) -> bool {
        let mode = match kind {
            RoleFile::Delivered => 0o640,
            RoleFile::Private => 0o600,
        };
        let privileged_reader = uid == 0 || uid == self.writer_uid;
        self.valid()
            && file.regular
            && file.nlink == 1
            && file.uid == self.writer_uid
            && file.gid == self.reader_gid
            && file.mode == mode
            && (privileged_reader
                || (matches!(kind, RoleFile::Delivered) && gid == self.reader_gid))
    }
}

fn scoped(path: &Path) -> bool {
    path.parent() == Path::new(REGISTRY).parent()
}

fn kind(path: &Path) -> io::Result<RoleFile> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(refused)?;
    match name {
        "registry.json" | "registry.json.floor" | "registry.json.lock" => Ok(RoleFile::Delivered),
        "registry.json.pending" => Ok(RoleFile::Private),
        _ => {
            let id = name
                .strip_prefix("registry.json.enrollment-cancel-")
                .and_then(|s| s.strip_suffix(".json"))
                .ok_or_else(refused)?;
            super::super::validate_device_id(id)?;
            Ok(RoleFile::Private)
        }
    }
}

fn facts(metadata: &Metadata) -> Facts {
    Facts {
        uid: metadata.uid(),
        gid: metadata.gid(),
        mode: metadata.mode() & 0o7777,
        nlink: metadata.nlink(),
        regular: metadata.is_file(),
    }
}

fn root_descriptor_file(file: &Facts) -> bool {
    file.regular && file.uid == 0 && file.nlink == 1 && matches!(file.mode, 0o600 | 0o640 | 0o644)
}

fn root_ancestry(parent: &Path) -> io::Result<()> {
    if parent.canonicalize()? != parent {
        return Err(refused());
    }
    for ancestor in parent.ancestors() {
        let m = fs::symlink_metadata(ancestor)?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(refused());
        }
    }
    Ok(())
}

fn load_binding() -> io::Result<Binding> {
    let path = Path::new(DESCRIPTOR);
    root_ancestry(path.parent().ok_or_else(refused)?)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let before = file.metadata()?;
    if !root_descriptor_file(&facts(&before)) || before.len() > 4096 {
        return Err(refused());
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file).take(4097).read_to_end(&mut bytes)?;
    if bytes.len() > 4096
        || stamp(&before) != stamp(&file.metadata()?)
        || stamp(&before) != stamp(&fs::symlink_metadata(path)?)
    {
        return Err(refused());
    }
    let binding: Binding = serde_json::from_slice(&bytes).map_err(|_| refused())?;
    if !binding.valid() {
        return Err(refused());
    }
    let parent = Path::new(REGISTRY).parent().ok_or_else(refused)?;
    root_ancestry(parent.parent().ok_or_else(refused)?)?;
    let m = fs::symlink_metadata(parent)?;
    if parent.canonicalize()? != parent
        || !binding.parent(m.uid(), m.gid(), m.mode() & 0o7777, m.is_dir())
    {
        return Err(refused());
    }
    Ok(binding)
}

pub(super) fn open(path: &Path, limit: u64) -> io::Result<Option<(File, Metadata)>> {
    if !scoped(path) {
        return Ok(None);
    }
    let role = kind(path)?;
    let binding = load_binding()?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let m = file.metadata()?;
    if m.len() > limit
        || !binding.allows(&facts(&m), role, unsafe { libc::geteuid() }, unsafe {
            libc::getegid()
        })
    {
        return Err(refused());
    }
    Ok(Some((file, m)))
}

pub(super) fn require_writer(path: &Path) -> io::Result<()> {
    if !scoped(path) {
        return Ok(());
    }
    let b = load_binding()?;
    if path != Path::new(REGISTRY) || !b.writer(unsafe { libc::geteuid() }) {
        return Err(refused());
    }
    Ok(())
}

#[cfg(feature = "device-enrollment")]
pub(super) fn read_parent(path: &Path) -> io::Result<std::path::PathBuf> {
    if !scoped(path) {
        return crate::secret_file::trusted_read_parent(path);
    }
    let b = load_binding()?;
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    if path != Path::new(REGISTRY) || (uid != 0 && uid != b.writer_uid && gid != b.reader_gid) {
        return Err(refused());
    }
    Ok(path.parent().ok_or_else(refused)?.to_owned())
}

pub(super) fn writer_lock(path: &Path, m: &Metadata) -> io::Result<bool> {
    if !scoped(path) {
        return Ok(false);
    }
    let b = load_binding()?;
    if path != Path::new(REGISTRY)
        || !b.writer(unsafe { libc::geteuid() })
        || m.uid() != b.writer_uid
        || m.gid() != b.reader_gid
        || !matches!(m.mode() & 0o7777, 0o600 | 0o640)
    {
        return Err(refused());
    }
    Ok(true)
}

struct OutputContext {
    binding: Binding,
    role: RoleFile,
    file: Facts,
    caller: u32,
}

fn output_context(path: &Path, file: &File) -> io::Result<Option<OutputContext>> {
    #[cfg(test)]
    if let Some(context) = tests::fixture_output_context(path, file)? {
        return Ok(Some(context));
    }
    if !scoped(path) {
        return Ok(None);
    }
    let binding = load_binding()?;
    let role = kind(path)?;
    let m = file.metadata()?;
    Ok(Some(OutputContext {
        binding,
        role,
        file: facts(&m),
        caller: unsafe { libc::geteuid() },
    }))
}

pub(super) fn prepare_output(path: &Path, file: &File) -> io::Result<()> {
    let Some(OutputContext {
        binding: b,
        role,
        file: m,
        caller,
    }) = output_context(path, file)?
    else {
        return Ok(());
    };
    if !b.writer(caller)
        || m.uid != b.writer_uid
        || m.gid != b.reader_gid
        || !m.regular
        || m.nlink != 1
        || !matches!(m.mode, 0o600 | 0o640)
    {
        return Err(refused());
    }
    let mode = match role {
        RoleFile::Delivered => 0o640,
        RoleFile::Private => 0o600,
    };
    file.set_permissions(fs::Permissions::from_mode(mode))
}

#[cfg(feature = "device-enrollment")]
pub(super) fn private_owner(path: &Path, owner: u32) -> io::Result<bool> {
    let uid = unsafe { libc::geteuid() };
    if !scoped(path) {
        return Ok(owner == uid);
    }
    let b = load_binding()?;
    Ok(matches!(kind(path)?, RoleFile::Private)
        && owner == b.writer_uid
        && (uid == 0 || uid == b.writer_uid))
}

fn stamp(m: &Metadata) -> (u64, u64, u64, u64, u32, u32, u32, i64, i64, i64, i64) {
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

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "registry publication role/custody refused",
    )
}

#[cfg(test)]
#[path = "registry_publication_tests.rs"]
mod tests;
