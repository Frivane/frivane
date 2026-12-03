//! Чтение через общие openat/Root с удержанием всех звеньев и повторной привязкой.
use super::error::{need, refuse, Result};
use crate::files::{generation, openat, Root};
use std::collections::BTreeMap;
use std::fs::{File, Metadata};
use std::io::Read;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::MetadataExt;

const DESCRIPTORS: usize = 8192;

const PATH: i32 = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const READ: i32 = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Stamp {
    generation: (u64, u64, u64, i64, i64, i64, i64),
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
}

fn stamp(meta: &Metadata) -> Stamp {
    Stamp {
        generation: generation(meta),
        mode: meta.mode(),
        uid: meta.uid(),
        gid: meta.gid(),
        links: meta.nlink(),
    }
}

/// Every service may add or drop its own entry here at any time.
const VOLATILE: &str = "/run";

/// The identity, owner and mode of every ancestor hold. Only a volatile one may
/// get or lose other entries; its own leaves, absences and lists stay bound.
fn held(logical: &str, before: &Stamp, now: &Stamp) -> bool {
    let place = |stamp: &Stamp| {
        let (device, inode, ..) = stamp.generation;
        (device, inode, stamp.mode, stamp.uid, stamp.gid)
    };
    before == now || (logical == VOLATILE && place(before) == place(now))
}

fn io<T>(value: std::io::Result<T>) -> Result<T> {
    value.map_err(|_| refuse("reader_io"))
}

struct Directory {
    logical: String,
    file: File,
    before: Stamp,
    names: Option<Vec<String>>,
}

struct Leaf {
    logical: String,
    file: File,
    before: Stamp,
    target: Option<Vec<u8>>,
    digest: Option<String>,
}

/// Конструктор для произвольного корня существует только в unit-тестах.
/// В поставляемом API нет --root и нет делегирования на stdin с «фактами».
pub(crate) struct Reader {
    root: Root,
    descriptors: usize,
    directories: BTreeMap<String, Directory>,
    leaves: Vec<Leaf>,
    authority: (u32, u32),
    absent: Vec<String>,
}

impl Reader {
    pub(crate) fn system() -> Result<Self> {
        Self::with_capacity(DESCRIPTORS)
    }

    // Late PID1 gate reads the mounted root, not the kernel inventory.
    // It keeps one proof for every systemd unit, udev rule and framework
    // file. 1024 was already spent on the Debian 13 cloud image once the
    // client package and nftables were installed, and the parent init then
    // holds the boot. 2048 still fits the initramfs hard limit of 4096
    // after 128 temporary descriptors.
    pub(crate) fn boot() -> Result<Self> {
        Self::with_capacity(2048)
    }

    /// Keep the original namespace anchor as well as the mounted root fd.
    /// Only the two fixed initramfs mount points are accepted, never --root.
    pub(crate) fn mounted(path: &str) -> Result<(Self, Self)> {
        need(matches!(path, "/root" | "/sysroot"), "reader_path")?;
        let mut anchor = Self::boot()?;
        anchor.remember_directory(path)?;
        let (file, _) = io(anchor.root.parent(&format!("{path}/.reader")))?;
        let mut inside = Self::boot()?;
        inside.root = Root::rooted(file);
        Ok((inside, anchor))
    }

    fn with_capacity(descriptors: usize) -> Result<Self> {
        descriptor_limit(descriptors)?;
        Ok(Self {
            root: io(Root::system())?,
            descriptors,
            directories: BTreeMap::new(),
            leaves: Vec::new(),
            authority: (0, 0),
            absent: Vec::new(),
        })
    }

    #[cfg(test)]
    pub(super) fn retained(&self) -> usize {
        self.leaves.len() + self.directories.len()
    }

    #[cfg(test)]
    pub(crate) fn fixture(path: &std::path::Path) -> Self {
        Self {
            root: Root::fixture(path),
            descriptors: DESCRIPTORS,
            directories: BTreeMap::new(),
            leaves: Vec::new(),
            authority: (unsafe { libc::geteuid() }, unsafe { libc::getegid() }),
            absent: Vec::new(),
        }
    }

    fn ancestry(&mut self, path: &str) -> Result<(File, String)> {
        need(
            self.leaves.len() + self.directories.len() < self.descriptors,
            "reader_descriptor_bound",
        )?;
        let parts = components(path)?;
        let mut prefix = String::new();
        self.remember_directory("/")?;
        for part in &parts[..parts.len() - 1] {
            prefix.push('/');
            prefix.push_str(part);
            self.remember_directory(&prefix)?;
        }
        need(
            self.leaves.len() + self.directories.len() < self.descriptors,
            "reader_descriptor_bound",
        )?;
        let (parent, leaf) = io(self.root.parent(path))?;
        Ok((parent, leaf.to_owned()))
    }

    fn remember_directory(&mut self, logical: &str) -> Result<()> {
        let marker = if logical == "/" {
            "/.reader".to_owned()
        } else {
            format!("{logical}/.reader")
        };
        let (file, _) = io(self.root.parent(&marker))?;
        let before = stamp(&io(file.metadata())?);
        if let Some(saved) = self.directories.get(logical) {
            need(
                held(logical, &saved.before, &before)
                    && held(logical, &saved.before, &stamp(&io(saved.file.metadata())?)),
                "reader_ancestry_changed",
            )?;
            return Ok(());
        }
        need(
            self.leaves.len() + self.directories.len() < self.descriptors,
            "reader_descriptor_bound",
        )?;
        self.directories.insert(
            logical.to_owned(),
            Directory {
                logical: marker,
                file,
                before,
                names: None,
            },
        );
        Ok(())
    }

    pub(crate) fn read(&mut self, path: &str, maximum: u64, mode: u32) -> Result<Vec<u8>> {
        self.ancestry(path)?;
        let file = io(self.root.open_mode(path, mode))?;
        let before = stamp(&io(file.metadata())?);
        need(before.generation.2 <= maximum, "reader_size")?;
        let mut bytes = Vec::new();
        io((&file).take(maximum + 1).read_to_end(&mut bytes))?;
        #[cfg(test)]
        tests::after_read();
        need(bytes.len() as u64 == before.generation.2, "reader_size")?;
        self.leaves.push(Leaf {
            logical: path.into(),
            file,
            before,
            target: None,
            digest: Some(super::sources::digest(&bytes)),
        });
        self.revalidate_leaves(self.leaves.len() - 1)?;
        Ok(bytes)
    }

    /// Издательская группа ссылок закрыта полным набором имён одного пакета.
    pub(crate) fn read_group(
        &mut self,
        paths: &[String],
        path: &str,
        maximum: u64,
        mode: u32,
    ) -> Result<Vec<u8>> {
        need(
            paths
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == paths.len()
                && !paths.is_empty()
                && paths.len() <= 32
                && paths.iter().any(|name| name == path),
            "reader_hardlink",
        )?;
        let (parent, leaf) = self.ancestry(path)?;
        let file = io(openat(parent.as_raw_fd(), &leaf, READ))?;
        let meta = io(file.metadata())?;
        need(
            meta.is_file()
                && (meta.uid(), meta.gid()) == self.authority
                && meta.mode() & 0o7777 == mode
                && meta.nlink() >= 1,
            "reader_metadata",
        )?;
        if meta.nlink() == 1 {
            return self.read(path, maximum, mode);
        }
        need(meta.nlink() as usize == paths.len(), "reader_hardlink")?;
        let before = stamp(&meta);
        let first = self.leaves.len();
        for name in paths {
            let (parent, leaf) = self.ancestry(name)?;
            let member = io(openat(parent.as_raw_fd(), &leaf, READ))?;
            need(stamp(&io(member.metadata())?) == before, "reader_hardlink")?;
            self.leaves.push(Leaf {
                logical: name.clone(),
                digest: Some(file_digest(&member, maximum)?),
                file: member,
                before: before.clone(),
                target: None,
            });
        }
        need(meta.size() <= maximum, "reader_size")?;
        let mut bytes = Vec::new();
        io((&file).take(maximum + 1).read_to_end(&mut bytes))?;
        need(bytes.len() as u64 == meta.size(), "reader_size")?;
        self.revalidate_leaves(first)?;
        Ok(bytes)
    }

    pub(crate) fn read_any_mode(&mut self, path: &str, maximum: u64) -> Result<(Vec<u8>, u32)> {
        let (parent, leaf) = self.ancestry(path)?;
        let file = io(openat(parent.as_raw_fd(), &leaf, READ))?;
        let meta = io(file.metadata())?;
        need(
            meta.is_file()
                && (meta.uid(), meta.gid()) == self.authority
                && meta.nlink() == 1
                && meta.mode() & 0o022 == 0,
            "reader_metadata",
        )?;
        let mode = meta.mode() & 0o7777;
        let before = stamp(&meta);
        need(meta.size() <= maximum, "reader_size")?;
        let mut bytes = Vec::new();
        io((&file).take(maximum + 1).read_to_end(&mut bytes))?;
        need(bytes.len() as u64 == meta.size(), "reader_size")?;
        self.leaves.push(Leaf {
            logical: path.into(),
            file,
            before,
            target: None,
            digest: Some(super::sources::digest(&bytes)),
        });
        self.revalidate_leaves(self.leaves.len() - 1)?;
        Ok((bytes, mode))
    }

    pub(crate) fn alias(&mut self, path: &str) -> Result<Option<Vec<u8>>> {
        let (parent, leaf) = self.ancestry(path)?;
        let file = io(openat(parent.as_raw_fd(), &leaf, PATH))?;
        if !io(file.metadata())?.file_type().is_symlink() {
            return Ok(None);
        }
        let target = link_body(file.as_raw_fd())?;
        self.link(path, &target)?;
        Ok(Some(target))
    }

    pub(crate) fn link(&mut self, path: &str, expected: &[u8]) -> Result<()> {
        let (parent, leaf) = self.ancestry(path)?;
        let file = io(openat(parent.as_raw_fd(), &leaf, PATH))?;
        let meta = io(file.metadata())?;
        need(
            meta.file_type().is_symlink()
                && (meta.uid(), meta.gid()) == self.authority
                && meta.nlink() == 1
                && meta.mode() & 0o7777 == 0o777,
            "reader_alias",
        )?;
        need(link_body(file.as_raw_fd())? == expected, "reader_alias")?;
        self.leaves.push(Leaf {
            logical: path.into(),
            file,
            before: stamp(&meta),
            target: Some(expected.to_vec()),
            digest: None,
        });
        self.revalidate_leaves(self.leaves.len() - 1)
    }

    pub(crate) fn absent(&mut self, path: &str) -> Result<bool> {
        need(
            self.leaves.len() + self.directories.len() < self.descriptors,
            "reader_descriptor_bound",
        )?;
        let parts = components(path)?;
        let mut prefix = String::new();
        self.remember_directory("/")?;
        for (index, part) in parts.iter().enumerate() {
            let candidate = format!("{prefix}/{part}");
            let (parent, leaf) = io(self.root.parent(&candidate))?;
            match openat(parent.as_raw_fd(), leaf, PATH) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    self.absent.push(candidate);
                    return Ok(true);
                }
                Err(_) => return Err(refuse("reader_io")),
                Ok(file) if index + 1 == parts.len() => {
                    drop(file);
                    return Ok(false);
                }
                Ok(file) => {
                    io(self.root.trusted(&io(file.metadata())?, true))?;
                    self.remember_directory(&candidate)?;
                }
            }
            prefix = candidate;
        }
        Err(refuse("reader_path"))
    }

    pub(crate) fn names(&mut self, path: &str) -> Result<Option<Vec<String>>> {
        if self.absent(path)? {
            return Ok(None);
        }
        self.remember_directory(path)?;
        let mut names = io(self.root.names(path))?;
        names.retain(|name| name != "." && name != "..");
        need(names.len() <= 4096, "reader_directory_bound")?;
        names.sort();
        let saved = self
            .directories
            .get_mut(path)
            .ok_or_else(|| refuse("reader_path"))?;
        if let Some(before) = &saved.names {
            need(before == &names, "reader_directory_changed")?;
        }
        saved.names = Some(names.clone());
        Ok(Some(names))
    }

    pub(crate) fn revalidate(&self) -> Result<()> {
        for (logical, saved) in &self.directories {
            let (named, _) = io(self.root.parent(&saved.logical))?;
            need(
                held(logical, &saved.before, &stamp(&io(saved.file.metadata())?))
                    && held(logical, &saved.before, &stamp(&io(named.metadata())?)),
                "reader_ancestry_changed",
            )?;
        }
        for path in &self.absent {
            let (parent, name) = io(self.root.parent(path))?;
            need(
                matches!(openat(parent.as_raw_fd(), name, PATH), Err(error)
                if error.kind() == std::io::ErrorKind::NotFound),
                "reader_absence_changed",
            )?;
        }
        for saved in self
            .directories
            .values()
            .filter(|saved| saved.names.is_some())
        {
            let path = saved.logical.strip_suffix("/.reader").unwrap_or("/");
            let mut names = io(self.root.names(path))?;
            names.retain(|name| name != "." && name != "..");
            names.sort();
            need(Some(names) == saved.names, "reader_directory_changed")?;
        }
        self.revalidate_leaves(0)
    }

    /// Opaque generation identity, without exporting any configuration bytes.
    pub(crate) fn proof_digest(&self) -> String {
        let mut raw = String::new();
        for (path, saved) in &self.directories {
            raw.push_str(&format!(
                "dir:{path:?}:{:?}:{:?}\n",
                saved.before, saved.names
            ));
        }
        for saved in &self.leaves {
            raw.push_str(&format!(
                "leaf:{:?}:{:?}:{:?}:{:?}\n",
                saved.logical, saved.before, saved.target, saved.digest
            ));
        }
        raw.push_str(&format!("absent:{:?}\n", self.absent));
        super::sources::digest(raw.as_bytes())
    }

    // Each read rebinds its own leaves immediately. Full boundaries above still
    // rehash every retained fd, ancestry, absence and complete directory listing.
    fn revalidate_leaves(&self, first: usize) -> Result<()> {
        for leaf in &self.leaves[first..] {
            let (parent, name) = io(self.root.parent(&leaf.logical))?;
            let named = io(openat(parent.as_raw_fd(), name, PATH))?;
            need(
                stamp(&io(leaf.file.metadata())?) == leaf.before
                    && stamp(&io(named.metadata())?) == leaf.before,
                "reader_leaf_changed",
            )?;
            if let Some(digest) = &leaf.digest {
                need(
                    file_digest(&leaf.file, leaf.before.generation.2)? == *digest,
                    "reader_bytes_changed",
                )?;
            }
            if let Some(target) = &leaf.target {
                need(
                    link_body(named.as_raw_fd())? == *target,
                    "reader_alias_changed",
                )?;
            }
        }
        Ok(())
    }

    pub(crate) fn checked_file(&mut self, path: &str, mode: u32) -> Result<File> {
        self.ancestry(path)?;
        let file = io(self.root.open_mode(path, mode))?;
        let before = stamp(&io(file.metadata())?);
        self.leaves.push(Leaf {
            logical: path.into(),
            file: io(file.try_clone())?,
            digest: Some(file_digest(&file, before.generation.2)?),
            before,
            target: None,
        });
        self.revalidate_leaves(self.leaves.len() - 1)?;
        Ok(file)
    }
}

fn required_limit(
    current: libc::rlim_t,
    hard: libc::rlim_t,
    descriptors: usize,
) -> Result<libc::rlim_t> {
    let required = (descriptors + 128) as libc::rlim_t;
    need(hard >= required, "reader_descriptor_limit")?;
    Ok(current.max(required))
}

fn descriptor_limit(descriptors: usize) -> Result<()> {
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0,
        "reader_descriptor_limit",
    )?;
    let soft = required_limit(limit.rlim_cur, limit.rlim_max, descriptors)?;
    if soft != limit.rlim_cur {
        limit.rlim_cur = soft;
        need(
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } == 0,
            "reader_descriptor_limit",
        )?;
    }
    Ok(())
}

fn file_digest(file: &File, maximum: u64) -> Result<String> {
    #[cfg(test)]
    tests::count_digest();
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::FileExt;
    let mut digest = Sha256::new();
    let mut offset = 0;
    let mut buffer = [0; 65536];
    loop {
        let size = io(file.read_at(&mut buffer, offset))?;
        if size == 0 {
            break;
        }
        offset += size as u64;
        need(offset <= maximum, "reader_size")?;
        digest.update(&buffer[..size]);
    }
    need(offset == maximum, "reader_size")?;
    Ok(format!("{:x}", digest.finalize()))
}

fn components(path: &str) -> Result<Vec<&str>> {
    need(path.starts_with('/') && path.len() <= 4096, "reader_path")?;
    let parts: Vec<_> = path[1..].split('/').collect();
    need(
        !parts.is_empty()
            && parts.len() <= 32
            && parts.iter().all(|part| {
                !part.is_empty() && *part != "." && *part != ".." && !part.as_bytes().contains(&0)
            }),
        "reader_path",
    )?;
    Ok(parts)
}

fn link_body(fd: RawFd) -> Result<Vec<u8>> {
    let mut buffer = vec![0; 4097];
    let size =
        unsafe { libc::readlinkat(fd, c"".as_ptr(), buffer.as_mut_ptr().cast(), buffer.len()) };
    need(size > 0 && size <= 4096, "reader_alias")?;
    buffer.truncate(size as usize);
    Ok(buffer)
}

#[cfg(test)]
#[path = "tests/reader_tests.rs"]
mod tests;
