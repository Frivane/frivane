use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::path::Path;

pub type Result<T> = io::Result<T>;

pub fn need(ok: bool, reason: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(reason))
    }
}

pub fn sha(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}

pub fn hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn read(path: &Path, max: usize) -> Result<Vec<u8>> {
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = options.open(path)?;
    let before = file.metadata()?;
    need(
        before.is_file() && before.len() > 0 && before.len() <= max as u64,
        "bounded_file",
    )?;
    #[cfg(unix)]
    need(
        before.nlink() == 1 && before.mode() & 0o022 == 0,
        "file_custody",
    )?;
    let mut raw = Vec::new();
    (&mut file).take(max as u64 + 1).read_to_end(&mut raw)?;
    let after = file.metadata()?;
    need(
        raw.len() as u64 == before.len()
            && before.len() == after.len()
            && before.modified()? == after.modified()?,
        "file_changed",
    )?;
    #[cfg(unix)]
    need(
        (
            before.dev(),
            before.ino(),
            before.ctime(),
            before.ctime_nsec(),
        ) == (after.dev(), after.ino(), after.ctime(), after.ctime_nsec()),
        "file_changed",
    )?;
    Ok(raw)
}

pub fn ancestors(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for parent in path.ancestors().skip(1) {
            let row = parent.symlink_metadata()?;
            // SAFETY: getuid has no pointer arguments or side effects.
            need(
                row.is_dir()
                    && (row.uid() == 0 || row.uid() == unsafe { libc::getuid() })
                    && (row.mode() & 0o022 == 0 || row.uid() == 0 && row.mode() & 0o1000 != 0),
                "unsafe_ancestor",
            )?;
        }
    }
    Ok(())
}

pub fn json<T: DeserializeOwned>(raw: &[u8]) -> Result<T> {
    serde_json::from_slice(raw).map_err(|_| io::Error::other("typed_json"))
}

pub fn write(path: &Path, raw: &[u8]) -> Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut out = options.open(path)?;
    out.write_all(raw)?;
    out.sync_all()?;
    std::fs::File::open(path.parent().ok_or_else(|| io::Error::other("parent"))?)?.sync_all()
}

pub fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    write(path, &serde_json::to_vec(value).map_err(io::Error::other)?)
}

pub struct Cursor<'a> {
    pub raw: &'a [u8],
    pub at: usize,
}
impl<'a> Cursor<'a> {
    pub fn new(raw: &'a [u8]) -> Self {
        Self { raw, at: 0 }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(n)
            .filter(|n| *n <= self.raw.len())
            .ok_or_else(|| io::Error::other("truncated"))?;
        let raw = &self.raw[self.at..end];
        self.at = end;
        Ok(raw)
    }
    pub fn number(&mut self, n: usize) -> Result<usize> {
        need(n <= 4, "integer_width")?;
        Ok(self
            .take(n)?
            .iter()
            .fold(0, |n, b| n * 256 + usize::from(*b)))
    }
    pub fn vector(&mut self, n: usize) -> Result<&'a [u8]> {
        let len = self.number(n)?;
        self.take(len)
    }
    pub fn end(&self) -> Result<()> {
        need(self.at == self.raw.len(), "trailing_bytes")
    }
    pub fn varint(&mut self) -> Result<u64> {
        let first = self.take(1)?[0];
        let width = 1usize << (first >> 6);
        let mut n = u64::from(first & 63);
        for byte in self.take(width - 1)? {
            n = n * 256 + u64::from(*byte);
        }
        need(
            width
                == if n < 64 {
                    1
                } else if n < 16384 {
                    2
                } else if n < 1 << 30 {
                    4
                } else {
                    8
                },
            "varint_canonical",
        )?;
        Ok(n)
    }
}
