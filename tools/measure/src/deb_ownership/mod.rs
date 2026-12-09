//! Проверка прежнего read-only контракта DEB без интерпретатора Python.
mod ar;
mod numbers;
mod tar;
mod xz;

use std::io::{self, Read};
use std::path::Path;
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, String>;
const MIB: u64 = 1024 * 1024;
const DECODED_LIMIT: u64 = 128 * MIB;

pub fn verify(path: &Path) -> Result<()> {
    if !path.is_file() || path.metadata().map_err(error)?.len() > 512 * MIB {
        return Err("missing or oversized DEB".into());
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut file = std::fs::File::open(path).map_err(error)?;
    let members = ar::sections(&mut file)?;
    let version = ar::section(&mut file, members["debian-binary"])?;
    if version != b"2.0\n" {
        return Err("unsupported DEB format".into());
    }
    for name in ["control.tar.xz", "data.tar.xz"] {
        let section = ar::copy_section(&mut file, members[name])?;
        let mut decoder = xz::Decoder::new(section.path(), deadline)?;
        let mut bounded = BoundedReader::new(&mut decoder, DECODED_LIMIT, deadline);
        let result = tar::verify(&mut bounded, name);
        // Python drains the stream after tar EOF: hidden bytes count as well.
        let result = result.and_then(|()| {
            io::copy(&mut bounded, &mut io::sink()).map_err(error)?;
            Ok(())
        });
        result?;
        decoder.finish()?;
    }
    Ok(())
}

fn error(error: impl std::fmt::Display) -> String {
    error.to_string()
}

struct BoundedReader<R> {
    inner: R,
    remaining: u64,
    limit: u64,
    deadline: Instant,
}

impl<R> BoundedReader<R> {
    fn new(inner: R, limit: u64, deadline: Instant) -> Self {
        Self {
            inner,
            remaining: limit,
            limit,
            deadline,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if Instant::now() >= self.deadline {
            return Err(io::Error::other("verification deadline exceeded"));
        }
        let size = buffer.len().min(self.remaining.saturating_add(1) as usize);
        let count = self.inner.read(&mut buffer[..size])?;
        if count as u64 > self.remaining {
            return Err(io::Error::other(format!(
                "decoded tar stream exceeds {} MiB",
                self.limit / MIB
            )));
        }
        self.remaining -= count as u64;
        Ok(count)
    }
}

#[cfg(test)]
mod tests;
