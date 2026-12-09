use super::{error, Result};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

pub(super) fn sections(file: &mut File) -> Result<BTreeMap<String, (u64, u64)>> {
    let mut magic = [0; 8];
    if file.read(&mut magic).map_err(error)? != 8 || &magic != b"!<arch>\n" {
        return Err("invalid ar magic".into());
    }
    let mut result = BTreeMap::new();
    loop {
        let mut header = [0; 60];
        let size = file.read(&mut header).map_err(error)?;
        if size == 0 {
            break;
        }
        if size != 60 || &header[58..] != b"`\n" {
            return Err("invalid ar header".into());
        }
        let raw_name = &header[..16];
        if !raw_name.is_ascii() {
            return Err("invalid ar member name".into());
        }
        let name = std::str::from_utf8(raw_name)
            .map_err(error)?
            .trim()
            .trim_end_matches('/');
        let digits = std::str::from_utf8(&header[48..58]).map_err(error)?.trim();
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("invalid ar size".into());
        }
        let size: u64 = digits.parse().map_err(error)?;
        let offset = file.stream_position().map_err(error)?;
        if !["debian-binary", "control.tar.xz", "data.tar.xz"].contains(&name)
            || result.insert(name.to_owned(), (offset, size)).is_some()
        {
            return Err("unexpected or duplicate ar member".into());
        }
        file.seek(SeekFrom::Start(offset + size + size % 2))
            .map_err(error)?;
    }
    if result.len() != 3 {
        return Err("missing required ar member".into());
    }
    Ok(result)
}

pub(super) fn section(file: &mut File, (offset, size): (u64, u64)) -> Result<Vec<u8>> {
    if size != 4 {
        return Err("unsupported DEB format".into());
    }
    file.seek(SeekFrom::Start(offset)).map_err(error)?;
    let mut bytes = vec![];
    file.take(size).read_to_end(&mut bytes).map_err(error)?;
    Ok(bytes)
}

pub(super) fn copy_section(
    file: &mut File,
    (offset, size): (u64, u64),
) -> Result<tempfile::NamedTempFile> {
    file.seek(SeekFrom::Start(offset)).map_err(error)?;
    let mut temporary = tempfile::NamedTempFile::new().map_err(error)?;
    let copied = std::io::copy(&mut file.take(size), &mut temporary).map_err(error)?;
    if copied != size {
        return Err("truncated xz stream".into());
    }
    temporary.flush().map_err(error)?;
    Ok(temporary)
}
