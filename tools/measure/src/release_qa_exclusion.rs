//! Release composition checks at the actual inventory walker boundary.
use std::{fs::File, io::Read, path::Path};

#[path = "../../../aegis-provision/src/qa_binary_marker.rs"]
mod marker;

pub(super) fn entry(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if matches!(
        name,
        "aegis-client-wire" | "qa-client-wire" | "aegis-client-wire.exe" | "qa-client-wire.exe"
    ) {
        return Err("QA wire target cannot appear in release inventory".into());
    }
    if !path.is_file() {
        return Ok(());
    }
    let mut file = File::open(path)?;
    let mut tail = Vec::new();
    let mut chunk = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > 2 * 1024 * 1024 * 1024 {
            return Err("release QA exclusion input exceeds 2GiB".into());
        }
        tail.extend_from_slice(&chunk[..n]);
        if marker::contains_qa_wire(&tail) {
            return Err(
                "QA wire executable bytes cannot be shipped, including renamed binaries".into(),
            );
        }
        let keep = tail.len().saturating_sub(marker::TAG_LEN - 1);
        tail.drain(..keep);
    }
    Ok(())
}

#[cfg(test)]
#[path = "release_qa_exclusion_tests.rs"]
mod tests;
