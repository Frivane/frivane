//! A separate, hash-bound channel keeps the metadata journal at 16 MiB while
//! reading complete producer files up to 512 MiB. No rotation/filtering/truncation.
use super::*;
use std::io::{BufRead, BufReader};

pub(super) fn has_raw(data: &Value) -> bool {
    data.get("export_jsonl").is_some() || data.get("export_file").is_some()
}
pub(super) fn has_privacy(data: &Value) -> bool {
    data.get("process_export_jsonl").is_some() || data.get("process_export_file").is_some()
}

/// Work-specific metadata is separate from the exactly-one raw byte channel.
/// Do not deserialize a second inline-only wrapper in a work adapter: that loses
/// the common file channel (and its hash/size/truncation checks) after a merge.
pub(super) fn raw_with_metadata(data: &Value, metadata: &str) -> Result<Value, &'static str> {
    let object = data.as_object().ok_or("export_input_schema")?;
    if object
        .keys()
        .any(|key| key != "export_jsonl" && key != "export_file" && key != metadata)
        || usize::from(object.contains_key("export_jsonl"))
            + usize::from(object.contains_key("export_file"))
            != 1
    {
        return Err("export_input_schema");
    }
    let mut raw = object.clone();
    raw.remove(metadata);
    Ok(Value::Object(raw))
}

pub(super) fn verify_references(data: &Value) -> Result<(), &'static str> {
    for key in [
        "export_file",
        "process_export_file",
        "privacy_acceptance_file",
    ] {
        if let Some(value) = data.get(key) {
            let a: Artifact = decode(value)?;
            hash_file(&a)?;
        }
    }
    Ok(())
}

pub(super) fn for_each_line(
    data: &Value,
    inline_key: &str,
    file_key: &str,
    mut consume: impl FnMut(&str) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let object = data.as_object().ok_or("export_input_schema")?;
    if object.len() != 1 {
        return Err("export_input_schema");
    }
    if let Some(text) = object.get(inline_key) {
        let text = text.as_str().ok_or("export_input_schema")?;
        if text.is_empty() || text.len() as u64 > MAX_JSON || !text.ends_with('\n') {
            return Err("export_empty_oversized_or_truncated");
        }
        for line in text.split_inclusive('\n') {
            consume(line)?;
        }
        return Ok(());
    }
    let artifact: Artifact = decode(object.get(file_key).ok_or("export_input_schema")?)?;
    if !hash_valid(&artifact.sha256) {
        return Err("invalid_expected_hash");
    }
    let file = File::open(&artifact.path).map_err(|_| "export_file_unreadable")?;
    let metadata = file.metadata().map_err(|_| "export_file_unreadable")?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_BINARY {
        return Err("export_file_size");
    }
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut total = 0u64;
    let mut hasher = Sha256::new();
    loop {
        line.clear();
        let n = (&mut reader)
            .take(MAX_JSON + 1)
            .read_until(b'\n', &mut line)
            .map_err(|_| "export_file_read")?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if n as u64 > MAX_JSON || total > MAX_BINARY || !line.ends_with(b"\n") {
            return Err("export_empty_oversized_or_truncated");
        }
        hasher.update(&line);
        consume(std::str::from_utf8(&line).map_err(|_| "export_file_utf8")?)?;
    }
    if total == 0 || format!("{:x}", hasher.finalize()) != artifact.sha256 {
        return Err("input_hash_mismatch");
    }
    Ok(())
}
