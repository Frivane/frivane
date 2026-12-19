use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

pub(super) fn regular(path: &Path) -> Result<(), String> {
    if !path.is_file() || path.is_symlink() {
        return Err(format!("missing or nonregular file: {}", path.display()));
    }
    Ok(())
}

pub(super) fn size(path: &Path) -> Result<u64, String> {
    fs::metadata(path)
        .map(|m| m.len())
        .map_err(|e| io_error(e, path))
}

pub(super) fn read_text(path: &Path, ascii: bool) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| io_error(e, path))?;
    if ascii {
        if let Some(position) = bytes.iter().position(|b| !b.is_ascii()) {
            return Err(format!("'ascii' codec can't decode byte 0x{:02x} in position {position}: ordinal not in range(128)", bytes[position]));
        }
    }
    let text = String::from_utf8(bytes).map_err(|e| {
        let position = e.utf8_error().valid_up_to();
        let length = e
            .utf8_error()
            .error_len()
            .unwrap_or(e.as_bytes().len() - position);
        let reason = if e.utf8_error().error_len().is_none() {
            "unexpected end of data"
        } else if (0xc2..=0xf4).contains(&e.as_bytes()[position]) {
            "invalid continuation byte"
        } else {
            "invalid start byte"
        };
        let detail = if length == 1 {
            format!(
                "byte 0x{:02x} in position {position}",
                e.as_bytes()[position]
            )
        } else {
            format!("bytes in position {position}-{}", position + length - 1)
        };
        format!("'utf-8' codec can't decode {detail}: {reason}")
    })?;
    Ok(text.replace("\r\n", "\n").replace('\r', "\n"))
}

pub(super) fn read_json(path: &Path) -> Result<Value, String> {
    regular(path)?;
    if size(path)? > 1024 * 1024 {
        return Err(format!("oversized manifest: {}", path.display()));
    }
    super::json::parse(&read_text(path, false)?)
}

pub(super) fn io_error(error: std::io::Error, path: &Path) -> String {
    let code = error.raw_os_error().unwrap_or(5);
    let message = error.to_string();
    let message = message.split(" (os error").next().unwrap_or(&message);
    format!("[Errno {code}] {message}: '{}'", path.display())
}

pub(super) fn inventory(
    directory: &Path,
    arch: &str,
    suffix: &str,
    expected: &BTreeSet<String>,
) -> Result<(), String> {
    let mut present = BTreeSet::new();
    // Path.glob учитывал также каталоги и висячие симлинки с таким именем.
    if let Ok(entries) = fs::read_dir(directory) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if (name.starts_with("aegis-") || name.starts_with("frivane-"))
                && name.ends_with(&format!("_{arch}.{suffix}"))
            {
                present.insert(name);
            }
        }
    }
    if &present != expected {
        let difference: Vec<_> = present
            .symmetric_difference(expected)
            .map(|s| python_repr(s))
            .collect();
        let kind = if suffix == "deb" { "files" } else { "sidecars" };
        return Err(format!(
            "extra or missing split DEB {kind}: [{}]",
            difference.join(", ")
        ));
    }
    Ok(())
}

pub(super) fn python_repr(value: &str) -> String {
    let quote = if value.contains('\'') && !value.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut result = String::from(quote);
    for ch in value.chars() {
        match ch {
            '\\' => result.push_str("\\\\"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            c if c == quote => {
                result.push('\\');
                result.push(c);
            }
            c if c.is_control() => result.push_str(&format!("\\x{:02x}", c as u32)),
            c => result.push(c),
        }
    }
    result.push(quote);
    result
}
