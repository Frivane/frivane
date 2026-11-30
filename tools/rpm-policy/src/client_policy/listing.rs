//! `semodule --list-modules=full` lines. A foreign column is a refusal.
use crate::{Error, Result};

pub fn parse_modules(text: &str) -> Result<Vec<(u32, String)>> {
    if text.len() > (1 << 20) {
        return Err(Error::Limit);
    }
    let mut rows = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let priority = parts.next().ok_or(Error::Format)?;
        let name = parts.next().ok_or(Error::Format)?;
        let language = parts.next();
        if parts.next().is_some() {
            return Err(Error::Format);
        }
        if let Some(language) = language {
            if !matches!(language, "cil" | "pp") {
                return Err(Error::Format);
            }
        }
        rows.push((priority_of(priority)?, name_of(name)?));
    }
    if rows.len() > 4096 {
        return Err(Error::Limit);
    }
    Ok(rows)
}

fn priority_of(text: &str) -> Result<u32> {
    if text.len() > 5
        || text.starts_with('+')
        || (text.starts_with('0') && text != "0")
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::Format);
    }
    text.parse().map_err(|_| Error::Format)
}

fn name_of(text: &str) -> Result<String> {
    if text.is_empty()
        || text.len() > 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(Error::Format);
    }
    Ok(text.to_string())
}
