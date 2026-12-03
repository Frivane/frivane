use super::{need, Result, PACKAGES};
use std::collections::{BTreeMap, BTreeSet};

/// Parse the trusted dpkg status database, never interpret dpkg-query rc=1 as absence.
/// Missing records and explicit not-installed records are distinguished in receipts.
pub(super) fn states(raw: &[u8]) -> Result<BTreeMap<String, String>> {
    need(
        raw.len() <= 32 << 20 && !raw.contains(&0) && !raw.contains(&b'\r'),
        "dpkg_encoding",
    )?;
    let text = std::str::from_utf8(raw).map_err(|_| "dpkg_encoding")?;
    need(raw.is_empty() || raw.ends_with(b"\n"), "dpkg_truncated")?;
    let mut result = BTreeMap::new();
    let mut all = BTreeSet::new();
    for record in text.split("\n\n").filter(|part| !part.trim().is_empty()) {
        let mut fields = BTreeMap::new();
        let mut prior = None;
        for line in record.lines() {
            if line.starts_with([' ', '\t']) {
                need(
                    prior.is_some()
                        && !matches!(prior, Some("Package" | "Status" | "Architecture")),
                    "dpkg_continuation",
                )?;
                continue;
            }
            let (key, value) = line.split_once(':').ok_or("dpkg_field")?;
            let value = value.strip_prefix(' ').unwrap_or(value);
            need(
                !key.is_empty()
                    && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && fields.insert(key, value).is_none(),
                "dpkg_field",
            )?;
            prior = Some(key);
        }
        let name = *fields.get("Package").ok_or("dpkg_package")?;
        need(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b)),
            "dpkg_package",
        )?;
        let architecture = fields.get("Architecture").copied().unwrap_or("");
        need(all.insert((name, architecture)), "dpkg_duplicate_package")?;
        let status = *fields.get("Status").ok_or("dpkg_status")?;
        let words: Vec<_> = status.split(' ').collect();
        need(
            words.len() == 3
                && ["unknown", "install", "hold", "deinstall", "purge"].contains(&words[0])
                && ["ok", "reinstreq"].contains(&words[1])
                && [
                    "not-installed",
                    "config-files",
                    "half-installed",
                    "unpacked",
                    "half-configured",
                    "triggers-awaited",
                    "triggers-pending",
                    "installed",
                ]
                .contains(&words[2]),
            "dpkg_status",
        )?;
        if PACKAGES.contains(&name) {
            need(!result.contains_key(name), "dpkg_cloud_multiarch")?;
            result.insert(name.to_owned(), status.to_owned());
        }
    }
    for name in PACKAGES {
        result
            .entry(name.into())
            .or_insert_with(|| "absent_record".into());
    }
    Ok(result)
}

pub(super) fn absent(states: &BTreeMap<String, String>) -> Result<()> {
    need(states.len() == PACKAGES.len(), "dpkg_package_set")?;
    for name in PACKAGES {
        let status = states.get(name).ok_or("dpkg_package_set")?;
        if status == "absent_record" {
            continue;
        }
        let words: Vec<_> = status.split(' ').collect();
        need(
            words.len() == 3
                && ["unknown", "install", "deinstall", "purge"].contains(&words[0])
                && words[1] == "ok"
                && words[2] == "not-installed",
            "cloud_package_present",
        )?;
    }
    Ok(())
}
