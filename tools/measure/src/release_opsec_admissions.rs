//! Owner-reviewed places for one release archive.
//!
//! A record admits nothing unless `owner_decision` is exactly `2026-11-25`.
//! Text members are admitted by path, digest, class and count. The client
//! program is admitted by the exact original phrase. Machine-code bytes are
//! accepted only for class `gfw`, only as hex, and only with a comment.
//! A phrase or machine record may name `architectures`. Without that field
//! the record applies to both archives. The archive architecture is the
//! caller's argument, never a guess from the file name.

use std::collections::BTreeSet;
use std::path::{Component, Path};
use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const SCHEMA: &str = "aegis_release_opsec_reviewed_places_v1";
const OWNER_DECISION: &str = "2026-11-25";
const PROGRAM_PATH: &str = "bin/aegis-client";
const MAX_COUNT: u64 = 1_000_000;
const MAX_PHRASE: usize = 16_384;
const MAX_COMMENT: usize = 400;
const ARCHITECTURES: &[&str] = &["aarch64", "x86_64"];

#[derive(Clone)]
pub struct ReviewedPlaces {
    files: Vec<FilePlace>,
    phrases: Vec<PhrasePlace>,
    machine: Vec<MachinePlace>,
    paths: BTreeSet<String>,
}

#[derive(Clone)]
struct FilePlace {
    path: String,
    sha256: String,
    class: String,
    count: u64,
}

#[derive(Clone)]
struct PhrasePlace {
    path: String,
    class: String,
    text: Vec<u8>,
    count: u64,
    architectures: Option<Vec<String>>,
}

#[derive(Clone)]
struct MachinePlace {
    path: String,
    class: String,
    bytes: Vec<u8>,
    count: u64,
    architectures: Option<Vec<String>>,
}

pub(super) struct ReviewState {
    pub enforced: bool,
    pub errors: Vec<Value>,
}

impl ReviewState {
    pub(super) fn idle() -> Self {
        Self {
            enforced: false,
            errors: Vec::new(),
        }
    }
}

pub(super) struct AdmissionDecision {
    pub state: ReviewState,
    pub covered: BTreeSet<(String, String)>,
}

pub(super) struct ObservedMember {
    pub label: String,
    pub path: String,
    pub sha256: String,
    pub bytes: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    schema: String,
    owner_decision: String,
    files: Vec<FileRow>,
    phrases: Vec<PhraseRow>,
    machine_bytes: Vec<MachineRow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRow {
    path: String,
    sha256: String,
    class: String,
    count: u64,
    owner_decision: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PhraseRow {
    path: String,
    class: String,
    text: String,
    count: u64,
    #[serde(default, deserialize_with = "architectures_if_present")]
    architectures: Option<Vec<String>>,
    owner_decision: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MachineRow {
    path: String,
    class: String,
    hex: String,
    count: u64,
    comment: String,
    #[serde(default, deserialize_with = "architectures_if_present")]
    architectures: Option<Vec<String>>,
    owner_decision: String,
}

fn architectures_if_present<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Vec::<String>::deserialize(deserializer)?))
}

pub(super) fn builtin() -> Result<&'static ReviewedPlaces, String> {
    static CELL: OnceLock<Result<ReviewedPlaces, String>> = OnceLock::new();
    match CELL.get_or_init(|| parse_reviewed(include_str!("release_opsec_admissions.json"))) {
        Ok(list) => Ok(list),
        Err(err) => Err(err.clone()),
    }
}

pub(super) fn parse_reviewed(text: &str) -> Result<ReviewedPlaces, String> {
    let document: Document = serde_json::from_str(text)
        .map_err(|_| "reviewed place list is not the expected document".to_owned())?;
    if document.schema != SCHEMA {
        return Err("reviewed place schema".into());
    }
    if document.owner_decision != OWNER_DECISION {
        return Err("reviewed place owner_decision".into());
    }
    if document.files.len() > 64 || document.phrases.len() > 256 || document.machine_bytes.len() > 8
    {
        return Err("reviewed place list bounds".into());
    }
    let files = document
        .files
        .iter()
        .map(validate_file)
        .collect::<Result<Vec<_>, _>>()?;
    let phrases = document
        .phrases
        .iter()
        .map(validate_phrase)
        .collect::<Result<Vec<_>, _>>()?;
    let machine = document
        .machine_bytes
        .iter()
        .map(validate_machine)
        .collect::<Result<Vec<_>, _>>()?;
    reject_duplicates(&files, &phrases, &machine)?;
    let mut paths = BTreeSet::new();
    paths.extend(files.iter().map(|item| item.path.clone()));
    paths.extend(phrases.iter().map(|item| item.path.clone()));
    paths.extend(machine.iter().map(|item| item.path.clone()));
    Ok(ReviewedPlaces {
        files,
        phrases,
        machine,
        paths,
    })
}

fn validate_file(row: &FileRow) -> Result<FilePlace, String> {
    check_owner(&row.owner_decision)?;
    check_count(row.count)?;
    check_class(&row.class)?;
    check_text_path(&row.path)?;
    if !is_sha256(&row.sha256) {
        return Err("reviewed place sha256".into());
    }
    Ok(FilePlace {
        path: row.path.clone(),
        sha256: row.sha256.clone(),
        class: row.class.clone(),
        count: row.count,
    })
}

fn validate_phrase(row: &PhraseRow) -> Result<PhrasePlace, String> {
    check_owner(&row.owner_decision)?;
    check_count(row.count)?;
    check_class(&row.class)?;
    check_program_path(&row.path)?;
    if row.text.is_empty()
        || row.text.len() > MAX_PHRASE
        || row
            .text
            .bytes()
            .any(|byte| byte == 0 || byte == b'\n' || byte == b'\r')
    {
        return Err("reviewed place phrase".into());
    }
    Ok(PhrasePlace {
        path: row.path.clone(),
        class: row.class.clone(),
        text: row.text.as_bytes().to_vec(),
        count: row.count,
        architectures: check_architectures(row.architectures.as_deref())?,
    })
}

fn validate_machine(row: &MachineRow) -> Result<MachinePlace, String> {
    check_owner(&row.owner_decision)?;
    check_count(row.count)?;
    check_program_path(&row.path)?;
    if row.class != "gfw" {
        return Err("reviewed place machine class".into());
    }
    if row.comment.trim().is_empty()
        || row.comment.len() > MAX_COMMENT
        || row.comment.contains('\0')
    {
        return Err("reviewed place machine comment".into());
    }
    let bytes = decode_hex(&row.hex).ok_or_else(|| "reviewed place machine bytes".to_owned())?;
    Ok(MachinePlace {
        path: row.path.clone(),
        class: row.class.clone(),
        bytes,
        count: row.count,
        architectures: check_architectures(row.architectures.as_deref())?,
    })
}

fn reject_duplicates(
    files: &[FilePlace],
    phrases: &[PhrasePlace],
    machine: &[MachinePlace],
) -> Result<(), String> {
    let mut file_keys = BTreeSet::new();
    for item in files {
        if !file_keys.insert((item.path.clone(), item.class.clone())) {
            return Err("reviewed place duplicate".into());
        }
    }
    let mut phrase_keys = BTreeSet::new();
    for item in phrases {
        if !phrase_keys.insert((item.path.clone(), item.class.clone(), item.text.clone())) {
            return Err("reviewed place duplicate".into());
        }
    }
    let mut machine_keys = BTreeSet::new();
    for item in machine {
        if !machine_keys.insert((item.path.clone(), item.class.clone(), item.bytes.clone())) {
            return Err("reviewed place duplicate".into());
        }
    }
    Ok(())
}

pub(super) fn known_architecture(value: &str) -> bool {
    ARCHITECTURES.contains(&value)
}

fn check_architectures(value: Option<&[String]>) -> Result<Option<Vec<String>>, String> {
    let Some(items) = value else {
        return Ok(None);
    };
    if items.is_empty() || items.len() > ARCHITECTURES.len() {
        return Err("reviewed place architecture".into());
    }
    let mut seen = BTreeSet::new();
    for item in items {
        if !known_architecture(item) || !seen.insert(item.as_str()) {
            return Err("reviewed place architecture".into());
        }
    }
    Ok(Some(items.to_vec()))
}

fn applies(architectures: &Option<Vec<String>>, archive: &str) -> bool {
    match architectures {
        None => true,
        Some(items) => items.iter().any(|item| item == archive),
    }
}

fn check_owner(value: &str) -> Result<(), String> {
    if value == OWNER_DECISION {
        Ok(())
    } else {
        Err("reviewed place owner_decision".into())
    }
}

fn check_count(count: u64) -> Result<(), String> {
    if (1..=MAX_COUNT).contains(&count) {
        Ok(())
    } else {
        Err("reviewed place count".into())
    }
}

fn check_class(class: &str) -> Result<(), String> {
    if !class.is_empty()
        && class.len() <= 64
        && class
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        Ok(())
    } else {
        Err("reviewed place class".into())
    }
}

fn check_text_path(path: &str) -> Result<(), String> {
    check_path(path)?;
    if path == PROGRAM_PATH {
        return Err("reviewed place path".into());
    }
    Ok(())
}

fn check_program_path(path: &str) -> Result<(), String> {
    check_path(path)?;
    if path != PROGRAM_PATH {
        return Err("reviewed place path".into());
    }
    Ok(())
}

fn check_path(path: &str) -> Result<(), String> {
    if path.is_empty()
        || path.len() > 240
        || path.starts_with('/')
        || path.bytes().any(|byte| byte == 0 || byte == b'\\')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err("reviewed place path".into());
    }
    Ok(())
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.is_empty() || value.len() > 512 || !value.len().is_multiple_of(2) {
        return None;
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return None;
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    let bytes = value.as_bytes();
    for index in (0..bytes.len()).step_by(2) {
        let high = hex_nibble(bytes[index])?;
        let low = hex_nibble(bytes[index + 1])?;
        out.push((high << 4) | low);
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(super) fn normalize_archive_path(member: &Path) -> String {
    let mut parts = Vec::new();
    for component in member.components() {
        let Component::Normal(value) = component else {
            continue;
        };
        let text = value.to_string_lossy();
        if text.is_empty() || text == "." {
            continue;
        }
        parts.push(text.into_owned());
    }
    if parts.len() >= 2 && parts[0].starts_with("frivane-client-") {
        parts.remove(0);
    }
    parts.join("/")
}

struct ProgramView<'a> {
    members: &'a [ObservedMember],
    patterns: &'a [String],
    policy: &'a super::disclosure::DisclosurePolicy,
    architecture: &'a str,
    seen_for: &'a std::collections::BTreeMap<String, Vec<(String, usize, usize)>>,
}

impl ReviewedPlaces {
    pub(super) fn retains_bytes(&self, path: &str) -> bool {
        self.paths.contains(path)
    }

    pub(super) fn decide(
        &self,
        members: &[ObservedMember],
        patterns: &[String],
        policy: &super::disclosure::DisclosurePolicy,
        architecture: &str,
    ) -> AdmissionDecision {
        let present: BTreeSet<&str> = members.iter().map(|item| item.path.as_str()).collect();
        if !self
            .paths
            .iter()
            .all(|path| present.contains(path.as_str()))
        {
            return AdmissionDecision {
                state: ReviewState::idle(),
                covered: BTreeSet::new(),
            };
        }
        let mut errors = Vec::new();
        let mut covered = BTreeSet::new();
        let mut seen_for = std::collections::BTreeMap::new();
        for member in members {
            if member.bytes.is_empty() || !self.paths.contains(&member.path) {
                continue;
            }
            seen_for.insert(
                member.path.clone(),
                super::mask::window_hits(&member.bytes, patterns, policy),
            );
        }
        self.admit_files(
            members,
            patterns,
            policy,
            &seen_for,
            &mut covered,
            &mut errors,
        );
        self.admit_program(
            &ProgramView {
                members,
                patterns,
                policy,
                architecture,
                seen_for: &seen_for,
            },
            &mut covered,
            &mut errors,
        );
        AdmissionDecision {
            state: ReviewState {
                enforced: true,
                errors,
            },
            covered,
        }
    }

    fn admit_files(
        &self,
        members: &[ObservedMember],
        patterns: &[String],
        policy: &super::disclosure::DisclosurePolicy,
        seen_for: &std::collections::BTreeMap<String, Vec<(String, usize, usize)>>,
        covered: &mut BTreeSet<(String, String)>,
        errors: &mut Vec<Value>,
    ) {
        for record in &self.files {
            let Some(member) = find_member(members, &record.path) else {
                errors.push(place_error(&record.path, &record.class, "unused"));
                continue;
            };
            let seen = seen_for.get(&member.path).map(Vec::as_slice).unwrap_or(&[]);
            let reason = super::mask::judge_text(
                &member.bytes,
                &record.class,
                member.sha256 == record.sha256,
                record.count,
                patterns,
                policy,
                seen,
            );
            apply_verdict(member, &record.class, reason, covered, errors);
        }
    }

    fn admit_program(
        &self,
        view: &ProgramView<'_>,
        covered: &mut BTreeSet<(String, String)>,
        errors: &mut Vec<Value>,
    ) {
        for (path, class) in self.program_groups(view.architecture) {
            let Some(member) = find_member(view.members, &path) else {
                errors.push(place_error(&path, &class, "unused"));
                continue;
            };
            let mut needles = Vec::new();
            for item in &self.phrases {
                if item.path == path
                    && item.class == class
                    && applies(&item.architectures, view.architecture)
                {
                    needles.push((item.text.as_slice(), item.count));
                }
            }
            for item in &self.machine {
                if item.path == path
                    && item.class == class
                    && applies(&item.architectures, view.architecture)
                {
                    needles.push((item.bytes.as_slice(), item.count));
                }
            }
            let seen = view
                .seen_for
                .get(&member.path)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let reason = super::mask::judge_program(
                &member.bytes,
                &class,
                &needles,
                view.patterns,
                view.policy,
                seen,
            );
            apply_verdict(member, &class, reason, covered, errors);
        }
    }

    fn program_groups(&self, architecture: &str) -> Vec<(String, String)> {
        let mut keys = BTreeSet::new();
        for item in &self.phrases {
            if applies(&item.architectures, architecture) {
                keys.insert((item.path.clone(), item.class.clone()));
            }
        }
        for item in &self.machine {
            if applies(&item.architectures, architecture) {
                keys.insert((item.path.clone(), item.class.clone()));
            }
        }
        keys.into_iter().collect()
    }
}

fn apply_verdict(
    member: &ObservedMember,
    class: &str,
    reason: Option<&str>,
    covered: &mut BTreeSet<(String, String)>,
    errors: &mut Vec<Value>,
) {
    match reason {
        None => {
            covered.insert((member.label.clone(), class.to_owned()));
        }
        Some(reason) => errors.push(place_error(&member.path, class, reason)),
    }
}

fn find_member<'a>(members: &'a [ObservedMember], path: &str) -> Option<&'a ObservedMember> {
    members.iter().find(|item| item.path == path)
}

fn place_error(path: &str, class: &str, reason: &str) -> Value {
    json!({
        "path": path,
        "class": class,
        "reason": reason,
    })
}

fn already(errors: &[Value], path: &str, class: &str) -> bool {
    errors.iter().any(|item| {
        item.get("path").and_then(Value::as_str) == Some(path)
            && item.get("class").and_then(Value::as_str) == Some(class)
    })
}

fn reason_present(errors: &[Value], path: &str, class: &str, reason: &str) -> bool {
    errors.iter().any(|item| {
        item.get("path").and_then(Value::as_str) == Some(path)
            && item.get("class").and_then(Value::as_str) == Some(class)
            && item.get("reason").and_then(Value::as_str) == Some(reason)
    })
}

pub(super) fn note_remaining(
    hits: &[super::HitView<'_>],
    members: &[ObservedMember],
    errors: &mut Vec<Value>,
) {
    for hit in hits {
        let path = members
            .iter()
            .find(|item| item.label == hit.label)
            .map(|item| item.path.as_str())
            .unwrap_or(hit.label);
        let reason = if hit.source == "archive_nm" || hit.source == "nm" {
            "symbol"
        } else {
            "uncovered"
        };
        // A bad count or digest still leaves the hit, so record both.
        if reason_present(errors, path, hit.class, reason)
            || (reason == "symbol" && already(errors, path, hit.class))
        {
            continue;
        }
        errors.push(place_error(path, hit.class, reason));
    }
}

#[cfg(test)]
#[path = "release_opsec_admissions_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "release_opsec_arch_tests.rs"]
mod arch_tests;
