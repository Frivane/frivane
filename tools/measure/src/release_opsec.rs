use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

#[path = "release_opsec_policy.rs"]
mod disclosure;
#[path = "release_opsec_mask.rs"]
mod mask;
#[path = "release_opsec_admissions.rs"]
mod reviewed;
#[path = "release_opsec_nm.rs"]
mod symbols;
use disclosure::DisclosurePolicy;
pub use reviewed::ReviewedPlaces;

use serde_json::{json, Value};

const DEFAULT_DENYLIST: &[&str] = &[
    "gfw",
    "ooni",
    "tspu",
    "china",
    "iran",
    "russia",
    "censor",
    "firewall",
    "roskomnadzor",
    "tehran",
    "beijing",
];

const MAX_FILE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_FILES: usize = 10_000;

pub struct ReleaseOpsecInputs {
    pub inputs: Vec<PathBuf>,
    pub patterns: Vec<String>,
    pub policy_json: Option<PathBuf>,
    pub include_nm: bool,
    /// `x86_64` or `aarch64`, taken from the client manifest. Not a file name.
    pub architecture: String,
    /// `None` uses the compiled reviewed-place list. There is no switch that turns it off.
    pub reviewed_places: Option<ReviewedPlaces>,
}

struct HitView<'a> {
    label: &'a str,
    source: &'a str,
    class: &'a str,
}

#[derive(Debug)]
struct Hit {
    path: String,
    source: &'static str,
    pattern: String,
}

pub fn release_opsec_gate(inputs: ReleaseOpsecInputs) -> Result<Value, Box<dyn std::error::Error>> {
    if !reviewed::known_architecture(&inputs.architecture) {
        return Err("opsec architecture".into());
    }
    let files = expand_inputs(&inputs.inputs)?;
    let configured = inputs.patterns;
    if configured.len() > 128
        || configured
            .iter()
            .any(|p| p.is_empty() || !p.is_ascii() || p.len() > 1024)
    {
        return Err("opsec patterns must be nonempty bounded ASCII strings".into());
    }
    // User additions cannot suppress the baseline release policy.
    let mut patterns: Vec<String> = DEFAULT_DENYLIST.iter().map(|s| (*s).into()).collect();
    patterns.extend(configured);
    let policy = DisclosurePolicy::load(inputs.policy_json.as_deref())?;
    // Kept for CLI compatibility, never used as an opt-out.
    let _ = inputs.include_nm;
    let reviewed = match inputs.reviewed_places.as_ref() {
        Some(list) => list,
        None => reviewed::builtin()?,
    };
    let mut hits = Vec::new();
    let mut review_errors = Vec::new();
    let mut enforced = false;
    let mut budget = MAX_TOTAL_BYTES;
    for path in &files {
        let (found, state) = scan_file(
            path,
            &patterns,
            &policy,
            reviewed,
            &inputs.architecture,
            &mut budget,
        )?;
        hits.extend(found);
        if state.enforced {
            enforced = true;
            review_errors.extend(state.errors);
        }
    }
    let reviewed_places = if !enforced {
        "not_applicable"
    } else if review_errors.is_empty() && hits.is_empty() {
        "pass"
    } else {
        "fail"
    };

    Ok(json!({
        "event": "release_opsec_gate",
        "schema_version": 1,
        "files_scanned": files.len(),
        "status": if hits.is_empty() && review_errors.is_empty() { "PASS" } else { "FAIL" },
        "reviewed_places": reviewed_places,
        "reviewed_place_errors": review_errors,
        "hits": hits.into_iter().map(|hit| {
            json!({
                "path": hit.path,
                "source": hit.source,
                "pattern": hit.pattern,
            })
        }).collect::<Vec<_>>(),
    }))
}

fn expand_inputs(inputs: &[PathBuf]) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let mut files = Vec::new();
    let mut visited = 0;
    for input in inputs {
        if std::fs::symlink_metadata(input)?.file_type().is_symlink() {
            return Err("opsec input is a symbolic link".into());
        }
        if input.is_dir() {
            collect_files(input, &mut files, &mut visited, 0)?;
        } else if input.is_file() {
            files.push(input.clone());
        } else {
            return Err(format!("opsec input does not exist: {}", input.display()).into());
        }
    }
    files.sort();
    files.dedup();
    if files.is_empty() || files.len() > MAX_FILES {
        return Err("opsec input must contain a bounded nonempty file set".into());
    }
    Ok(files)
}

fn collect_files(
    dir: &Path,
    files: &mut Vec<PathBuf>,
    visited: &mut usize,
    depth: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    if depth > 64 {
        return Err("opsec directory nesting limit exceeded".into());
    }
    for entry in std::fs::read_dir(dir)? {
        *visited += 1;
        if *visited > MAX_FILES {
            return Err("opsec input contains too many entries".into());
        }
        let path = entry?.path();
        if std::fs::symlink_metadata(&path)?.file_type().is_symlink() {
            return Err("opsec input contains a symbolic link".into());
        }
        if path.is_dir() {
            collect_files(&path, files, visited, depth + 1)?;
        } else if path.is_file() {
            files.push(path);
            if files.len() > MAX_FILES {
                return Err("opsec input contains too many files".into());
            }
        } else {
            return Err("opsec input contains a nonregular entry".into());
        }
    }
    Ok(())
}

fn scan_reader(
    reader: impl Read,
    label: &str,
    source: &'static str,
    patterns: &[String],
    policy: &DisclosurePolicy,
    budget: &mut u64,
) -> Result<Vec<Hit>, Box<dyn std::error::Error>> {
    let needles: Vec<Vec<u8>> = patterns
        .iter()
        .map(|p| p.to_ascii_lowercase().into_bytes())
        .collect();
    let overlap = mask::scan_overlap(patterns);
    let mut seen = vec![false; needles.len()];
    let mut public_ipv4 = false;
    let mut classes = std::collections::BTreeSet::new();
    let mut reader = reader.take(MAX_FILE_BYTES + 1);
    let mut count = 0_u64;
    let mut buffer = [0_u8; mask::SCAN_CHUNK];
    let mut carry = Vec::new();
    loop {
        let size = mask::read_chunk(&mut reader, &mut buffer)?;
        if size == 0 {
            break;
        }
        count += size as u64;
        if count > MAX_FILE_BYTES || size as u64 > *budget {
            return Err("opsec scan byte budget exceeded".into());
        }
        *budget -= size as u64;
        carry.extend_from_slice(&buffer[..size]);
        carry.make_ascii_lowercase();
        for (found, needle) in seen.iter_mut().zip(&needles) {
            *found |= carry.windows(needle.len()).any(|window| window == needle);
        }
        public_ipv4 |= contains_public_ipv4(&carry);
        policy.inspect(&carry, &mut classes);
        if carry.len() > overlap {
            let drop_n = carry.len() - overlap;
            carry.drain(..drop_n);
        }
    }
    let mut hits: Vec<_> = patterns
        .iter()
        .zip(seen)
        .filter(|(_, found)| *found)
        .map(|(pattern, _)| Hit {
            path: label.to_owned(),
            source,
            pattern: pattern.clone(),
        })
        .collect();
    if public_ipv4 {
        // Neither the matched address nor a hash of it is emitted or embedded
        // in the scanner. Policy is deliberately broader than fleet inventory.
        hits.push(Hit {
            path: label.to_owned(),
            source,
            pattern: "unexpected_public_ipv4_literal".into(),
        });
    }
    hits.extend(classes.into_iter().map(|pattern| Hit {
        path: label.to_owned(),
        source,
        pattern,
    }));
    Ok(hits)
}

fn contains_public_ipv4(bytes: &[u8]) -> bool {
    !disclosure::public_ipv4_ranges(bytes).is_empty()
}

fn scan_file(
    path: &Path,
    patterns: &[String],
    policy: &DisclosurePolicy,
    reviewed: &ReviewedPlaces,
    architecture: &str,
    budget: &mut u64,
) -> Result<(Vec<Hit>, reviewed::ReviewState), Box<dyn std::error::Error>> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return Err("opsec input is not a bounded regular file".into());
    }
    let mut file = std::fs::File::open(path)?;
    let mut magic = [0_u8; 4];
    let size = meta.len().min(4) as usize;
    file.read_exact(&mut magic[..size])?;
    file.seek(SeekFrom::Start(0))?;
    let label = path.display().to_string();
    if size >= 2 && magic[..2] == [0x1f, 0x8b] {
        // Inspect archive bytes without materializing archive paths or executing members.
        // The reader cap also bounds padding and metadata decompression.
        let decompression_limit = *budget + 1;
        let decoded = flate2::read::MultiGzDecoder::new(file).take(decompression_limit);
        let mut archive = tar::Archive::new(decoded);
        let mut hits = Vec::new();
        let mut observed = Vec::new();
        let mut count = 0;
        let mut regular_count = 0;
        let mut payload_bytes = 0_u64;
        let mut member_budget = *budget;
        let mut names = std::collections::HashSet::new();
        // Raw iteration refuses GNU/PAX metadata indirection rather than
        // silently accepting extended headers whose contents were not scanned.
        for entry in archive.entries()?.raw(true) {
            let mut entry = entry?;
            count += 1;
            if count > MAX_FILES {
                return Err("opsec archive contains too many entries".into());
            }
            let member = entry.path()?.into_owned();
            if !member
                .components()
                .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
                || !names.insert(member.clone())
            {
                return Err("opsec archive path is unsafe or duplicated".into());
            }
            // Names/owner metadata are published too. Use an ordinal in
            // diagnostics so a sensitive member name is not copied to logs.
            let member_label = format!("{label}!member_{count}");
            hits.extend(scan_reader(
                entry.header().as_bytes().as_slice(),
                &member_label,
                "archive_metadata",
                patterns,
                policy,
                &mut member_budget,
            )?);
            hits.extend(scan_reader(
                member.as_os_str().as_encoded_bytes(),
                &member_label,
                "archive_metadata",
                patterns,
                policy,
                &mut member_budget,
            )?);
            let kind = entry.header().entry_type();
            if kind.is_dir() {
                continue;
            }
            if !kind.is_file() || entry.size() > MAX_FILE_BYTES {
                return Err("opsec archive member is not a bounded regular file".into());
            }
            regular_count += 1;
            payload_bytes += entry.size();
            let name = member.to_string_lossy();
            if name.ends_with(".gz")
                || name.ends_with(".zip")
                || name.ends_with(".xz")
                || name.ends_with(".tar")
            {
                return Err("nested opsec archives are unsupported".into());
            }
            let mut prefix = [0_u8; 4];
            let prefix_size = entry.size().min(4) as usize;
            entry.read_exact(&mut prefix[..prefix_size])?;
            if (prefix_size >= 2 && prefix[..2] == [0x1f, 0x8b])
                || (prefix_size == 4
                    && (prefix == [b'P', b'K', 3, 4] || prefix == [0xfd, b'7', b'z', b'X']))
            {
                return Err("nested opsec archives are unsupported".into());
            }
            observe_archive_member(
                &mut entry,
                &prefix[..prefix_size],
                &member,
                &member_label,
                patterns,
                policy,
                reviewed,
                &mut member_budget,
                &mut hits,
                &mut observed,
            )?;
        }
        // Consume the remaining gzip trailer so malformed/truncated streams
        // cannot produce a clean result after an otherwise valid tar prefix.
        let mut decoded = archive.into_inner();
        let mut tail = [0_u8; 8192];
        loop {
            let size = decoded.read(&mut tail)?;
            if size == 0 {
                break;
            }
            if tail[..size].iter().any(|byte| *byte != 0) {
                return Err("opsec archive has uninspected trailing data".into());
            }
        }
        let decoded_bytes = decompression_limit - decoded.limit();
        // Decompression already includes payloads. Also bound the additional
        // symbol/metadata scan work (metadata may be charged twice, safely).
        let auxiliary_bytes = budget
            .checked_sub(member_budget)
            .and_then(|scanned| scanned.checked_sub(payload_bytes))
            .ok_or("opsec archive payload accounting mismatch")?;
        let total_bytes = decoded_bytes + auxiliary_bytes;
        if regular_count == 0 || decoded.limit() == 0 || total_bytes > *budget {
            return Err("opsec archive empty or decompression budget exceeded".into());
        }
        *budget -= total_bytes;
        let decision = reviewed.decide(&observed, patterns, policy, architecture);
        clear_covered_hits(&mut hits, &decision.covered);
        let mut state = decision.state;
        if state.enforced {
            let views = hit_views(&hits);
            reviewed::note_remaining(&views, &observed, &mut state.errors);
        }
        Ok((hits, state))
    } else {
        if path
            .extension()
            .is_some_and(|e| matches!(e.to_str(), Some("gz" | "tgz" | "zip" | "xz")))
            || (size == 4 && magic == [b'P', b'K', 3, 4])
        {
            return Err("opsec unsupported or malformed archive".into());
        }
        let hits = scan_content(
            file,
            &magic[..size],
            path,
            &label,
            "bytes",
            "nm",
            patterns,
            policy,
            budget,
        )?;
        Ok((hits, reviewed::ReviewState::idle()))
    }
}

#[allow(clippy::too_many_arguments)]
fn observe_archive_member(
    entry: &mut impl Read,
    prefix: &[u8],
    member: &Path,
    label: &str,
    patterns: &[String],
    policy: &DisclosurePolicy,
    reviewed: &ReviewedPlaces,
    budget: &mut u64,
    hits: &mut Vec<Hit>,
    observed: &mut Vec<reviewed::ObservedMember>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut body = Vec::new();
    body.extend_from_slice(prefix);
    let cap = (MAX_FILE_BYTES + 1).saturating_sub(body.len() as u64);
    std::io::copy(&mut entry.take(cap), &mut body)?;
    if body.len() as u64 > MAX_FILE_BYTES || body.len() as u64 > *budget {
        return Err("opsec scan byte budget exceeded".into());
    }
    let path = reviewed::normalize_archive_path(member);
    if path.is_empty()
        || path.bytes().any(|byte| byte == 0)
        || observed.iter().any(|item| item.path == path)
    {
        return Err("opsec archive path is unsafe or duplicated".into());
    }
    let sha256 = reviewed::sha256_hex(&body);
    hits.extend(scan_content(
        std::io::Cursor::new(body.as_slice()),
        prefix,
        member,
        label,
        "archive_bytes",
        "archive_nm",
        patterns,
        policy,
        budget,
    )?);
    let bytes = if reviewed.retains_bytes(&path) {
        body
    } else {
        Vec::new()
    };
    observed.push(reviewed::ObservedMember {
        label: label.to_owned(),
        path,
        sha256,
        bytes,
    });
    Ok(())
}

fn clear_covered_hits(hits: &mut Vec<Hit>, covered: &std::collections::BTreeSet<(String, String)>) {
    hits.retain(|hit| {
        let content = hit.source == "archive_bytes" || hit.source == "bytes";
        !(content && covered.contains(&(hit.path.clone(), hit.pattern.clone())))
    });
}

fn hit_views(hits: &[Hit]) -> Vec<HitView<'_>> {
    hits.iter()
        .map(|hit| HitView {
            label: &hit.path,
            source: hit.source,
            class: &hit.pattern,
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn scan_content(
    reader: impl Read,
    prefix: &[u8],
    member: &Path,
    label: &str,
    byte_source: &'static str,
    symbol_source: &'static str,
    patterns: &[String],
    policy: &DisclosurePolicy,
    budget: &mut u64,
) -> Result<Vec<Hit>, Box<dyn std::error::Error>> {
    if prefix == b"!<th" {
        // Thin ar archives can make nm open external paths. Never allow the
        // tool to follow references outside the bytes under admission.
        return Err("opsec thin native archives are unsupported".into());
    }
    if !symbols::applicable(prefix, member) {
        return scan_reader(reader, label, byte_source, patterns, policy, budget);
    }
    // One private immutable snapshot for bytes and nm, never an archive pathname.
    // No archive member is executed; only the trusted runner's nm is invoked.
    let mut snapshot = tempfile::NamedTempFile::new()?;
    let count = std::io::copy(
        &mut reader.take(MAX_FILE_BYTES.min(*budget) + 1),
        snapshot.as_file_mut(),
    )?;
    if count > MAX_FILE_BYTES || count > *budget {
        return Err("opsec symbol input byte budget exceeded".into());
    }
    snapshot.as_file_mut().seek(SeekFrom::Start(0))?;
    let mut hits = scan_reader(
        snapshot.as_file_mut(),
        label,
        byte_source,
        patterns,
        policy,
        budget,
    )?;
    let output = symbols::read(snapshot.path())?;
    hits.extend(scan_reader(
        output.as_slice(),
        label,
        symbol_source,
        patterns,
        policy,
        budget,
    )?);
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::{clear_covered_hits, release_opsec_gate, Hit, ReleaseOpsecInputs};
    use std::io::Write;
    use std::path::Path;

    fn scan(path: &Path) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        release_opsec_gate(ReleaseOpsecInputs {
            inputs: vec![path.to_path_buf()],
            patterns: vec!["fixture-private-marker".into()],
            policy_json: None,
            include_nm: false,
            architecture: "x86_64".to_owned(),
            reviewed_places: None,
        })
    }

    fn archive(path: &Path, member: &str, body: &[u8]) {
        let gzip = flate2::write::GzEncoder::new(
            std::fs::File::create(path).unwrap(),
            flate2::Compression::default(),
        );
        let mut tar = tar::Builder::new(gzip);
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        // Raw fixture header also permits the traversal-negative case, which
        // the safe tar builder's path setter deliberately refuses to create.
        header.as_mut_bytes()[..member.len()].copy_from_slice(member.as_bytes());
        header.set_cksum();
        tar.append(&header, body).unwrap();
        tar.into_inner().unwrap().finish().unwrap();
    }

    #[test]
    fn compressed_member_is_inspected_before_clean_admission() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("client.tar.gz");
        archive(&path, "bin/client", b"fixture-private-marker");
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw
            .windows(b"fixture-private-marker".len())
            .any(|w| w == b"fixture-private-marker"));
        let report = scan(&path).unwrap();
        assert_eq!(report["status"], "FAIL");
        assert_eq!(report["hits"][0]["source"], "archive_bytes");
    }

    #[test]
    fn clean_archive_and_test_net_literals_remain_eligible() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("client.tar.gz");
        archive(
            &path,
            "bin/client",
            b"ordinary 192.0.2.1 198.51.100.42 203.0.113.7",
        );
        assert_eq!(scan(&path).unwrap()["status"], "PASS");
    }

    #[test]
    fn unsafe_member_and_disguised_nested_archive_refuse_admission() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("client.tar.gz");
        archive(&path, "../outside", b"ordinary");
        assert!(scan(&path).is_err());
        let nested = temp.path().join("nested.gz");
        archive(&nested, "inside", b"fixture-private-marker");
        archive(&path, "disguised.bin", &std::fs::read(nested).unwrap());
        assert!(scan(&path).is_err());
    }

    #[test]
    fn malformed_archive_and_nonzero_tail_refuse_admission() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("client.tar.gz");
        std::fs::write(&path, b"not gzip").unwrap();
        assert!(scan(&path).is_err());
        archive(&path, "bin/client", b"ordinary");
        let file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        let mut trailing = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        trailing
            .write_all(b"uninspected additional payload")
            .unwrap();
        trailing.finish().unwrap();
        assert!(scan(&path).is_err());
    }

    #[test]
    fn empty_input_and_oversized_sparse_file_refuse_admission() {
        let temp = tempfile::tempdir().unwrap();
        assert!(scan(temp.path()).is_err());
        let path = temp.path().join("oversized.bin");
        std::fs::File::create(&path)
            .unwrap()
            .set_len(512 * 1024 * 1024 + 1)
            .unwrap();
        assert!(scan(&path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_input_refuses_even_when_target_is_clean() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("clean.bin");
        std::fs::write(&target, b"ordinary").unwrap();
        let link = temp.path().join("linked");
        std::os::unix::fs::symlink(target, &link).unwrap();
        assert!(scan(&link).is_err());
    }

    #[test]
    fn public_literal_diagnostic_does_not_copy_the_address() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("client.bin");
        // An ordinary public resolver is synthetic policy input, not a fleet
        // indicator. Do not embed operator address inventories in this binary.
        let address = std::net::Ipv4Addr::new(1, 1, 1, 1).to_string();
        std::fs::write(&path, address.as_bytes()).unwrap();
        let report = scan(&path).unwrap();
        assert_eq!(report["status"], "FAIL");
        assert_eq!(
            report["hits"][0]["pattern"],
            "unexpected_public_ipv4_literal"
        );
        assert!(!report.to_string().contains(&address));
    }

    #[test]
    fn marker_split_at_read_boundary_is_still_detected() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("client.bin");
        let mut bytes = vec![b'x'; 64 * 1024 - 10];
        bytes.extend_from_slice(b"fixture-private-marker");
        std::fs::write(&path, bytes).unwrap();
        assert_eq!(scan(&path).unwrap()["status"], "FAIL");
    }

    #[test]
    fn archive_member_names_and_owner_metadata_are_inspected_without_echo() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("client.tar.gz");
        archive(&path, "fixture-private-marker/client", b"ordinary");
        let report = scan(&path).unwrap();
        assert_eq!(report["status"], "FAIL");
        assert_eq!(report["hits"][0]["source"], "archive_metadata");
        assert!(!report["hits"][0]["path"]
            .as_str()
            .unwrap()
            .contains("fixture-private-marker"));

        let gzip = flate2::write::GzEncoder::new(
            std::fs::File::create(&path).unwrap(),
            flate2::Compression::default(),
        );
        let mut tar = tar::Builder::new(gzip);
        let mut header = tar::Header::new_ustar();
        header.set_size(8);
        header.set_mode(0o644);
        header.set_username("fixture-private-marker").unwrap();
        header.set_cksum();
        tar.append_data(&mut header, "client", b"ordinary".as_slice())
            .unwrap();
        tar.into_inner().unwrap().finish().unwrap();
        assert_eq!(scan(&path).unwrap()["status"], "FAIL");
    }

    #[test]
    fn extended_archive_metadata_cannot_hide_uninspected_disclosures() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("client.tar.gz");
        let gzip = flate2::write::GzEncoder::new(
            std::fs::File::create(&path).unwrap(),
            flate2::Compression::default(),
        );
        let mut tar = tar::Builder::new(gzip);
        let body = b"47 comment=fixture-private-marker-fixture-only\n";
        let mut header = tar::Header::new_ustar();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::XHeader);
        header.set_cksum();
        tar.append_data(&mut header, "metadata", body.as_slice())
            .unwrap();
        let mut header = tar::Header::new_ustar();
        header.set_size(8);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "client", b"ordinary".as_slice())
            .unwrap();
        tar.into_inner().unwrap().finish().unwrap();
        assert!(scan(&path).is_err());
    }

    #[test]
    fn covered_content_does_not_clear_symbol_or_metadata_hits() {
        let mut hits = vec![
            Hit {
                path: "archive!member_1".into(),
                source: "archive_nm",
                pattern: "firewall".into(),
            },
            Hit {
                path: "archive!member_1".into(),
                source: "archive_metadata",
                pattern: "firewall".into(),
            },
            Hit {
                path: "archive!member_1".into(),
                source: "archive_bytes",
                pattern: "firewall".into(),
            },
        ];
        let mut covered = std::collections::BTreeSet::new();
        covered.insert(("archive!member_1".into(), "firewall".into()));
        clear_covered_hits(&mut hits, &covered);
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().all(|hit| hit.source != "archive_bytes"));
    }
}
