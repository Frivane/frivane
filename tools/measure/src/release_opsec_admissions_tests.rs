use super::super::{release_opsec_gate, ReleaseOpsecInputs};
use super::{parse_reviewed, ReviewedPlaces};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn archive(path: &Path, files: &[(&str, &[u8])]) {
    let gzip = flate2::write::GzEncoder::new(
        std::fs::File::create(path).unwrap(),
        flate2::Compression::default(),
    );
    let mut tar = tar::Builder::new(gzip);
    for (name, body) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, *name, *body).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap();
}

fn gate(path: &Path, reviewed: Option<ReviewedPlaces>) -> Value {
    release_opsec_gate(ReleaseOpsecInputs {
        inputs: vec![path.to_path_buf()],
        patterns: Vec::new(),
        policy_json: None,
        include_nm: false,
        architecture: "x86_64".to_owned(),
        reviewed_places: reviewed,
    })
    .unwrap()
}

fn reasons(report: &Value) -> Vec<String> {
    report["reviewed_place_errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["reason"].as_str().unwrap().to_owned())
        .collect()
}

fn member(name: &str) -> String {
    format!("aegis-client-0.0.1-linux-test/{name}")
}

fn script_bytes() -> &'static [u8] {
    b"echo firewall\necho firewall\n"
}

fn phrase_bytes() -> &'static [u8] {
    b"blocked (NFQUEUE/firewall fail-closed)"
}

fn reviewed_for(
    script: &[u8],
    phrase: &str,
    script_count: u64,
    phrase_count: u64,
) -> ReviewedPlaces {
    let doc = json!({
        "schema": "aegis_release_opsec_reviewed_places_v1",
        "owner_decision": "2026-11-25",
        "files": [{
            "path": "install.sh",
            "sha256": sha256(script),
            "class": "firewall",
            "count": script_count,
            "owner_decision": "2026-11-25"
        }],
        "phrases": [{
            "path": "bin/aegis-client",
            "class": "firewall",
            "text": phrase,
            "count": phrase_count,
            "owner_decision": "2026-11-25"
        }],
        "machine_bytes": []
    });
    parse_reviewed(&doc.to_string()).unwrap()
}

fn write_pair(path: &Path, script: &[u8], program: &[u8]) {
    archive(
        path,
        &[
            (&member("install.sh"), script),
            (&member("bin/aegis-client"), program),
        ],
    );
}

#[test]
fn exact_reviewed_places_pass() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    let script = script_bytes();
    let program = phrase_bytes();
    write_pair(&path, script, program);
    let report = gate(
        &path,
        Some(reviewed_for(
            script,
            std::str::from_utf8(program).unwrap(),
            2,
            1,
        )),
    );
    assert_eq!(report["status"], "PASS");
    assert_eq!(report["reviewed_places"], "pass");
    assert!(reasons(&report).is_empty());
    assert!(report["hits"].as_array().unwrap().is_empty());
}

#[test]
fn extra_match_refuses_the_class() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    let script = b"echo firewall\necho firewall\necho firewall\n".as_slice();
    write_pair(&path, script, phrase_bytes());
    let report = gate(
        &path,
        Some(reviewed_for(
            script,
            std::str::from_utf8(phrase_bytes()).unwrap(),
            2,
            1,
        )),
    );
    assert_eq!(report["status"], "FAIL");
    assert!(reasons(&report).contains(&"count".to_owned()));
    assert!(!report["hits"].as_array().unwrap().is_empty());
}

#[test]
fn fewer_matches_refuse() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    let script = script_bytes();
    write_pair(&path, script, phrase_bytes());
    let report = gate(
        &path,
        Some(reviewed_for(
            script,
            std::str::from_utf8(phrase_bytes()).unwrap(),
            1,
            1,
        )),
    );
    assert_eq!(report["status"], "FAIL");
    assert!(reasons(&report).contains(&"count".to_owned()));
}

#[test]
fn different_phrase_refuses() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    write_pair(&path, script_bytes(), phrase_bytes());
    let report = gate(
        &path,
        Some(reviewed_for(script_bytes(), "other firewall line", 2, 1)),
    );
    assert_eq!(report["status"], "FAIL");
    let found = reasons(&report);
    assert!(found.contains(&"unused".to_owned()));
    assert!(found.contains(&"uncovered".to_owned()));
}

#[test]
fn foreign_file_refuses() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    let script = script_bytes();
    let program = phrase_bytes();
    archive(
        &path,
        &[
            (&member("install.sh"), script),
            (&member("bin/aegis-client"), program),
            (&member("notes.txt"), b"firewall\n".as_slice()),
        ],
    );
    let report = gate(
        &path,
        Some(reviewed_for(
            script,
            std::str::from_utf8(program).unwrap(),
            2,
            1,
        )),
    );
    assert_eq!(report["status"], "FAIL");
    assert!(report["reviewed_place_errors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["path"] == "notes.txt" && item["reason"] == "uncovered"));
}

#[test]
fn wrong_sha_and_unused_record_refuse() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    let script = script_bytes();
    write_pair(&path, script, phrase_bytes());
    let mut doc = json!({
        "schema": "aegis_release_opsec_reviewed_places_v1",
        "owner_decision": "2026-11-25",
        "files": [{
            "path": "install.sh",
            "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1",
            "class": "firewall",
            "count": 2,
            "owner_decision": "2026-11-25"
        }],
        "phrases": [
            {
                "path": "bin/aegis-client",
                "class": "firewall",
                "text": std::str::from_utf8(phrase_bytes()).unwrap(),
                "count": 1,
                "owner_decision": "2026-11-25"
            },
            {
                "path": "bin/aegis-client",
                "class": "firewall",
                "text": "absent firewall phrase",
                "count": 1,
                "owner_decision": "2026-11-25"
            }
        ],
        "machine_bytes": []
    });
    let unused = parse_reviewed(&doc.to_string()).unwrap();
    let report = gate(&path, Some(unused));
    assert_eq!(report["status"], "FAIL");
    assert!(reasons(&report).contains(&"unused".to_owned()));
    doc["files"][0]["sha256"] = json!(format!("{:064x}", 1_u128));
    let wrong = parse_reviewed(&doc.to_string()).unwrap();
    let report = gate(&path, Some(wrong));
    assert!(reasons(&report).contains(&"sha256".to_owned()));
}

#[test]
fn missing_or_wrong_owner_decision_does_not_admit() {
    let mut doc = json!({
        "schema": "aegis_release_opsec_reviewed_places_v1",
        "owner_decision": "2026-11-25",
        "files": [{
            "path": "install.sh",
            "sha256": format!("{:064x}", 2_u128),
            "class": "firewall",
            "count": 1,
            "owner_decision": "2026-11-24"
        }],
        "phrases": [],
        "machine_bytes": []
    });
    assert!(parse_reviewed(&doc.to_string()).is_err());
    doc["files"][0]["owner_decision"] = json!("2026-11-25");
    doc["owner_decision"] = json!("2026-11-24");
    assert!(parse_reviewed(&doc.to_string()).is_err());
    doc["owner_decision"] = json!("2026-11-25");
    doc["files"][0]
        .as_object_mut()
        .unwrap()
        .remove("owner_decision");
    assert!(parse_reviewed(&doc.to_string()).is_err());
    doc["files"][0]["owner_decision"] = json!("2026-11-25");
    doc["files"][0]["path"] = json!("bin/aegis-client");
    assert!(parse_reviewed(&doc.to_string()).is_err());
    doc["files"] = json!([]);
    doc["phrases"] = json!([{
        "path": "install.sh",
        "class": "firewall",
        "text": "echo firewall",
        "count": 1,
        "owner_decision": "2026-11-25"
    }]);
    assert!(parse_reviewed(&doc.to_string()).is_err());
}

#[test]
fn machine_bytes_require_gfw_class_and_a_comment() {
    let good = json!({
        "schema": "aegis_release_opsec_reviewed_places_v1",
        "owner_decision": "2026-11-25",
        "files": [],
        "phrases": [],
        "machine_bytes": [{
            "path": "bin/aegis-client",
            "class": "gfw",
            "hex": "676677",
            "count": 1,
            "comment": "fixture byte sequence",
            "owner_decision": "2026-11-25"
        }]
    });
    assert!(parse_reviewed(&good.to_string()).is_ok());
    let mut bad = good.clone();
    bad["machine_bytes"][0]["class"] = json!("china");
    assert!(parse_reviewed(&bad.to_string()).is_err());
    bad = good.clone();
    bad["machine_bytes"][0]["comment"] = json!("");
    assert!(parse_reviewed(&bad.to_string()).is_err());
    bad = good.clone();
    bad["machine_bytes"][0]["hex"] = json!("676677GG");
    assert!(parse_reviewed(&bad.to_string()).is_err());
    bad = good.clone();
    bad["machine_bytes"][0]
        .as_object_mut()
        .unwrap()
        .remove("comment");
    assert!(parse_reviewed(&bad.to_string()).is_err());
}

#[test]
fn machine_byte_count_mismatch_refuses() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    archive(
        &path,
        &[(&member("bin/aegis-client"), b"gfw gfw".as_slice())],
    );
    let list = parse_reviewed(
        &json!({
            "schema": "aegis_release_opsec_reviewed_places_v1",
            "owner_decision": "2026-11-25",
            "files": [],
            "phrases": [],
            "machine_bytes": [{
                "path": "bin/aegis-client",
                "class": "gfw",
                "hex": "676677",
                "count": 1,
                "comment": "fixture byte sequence",
                "owner_decision": "2026-11-25"
            }]
        })
        .to_string(),
    )
    .unwrap();
    let report = gate(&path, Some(list));
    assert_eq!(report["status"], "FAIL");
    assert!(reasons(&report)
        .iter()
        .any(|reason| reason == "count" || reason == "unused"));
}

#[test]
fn metadata_hit_is_not_cleared_by_a_matching_phrase() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    let script = script_bytes();
    let program = phrase_bytes();
    let gzip = flate2::write::GzEncoder::new(
        std::fs::File::create(&path).unwrap(),
        flate2::Compression::default(),
    );
    let mut tar = tar::Builder::new(gzip);
    for (name, body) in [
        (member("install.sh"), script),
        (member("bin/aegis-client"), program),
    ] {
        let mut header = tar::Header::new_ustar();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_username("firewall").unwrap();
        header.set_cksum();
        tar.append_data(&mut header, &name, body).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap();
    let report = gate(
        &path,
        Some(reviewed_for(
            script,
            std::str::from_utf8(program).unwrap(),
            2,
            1,
        )),
    );
    assert_eq!(report["status"], "FAIL");
    assert!(report["hits"]
        .as_array()
        .unwrap()
        .iter()
        .any(|hit| hit["source"] == "archive_metadata"));
    assert!(report["hits"]
        .as_array()
        .unwrap()
        .iter()
        .all(|hit| hit["source"] != "archive_bytes"));
}

#[test]
fn loose_script_is_not_admitted_by_the_compiled_list() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let path = root.join("install.sh");
    let report = gate(&path, None);
    assert_eq!(report["status"], "FAIL");
    assert_eq!(report["reviewed_places"], "not_applicable");
}

#[test]
fn compiled_list_matches_workspace_scripts() {
    let list = super::builtin().unwrap();
    assert_eq!(list.machine.len(), 1);
    let machine = &list.machine[0];
    assert_eq!(machine.path, "bin/aegis-client");
    assert_eq!(machine.class, "gfw");
    assert_eq!(machine.count, 1);
    assert_eq!(
        machine.architectures.as_deref(),
        Some(["x86_64".to_owned()].as_slice())
    );
    assert_eq!(&machine.bytes[8..12], b"\x67\x46\x77\x01");
    let mut pairs = std::collections::BTreeSet::new();
    for item in &list.files {
        pairs.insert((item.path.clone(), item.class.clone()));
        assert_ne!(item.path, "bin/aegis-client");
    }
    for item in &list.phrases {
        pairs.insert((item.path.clone(), item.class.clone()));
        assert_eq!(item.path, "bin/aegis-client");
        let text = std::str::from_utf8(&item.text).unwrap();
        assert!(text.bytes().any(|byte| !byte.is_ascii_hexdigit()));
    }
    assert_eq!(pairs.len(), 37);
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let policy = super::super::disclosure::DisclosurePolicy::load(None).unwrap();
    let patterns: Vec<String> = super::super::DEFAULT_DENYLIST
        .iter()
        .map(|item| (*item).to_owned())
        .collect();
    let mut saw_notices = false;
    for item in &list.files {
        let path = root.join(&item.path);
        if !path.is_file() {
            assert_eq!(item.path, "THIRD-PARTY-NOTICES.txt");
            saw_notices = true;
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(sha256(&bytes), item.sha256, "{}", item.path);
        let found = super::super::mask::text_ranges(&bytes, &item.class, &patterns, &policy)
            .0
            .len();
        assert_eq!(found as u64, item.count, "{} {}", item.path, item.class);
    }
    assert!(saw_notices);
    let install = std::fs::read(root.join("install.sh")).unwrap();
    let firewall = super::super::mask::text_ranges(&install, "firewall", &patterns, &policy)
        .0
        .len();
    assert_eq!(firewall, 31);
}

fn phrase_list(class: &str, text: &str, count: u64) -> ReviewedPlaces {
    parse_reviewed(
        &json!({
            "schema": "aegis_release_opsec_reviewed_places_v1",
            "owner_decision": "2026-11-25",
            "files": [],
            "phrases": [{
                "path": "bin/aegis-client",
                "class": class,
                "text": text,
                "count": count,
                "owner_decision": "2026-11-25"
            }],
            "machine_bytes": []
        })
        .to_string(),
    )
    .unwrap()
}

fn userinfo_program(prefix_pad: usize, auth_pad: usize) -> Vec<u8> {
    let mut body = b"token=known".to_vec();
    body.extend(std::iter::repeat_n(b'a', prefix_pad));
    body.extend(b"http://");
    body.extend(std::iter::repeat_n(b'b', auth_pad));
    body.extend(b"@h.test/");
    body
}

fn assert_credential_leak_refused(program: &[u8]) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    archive(&path, &[(&member("bin/aegis-client"), program)]);
    let report = gate(
        &path,
        Some(phrase_list("disclosure_credential", "token=known", 1)),
    );
    assert_eq!(report["status"], "FAIL", "{report}");
    assert!(
        reasons(&report).contains(&"uncovered".to_owned()),
        "{report}"
    );
    assert!(report["hits"]
        .as_array()
        .unwrap()
        .iter()
        .any(|hit| hit["pattern"] == "disclosure_credential"));
}

fn empty_reviewed() -> ReviewedPlaces {
    parse_reviewed(
        &json!({
            "schema": "aegis_release_opsec_reviewed_places_v1",
            "owner_decision": "2026-11-25",
            "files": [],
            "phrases": [],
            "machine_bytes": []
        })
        .to_string(),
    )
    .unwrap()
}

fn scan_body(body: &[u8]) -> Value {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    archive(&path, &[(&member("notes.txt"), body)]);
    gate(&path, Some(empty_reviewed()))
}

fn sees(report: &Value, class: &str) -> bool {
    report["hits"]
        .as_array()
        .unwrap()
        .iter()
        .any(|hit| hit["pattern"] == class)
}

#[test]
fn userinfo_longer_than_2048_is_a_hit() {
    let mut body = b"http://".to_vec();
    body.extend(std::iter::repeat_n(b'a', 2049));
    body.extend(b"@h.test/");
    assert!(sees(&scan_body(&body), "disclosure_credential"));
}

#[test]
fn userinfo_past_a_chunk_without_the_scheme_in_the_overlap_is_not_a_hit() {
    let mut body = b"http://".to_vec();
    body.extend(std::iter::repeat_n(b'a', 70_000));
    body.extend(b"@h.test/");
    assert!(!sees(&scan_body(&body), "disclosure_credential"));
}

#[test]
fn userinfo_that_crosses_the_chunk_is_a_hit() {
    let scheme_at = 64 * 1024 - 100;
    let mut body = vec![b'q'; scheme_at];
    body.extend(b"http://");
    body.extend(std::iter::repeat_n(b'b', 3_000));
    body.extend(b"@h.test/");
    assert!(sees(&scan_body(&body), "disclosure_credential"));
}

#[test]
fn long_userinfo_2049_beside_an_admitted_phrase_is_refused() {
    assert_credential_leak_refused(&userinfo_program(0, 2049));
}

#[test]
fn long_userinfo_60000_beside_an_admitted_phrase_is_refused() {
    assert_credential_leak_refused(&userinfo_program(0, 60_000));
}

#[test]
fn userinfo_crossing_the_chunk_boundary_is_refused() {
    let scheme_at = 64 * 1024 - 100;
    let prefix = b"token=known".len();
    assert!(scheme_at > prefix);
    assert_credential_leak_refused(&userinfo_program(scheme_at - prefix, 3_000));
}

#[test]
fn second_hit_of_the_same_class_is_not_cleared() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    let mut program = phrase_bytes().to_vec();
    program.extend(b" firewall");
    write_pair(&path, script_bytes(), &program);
    let report = gate(
        &path,
        Some(reviewed_for(
            script_bytes(),
            std::str::from_utf8(phrase_bytes()).unwrap(),
            2,
            1,
        )),
    );
    assert_eq!(report["status"], "FAIL");
    assert!(reasons(&report).contains(&"uncovered".to_owned()));
    assert!(report["hits"]
        .as_array()
        .unwrap()
        .iter()
        .any(|hit| hit["pattern"] == "firewall" && hit["source"] == "archive_bytes"));
}

#[test]
fn self_overlap_is_not_admitted() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    // The banner ends with the same dashes it starts with, so a second match
    // begins inside the first. The non-overlapping span still sits in the phrase.
    let body = b"-----begin private key-----begin private key-----";
    archive(&path, &[(&member("bin/aegis-client"), body.as_slice())]);
    let report = gate(
        &path,
        Some(phrase_list(
            "disclosure_credential",
            "-----begin private key-----begin private key-----",
            1,
        )),
    );
    assert_eq!(report["status"], "FAIL", "{report}");
    assert!(reasons(&report).contains(&"overlap".to_owned()), "{report}");
    assert!(report["hits"]
        .as_array()
        .unwrap()
        .iter()
        .any(|hit| hit["pattern"] == "disclosure_credential"));
}

fn program_report(body: &[u8], class: &str, phrase: &str, count: u64) -> Value {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    archive(&path, &[(&member("bin/aegis-client"), body)]);
    gate(&path, Some(phrase_list(class, phrase, count)))
}

fn refuses(report: &Value, reason: &str) {
    assert_eq!(report["status"], "FAIL", "{report}");
    assert!(reasons(report).contains(&reason.to_owned()), "{report}");
    assert!(!report["hits"].as_array().unwrap().is_empty(), "{report}");
}

#[test]
fn exact_phrase_still_admits_when_the_mask_removes_the_hit() {
    let report = program_report(b"token=known", "disclosure_credential", "token=known", 1);
    assert_eq!(report["status"], "PASS", "{report}");
    assert!(report["hits"].as_array().unwrap().is_empty());
}

#[test]
fn leak_immediately_before_and_after_a_phrase_is_not_cleared() {
    let phrase = "token=known";
    let before = format!("password=x{phrase}");
    refuses(
        &program_report(before.as_bytes(), "disclosure_credential", phrase, 1),
        "uncovered",
    );
    let after = format!("{phrase}password=x");
    refuses(
        &program_report(after.as_bytes(), "disclosure_credential", phrase, 1),
        "uncovered",
    );
}

#[test]
fn leak_that_crosses_a_phrase_is_not_cleared() {
    // The admitted bytes are only the middle of the URL. Masking them must not
    // hide the userinfo that starts before the phrase and ends after it.
    let body = b"http://user:token=known@h.test/";
    refuses(
        &program_report(body, "disclosure_credential", "token=known", 1),
        "uncovered",
    );
    // A public address that merely contains the admitted suffix is a different hit.
    let report = program_report(b"203.0.113.72", "unexpected_public_ipv4_literal", "8.8.8.8", 1);
    refuses(&report, "uncovered");
}

#[test]
fn ipv4_glued_at_the_chunk_boundary_is_not_cleared() {
    let body = glued_address(b"1.2.3.", b"8.8.8.8", b"9.9.9.9");
    refuses(
        &program_report(&body, "unexpected_public_ipv4_literal", "9.9.9.9", 1),
        "uncovered",
    );
}

#[test]
fn ipv6_glued_at_the_chunk_boundary_is_not_cleared() {
    let body = glued_address(b"fffff:", b"fd00::1", b"fd00::2");
    refuses(
        &program_report(&body, "disclosure_private_ipv6", "fd00::2", 1),
        "uncovered",
    );
}

#[test]
fn private_ipv4_glued_at_the_chunk_boundary_is_not_cleared() {
    let body = glued_address(b"1.2.3.", b"10.1.2.3", b"10.9.9.9");
    refuses(
        &program_report(&body, "disclosure_private_ipv4", "10.9.9.9", 1),
        "uncovered",
    );
}

#[test]
fn leak_inside_a_sha_file_is_not_cleared() {
    // The glued suffix has to stay on the 64 KiB tail. A prefix would move it.
    let mut script = glued_address(b"1.2.3.", b"8.8.8.8", b"9.9.9.9");
    let at = 32;
    script[at..at + 8].copy_from_slice(b"firewall");
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    archive(&path, &[(&member("install.sh"), script.as_slice())]);
    let list = parse_reviewed(
        &json!({
            "schema": "aegis_release_opsec_reviewed_places_v1",
            "owner_decision": "2026-11-25",
            "files": [
                {
                    "path": "install.sh",
                    "sha256": sha256(&script),
                    "class": "firewall",
                    "count": 1,
                    "owner_decision": "2026-11-25"
                },
                {
                    "path": "install.sh",
                    "sha256": sha256(&script),
                    "class": "unexpected_public_ipv4_literal",
                    "count": 1,
                    "owner_decision": "2026-11-25"
                }
            ],
            "phrases": [],
            "machine_bytes": []
        })
        .to_string(),
    )
    .unwrap();
    let report = gate(&path, Some(list));
    refuses(&report, "uncovered");
    assert!(sees(&report, "unexpected_public_ipv4_literal"));
}

#[test]
fn five_megabyte_member_refuses_a_glued_address() {
    let mut body = glued_address(b"1.2.3.", b"8.8.8.8", b"9.9.9.9");
    body.resize(5 * 1024 * 1024, b'q');
    refuses(
        &program_report(&body, "unexpected_public_ipv4_literal", "9.9.9.9", 1),
        "uncovered",
    );
}

#[test]
fn second_class_is_not_cleared_with_the_admitted_one() {
    let body = b"token=known firewall";
    let report = program_report(body, "disclosure_credential", "token=known", 1);
    refuses(&report, "uncovered");
    assert!(sees(&report, "firewall"));
    assert!(!sees(&report, "disclosure_credential"));
}

fn glued_address(prefix: &[u8], suffix: &[u8], admitted: &[u8]) -> Vec<u8> {
    // First chunk is 64 KiB. The overlap tail starts 2048 bytes before that.
    // `prefix` ends where the tail starts, so the first window sees one token
    // and the next window sees `suffix` alone.
    const CHUNK: usize = 64 * 1024;
    const TAIL: usize = CHUNK - 2048;
    assert!(prefix.len() < TAIL);
    let mut body = admitted.to_vec();
    body.push(b'q');
    body.resize(TAIL - prefix.len(), b'q');
    body.extend_from_slice(prefix);
    body.extend_from_slice(suffix);
    body.push(b'q');
    body.resize(CHUNK + 8, b'q');
    body
}
