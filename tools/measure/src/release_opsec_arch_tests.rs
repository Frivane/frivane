use super::super::{release_opsec_gate, ReleaseOpsecInputs};
use super::{parse_reviewed, ReviewedPlaces};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn archive(path: &Path, body: &[u8]) {
    archive_member(path, "bin/aegis-client", body);
}

fn archive_member(path: &Path, member: &str, body: &[u8]) {
    let gzip = flate2::write::GzEncoder::new(
        std::fs::File::create(path).unwrap(),
        flate2::Compression::default(),
    );
    let mut tar = tar::Builder::new(gzip);
    let mut header = tar::Header::new_gnu();
    header.set_size(body.len() as u64);
    header.set_mode(0o755);
    header.set_cksum();
    tar.append_data(&mut header, member, body).unwrap();
    tar.into_inner().unwrap().finish().unwrap();
}

fn gate(path: &Path, reviewed: &ReviewedPlaces, architecture: &str) -> Value {
    release_opsec_gate(ReleaseOpsecInputs {
        inputs: vec![path.to_path_buf()],
        patterns: Vec::new(),
        policy_json: None,
        include_nm: false,
        architecture: architecture.to_owned(),
        reviewed_places: Some(reviewed.clone()),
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

fn phrase(text: &str, architecture: &str, count: u64) -> Value {
    json!({
        "path": "bin/aegis-client",
        "class": "firewall",
        "text": text,
        "count": count,
        "architectures": [architecture],
        "owner_decision": "2026-11-25"
    })
}

fn document(phrases: Vec<Value>, machine: Vec<Value>) -> String {
    json!({
        "schema": "aegis_release_opsec_reviewed_places_v1",
        "owner_decision": "2026-11-25",
        "files": [],
        "phrases": phrases,
        "machine_bytes": machine
    })
    .to_string()
}

fn reviewed_phrase(text: &str, architecture: &str, count: u64) -> ReviewedPlaces {
    parse_reviewed(&document(
        vec![phrase(text, architecture, count)],
        Vec::new(),
    ))
    .unwrap()
}

#[test]
fn x86_only_record_is_not_unused_on_arm_and_is_unused_when_missing_on_x86() {
    let text = "x86-only firewall marker";
    let reviewed = reviewed_phrase(text, "x86_64", 1);
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    archive(&path, b"ordinary program");
    let arm = gate(&path, &reviewed, "aarch64");
    assert_eq!(arm["status"], "PASS");
    assert!(reasons(&arm).is_empty());
    let x86 = gate(&path, &reviewed, "x86_64");
    assert_eq!(x86["status"], "FAIL");
    assert_eq!(reasons(&x86), ["unused"]);
}

#[test]
fn architecture_is_the_argument_not_the_archive_name() {
    let text = "x86-only firewall marker";
    let reviewed = reviewed_phrase(text, "x86_64", 1);
    let temp = tempfile::tempdir().unwrap();
    let path = temp
        .path()
        .join("frivane-client-0.0.0-linux-aarch64.tar.gz");
    archive(&path, text.as_bytes());
    assert_eq!(gate(&path, &reviewed, "x86_64")["status"], "PASS");
    let wrong = gate(&path, &reviewed, "aarch64");
    assert_eq!(wrong["status"], "FAIL");
    assert_eq!(reasons(&wrong), ["uncovered"]);
}

#[test]
fn substituted_count_is_refused() {
    let text = "x86-only firewall marker";
    let reviewed = reviewed_phrase(text, "x86_64", 2);
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    archive(&path, text.as_bytes());
    let report = gate(&path, &reviewed, "x86_64");
    assert_eq!(report["status"], "FAIL");
    assert!(reasons(&report).contains(&"count".to_owned()));
}

#[test]
fn bad_architecture_fields_are_refused() {
    let text = "x86-only firewall marker";
    for architectures in [
        json!([]),
        json!(["x86_64", "x86_64"]),
        json!(["amd64"]),
        json!(["x86_64", "aarch64", "x86_64"]),
    ] {
        let mut row = phrase(text, "x86_64", 1);
        row["architectures"] = architectures;
        let err = match parse_reviewed(&document(vec![row], Vec::new())) {
            Err(err) => err,
            Ok(_) => panic!("expected an architecture refusal"),
        };
        assert!(
            err.contains("architecture"),
            "expected an architecture refusal, got {err}"
        );
    }
    let mut row = phrase(text, "x86_64", 1);
    row["architectures"] = json!("x86_64");
    assert!(parse_reviewed(&document(vec![row], Vec::new())).is_err());
    let mut files = json!({
        "schema": "aegis_release_opsec_reviewed_places_v1",
        "owner_decision": "2026-11-25",
        "files": [{
            "path": "install.sh",
            "sha256": "ab".repeat(32),
            "class": "firewall",
            "count": 1,
            "architectures": ["x86_64"],
            "owner_decision": "2026-11-25"
        }],
        "phrases": [],
        "machine_bytes": []
    });
    assert!(parse_reviewed(&files.to_string()).is_err());
    files["files"][0]
        .as_object_mut()
        .unwrap()
        .remove("architectures");
    assert!(parse_reviewed(&files.to_string()).is_ok());
}

#[test]
fn unknown_archive_architecture_is_refused_without_reading_the_name() {
    let missing = PathBuf::from("frivane-client-0.0.0-linux-aarch64.tar.gz");
    for architecture in ["", "amd64", "arm64", "X86_64"] {
        let err = release_opsec_gate(ReleaseOpsecInputs {
            inputs: vec![missing.clone()],
            patterns: Vec::new(),
            policy_json: None,
            include_nm: false,
            architecture: architecture.to_owned(),
            reviewed_places: None,
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("opsec architecture"),
            "{architecture}: {err}"
        );
    }
}

#[test]
fn ignoring_or_swapping_architectures_fails_both_archives() {
    let arm_text = "arm-only firewall marker";
    let x86_text = "x86-only firewall marker";
    let mut doc = serde_json::from_str::<Value>(&document(
        vec![
            phrase(arm_text, "aarch64", 1),
            phrase(x86_text, "x86_64", 1),
        ],
        Vec::new(),
    ))
    .unwrap();
    let temp = tempfile::tempdir().unwrap();
    let arm_path = temp.path().join("arm.tar.gz");
    let x86_path = temp.path().join("x86.tar.gz");
    archive(&arm_path, arm_text.as_bytes());
    archive(&x86_path, x86_text.as_bytes());
    let reviewed = parse_reviewed(&doc.to_string()).unwrap();
    assert_eq!(gate(&arm_path, &reviewed, "aarch64")["status"], "PASS");
    assert_eq!(gate(&x86_path, &reviewed, "x86_64")["status"], "PASS");
    for row in doc["phrases"].as_array_mut().unwrap() {
        row.as_object_mut().unwrap().remove("architectures");
    }
    let ignored = parse_reviewed(&doc.to_string()).unwrap();
    assert_eq!(gate(&arm_path, &ignored, "aarch64")["status"], "FAIL");
    assert_eq!(gate(&x86_path, &ignored, "x86_64")["status"], "FAIL");
    let swapped = parse_reviewed(&document(
        vec![
            phrase(arm_text, "x86_64", 1),
            phrase(x86_text, "aarch64", 1),
        ],
        Vec::new(),
    ))
    .unwrap();
    assert_eq!(gate(&arm_path, &swapped, "aarch64")["status"], "FAIL");
    assert_eq!(gate(&x86_path, &swapped, "x86_64")["status"], "FAIL");
}

#[test]
fn machine_bytes_outside_the_admitted_context_are_not_cleared() {
    let context = b"HEAD-e8gfw\x00-TAIL";
    let reviewed = parse_reviewed(&document(
        Vec::new(),
        vec![json!({
            "path": "bin/aegis-client",
            "class": "gfw",
            "hex": "484541442d6538676677002d5441494c",
            "count": 1,
            "comment": "machine code, not text",
            "architectures": ["x86_64"],
            "owner_decision": "2026-11-25"
        })],
    ))
    .unwrap();
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    archive(&path, context);
    assert_eq!(gate(&path, &reviewed, "x86_64")["status"], "PASS");
    let mut outside = context.to_vec();
    outside.extend_from_slice(b" later gfw");
    archive(&path, &outside);
    let report = gate(&path, &reviewed, "x86_64");
    assert_eq!(report["status"], "FAIL");
    assert_eq!(reasons(&report), ["uncovered"]);
    archive(&path, context);
    let arm = gate(&path, &reviewed, "aarch64");
    assert_eq!(arm["status"], "FAIL");
    assert_eq!(reasons(&arm), ["uncovered"]);
}

#[test]
fn compiled_list_splits_phrases_by_architecture() {
    let list: Value = serde_json::from_str(include_str!("release_opsec_admissions.json")).unwrap();
    parse_reviewed(include_str!("release_opsec_admissions.json")).unwrap();
    let phrases = list["phrases"].as_array().unwrap();
    assert_eq!(phrases.len(), 165);
    assert_eq!(
        phrases
            .iter()
            .filter(|row| row["architectures"] == json!(["aarch64"]))
            .count(),
        17
    );
    assert_eq!(
        phrases
            .iter()
            .filter(|row| row["architectures"] == json!(["x86_64"]))
            .count(),
        12
    );
    assert_eq!(
        phrases
            .iter()
            .filter(|row| row.get("architectures").is_none())
            .count(),
        136
    );
    let arm_context: Vec<_> = phrases
        .iter()
        .filter(|row| {
            row["architectures"] == json!(["aarch64"])
                && row["text"]
                    .as_str()
                    .unwrap()
                    .starts_with("aegis_firewall_chains_presentoperator:")
        })
        .collect();
    assert_eq!(arm_context.len(), 2);
    assert_eq!(arm_context[0]["text"], arm_context[1]["text"]);
    assert_eq!(arm_context[0]["text"].as_str().unwrap().len(), 240);
    assert!(list["files"]
        .as_array()
        .unwrap()
        .iter()
        .all(|row| row.get("architectures").is_none()));
    assert!(list["machine_bytes"].as_array().unwrap().is_empty());
}

// Exercise the shipped admission, rather than a parallel hand-written policy.
fn socks_label_reviewed() -> ReviewedPlaces {
    let mut doc: Value =
        serde_json::from_str(include_str!("release_opsec_admissions.json")).unwrap();
    let rows: Vec<Value> = doc["phrases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["text"] == "password: ")
        .cloned()
        .collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["path"], "bin/aegis-client");
    assert_eq!(rows[0]["class"], "disclosure_credential");
    assert_eq!(rows[0]["count"], 1);
    assert!(rows[0].get("architectures").is_none());
    doc["files"] = json!([]);
    doc["phrases"] = json!(rows);
    doc["machine_bytes"] = json!([]);
    parse_reviewed(&doc.to_string()).unwrap()
}

#[test]
fn socks_show_label_is_reviewed_on_both_release_architectures() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    archive(&path, b"username: \0password: ");
    let reviewed = socks_label_reviewed();
    for architecture in ["aarch64", "x86_64"] {
        let report = gate(&path, &reviewed, architecture);
        assert_eq!(report["status"], "PASS", "{report}");
        assert!(report["hits"].as_array().unwrap().is_empty());
        assert!(report["reviewed_place_errors"]
            .as_array()
            .unwrap()
            .is_empty());
    }
}

#[test]
fn socks_show_admission_keeps_other_credential_labels_fail_closed() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    let reviewed = socks_label_reviewed();
    for body in [
        b"password: \0password=unreviewed".as_slice(),
        b"password: \0Password: ",
        b"password: \0password: ",
        b"PASSWORD: ",
    ] {
        archive(&path, body);
        for architecture in ["aarch64", "x86_64"] {
            let report = gate(&path, &reviewed, architecture);
            assert_eq!(report["status"], "FAIL", "{report}");
            assert!(report["hits"]
                .as_array()
                .unwrap()
                .iter()
                .any(|hit| { hit["pattern"] == "disclosure_credential" }));
        }
    }
    // An exact admitted label in the program cannot cover another member.
    archive_member(&path, "notes.txt", b"password: ");
    for architecture in ["aarch64", "x86_64"] {
        let report = gate(&path, &reviewed, architecture);
        assert_eq!(report["status"], "FAIL", "{report}");
        assert!(!report["hits"].as_array().unwrap().is_empty());
    }
}

#[test]
fn reviewed_x86_jump_table_does_not_admit_other_gfw_bytes() {
    // Retain the historical masking regression after the production pin was removed.
    let machine = json!({
        "path": "bin/aegis-client",
        "class": "gfw",
        "hex": "4b46770197467701674677017f4677014f467701af467701",
        "count": 1,
        "comment": "Historical x86_64 compiler jump table in .rodata",
        "architectures": ["x86_64"],
        "owner_decision": "2026-11-25"
    });
    let bytes = super::decode_hex(machine["hex"].as_str().unwrap()).unwrap();
    assert_eq!(bytes.len(), 24);
    let reviewed = parse_reviewed(&document(Vec::new(), vec![machine])).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("client.tar.gz");
    archive(&path, &bytes);
    assert_eq!(gate(&path, &reviewed, "x86_64")["status"], "PASS");
    assert_eq!(gate(&path, &reviewed, "aarch64")["status"], "FAIL");
    let mut extra = bytes.clone();
    extra.extend(b"\0gfw\0");
    archive(&path, &extra);
    let report = gate(&path, &reviewed, "x86_64");
    assert_eq!(report["status"], "FAIL");
    assert!(reasons(&report).contains(&"uncovered".to_owned()));
    let mut altered = bytes;
    altered[0] ^= 1;
    archive(&path, &altered);
    assert_eq!(gate(&path, &reviewed, "x86_64")["status"], "FAIL");
}
