//! Execute the full build-side binary, rather than only its library entrypoint.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, process::Command};

#[test]
fn installed_eleven_binary_writes_bound_refusals_and_never_overwrites() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("manifest.json");
    let journal = dir.path().join("journal.json");
    let output = dir.path().join("receipts");
    fs::write(&manifest, br#"{"version":1,"cases":[]}"#).unwrap();
    let bytes = serde_json::to_vec(&json!({"version":1,"observations":[]})).unwrap();
    fs::write(&journal, &bytes).unwrap();
    let hash = format!("{:x}", Sha256::digest(&bytes));
    let invoke = || {
        Command::new(env!("CARGO_BIN_EXE_aegis-measure"))
            .arg("installed-eleven")
            .arg("--input-json")
            .arg(&manifest)
            .arg("--journal-file")
            .arg(&journal)
            .arg("--journal-sha256")
            .arg(&hash)
            .arg("--output-dir")
            .arg(&output)
            .output()
            .unwrap()
    };
    let result = invoke();
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let before = fs::read(output.join("summary.json")).unwrap();
    let summary: Value = serde_json::from_slice(&before).unwrap();
    assert_eq!(summary["work_pass_count"], 0);
    assert_eq!(summary["journal_sha256"], hash);
    let receipts = summary["receipt_sha256"].as_object().unwrap();
    assert_eq!(receipts.len(), 11);
    for (work, expected) in receipts {
        let bytes = fs::read(output.join(format!("{work}.json"))).unwrap();
        assert_eq!(expected, &format!("{:x}", Sha256::digest(&bytes)));
        let receipt: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(receipt["scope"], "refused");
        assert_eq!(receipt["pass"], false);
        assert_eq!(receipt["adapter_status"], "gap");
        assert!(!receipt["adapter_gap"].as_str().unwrap().is_empty());
    }
    assert_eq!(invoke().status.code(), Some(1));
    assert_eq!(fs::read(output.join("summary.json")).unwrap(), before);
}
