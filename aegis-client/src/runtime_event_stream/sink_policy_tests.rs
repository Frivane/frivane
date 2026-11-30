//! Audit 50: finite runtime event sink policy, on the actual stream type.
use super::*;
use serde_json::json;

fn emit_numbered(stream: &RuntimeEventStream, count: usize) {
    for sequence in 0..count {
        stream.emit(
            "info",
            RuntimeEventCode::IngressSessionFailed,
            "ingress session failed",
            json!({ "sequence": sequence, "padding": "x".repeat(96) }),
        );
    }
}

fn records(path: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(path).unwrap();
    assert!(
        text.is_empty() || text.ends_with('\n'),
        "complete records only"
    );
    text.lines()
        .map(|line| serde_json::from_str(line).expect("each line is one JSON record"))
        .collect()
}

#[test]
fn sustained_events_stay_within_two_bounded_files_and_keep_the_newest() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("runtime-events.jsonl");
    let limit = 4096;
    let stream = RuntimeEventStream::with_file_limit(&path, limit).unwrap();
    emit_numbered(&stream, 2000);
    let rotated = rotated_event_path(&path);
    let active_len = std::fs::metadata(&path).unwrap().len();
    let rotated_len = std::fs::metadata(&rotated).unwrap().len();
    assert!(active_len <= limit, "active file {active_len} > {limit}");
    assert!(rotated_len <= limit, "rotated file {rotated_len} > {limit}");
    let mut names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "runtime-events.jsonl",
            "runtime-events.jsonl.1",
            "runtime-events.jsonl.lock"
        ],
        "only the active file, its predecessor and the owner sidecar exist"
    );
    let newest = records(&path);
    let older = records(&rotated);
    assert!(!newest.is_empty() && !older.is_empty());
    assert_eq!(newest.last().unwrap()["fields"]["sequence"], 1999);
    // The two files hold one contiguous tail in order, without split records.
    let sequences: Vec<_> = older
        .iter()
        .chain(&newest)
        .map(|record| record["fields"]["sequence"].as_u64().unwrap())
        .collect();
    assert!(sequences.windows(2).all(|pair| pair[1] == pair[0] + 1));
    assert_eq!(stream.dropped_events(), 0);
}

#[test]
fn oversized_record_is_dropped_whole_and_later_records_continue() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("runtime-events.jsonl");
    let stream = RuntimeEventStream::with_file_limit(&path, 1024).unwrap();
    stream.emit(
        "info",
        RuntimeEventCode::IngressSessionFailed,
        "ingress session failed",
        json!({ "padding": "y".repeat(4096) }),
    );
    emit_numbered(&stream, 1);
    let kept = records(&path);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0]["fields"]["sequence"], 0);
    assert_eq!(stream.dropped_events(), 1);
}

#[cfg(unix)]
#[test]
fn rotation_never_replaces_a_foreign_entry_and_the_bound_still_holds() {
    let dir = tempfile::tempdir().unwrap();
    let foreign = dir.path().join("foreign.txt");
    std::fs::write(&foreign, b"foreign content\n").unwrap();
    let path = dir.path().join("runtime-events.jsonl");
    std::os::unix::fs::symlink(&foreign, rotated_event_path(&path)).unwrap();
    let limit = 2048;
    let stream = RuntimeEventStream::with_file_limit(&path, limit).unwrap();
    emit_numbered(&stream, 500);
    assert_eq!(std::fs::read(&foreign).unwrap(), b"foreign content\n");
    assert!(std::fs::symlink_metadata(rotated_event_path(&path))
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(std::fs::metadata(&path).unwrap().len() <= limit);
    records(&path);
    assert!(stream.dropped_events() > 0);
}

#[cfg(unix)]
#[test]
fn linked_sink_name_is_bounded_without_renaming_the_link_or_its_target() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("operator-owned.jsonl");
    std::fs::write(&target, b"").unwrap();
    let path = dir.path().join("runtime-events.jsonl");
    std::os::unix::fs::symlink(&target, &path).unwrap();
    let limit = 2048;
    let stream = RuntimeEventStream::with_file_limit(&path, limit).unwrap();
    emit_numbered(&stream, 500);
    assert!(std::fs::symlink_metadata(&path)
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(!rotated_event_path(&path).exists());
    assert!(std::fs::metadata(&target).unwrap().len() <= limit);
    records(&target);
}

#[cfg(target_os = "linux")]
#[test]
fn write_error_stops_the_sink_instead_of_retrying() {
    // /dev/full fails every write with ENOSPC; it is a device, not a file
    // the policy may rotate or truncate.
    let stream = RuntimeEventStream::with_file_limit(Path::new("/dev/full"), 1024).unwrap();
    emit_numbered(&stream, 3);
    assert_eq!(stream.dropped_events(), 3);
    assert!(stream.sink.lock().unwrap().stopped);
}

fn emit_tagged(stream: &RuntimeEventStream, writer: &str, sequence: usize) {
    stream.emit(
        "info",
        RuntimeEventCode::IngressSessionFailed,
        "ingress session failed",
        json!({ "writer": writer, "sequence": sequence, "padding": "w".repeat(64) }),
    );
}

fn legacy_lines(count: usize) -> String {
    (0..count)
        .map(|index| {
            format!(
                "{{\"legacy\":{index},\"padding\":\"{}\"}}\n",
                "z".repeat(64)
            )
        })
        .collect()
}

// A log grown before the bound (larger than one file) must not become an
// oversized predecessor: only its newest whole records are kept.
#[test]
fn oversized_earlier_log_keeps_only_its_newest_whole_records_within_the_bound() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("runtime-events.jsonl");
    std::fs::write(&path, legacy_lines(200)).unwrap();
    let limit = 4096;
    let stream = RuntimeEventStream::with_file_limit(&path, limit).unwrap();
    emit_numbered(&stream, 1);
    let rotated = rotated_event_path(&path);
    let rotated_len = std::fs::metadata(&rotated).unwrap().len();
    assert!(rotated_len <= limit, "predecessor {rotated_len} > {limit}");
    let kept = records(&rotated);
    assert!(!kept.is_empty());
    let legacy: Vec<_> = kept
        .iter()
        .map(|record| record["legacy"].as_u64().unwrap())
        .collect();
    assert_eq!(*legacy.last().unwrap(), 199, "newest earlier record kept");
    assert!(legacy.windows(2).all(|pair| pair[1] == pair[0] + 1));
    emit_numbered(&stream, 300);
    assert!(std::fs::metadata(&path).unwrap().len() <= limit);
    assert!(std::fs::metadata(&rotated).unwrap().len() <= limit);
    assert_eq!(stream.dropped_events(), 0);
}

#[test]
fn torn_earlier_record_is_terminated_before_the_first_own_record() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("runtime-events.jsonl");
    std::fs::write(&path, "{\"legacy\":1}\n{\"torn\":").unwrap();
    let stream = RuntimeEventStream::with_file_limit(&path, 4096).unwrap();
    emit_numbered(&stream, 1);
    let text = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert_eq!(lines[1], "{\"torn\":");
    let own: Value = serde_json::from_str(lines[2]).expect("own record is a whole line");
    assert_eq!(own["fields"]["sequence"], 0);
}

// Two writers on one path: the first owns it, the second writes nothing
// and takes over only after the first is released.
#[test]
fn second_writer_on_the_same_path_writes_nothing_while_the_first_owns_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("runtime-events.jsonl");
    let limit = 2048;
    let first = RuntimeEventStream::with_file_limit(&path, limit).unwrap();
    let second = RuntimeEventStream::with_file_limit(&path, limit).unwrap();
    emit_tagged(&first, "first", 0);
    emit_tagged(&second, "second", 0);
    let shared: Vec<_> = records(&path)
        .iter()
        .map(|record| record["fields"]["writer"].clone())
        .collect();
    assert_eq!(
        shared,
        ["first"],
        "the second writer appended to the owned file"
    );
    for sequence in 1..300 {
        emit_tagged(&first, "first", sequence);
        emit_tagged(&second, "second", sequence);
    }
    let rotated = rotated_event_path(&path);
    assert!(std::fs::metadata(&path).unwrap().len() <= limit);
    assert!(std::fs::metadata(&rotated).unwrap().len() <= limit);
    let written: Vec<_> = records(&rotated)
        .into_iter()
        .chain(records(&path))
        .collect();
    assert!(written
        .iter()
        .all(|record| record["fields"]["writer"] == "first"));
    let sequences: Vec<_> = written
        .iter()
        .map(|record| record["fields"]["sequence"].as_u64().unwrap())
        .collect();
    assert_eq!(*sequences.last().unwrap(), 299);
    assert!(sequences.windows(2).all(|pair| pair[1] == pair[0] + 1));
    assert_eq!(first.dropped_events(), 0);
    assert_eq!(second.dropped_events(), 300);
    assert!(
        !second.sink.lock().unwrap().stopped,
        "bounded wait, not a stop"
    );
    drop(first);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    emit_tagged(&second, "second", 300);
    let after = records(&path);
    assert_eq!(after.last().unwrap()["fields"]["writer"], "second");
    assert!(std::fs::metadata(&path).unwrap().len() <= limit);
}

// Same uid is not provenance: a regular `.1` this sink did not produce is
// never replaced, and the bound still holds.
#[test]
fn rotation_never_replaces_a_same_uid_regular_file_it_did_not_produce() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("runtime-events.jsonl");
    let rotated = rotated_event_path(&path);
    std::fs::write(&rotated, b"operator sentinel\n").unwrap();
    let limit = 2048;
    let stream = RuntimeEventStream::with_file_limit(&path, limit).unwrap();
    emit_numbered(&stream, 500);
    assert_eq!(std::fs::read(&rotated).unwrap(), b"operator sentinel\n");
    assert!(std::fs::metadata(&path).unwrap().len() <= limit);
    records(&path);
    assert!(stream.sink.lock().unwrap().stopped);
    assert!(stream.dropped_events() > 0);
}

// The owner's own recorded predecessor is replaced again after a restart.
#[test]
fn own_recorded_predecessor_is_replaced_after_an_owner_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("runtime-events.jsonl");
    let rotated = rotated_event_path(&path);
    let limit = 2048;
    let first = RuntimeEventStream::with_file_limit(&path, limit).unwrap();
    for sequence in 0..30 {
        emit_tagged(&first, "first", sequence);
    }
    assert!(rotated.exists(), "first owner rotated once");
    drop(first);
    let second = RuntimeEventStream::with_file_limit(&path, limit).unwrap();
    for sequence in 0..60 {
        emit_tagged(&second, "second", sequence);
    }
    assert!(!second.sink.lock().unwrap().stopped);
    assert_eq!(records(&rotated)[0]["fields"]["writer"], "second");
    assert!(std::fs::metadata(&rotated).unwrap().len() <= limit);
    assert!(std::fs::metadata(&path).unwrap().len() <= limit);
}

#[test]
fn foreign_owner_sidecar_is_never_claimed_or_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("runtime-events.jsonl");
    let mut sidecar = path.as_os_str().to_os_string();
    sidecar.push(".lock");
    std::fs::write(&sidecar, b"operator notes\n").unwrap();
    let stream = RuntimeEventStream::with_file_limit(&path, 4096).unwrap();
    emit_numbered(&stream, 10);
    assert_eq!(std::fs::read(&sidecar).unwrap(), b"operator notes\n");
    // Without ownership the active name is not even created.
    assert!(!path.exists());
    assert!(stream.sink.lock().unwrap().stopped);
}

fn first_own_line(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).unwrap();
    serde_json::from_str(text.lines().next().expect("own line")).expect("whole own record")
}

fn last_legacy(path: &Path) -> u64 {
    let kept = records(path);
    let legacy: Vec<_> = kept
        .iter()
        .map(|record| record["legacy"].as_u64().unwrap())
        .collect();
    assert!(legacy.windows(2).all(|pair| pair[1] == pair[0] + 1));
    *legacy.last().expect("whole earlier records kept")
}

// A constructor that runs while the owner is between its rotation rename and
// the creation of the successor must not create the active name; the owner
// keeps writing and the second instance takes over only after release.
#[test]
fn constructor_during_owner_rotation_cannot_create_the_active_name() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("runtime-events.jsonl");
    let limit = 2048;
    let owner = RuntimeEventStream::with_file_limit(&path, limit).unwrap();
    let second = std::rc::Rc::new(std::cell::RefCell::new(None));
    let active_seen = std::rc::Rc::new(std::cell::Cell::new(None));
    {
        let second = second.clone();
        let active_seen = active_seen.clone();
        let hook_path = path.clone();
        set_after_rotate_rename_hook(Box::new(move || {
            let stream = RuntimeEventStream::with_file_limit(&hook_path, limit).unwrap();
            active_seen.set(Some(hook_path.exists()));
            *second.borrow_mut() = Some(stream);
        }));
    }
    for sequence in 0..300 {
        emit_tagged(&owner, "owner", sequence);
    }
    assert_eq!(
        active_seen.get(),
        Some(false),
        "a non-owner constructor created the active name"
    );
    let second = second.borrow_mut().take().expect("hook ran at a rotation");
    for sequence in 0..20 {
        emit_tagged(&second, "second", sequence);
    }
    assert!(!owner.sink.lock().unwrap().stopped, "owner kept writing");
    assert_eq!(owner.dropped_events(), 0);
    assert_eq!(second.dropped_events(), 20);
    let rotated = rotated_event_path(&path);
    let written: Vec<_> = records(&rotated)
        .into_iter()
        .chain(records(&path))
        .collect();
    assert!(written
        .iter()
        .all(|record| record["fields"]["writer"] == "owner"));
    let sequences: Vec<_> = written
        .iter()
        .map(|record| record["fields"]["sequence"].as_u64().unwrap())
        .collect();
    assert_eq!(*sequences.last().unwrap(), 299);
    assert!(sequences.windows(2).all(|pair| pair[1] == pair[0] + 1));
    drop(owner);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    for sequence in 0..60 {
        emit_tagged(&second, "second", sequence);
    }
    assert!(
        !second.sink.lock().unwrap().stopped,
        "takeover replaces the recorded predecessor"
    );
    assert_eq!(records(&rotated)[0]["fields"]["writer"], "second");
    assert!(std::fs::metadata(&path).unwrap().len() <= limit);
    assert!(std::fs::metadata(&rotated).unwrap().len() <= limit);
}

#[test]
fn oversized_earlier_log_with_a_torn_tail_keeps_only_whole_records() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("runtime-events.jsonl");
    std::fs::write(&path, legacy_lines(200) + "{\"torn\":").unwrap();
    let limit = 4096;
    let stream = RuntimeEventStream::with_file_limit(&path, limit).unwrap();
    emit_numbered(&stream, 1);
    let rotated = rotated_event_path(&path);
    assert!(std::fs::metadata(&rotated).unwrap().len() <= limit);
    assert_eq!(last_legacy(&rotated), 199);
    assert_eq!(first_own_line(&path)["fields"]["sequence"], 0);
}

#[test]
fn torn_tail_longer_than_a_file_does_not_displace_earlier_whole_records() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("runtime-events.jsonl");
    let limit = 4096;
    std::fs::write(&path, legacy_lines(30) + &"q".repeat(5000)).unwrap();
    let stream = RuntimeEventStream::with_file_limit(&path, limit).unwrap();
    emit_numbered(&stream, 1);
    let rotated = rotated_event_path(&path);
    assert!(std::fs::metadata(&rotated).unwrap().len() <= limit);
    assert_eq!(last_legacy(&rotated), 29);
    assert_eq!(first_own_line(&path)["fields"]["sequence"], 0);
}

#[test]
fn torn_record_ending_exactly_at_the_bound_keeps_only_whole_records() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("runtime-events.jsonl");
    let limit = 2048;
    let mut content = legacy_lines(20);
    content.push_str("{\"torn\":\"");
    assert!(content.len() < limit as usize);
    content.push_str(&"q".repeat(limit as usize - content.len()));
    assert_eq!(content.len() as u64, limit);
    std::fs::write(&path, content).unwrap();
    let stream = RuntimeEventStream::with_file_limit(&path, limit).unwrap();
    emit_numbered(&stream, 1);
    let rotated = rotated_event_path(&path);
    assert!(std::fs::metadata(&rotated).unwrap().len() <= limit);
    assert_eq!(last_legacy(&rotated), 19);
    assert_eq!(first_own_line(&path)["fields"]["sequence"], 0);
}
