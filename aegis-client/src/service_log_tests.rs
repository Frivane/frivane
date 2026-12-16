use super::*;
use std::io::Write;

fn lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_log_sits_in_a_logs_folder_beside_the_configuration() {
    let config = Path::new("root").join("config").join("aegis.toml");
    assert_eq!(
        path_for(&config),
        Path::new("root")
            .join("config")
            .join("logs")
            .join("client.log")
    );
}

#[test]
fn a_full_file_rotates_and_the_oldest_goes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("logs").join("client.log");
    let mut log = RotatingFile::open(path.clone(), 100, 3).unwrap();
    for index in 0..20 {
        log.write_all(format!("line {index:02} {}\n", "x".repeat(30)).as_bytes())
            .unwrap();
    }
    log.flush().unwrap();
    let current = lines(&path);
    let first = lines(&log.rotated(1));
    let second = lines(&log.rotated(2));
    assert!(!log.rotated(3).exists(), "only three files are kept");
    for file in [&current, &first, &second] {
        assert!(!file.is_empty());
        assert!(file.len() <= 2, "{file:?}");
    }
    assert_eq!(current.last().unwrap()[..7], *"line 19");
    // Lines stay whole and in order across the files.
    let all: Vec<_> = second.iter().chain(&first).chain(&current).collect();
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1], "{pair:?}");
    }
    for path in [path.clone(), log.rotated(1), log.rotated(2)] {
        assert!(fs::metadata(&path).unwrap().len() <= 100);
    }
}

#[test]
fn reopening_continues_the_file_and_its_count() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client.log");
    {
        let mut log = RotatingFile::open(path.clone(), 100, 2).unwrap();
        log.write_all(&[b'a'; 60]).unwrap();
    }
    let mut log = RotatingFile::open(path.clone(), 100, 2).unwrap();
    log.write_all(&[b'b'; 60]).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().len(), 60);
    assert_eq!(fs::metadata(log.rotated(1)).unwrap().len(), 60);
}

#[test]
fn the_service_writes_private_events_to_its_file() {
    use tracing_subscriber::layer::SubscriberExt;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config").join("aegis.toml");
    let log = open_for(&config).expect("open the service log");
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .event_format(crate::runtime_jsonl::PrivateEventFormat)
            .with_writer(log),
    );
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(
            target: "aegis::explain",
            module = "carrier_failover",
            decision = "opened",
            reason = "h2_attempt",
            flow = 7u64,
        );
        tracing::warn!(target: "aegis::explain", reason = "relay.example.invalid:443");
    });
    let written = lines(&path_for(&config));
    assert_eq!(written.len(), 2, "{written:?}");
    assert!(
        written[0].contains("\"decision\":\"opened\""),
        "{}",
        written[0]
    );
    assert!(written[0].contains("\"flow\":7"), "{}", written[0]);
    assert!(
        !written.join("\n").contains("relay.example.invalid"),
        "no destination reaches the file: {written:?}"
    );
}

#[test]
fn the_default_filter_keeps_session_events_and_drops_other_info() {
    use tracing_subscriber::layer::SubscriberExt;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("aegis.toml");
    let log = open_for(&config).expect("open the service log");
    let subscriber = tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(DEFAULT_FILTER))
        .with(
            tracing_subscriber::fmt::layer()
                .event_format(crate::runtime_jsonl::PrivateEventFormat)
                .with_writer(log),
        );
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(
            target: "aegis_client::relay::events",
            event_code = "relay_transport_selected",
            target_host = "relay.example.invalid",
        );
        tracing::info!(target: "aegis_client::relay::events", event_code = "relay_session_succeeded");
        tracing::info!(target: "aegis_client::relay", event_code = "relay_session_started");
        tracing::debug!(target: "aegis_client::relay::events", event_code = "relay_session_completed");
        tracing::warn!(target: "aegis_client::ingress", event_code = "relay_transport_failed");
    });
    let written = lines(&path_for(&config));
    let codes: Vec<_> = written
        .iter()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["event_code"].clone())
        .collect();
    assert_eq!(
        codes,
        [
            "relay_transport_selected",
            "relay_session_succeeded",
            "relay_transport_failed"
        ],
        "{written:?}"
    );
    assert!(
        !written.join("\n").contains("relay.example.invalid"),
        "{written:?}"
    );
}

#[test]
fn every_service_log_line_carries_its_time() {
    use tracing_subscriber::layer::SubscriberExt;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("aegis.toml");
    let log = open_for(&config).expect("open the service log");
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .event_format(crate::runtime_jsonl::PrivateEventFormat)
            .with_writer(log),
    );
    let clock = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    };
    let before = clock();
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(target: "aegis_client::relay::events", event_code = "relay_session_started");
        tracing::warn!(target: "aegis_client::ingress", event_code = "relay_transport_failed");
        tracing::info!(target: "aegis::explain", module = "brain", decision = "selected", reason = "h2_attempt");
    });
    let after = clock();
    let written = lines(&path_for(&config));
    assert_eq!(written.len(), 3, "{written:?}");
    for line in &written {
        let record: serde_json::Value = serde_json::from_str(line).unwrap();
        let ts = record["ts_unix_ms"]
            .as_u64()
            .unwrap_or_else(|| panic!("no time: {line}"));
        assert!(
            (before..=after).contains(&ts),
            "{ts} not in {before}..={after}: {line}"
        );
        assert_eq!(line.matches("ts_unix_ms").count(), 1, "{line}");
    }
}

#[test]
fn only_json_objects_get_a_time() {
    assert_eq!(
        super::with_time(b"{}\n", 5).unwrap(),
        b"{\"ts_unix_ms\":5}\n".to_vec()
    );
    assert_eq!(
        super::with_time(b"{\"a\":1}\n", 5).unwrap(),
        b"{\"ts_unix_ms\":5,\"a\":1}\n".to_vec()
    );
    assert!(super::with_time(b"{\"ts_unix_ms\":1}\n", 5).is_none());
    assert!(super::with_time(b"plain text\n", 5).is_none());
}

/// Review r3, N5: a rotation that cannot move the live file (on Windows,
/// another program holding it without delete sharing) must not stop the log.
/// Here `client.log.1` is a directory that is not empty, so the move fails;
/// the live file is cut instead, stays within the limit and keeps the newest
/// lines.
#[test]
fn a_failed_rotation_keeps_writing_within_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("logs").join("client.log");
    let blocked = dir.path().join("logs").join("client.log.1");
    fs::create_dir_all(blocked.join("held")).unwrap();
    let mut log = RotatingFile::open(path.clone(), 100, 2).unwrap();
    for index in 0..20 {
        log.write_all(format!("line {index:02} {}\n", "x".repeat(30)).as_bytes())
            .expect("the log keeps writing");
        assert!(fs::metadata(&path).unwrap().len() <= 100);
    }
    log.flush().unwrap();
    let kept = lines(&path);
    assert!(!kept.is_empty());
    assert!(kept.last().unwrap().starts_with("line 19 "), "{kept:?}");
    assert!(
        blocked.join("held").is_dir(),
        "the blocked file is left alone"
    );
}

/// Review 0354: a rotation that could open no file at all (here the whole
/// logs folder is gone) used to leave the log closed until a restart. The
/// line that met the failure is lost; the next one opens the file again.
#[cfg(unix)]
#[test]
fn the_log_opens_again_after_a_rotation_that_opened_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("logs");
    let path = folder.join("client.log");
    let mut log = RotatingFile::open(path.clone(), 100, 2).unwrap();
    log.write_all(&[b'a'; 60]).unwrap();
    fs::remove_dir_all(&folder).unwrap();
    assert!(
        log.write_all(&[b'b'; 60]).is_err(),
        "the rotation finds no folder to open a file in"
    );
    log.write_all(b"after\n").expect("the log opens again");
    log.flush().unwrap();
    assert_eq!(lines(&path), ["after"]);
}
