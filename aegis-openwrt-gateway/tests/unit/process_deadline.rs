use super::*;

fn shell(script: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", script]);
    command
}

#[test]
fn descendant_holding_stdout_has_one_deadline() {
    let start = Instant::now();
    let result = run(shell("sleep 5 & exit 0"), b"", Duration::from_millis(100));
    let error = result.unwrap_err().0;
    assert!(
        error.contains("exceeded the deadline") && error.contains("\n") && error.contains("срок")
    );
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn blocked_writer_and_child_are_bounded_together() {
    let start = Instant::now();
    assert!(run(
        shell("sleep 5"),
        &vec![b'x'; 1_048_576],
        Duration::from_millis(100)
    )
    .is_err());
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn pipes_and_exit_status_are_checked() {
    assert_eq!(
        run(shell("cat"), b"safe input", Duration::from_secs(1)).unwrap(),
        "safe input"
    );
    assert!(run(shell("exit 7"), b"", Duration::from_secs(1)).is_err());
    assert!(run(
        shell("head -c 1048577 /dev/zero"),
        b"",
        Duration::from_secs(1)
    )
    .is_err());
}

#[test]
fn timeout_stops_the_recorded_descendant() {
    let path = std::env::temp_dir().join(format!("gateway-child-{}", std::process::id()));
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", "sleep 5 & echo $! > \"$1\"; wait", "gateway-test"])
        .arg(&path);
    assert!(run(command, b"", Duration::from_millis(200)).is_err());
    let pid: u32 = std::fs::read_to_string(&path)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let state = std::fs::read_to_string(format!("/proc/{pid}/stat"));
        if state.as_ref().map_or(true, |s| {
            s.rsplit_once(") ")
                .is_some_and(|(_, tail)| tail.starts_with('Z'))
        }) {
            break;
        }
        assert!(Instant::now() < deadline, "Потомок пережил срок команды");
        std::thread::sleep(Duration::from_millis(10));
    }
    std::fs::remove_file(path).unwrap();
}
