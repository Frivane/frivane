use super::*;

#[test]
fn parent_death_helper() {
    let Some(path) = std::env::var_os("AEGIS_TEST_PARENT_DEATH_PATH") else {
        return;
    };
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", "echo $$ > \"$1\"; exec sleep 5", "deadline-test"])
        .arg(path);
    let _ = run(command, b"", Duration::from_secs(10));
}

#[test]
fn nested_command_dies_with_its_recorded_parent() {
    let path = std::env::temp_dir().join(format!("gateway-parent-death-{}", std::process::id()));
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "process::death_tests::parent_death_helper"])
        .env("AEGIS_TEST_PARENT_DEATH_PATH", &path)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let pid: u32 = loop {
        if let Ok(raw) = std::fs::read_to_string(&path) {
            if let Ok(pid) = raw.trim().parse() {
                break pid;
            }
        }
        assert!(Instant::now() < deadline, "Дочерняя команда не запущена");
        std::thread::sleep(Duration::from_millis(5));
    };
    child.kill().unwrap();
    child.wait().unwrap();
    loop {
        let state = std::fs::read_to_string(format!("/proc/{pid}/stat"));
        if state.as_ref().map_or(true, |s| {
            s.rsplit_once(") ")
                .is_some_and(|(_, tail)| tail.starts_with('Z'))
        }) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "Вложенная команда пережила родителя"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    std::fs::remove_file(path).unwrap();
}
