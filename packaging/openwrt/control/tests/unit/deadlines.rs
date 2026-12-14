use super::*;
use std::time::Instant;

#[test]
fn control_bounds_child_and_inherited_stdout() {
    for script in ["sleep 5", "sleep 5 & exit 0"] {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        let start = Instant::now();
        assert!(execute(command, Duration::from_millis(100), 8192).is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}

#[test]
fn control_checks_limit_exit_and_apk_budget() {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "printf 12345"]);
    assert!(execute(command, Duration::from_secs(1), 4).is_err());
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "exit 7"]);
    assert!(execute(command, Duration::from_secs(1), 4).is_err());
    assert_eq!(APK_BUDGET, Duration::from_secs(600));
}
