use super::*;

#[test]
fn only_listed_actions_exist() {
    for action in [Action::Resume, Action::Enable, Action::Disable] {
        assert_eq!(Action::parse(action.name().as_ref()), Some(action));
    }
    for name in ["", "invite", "enable ", "upgrade", "../enable"] {
        assert_eq!(Action::parse(name.as_ref()), None);
    }
}

#[test]
fn running_without_its_lock_is_reported_as_interrupted() {
    let value = |state| json!({"name": "enable", "state": state, "message": ""});
    assert_eq!(settle(value("running"), true), value("interrupted"));
    assert_eq!(settle(value("running"), false), value("running"));
    for state in ["done", "failed"] {
        assert_eq!(settle(value(state), true), value(state));
    }
}

/// Замок живёт, пока жив ребёнок, которому он передан через stdin.
#[test]
fn lock_is_held_by_the_child_after_the_parent_closes_it() {
    let path = std::env::temp_dir().join(format!("aegis-job-{}", std::process::id()));
    let open = || {
        OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap()
    };
    let lock = open();
    assert!(locked(&lock));
    let mut child = Command::new("/bin/sleep")
        .arg("30")
        .stdin(Stdio::from(lock))
        .spawn()
        .unwrap();
    assert!(!locked(&open()));
    child.kill().unwrap();
    child.wait().unwrap();
    // Соседний тест в тот же миг может держать копию дескриптора между fork и exec.
    let released = (0..100).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(10));
        locked(&open())
    });
    assert!(released);
    fs::remove_file(path).unwrap();
}
