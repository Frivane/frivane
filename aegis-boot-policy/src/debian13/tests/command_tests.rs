use super::*;
#[test]
fn options_are_exact_and_cannot_delegate_facts_or_change_roots() {
    for arguments in [
        vec![],
        vec!["unknown"],
        vec!["collect"],
        vec!["gate-cmdline", "--root", "/"],
        vec!["gate-late", "--generation"],
        vec!["gate-late", "--generation", "a", "--generation", "b"],
        vec!["inspect", "--facts", "facts.json"],
    ] {
        let arguments: Vec<_> = arguments.into_iter().map(str::to_owned).collect();
        assert!(Options::parse(&arguments).is_err());
    }
    let args = vec!["gate-late".into(), "--generation".into(), "a".into()];
    assert_eq!(Options::parse(&args).unwrap().get("--generation"), "a");
}
#[test]
fn normal_commands_require_root_before_reading_caller_paths() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let args: Vec<_> = [
        "collect",
        "--gate",
        "/does/not/exist",
        "--gate-sha256",
        "bad",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(run(&args).err().unwrap().code, "root_required");
}
