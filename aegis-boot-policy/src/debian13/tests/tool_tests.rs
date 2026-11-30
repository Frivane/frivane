use super::*;
#[test]
fn decoder_input_is_fully_sealed_and_rewound() {
    let file = input(b"signed archive bytes").unwrap();
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    assert_eq!(
        seals,
        libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL
    );
    assert!(std::os::unix::fs::FileExt::write_at(&file, b"x", 0).is_err());
    let mut bytes = Vec::new();
    (&file).read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"signed archive bytes");
}
fn child(script: &str) -> Child {
    Command::new("/bin/sh")
        .args(["-c", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}
fn stop(child: &mut Child) {
    if child.try_wait().unwrap().is_none() {
        child.kill().unwrap();
    }
    child.wait().unwrap();
}
#[test]
fn decoder_output_bounds_and_closed_pipe_hang_are_refused() {
    let mut process = child("printf 123456789");
    assert_eq!(
        bounded_output(&mut process, 8, Duration::from_secs(1))
            .unwrap_err()
            .code,
        "decoder_output_bound"
    );
    stop(&mut process);
    let mut process = child("exec 1>&- 2>&-; sleep 5");
    assert_eq!(
        bounded_output(&mut process, 8, Duration::from_millis(20))
            .unwrap_err()
            .code,
        "decoder_timeout"
    );
    stop(&mut process);
    let mut process = child("printf accepted");
    assert_eq!(
        bounded_output(&mut process, 8, Duration::from_secs(1)).unwrap(),
        b"accepted"
    );
    stop(&mut process);
}

#[test]
fn tool_invocations_are_limited_to_exact_read_only_queries() {
    let mut args = vec![
        "list-units",
        "--all",
        "--no-legend",
        "--plain",
        "--no-pager",
        "--no-ask-password",
    ];
    assert!(invocation("systemctl", &args));
    args[0] = "list-unit-files";
    assert!(invocation("systemctl", &args));
    for action in [
        "start",
        "stop",
        "enable",
        "disable",
        "daemon-reload",
        "show",
    ] {
        args[0] = action;
        assert!(!invocation("systemctl", &args));
    }
    args[0] = "list-units";
    args.push("cloud-init*");
    assert!(!invocation("systemctl", &args));
    assert!(!invocation("systemctl", &[]));
    assert!(!invocation("zstd", &args));
    assert!(invocation(
        "zstd",
        &["-d", "-q", "-c", "--no-progress", "-M64MB"]
    ));
}

#[test]
fn successful_tool_with_stderr_is_not_inventory_proof() {
    let mut process = child("printf warning >&2");
    assert_eq!(
        bounded_output(&mut process, 32, Duration::from_secs(1))
            .unwrap_err()
            .code,
        "decoder_diagnostics"
    );
    stop(&mut process);
}
