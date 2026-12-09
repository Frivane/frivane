#![cfg(unix)]

// Even a CLI-only harness receives --wrap=fork from the package build script.
// Name the client symbol so rustc includes its defining rlib in this test.
#[cfg(target_os = "linux")]
#[test]
fn linux_fork_wrapper_object_is_linked() {
    let ptr = aegis_client::flock_fork::__wrap_fork as *const ();
    assert!(!ptr.is_null());
}

#[test]
fn explain_actual_reset_command_is_private_and_default_off() {
    for enabled in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_aegis-client"));
        command
            .args(["network-memory", "reset", "--directory"])
            .arg(directory.path())
            .env_remove("RUST_LOG");
        if enabled {
            command.env("RUST_LOG", "aegis::explain=info");
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "reset must succeed without client startup"
        );
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!stderr.contains(directory.path().to_str().unwrap()));
        if enabled {
            let events: Vec<serde_json::Value> = stderr
                .lines()
                .filter_map(|line| serde_json::from_str(line).ok())
                .collect();
            assert_eq!(events.len(), 1, "one reset, one explanation: {stderr}");
            assert_eq!(events[0]["module"], "network_memory");
            assert_eq!(events[0]["reason"], "explicit_reset");
            assert_eq!(events[0]["diagnostics"], "private");
        } else {
            assert!(stderr.is_empty(), "default must stay quiet: {stderr}");
        }
    }
}
