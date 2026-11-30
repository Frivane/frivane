//! Execute the installed Python receiver against the real admission/recheck
//! functions. Only the root identity and PID1 observer use the non-root fixture.
use super::{held_tests, *};
use std::os::fd::{FromRawFd, OwnedFd};

#[test]
fn worker() {
    let Some(root) = std::env::var_os("AEGIS_HELPER_FIXTURE") else {
        return;
    };
    let arguments: Vec<String> =
        serde_json::from_str(&std::env::var("AEGIS_HELPER_ARGUMENTS").unwrap()).unwrap();
    let root = Root::fixture(std::path::Path::new(&root));
    let result = match arguments[0].as_str() {
        "admit-bound" => {
            assert_eq!(arguments[1], "--channel-fd");
            let fd = arguments[2].parse::<i32>().unwrap();
            let channel = unsafe { OwnedFd::from_raw_fd(fd) };
            let inherited = if arguments.len() == 5 {
                assert_eq!(arguments[3], "--inherited-install-fd");
                Some(arguments[4].parse::<i32>().unwrap())
            } else {
                assert_eq!(arguments.len(), 3);
                None
            };
            admit_bound_with(&root, &mut held_tests::Quiet, &channel, inherited)
        }
        "recheck-held" => {
            assert_eq!(arguments[1], "--expected");
            let mut descriptors = [0; 4];
            for (index, name) in ["install", "guard", "initrd", "state"].iter().enumerate() {
                assert_eq!(arguments[3 + index * 2], format!("--{name}-fd"));
                descriptors[index] = arguments[4 + index * 2].parse().unwrap();
            }
            held::recheck_with(
                &root,
                &mut held_tests::Quiet,
                descriptors,
                Some(&arguments[2]),
            )
            .map(|_| ())
        }
        "wait-native-writer" => {
            assert_eq!(arguments[1], "--guard-fd");
            let fd = arguments[2].parse().unwrap();
            if let Ok(seen) = std::env::var("AEGIS_WRITER_SEEN_FD") {
                let seen: i32 = seen.parse().unwrap();
                assert!(writer::find(&root).unwrap());
                assert_eq!(unsafe { libc::write(seen, b"1".as_ptr().cast(), 1) }, 1);
            }
            writer::wait_with(&root, fd, std::time::Duration::from_secs(10)).and_then(|acquired| {
                need(acquired)?;
                let answer = b"acquired\n";
                need(
                    unsafe { libc::write(1, answer.as_ptr().cast(), answer.len()) }
                        == answer.len() as isize,
                )
            })
        }
        _ => panic!("unexpected helper request"),
    };
    // Do not let the Rust test harness turn a protocol failure into stdout.
    unsafe { libc::_exit(if result.is_ok() { 0 } else { 79 }) };
}

#[test]
fn installed_receiver_calls_native_admission_and_rechecks() {
    let fixture = held_tests::ready();
    let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();
    let output = std::process::Command::new("python3")
        .current_dir(project)
        .env("AEGIS_HELPER_FIXTURE", fixture.path("/"))
        .env("AEGIS_HELPER_WORKER", std::env::current_exe().unwrap())
        .args([
            "-B",
            "-m",
            "unittest",
            "discover",
            "-s",
            "scripts/tests",
            "-p",
            "test_initrd_native_receiver.py",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
