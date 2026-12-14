use aegis_openwrt_gateway::system::{Real, System};
use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[test]
fn private_fifo_is_rejected_without_blocking() {
    if let Ok(path) = std::env::var("AEGIS_TEST_FIFO") {
        assert!(Real.private_read(&path).is_err());
        return;
    }
    let path = std::env::temp_dir().join(format!("gateway-fifo-{}", std::process::id()));
    let cpath = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    // SAFETY: путь содержит завершающий NUL; создаётся только собственный FIFO.
    assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "private_fifo_is_rejected_without_blocking"])
        .env("AEGIS_TEST_FIFO", &path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    std::fs::remove_file(path).unwrap();
    assert!(
        status.is_some_and(|s| s.success()),
        "Открытие FIFO превысило срок"
    );
}
