//! Observe the ordinary user-mode SOCKS client, including the default-off case.
#![cfg(target_os = "linux")]
mod common;

use std::{
    fs,
    io::Read,
    net::{TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn observe(profile: &str, alias: Option<&str>) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("aegis-frivane-vpn-proxy.toml");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let custom = alias
        .map(|value| format!("process_alias='{value}'\n"))
        .unwrap_or_default();
    common::write_private_file(&path, format!("mode='direct'\n{profile}{custom}[ingress]\nprimary='socks5'\nallow_fallback=false\n[socks]\nlisten='{address}'\nauth_user='fixture'\nauth_token='synthetic-password'\n[direct]\npersist_state=false\nstrategies=['passthrough']\n")).unwrap();
    drop(listener);
    let mut child = Running(
        Command::new(env!("CARGO_BIN_EXE_aegis-client"))
            .arg("--config")
            .arg(&path)
            .arg("--no-runtime-events")
            .current_dir(root.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "client exited before readiness"
        );
        if let Ok(mut stream) = TcpStream::connect_timeout(&address, Duration::from_millis(100)) {
            // No greeting or server banner precedes the client's SOCKS request.
            stream
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            assert!(stream.read(&mut [0; 1]).is_err());
            break;
        }
        assert!(Instant::now() < deadline, "client did not listen");
        std::thread::sleep(Duration::from_millis(20));
    }
    let base = format!("/proc/{}", child.0.id());
    let comm = fs::read_to_string(format!("{base}/comm")).unwrap();
    let cmdline = fs::read(format!("{base}/cmdline")).unwrap();
    if profile.is_empty() {
        assert!(comm.contains("aegis"));
        assert!(String::from_utf8_lossy(&cmdline).contains("aegis-frivane-vpn-proxy.toml"));
    } else {
        let name = comm.trim();
        if let Some(alias) = alias {
            assert_eq!(name, alias);
        } else {
            assert!(["netd-helper", "sysupdaterd", "cacheagentd"].contains(&name));
        }
        assert_eq!(&cmdline[..name.len()], name.as_bytes());
        assert!(cmdline[name.len()..].iter().all(|byte| *byte == 0));
    }
    assert!(fs::read_link(format!("{base}/exe"))
        .unwrap()
        .ends_with("aegis-client"));
}

#[test]
fn process_alias_is_disabled_by_default() {
    observe("", None);
}

#[test]
fn local_hardened_uses_neutral_catalog() {
    observe("local_stealth_profile='local_hardened'\n", None);
}

#[test]
fn local_hardened_preserves_user_alias() {
    observe(
        "local_stealth_profile='local_hardened'\n",
        Some("desk-helper"),
    );
}
