//! Finding 15: panic injection into the actual IPv6 capture worker
//! (`maybe_spawn_ipv6_tun_engine` -> `run_tun_engine`) under the actual
//! required-worker supervisor, before and after the capture mutation and
//! inside the engine loop. A child test process replaces only the TUN device
//! (a datagram socket pair) and the `ip`/`nft` commands (fakes first on its
//! PATH that record argv and keep a route table). Unwinding is the test
//! profile; the release profile's `panic = "unwind"` is the separate required
//! CI release-panic-policy proof.
use super::*;
use crate::ingress::wide::tun_smoltcp_engine::worker_faults::FAULT_ENV;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

const CHILD: &str = "tun_worker_fault_tests::tun_worker_fault_child";
const REPORT_ENV: &str = "AEGIS_TEST_TUN_WORKER_REPORT";
const IFNAME: &str = "aegis-tun0";

/// Runs only inside the child process the parent test starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tun_worker_fault_child() {
    let Ok(point) = std::env::var(FAULT_ENV) else {
        return;
    };
    let report = std::env::var(REPORT_ENV).expect("child report path");
    let mut cfg = Settings::default();
    cfg.ingress.wide.ipv6_tun_carried = true;
    cfg.relay.server = "127.0.0.1:9".into();
    let mut workers = wide_workers::WideWorkers::new();
    let gate = crate::ingress::wide::forward_gate::ForwardGateOwner::closed();
    let exclude_owner = crate::ingress::wide::tun_smoltcp_engine::Ipv6ExcludeOwner::new();
    let started =
        maybe_spawn_ipv6_tun_engine(&cfg, &mut workers, gate.gate(), &exclude_owner).await;
    let failure = match &started {
        Ok(()) => tokio::time::timeout(Duration::from_secs(15), workers.failure())
            .await
            .ok(),
        Err(_) => workers.pending_failure(),
    };
    let json = json!({
        "point": point,
        "startup_ok": started.is_ok(),
        "startup_error": started.as_ref().err().map(|error| format!("{error:#}")),
        "failure": failure,
    });
    std::fs::write(report, json.to_string()).expect("write child report");
}

const FAKE_IP: &str = r#"#!/bin/sh
# Records argv; keeps an IPv6 route table for add/del; prints no default route.
printf '%s\n' "$*" >> "$AEGIS_FAKE_IP_LOG"
case "$1 $2 $3" in
  "-6 route add")
    shift 3
    printf '%s\n' "$*" >> "$AEGIS_FAKE_IP_ROUTES"
    exit 0 ;;
  "-6 route del")
    shift 3
    want="$*"
    if grep -qxF -- "$want" "$AEGIS_FAKE_IP_ROUTES" 2>/dev/null; then
      grep -vxF -- "$want" "$AEGIS_FAKE_IP_ROUTES" > "$AEGIS_FAKE_IP_ROUTES.next" || true
      mv "$AEGIS_FAKE_IP_ROUTES.next" "$AEGIS_FAKE_IP_ROUTES"
      exit 0
    fi
    echo "RTNETLINK answers: No such process" >&2
    exit 2 ;;
  "-6 route show")
    exit 0 ;;
esac
exit 0
"#;

const FAKE_NFT: &str = r#"#!/bin/sh
printf '%s\n' "$*" >> "$AEGIS_FAKE_NFT_LOG"
exit 0
"#;

fn write_executable(path: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

struct ChildRun {
    report: serde_json::Value,
    commands: Vec<String>,
    routes: Vec<String>,
    nft: String,
    stderr: String,
}

fn run_child(point: &str) -> ChildRun {
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    write_executable(&bin.join("ip"), FAKE_IP);
    write_executable(&bin.join("nft"), FAKE_NFT);
    let log = dir.path().join("ip.log");
    let routes = dir.path().join("routes");
    let nft = dir.path().join("nft.log");
    let report = dir.path().join("report.json");
    std::fs::write(&routes, "").unwrap();
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", CHILD, "--nocapture", "--test-threads=1"])
        .env("PATH", path)
        .env(FAULT_ENV, point)
        .env(REPORT_ENV, &report)
        .env("AEGIS_FAKE_IP_LOG", &log)
        .env("AEGIS_FAKE_IP_ROUTES", &routes)
        .env("AEGIS_FAKE_NFT_LOG", &nft)
        .env_remove(aegis_capture_privsep::GRANT_SOCKET_ENV)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(90);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{point}: fault child did not finish");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(status.success(), "{point}: child failed: {stderr}");
    let read_lines = |path: &Path| -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    };
    ChildRun {
        report: serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap(),
        commands: read_lines(&log),
        routes: read_lines(&routes),
        nft: std::fs::read_to_string(&nft).unwrap_or_default(),
        stderr,
    }
}

fn position(commands: &[String], wanted: &str) -> Option<usize> {
    commands.iter().position(|line| line == wanted)
}

#[test]
fn panic_injected_into_actual_tun_worker_rolls_back_capture_and_fails_closed() {
    let capture_add = [
        format!("-6 route add ::/1 dev {IFNAME}"),
        format!("-6 route add 8000::/1 dev {IFNAME}"),
    ];
    let capture_del = [
        format!("-6 route del ::/1 dev {IFNAME}"),
        format!("-6 route del 8000::/1 dev {IFNAME}"),
    ];
    let link_del = format!("link del {IFNAME}");
    for point in ["before_capture", "after_capture", "in_loop"] {
        let run = run_child(point);
        assert!(
            run.stderr
                .contains(&format!("injected TUN worker panic at {point}")),
            "{point}: the fault did not fire: {}",
            run.stderr
        );
        assert_eq!(run.report["point"], point);
        // Supervisor: a panic before readiness refuses startup; a panic after
        // readiness is reported as a required-worker failure (client exits).
        if point == "in_loop" {
            assert_eq!(run.report["startup_ok"], true, "{point}");
            assert_eq!(run.report["failure"], "aegis-tun-engine", "{point}");
        } else {
            assert_eq!(run.report["startup_ok"], false, "{point}");
            assert!(
                run.report["startup_error"]
                    .as_str()
                    .unwrap()
                    .contains("initialize required IPv6 capture worker"),
                "{point}: {}",
                run.report
            );
        }
        // Capture: every route this worker added was removed again and the
        // device it created was deleted; nothing of its capture remains.
        let installed = point != "before_capture";
        for (add, del) in capture_add.iter().zip(&capture_del) {
            let added = position(&run.commands, add);
            assert_eq!(added.is_some(), installed, "{point}: {add}");
            if let Some(added) = added {
                let removed = position(&run.commands, del)
                    .unwrap_or_else(|| panic!("{point}: {del} missing: {:?}", run.commands));
                assert!(removed > added, "{point}: rollback before install");
            }
        }
        assert!(run.routes.is_empty(), "{point}: left {:?}", run.routes);
        assert!(
            position(&run.commands, &link_del).is_some(),
            "{point}: {:?}",
            run.commands
        );
        // Guard: the worker never touches the real default route or the
        // independent persistent firewall guard on its failure path.
        assert!(
            run.commands
                .iter()
                .all(|line| !line.contains("default") || line.starts_with("-6 route show")),
            "{point}: {:?}",
            run.commands
        );
        assert!(
            run.commands.iter().all(|line| !line.contains("::/0")),
            "{point}: {:?}",
            run.commands
        );
        assert!(run.nft.is_empty(), "{point}: nft {}", run.nft);
    }
}
