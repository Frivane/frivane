//! Execution check of staged client bytes before any service change.
use super::*;

/// `replaces_running` is true only while the installed service of the version
/// being upgraded is running. It then owns the configured SOCKS listener, so
/// the staged client cannot bind it yet. Every other failure is still final.
pub(super) fn run(
    client: &Path,
    config: &Path,
    bundle: Option<&Path>,
    replaces_running: bool,
) -> Result<(), WinctlError> {
    let mut command = Command::new(client);
    command
        .arg("--config")
        .arg(config)
        .args(["--ingress-preflight", "--json"]);
    if let Some(bundle) = bundle {
        command.arg("--device-online-bundle").arg(bundle);
    }
    let checked = command.output()?;
    if checked.status.success() || (replaces_running && only_the_listener_is_busy(&checked.stdout))
    {
        return Ok(());
    }
    Err(invalid(
        "installed client preflight failed; private staging retained for client uninstall, service not registered",
    ))
}

fn only_the_listener_is_busy(report: &[u8]) -> bool {
    let Ok(report) = serde_json::from_slice::<Value>(report) else {
        return false;
    };
    let Some(checks) = report["runtime_checks"].as_array() else {
        return false;
    };
    let mut fatal = checks.iter().filter(|check| check["fatal"] != false);
    let busy =
        |check: &Value| check["target"] == "socks.listen" && check["code"] == "listener_busy";
    fatal.next().is_some_and(busy) && fatal.all(busy)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(checks: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({"status": "ok", "runtime_checks": checks})).unwrap()
    }

    #[test]
    fn only_a_busy_listener_is_explained_by_the_running_version() {
        let busy = json!({"target": "socks.listen", "code": "listener_busy", "fatal": true});
        let passed = json!({"target": "other", "code": "bind_ok", "fatal": false});
        assert!(only_the_listener_is_busy(&report(json!([busy]))));
        assert!(only_the_listener_is_busy(&report(json!([passed, busy]))));
        for other in [
            json!([]),
            json!([passed]),
            json!([busy, {"target": "socks.listen", "code": "socks_bind_failed", "fatal": true}]),
            json!([{"target": "wide.listen", "code": "listener_busy", "fatal": true}]),
            json!([busy, {"target": "other", "code": "bind_ok"}]),
        ] {
            assert!(
                !only_the_listener_is_busy(&report(other.clone())),
                "{other}"
            );
        }
        assert!(!only_the_listener_is_busy(b""));
        assert!(!only_the_listener_is_busy(b"{}"));
        assert!(!only_the_listener_is_busy(
            b"client failed before any report"
        ));
    }
}
