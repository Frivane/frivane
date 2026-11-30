use super::*;
use crate::device_identity::gateway_writer::{verify_pid1, DROPIN, UNIT};
use std::collections::BTreeMap;

struct Fake {
    events: Vec<&'static str>,
    fail: Option<&'static str>,
    upgrade: bool,
    generation: bool,
    snapshot: bool,
    device: &'static str,
    pid_override: Option<(&'static str, &'static str)>,
    attempt_due: bool,
    uid: u32,
    rechecks: usize,
    post_fail: bool,
}

impl Fake {
    fn new() -> Self {
        Self {
            events: Vec::new(),
            fail: None,
            upgrade: false,
            generation: true,
            snapshot: true,
            device: "device",
            pid_override: None,
            attempt_due: true,
            uid: 0,
            rechecks: 0,
            post_fail: false,
        }
    }
    fn step(&mut self, name: &'static str) -> Result<()> {
        self.events.push(name);
        ensure!(self.fail != Some(name), "injected boundary failure: {name}");
        Ok(())
    }
}

#[async_trait::async_trait(?Send)]
impl Effects for Fake {
    type Context = ();
    fn uid(&mut self) -> u32 {
        self.events.push("uid");
        self.uid
    }
    async fn pid1(&mut self) -> Result<()> {
        self.step("pid1")?;
        let invocation = "0123456789abcdef0123456789abcdef";
        let group = "/aegisgateway.slice/aegis-auto-gateway-identity.service";
        let mut observed = BTreeMap::from([
            ("ActiveState", "activating".into()),
            ("MainPID", "7".into()),
            ("ControlPID", "0".into()),
            ("ControlGroup", group.into()),
            ("FragmentPath", UNIT.into()),
            ("InvocationID", invocation.into()),
            ("DropInPaths", DROPIN.into()),
            ("NeedDaemonReload", "no".into()),
        ]);
        if let Some((field, value)) = self.pid_override {
            observed.insert(field, value.into());
        }
        verify_pid1(&observed, invocation, 7, &format!("0::{group}\n"))
    }
    fn upgrade_pending(&mut self) -> Result<bool> {
        self.step("upgrade")?;
        Ok(self.upgrade)
    }
    fn admit(&mut self) -> Result<()> {
        self.step("custody-scope")
    }
    fn replay(&mut self, _: &()) -> Result<()> {
        self.step("replay")
    }
    fn issuance(&mut self, _: &()) -> Result<Issuance> {
        self.step("issuance")?;
        Ok(Issuance {
            generation: self.generation.then_some(7),
            snapshot: self.snapshot.then(|| "snapshot".into()),
            device: self.device.into(),
            expected_device: "device".into(),
            certificate: "cert".into(),
            not_before: 0,
            not_after: 300000,
            now: 200000,
        })
    }
    fn attempt_due(&mut self, _: &(), _: &Issuance) -> Result<bool> {
        self.step("retry-check")?;
        Ok(self.attempt_due)
    }
    async fn renew(&mut self, _: &()) -> Result<()> {
        self.step("renew")
    }
    fn failed(&mut self, _: &(), _: &Issuance) -> Result<()> {
        self.step("backoff")
    }
    fn ready(&mut self, _: &()) -> Result<()> {
        self.step("bundle-ready")
    }
    fn recheck(&mut self, _: &()) -> Result<()> {
        self.step("context-recheck")?;
        self.rechecks += 1;
        ensure!(
            !(self.post_fail && self.rechecks == 2),
            "injected post-renewal context change"
        );
        Ok(())
    }
    fn succeeded(&mut self, _: &(), _: &Issuance) -> Result<()> {
        self.step("success")
    }
}

#[tokio::test]
async fn f32_actual_writer_flow_orders_all_guards_replay_renewal_and_ready() {
    let mut io = Fake::new();
    run_with(&mut io).await.unwrap();
    assert_eq!(
        io.events,
        [
            "uid",
            "pid1",
            "upgrade",
            "custody-scope",
            "replay",
            "issuance",
            "context-recheck",
            "retry-check",
            "renew",
            "bundle-ready",
            "context-recheck",
            "success"
        ]
    );
}

#[tokio::test]
async fn f32_upgrade_and_invalid_issuance_refuse_before_network_or_retry_reset() {
    for case in ["upgrade", "generation", "snapshot", "device"] {
        let mut io = Fake::new();
        match case {
            "upgrade" => io.upgrade = true,
            "generation" => io.generation = false,
            "snapshot" => io.snapshot = false,
            _ => io.device = "foreign-device",
        }
        assert!(run_with(&mut io).await.is_err(), "{case}");
        assert!(!io.events.contains(&"renew") && !io.events.contains(&"success"));
        if case == "upgrade" {
            assert!(!io.events.contains(&"replay"));
        }
    }
}

#[tokio::test]
async fn f32_pid1_dropin_and_reload_guards_precede_every_store_effect() {
    for value in [
        ("DropInPaths", "/foreign/drop-in"),
        ("NeedDaemonReload", "yes"),
    ] {
        let mut io = Fake::new();
        io.pid_override = Some(value);
        assert!(run_with(&mut io).await.is_err());
        assert_eq!(io.events, ["uid", "pid1"]);
    }
}

#[tokio::test]
async fn f32_failed_boundaries_never_advance_and_network_failure_persists_retry() {
    for boundary in [
        "custody-scope",
        "replay",
        "issuance",
        "context-recheck",
        "retry-check",
        "bundle-ready",
    ] {
        let mut io = Fake::new();
        io.fail = Some(boundary);
        assert!(run_with(&mut io).await.is_err());
        assert!(!io.events.contains(&"success"));
        if boundary != "bundle-ready" {
            assert!(!io.events.contains(&"renew"));
        }
    }
    let mut io = Fake::new();
    io.fail = Some("renew");
    assert!(run_with(&mut io).await.is_err());
    assert_eq!(io.events.last(), Some(&"backoff"));
    assert!(!io.events.contains(&"bundle-ready"));
    let mut io = Fake::new();
    io.attempt_due = false;
    run_with(&mut io).await.unwrap();
    assert!(!io.events.contains(&"renew") && !io.events.contains(&"success"));
}

#[tokio::test]
async fn f32_uid_and_post_renewal_context_failures_are_terminal() {
    let mut io = Fake::new();
    io.uid = 1000;
    assert!(run_with(&mut io).await.is_err());
    assert_eq!(io.events, ["uid"]);
    let mut io = Fake::new();
    io.post_fail = true;
    assert!(run_with(&mut io).await.is_err());
    assert!(io.events.contains(&"renew") && io.events.contains(&"bundle-ready"));
    assert!(!io.events.contains(&"success"));
}
