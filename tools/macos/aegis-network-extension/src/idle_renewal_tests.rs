use super::*;
use crate::{
    identity_renewal::{
        cert_status_with,
        tests::{ARMED_RELAY, GENERATION},
        Carry,
    },
    provider_session_body::tests::{store_locked, wait_until},
    provider_xpc::{self, CertStatusReport, Observer, PingReport, Reply, StatusReport, Verb},
    relay_socket::RelayInterface,
    test_enrollment::{Answer, Successor, TestAuthority},
    test_fixture::ReadyTree,
};
use aegis_client::protected_online_expectation::ProtectedOnlineExpectation;
use aegis_core::secure_channel::registry;
use std::{sync::mpsc, time::Instant};

const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;
const IMPORT: u64 = 71;

fn now() -> u64 {
    registry::unix_now().unwrap()
}

fn fixture(age: u64, answer: Answer) -> (Arc<ReadyTree>, Successor, TestAuthority) {
    let listener = TestAuthority::bind();
    let tree = Arc::new(ReadyTree::renewable(
        "127.0.0.1:443".parse().unwrap(),
        listener.local_addr().unwrap(),
        now() - age,
        DAY,
    ));
    let successor = Successor::for_tree(&tree, DAY);
    let authority = TestAuthority::spawn(listener, &tree, successor.clone(), move |_, _| answer);
    (tree, successor, authority)
}

struct Harness {
    gate: Arc<Gate>,
    carry: Arc<Carry>,
    bound: Arc<Mutex<Vec<u32>>>,
    tree_gate: &'static crate::identity_import::TreeGate,
}

impl Harness {
    fn new() -> Self {
        Self {
            gate: Arc::new(Gate::new()),
            carry: Arc::default(),
            bound: Arc::default(),
            tree_gate: crate::identity_import::tests::gate(),
        }
    }

    fn launch(
        &self,
        tree: &Arc<ReadyTree>,
        epoch: impl FnOnce() -> bool,
        guard: impl FnOnce() -> bool,
    ) -> (&'static str, mpsc::Receiver<Result<(), Refusal>>) {
        let (tx, rx) = mpsc::channel();
        let tree = tree.clone();
        let renewal = RenewalHandle::carried(self.carry.clone());
        let bound = self.bound.clone();
        let tree_gate = self.tree_gate;
        let outcome = self.gate.launch(epoch, guard, true, move |stop| {
            GENERATION.set(Some(IMPORT));
            // Equivalent to capture_claim's tree lease over the unsigned fixture.
            let _lease = tree_gate.lease();
            let result = run(
                &Step {
                    renewal: &renewal,
                    interface: &|_| Ok(RelayInterface::loopback_for_test()),
                    stop: &|| stop.load(Ordering::Acquire),
                    bound: Some(bound),
                },
                || CapturedRenewalInputs::capture_test_root(tree.root()),
            );
            tx.send(result).unwrap();
        });
        (outcome, rx)
    }

    fn finished(&self, rx: mpsc::Receiver<Result<(), Refusal>>) -> Result<(), Refusal> {
        let result = rx
            .recv_timeout(identity_renewal::RENEWAL_BUDGET + Duration::from_secs(2))
            .unwrap();
        wait_until(Duration::from_secs(2), || {
            self.gate.0.lock().unwrap().flight.is_none()
        })
        .unwrap();
        result
    }

    fn report(&self) -> CertStatusReport {
        cert_status_with(None, Some(&self.carry), IMPORT, now()).unwrap()
    }
}

fn installed(tree: &ReadyTree) -> String {
    ProtectedOnlineExpectation::open_existing(&tree.identity_dir(), tree.profile_sha256())
        .unwrap()
        .expectation_at(now())
        .unwrap()
        .certificate_sha256
}

struct IdleObserver<'a> {
    harness: &'a Harness,
    tree: &'a Arc<ReadyTree>,
    completed: Mutex<Vec<mpsc::Receiver<Result<(), Refusal>>>>,
}

impl Observer for IdleObserver<'_> {
    fn ping(&self) -> PingReport {
        unreachable!()
    }
    fn status(&self) -> StatusReport {
        unreachable!()
    }
    fn idle_renew(&self) -> Result<RenewReport, &'static str> {
        let (outcome, rx) = self.harness.launch(self.tree, || false, || false);
        if outcome == "idle_renew_started" {
            self.completed.lock().unwrap().push(rx);
        }
        Ok(RenewReport {
            outcome: outcome.into(),
        })
    }
}

#[test]
fn idle_due_runs_exactly_one_exchange_and_installs_successor() {
    let (tree, successor, authority) = fixture(17 * HOUR, Answer::Issue);
    let harness = Harness::new();
    let (outcome, rx) = harness.launch(&tree, || false, || false);
    assert_eq!(outcome, "idle_renew_started");
    assert_eq!(harness.finished(rx), Ok(()));
    assert_eq!(authority.accepts(), 1);
    assert_eq!(authority.seen().len(), 1);
    assert_eq!(installed(&tree), successor.fingerprint);
    assert_eq!(harness.report().not_after, Some(successor.not_after));
    let bound = harness.bound.lock().unwrap();
    assert!(!bound.is_empty());
    assert!(bound
        .iter()
        .all(|i| *i == RelayInterface::loopback_for_test().index()));
    assert!(!store_locked(&tree.identity_dir()));
}

#[test]
fn idle_early_contacts_nothing_but_carries_window_to_cert_status() {
    let (tree, _, authority) = fixture(HOUR, Answer::Issue);
    let before = installed(&tree);
    let harness = Harness::new();
    let (_, rx) = harness.launch(&tree, || false, || false);
    assert_eq!(harness.finished(rx), Ok(()));
    assert_eq!(authority.accepts(), 0);
    assert_eq!(installed(&tree), before);
    let report = harness.report();
    assert_eq!(report.state, "valid");
    assert!(report.not_before.is_some() && report.not_after.is_some() && report.renew_at.is_some());
    assert_eq!(report.attempts, 0);
    let frame = provider_xpc::encode_reply(&Reply::CertStatus(report.clone())).unwrap();
    assert_eq!(
        provider_xpc::decode_reply(&frame, Verb::CertStatus),
        Ok(Reply::CertStatus(report))
    );
}

#[test]
fn idle_published_epoch_refuses_without_exchange() {
    let (tree, _, authority) = fixture(17 * HOUR, Answer::Issue);
    let harness = Harness::new();
    let _serial = identity_renewal::tests::PUBLICATION_TEST_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let published = RenewalHandle::default();
    identity_renewal::publish(&published);
    let outcome = harness
        .launch(&tree, identity_renewal::epoch_active, || false)
        .0;
    identity_renewal::unpublish(&published);
    assert_eq!(outcome, "epoch_active");
    assert_eq!(authority.accepts(), 0);
    assert!(harness.carry.get().is_none());
    assert!(!store_locked(&tree.identity_dir()));
}

#[test]
fn idle_armed_guard_refuses_even_its_own_relay_tuple() {
    let (tree, _, authority) = fixture(17 * HOUR, Answer::Issue);
    let harness = Harness::new();
    // Reuse the renewal tests' process-guard seam; even a relay allowance
    // that before_capture could use must not admit an idle step.
    ARMED_RELAY.set(Some(Some(identity_renewal::tests::authority_tuple(&tree))));
    let outcome = harness
        .launch(&tree, || false, identity_renewal::guarding)
        .0;
    ARMED_RELAY.set(None);
    assert_eq!(outcome, "guarded");
    assert_eq!(authority.accepts(), 0);
    assert!(harness.carry.get().is_none());
}

#[test]
fn idle_expired_contacts_nothing_and_cert_status_names_expired() {
    let (tree, _, authority) = fixture(DAY + HOUR, Answer::Issue);
    let harness = Harness::new();
    let (_, rx) = harness.launch(&tree, || false, || false);
    assert_eq!(
        harness.finished(rx).unwrap_err().code,
        identity_renewal::SESSION_IDENTITY_EXPIRED
    );
    assert_eq!(authority.accepts(), 0);
    let report = harness.report();
    assert_eq!(report.state, "expired");
    assert!(report.not_after.unwrap() < now());
    assert_eq!(report.attempts, 0);
    assert!(report.renewal_line_at(now()).unwrap().contains("expired"));
}

fn connect_fixture() -> (Arc<ReadyTree>, Successor, TestAuthority) {
    let listener = TestAuthority::bind();
    let tree = Arc::new(ReadyTree::renewable(
        "127.0.0.1:443".parse().unwrap(),
        listener.local_addr().unwrap(),
        now() - 17 * HOUR,
        DAY,
    ));
    let successor = Successor::for_tree(&tree, DAY);
    let authority = TestAuthority::spawn(listener, &tree, successor.clone(), |index, _| {
        if index == 0 {
            Answer::Hang
        } else {
            Answer::Issue
        }
    });
    (tree, successor, authority)
}

#[test]
fn idle_connect_cancels_joins_and_its_before_capture_never_sees_busy() {
    let (tree, successor, authority) = connect_fixture();
    let harness = Harness::new();
    let (_, rx) = harness.launch(&tree, || false, || false);
    wait_until(Duration::from_secs(2), || authority.accepts() == 1).unwrap();
    assert!(store_locked(&tree.identity_dir()));
    let at = Instant::now();
    let starting = harness.gate.start(JOIN_BOUND);
    assert!(at.elapsed() < JOIN_BOUND);
    assert!(harness.gate.0.lock().unwrap().flight.is_none());
    assert!(!store_locked(&tree.identity_dir()));
    assert_eq!(harness.tree_gate.holders(), 0);
    assert_eq!(
        rx.try_recv()
            .expect("start must join the idle step")
            .unwrap_err()
            .code,
        identity_renewal::IDENTITY_RENEWAL_STOPPED
    );
    assert_eq!(harness.launch(&tree, || false, || false).0, "epoch_active");
    GENERATION.set(Some(IMPORT));
    let renewal = RenewalHandle::carried(harness.carry.clone());
    let result = identity_renewal::before_capture(
        &Step {
            renewal: &renewal,
            interface: &|_| Ok(RelayInterface::loopback_for_test()),
            stop: &|| false,
            bound: None,
        },
        || CapturedRenewalInputs::capture_test_root(tree.root()),
    );
    GENERATION.set(None);
    assert_eq!(
        result,
        Ok(()),
        "Connect must not inherit the idle Store lock"
    );
    assert_eq!(installed(&tree), successor.fingerprint);
    assert_eq!(authority.accepts(), 2);
    drop(starting);
}

#[test]
fn idle_two_requests_reserve_only_one_worker() {
    let (tree, _, authority) = fixture(17 * HOUR, Answer::Hang);
    let harness = Harness::new();
    let observer = IdleObserver {
        harness: &harness,
        tree: &tree,
        completed: Mutex::default(),
    };
    let request = || {
        let bytes =
            provider_xpc::respond(Ok(provider_xpc::encode_request(Verb::IdleRenew)), &observer);
        provider_xpc::decode_reply(&bytes, Verb::IdleRenew).unwrap()
    };
    assert_eq!(
        request(),
        Reply::IdleRenew(RenewReport {
            outcome: "idle_renew_started".into()
        })
    );
    wait_until(Duration::from_secs(2), || authority.accepts() == 1).unwrap();
    assert_eq!(
        request(),
        Reply::IdleRenew(RenewReport {
            outcome: "busy".into()
        })
    );
    assert_eq!(authority.accepts(), 1);
    harness.gate.stop();
    let rx = observer.completed.lock().unwrap().pop().unwrap();
    assert_eq!(
        harness.finished(rx).unwrap_err().code,
        identity_renewal::IDENTITY_RENEWAL_STOPPED
    );
}

#[test]
fn idle_rejection_backoff_is_carried_to_the_next_step() {
    let (tree, _, authority) = fixture(17 * HOUR, Answer::Rejected);
    let harness = Harness::new();
    let (_, rx) = harness.launch(&tree, || false, || false);
    let _ = harness.finished(rx);
    let first = harness.report();
    assert_eq!(authority.accepts(), 1);
    assert_eq!(first.attempts, 1);
    assert_eq!(first.last_failure.as_deref(), Some("rejected"));
    assert!(first.next_attempt_at.unwrap() > now() + identity_renewal::FOLD_SECS);
    let (_, rx) = harness.launch(&tree, || false, || false);
    assert_eq!(harness.finished(rx), Ok(()));
    assert_eq!(authority.accepts(), 1);
    let second = harness.report();
    assert_eq!(second.attempts, first.attempts);
    assert_eq!(second.next_attempt_at, first.next_attempt_at);
    assert_eq!(second.last_failure, first.last_failure);
}

#[test]
fn idle_start_timeout_keeps_construction_gate_until_start_finishes() {
    let gate = Arc::new(Gate::new());
    let idle = gate.reserve(|| false, || false).unwrap();
    let at = Instant::now();
    let starting = gate.start(Duration::from_millis(20));
    assert!(at.elapsed() < Duration::from_secs(1));
    assert!(idle.flight.stop.load(Ordering::Acquire));
    assert!(matches!(
        gate.reserve(|| false, || false),
        Err("epoch_active")
    ));
    drop(idle);
    assert!(matches!(
        gate.reserve(|| false, || false),
        Err("epoch_active")
    ));
    drop(starting);
    assert!(gate.reserve(|| false, || false).is_ok());
}

#[test]
fn idle_missing_identity_does_not_spawn_a_worker() {
    let gate = Arc::new(Gate::new());
    assert_eq!(
        gate.launch(|| false, || false, false, |_| panic!("no identity")),
        "no_identity"
    );
    assert!(gate.0.lock().unwrap().flight.is_none());
}

struct WireObserver;
impl Observer for WireObserver {
    fn ping(&self) -> PingReport {
        unreachable!()
    }
    fn status(&self) -> StatusReport {
        unreachable!()
    }
    fn authorize(&self, _: u32) -> Result<(), &'static str> {
        panic!("admin peer check")
    }
    fn admit_authorization(&self, _: Option<&[u8]>) -> Result<(), &'static str> {
        panic!("admin proof")
    }
    fn idle_renew(&self) -> Result<RenewReport, &'static str> {
        Ok(RenewReport {
            outcome: "idle_renew_started".into(),
        })
    }
}

#[test]
fn idle_xpc_and_host_flag_are_closed_and_do_not_ask_for_admin() {
    let args = vec!["host".into(), "--idle-renew".into()];
    assert_eq!(
        crate::host_lifecycle::parse_host_args(&args),
        Ok(crate::host_lifecycle::HostCommand::Xpc(Verb::IdleRenew))
    );
    assert!(!Verb::IdleRenew.requires_authorization());
    assert!(Verb::Renew.requires_authorization());
    let frame = provider_xpc::encode_request(Verb::IdleRenew);
    assert_eq!(provider_xpc::decode_request(&frame), Ok(Verb::IdleRenew));
    let answer =
        provider_xpc::respond_entries(&[(c"frame", frame.as_slice())], Some(501), &WireObserver);
    assert!(matches!(
        provider_xpc::decode_reply(&answer, Verb::IdleRenew),
        Ok(Reply::IdleRenew(_))
    ));
    let text = String::from_utf8(answer).unwrap();
    for changed in [
        text.replace("idle_renew_started", "unexpected"),
        text.replace("\"outcome\":", "\"extra\":1,\"outcome\":"),
    ] {
        assert_eq!(
            provider_xpc::decode_reply(changed.as_bytes(), Verb::IdleRenew),
            Err("reply_malformed")
        );
    }
    assert!(provider_xpc::decode_reply(text.as_bytes(), Verb::Renew).is_err());
}

#[test]
fn idle_import_forget_and_stop_keep_the_same_store_intact() {
    use crate::identity_import::{
        self,
        tests::{payload_of, snapshot, uid},
    };
    let (tree, _, authority) = fixture(17 * HOUR, Answer::Hang);
    let (replacement, _, _other) = fixture(HOUR, Answer::Issue);
    let payload = payload_of(&replacement);
    let harness = Harness::new();
    let (_, rx) = harness.launch(&tree, || false, || false);
    wait_until(Duration::from_secs(2), || authority.accepts() == 1).unwrap();
    let before = snapshot(tree.root());
    assert!(store_locked(&tree.identity_dir()));
    assert_eq!(
        identity_import::forget_identity(tree.root(), uid(), harness.tree_gate),
        Err("session_live")
    );
    assert_eq!(
        identity_import::import_tree(tree.root(), uid(), harness.tree_gate, &payload, |_| panic!(
            "commit beside renewal"
        )),
        Err("session_live")
    );
    assert_eq!(snapshot(tree.root()), before);
    harness.gate.stop();
    assert_eq!(
        harness.finished(rx).unwrap_err().code,
        identity_renewal::IDENTITY_RENEWAL_STOPPED
    );
    assert!(!store_locked(&tree.identity_dir()));
    assert_eq!(snapshot(tree.root()), before);
    assert_eq!(harness.tree_gate.holders(), 0);
}

#[test]
fn idle_capture_error_keeps_no_epoch_instead_of_inventing_a_window() {
    let carry = Arc::new(Carry::default());
    let renewal = RenewalHandle::carried(carry.clone());
    let result = run(
        &Step {
            renewal: &renewal,
            interface: &|_| panic!("no capture"),
            stop: &|| false,
            bound: None,
        },
        || Err(io::Error::from(io::ErrorKind::PermissionDenied)),
    );
    assert!(result.is_err());
    assert_eq!(
        cert_status_with(None, Some(&carry), IMPORT, now()),
        Err("no_epoch")
    );
}

#[test]
fn idle_native_start_fences_publication_and_both_claim_captures() {
    let source = include_str!("apple.rs");
    let method = source
        .find("fn start(&self,options:Option<&NSDictionary<NSString,NSObject>>")
        .unwrap();
    let source = &source[method..];
    let fence = source
        .find("let _idle_start=crate::idle_renewal::provider_start();")
        .unwrap();
    for later in [
        "s.lifecycle.admit()",
        "identity_renewal::publish(&renewal)",
        "identity_renewal::before_capture(",
        "CapturedAppGroupInputs::capture_claim(",
    ] {
        assert!(fence < source.find(later).unwrap(), "{later}");
    }
    assert!(!source[..source.find("fn session_changed").unwrap()].contains("drop(_idle_start)"));
    assert!(source.contains("crate::idle_renewal::provider_stop();"));
    let worker = include_str!("idle_renewal.rs");
    for required in [
        "RenewalHandle::process()",
        "interface: &relay_socket::resolve_relay_interface",
        "CapturedRenewalInputs::capture_claim(PROVIDER_APP_GROUP)",
    ] {
        assert!(worker.contains(required), "{required}");
    }
    assert!(crate::host_lifecycle::USAGE.contains("--idle-renew"));
}

#[test]
fn idle_quiet_does_not_invent_a_carried_window() {
    let carry = Arc::new(Carry::default());
    let renewal = RenewalHandle::carried(carry.clone());
    renewal.with(|state| state.admitted(now() - HOUR, now() + DAY));
    assert_eq!(
        run(
            &Step {
                renewal: &renewal,
                interface: &|_| panic!("quiet interface"),
                stop: &|| false,
                bound: None,
            },
            || panic!("quiet capture")
        ),
        Ok(())
    );
    assert_eq!(
        cert_status_with(None, Some(&carry), IMPORT, now()),
        Err("no_epoch")
    );
}

#[test]
fn idle_reserved_worker_stopped_before_running_never_captures_after_start() {
    let gate = Arc::new(Gate::new());
    let idle = gate.reserve(|| false, || false).unwrap();
    let starting = gate.start(Duration::ZERO);
    let renewal = RenewalHandle::default();
    let result = run(
        &Step {
            renewal: &renewal,
            interface: &|_| panic!("stopped interface"),
            stop: &|| idle.flight.stop.load(Ordering::Acquire),
            bound: None,
        },
        || panic!("stopped worker captured"),
    );
    assert_eq!(
        result.unwrap_err().code,
        identity_renewal::IDENTITY_RENEWAL_STOPPED
    );
    drop(idle);
    assert!(matches!(
        gate.reserve(|| false, || false),
        Err("epoch_active")
    ));
    drop(starting);
}
