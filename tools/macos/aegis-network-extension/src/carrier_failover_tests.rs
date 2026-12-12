//! v40 (CP-D3 M1): the provider's use of aegis-core's carrier failover
//! controller: plans, tickets, signals and their classification.
use super::*;
use aegis_core::brain::carrier_failover::CarrierState;

/// A profile identity of its own per test: the registry is per process.
fn identity(name: &str) -> [u8; 32] {
    profile_identity(&format!("test-{name}-{}", std::process::id()))
}

fn policy() -> CarrierFailoverSettings {
    CarrierFailoverSettings {
        base_cooldown_ms: 1_000,
        max_cooldown_ms: 8_000,
        degraded_threshold: 2,
        max_networks: 4,
        ..CarrierFailoverSettings::default()
    }
}

fn network(byte: u8) -> NetworkKey {
    NetworkKey::derive(&[byte; 32], &[b"test"])
}

fn state(id: [u8; 32], net: NetworkKey, carrier: usize) -> CarrierState {
    inspect(id, |controller| {
        controller.state(net, carrier, Instant::now())
    })
    .unwrap()
}

#[test]
fn a_single_pin_has_no_controller_and_dials_its_pin() {
    let id = identity("single");
    let carriers = SessionCarriers::plan(id, None, 1, NetworkKey::UNKNOWN).unwrap();
    assert_eq!(carriers.order(), &[0]);
    assert!(carriers.ticket(0).is_none());
    assert!(inspect(id, |_| ()).is_none(), "nothing is kept");
    // A pool without a policy keeps its profile order and learns nothing.
    let carriers = SessionCarriers::plan(id, None, 3, NetworkKey::UNKNOWN).unwrap();
    assert_eq!(carriers.order(), &[0, 1, 2]);
    assert!(SessionCarriers::plan(id, None, 0, NetworkKey::UNKNOWN).is_err());
    assert!(SessionCarriers::plan(id, None, 17, NetworkKey::UNKNOWN).is_err());
}

#[test]
fn a_pre_authentication_fault_fails_the_attempt_and_the_next_build_prefers_the_fallback() {
    let id = identity("preauth");
    let net = network(1);
    let carriers = SessionCarriers::plan(id, Some(&policy()), 2, net).unwrap();
    assert_eq!(carriers.order(), &[0, 1]);
    let first = carriers.ticket(0).unwrap();
    assert!(!first.failed());
    first.fault(CarrierSignal::DialTimeout);
    assert!(first.failed(), "the build moves on");
    assert!(matches!(state(id, net, 0), CarrierState::Cooling { .. }));
    // A later fault of the same failed attempt changes nothing more.
    first.fault(CarrierSignal::HandshakeReset);
    let second = carriers.ticket(1).unwrap();
    second.opened();
    assert_eq!(
        inspect(id, |controller| controller.active(net)).unwrap(),
        Some(1)
    );
    drop((first, second, carriers));
    // The next build on this network tries the cooled pin last.
    let next = SessionCarriers::plan(id, Some(&policy()), 2, net).unwrap();
    assert_eq!(next.order(), &[1, 0]);
    // Another network has its own memory.
    let elsewhere = SessionCarriers::plan(id, Some(&policy()), 2, network(2)).unwrap();
    assert_eq!(elsewhere.order(), &[0, 1]);
}

#[test]
fn post_authentication_signals_are_never_pre_auth_faults_and_degrade_once_per_session() {
    let id = identity("degrade");
    let net = network(3);
    let carriers = SessionCarriers::plan(id, Some(&policy()), 2, net).unwrap();
    let ticket = carriers.ticket(0).unwrap();
    // Before the session opened nothing post-authentication is recorded.
    ticket.degraded(CarrierSignal::SessionFreeze);
    ticket.fault(CarrierSignal::SessionFreeze);
    assert!(!ticket.failed());
    assert_eq!(state(id, net, 0), CarrierState::Closed);
    ticket.opened();
    assert!(ticket.is_open());
    ticket.degraded(CarrierSignal::SessionFreeze);
    ticket.degraded(CarrierSignal::ThroughputCollapse);
    // Threshold 2: one session's degradation alone keeps the pin usable.
    assert_eq!(state(id, net, 0), CarrierState::Closed);
    ticket.closed(true);
    drop((ticket, carriers));
    // A second session's freeze (a lease that ran out) opens the breaker.
    let carriers = SessionCarriers::plan(id, Some(&policy()), 2, net).unwrap();
    assert_eq!(carriers.order(), &[0, 1]);
    let ticket = carriers.ticket(0).unwrap();
    ticket.opened();
    ticket.closed(true);
    assert!(matches!(state(id, net, 0), CarrierState::Cooling { .. }));
    assert_eq!(
        inspect(id, |controller| controller.last_signal(net, 0)).unwrap(),
        Some(CarrierSignal::SessionFreeze)
    );
}

#[test]
fn a_clean_session_end_is_healthy_and_clears_its_degradation() {
    let id = identity("healthy");
    let net = network(4);
    let carriers = SessionCarriers::plan(id, Some(&policy()), 2, net).unwrap();
    let ticket = carriers.ticket(0).unwrap();
    ticket.opened();
    ticket.degraded(CarrierSignal::ThroughputCollapse);
    ticket.closed(false);
    drop((ticket, carriers));
    let carriers = SessionCarriers::plan(id, Some(&policy()), 2, net).unwrap();
    let ticket = carriers.ticket(0).unwrap();
    ticket.opened();
    ticket.closed(false); // healthy: the count clears
    drop((ticket, carriers));
    let carriers = SessionCarriers::plan(id, Some(&policy()), 2, net).unwrap();
    let ticket = carriers.ticket(0).unwrap();
    ticket.opened();
    ticket.degraded(CarrierSignal::SessionFreeze);
    ticket.closed(false);
    // One degradation since the clean end: still below the threshold.
    assert_eq!(state(id, net, 0), CarrierState::Closed);
}

#[test]
fn faults_of_an_open_session_record_once_and_lose_the_pin_at_the_second() {
    let id = identity("lost");
    let net = network(5);
    let carriers = SessionCarriers::plan(id, Some(&policy()), 3, net).unwrap();
    let ticket = carriers.ticket(0).unwrap();
    ticket.opened();
    ticket.fault(CarrierSignal::DialRefused);
    assert!(
        !ticket.lost(),
        "one transient dial failure keeps the session"
    );
    assert!(matches!(state(id, net, 0), CarrierState::Cooling { .. }));
    ticket.fault(CarrierSignal::DialTimeout);
    assert!(ticket.lost(), "the second ends it");
    // Recorded once: the first cooldown (1 s), never a doubled one.
    match state(id, net, 0) {
        CarrierState::Cooling { remaining } => {
            assert!(remaining <= Duration::from_millis(1_000), "{remaining:?}")
        }
        other => panic!("{other:?}"),
    }
    // A lost session is never a healthy end.
    ticket.closed(false);
    assert_eq!(
        inspect(id, |c| c.last_signal(net, 0)).unwrap(),
        Some(CarrierSignal::DialRefused)
    );
}

/// On QUIC every flow dials: two failures with a good dial between them are
/// no loss, and the good one closes the breaker the first had opened.
#[cfg(feature = "enrolled-quic")]
#[test]
fn a_dial_that_answered_between_two_faults_keeps_the_pin() {
    let id = identity("answered");
    let net = network(9);
    let carriers = SessionCarriers::plan(id, Some(&policy()), 3, net).unwrap();
    let ticket = carriers.ticket(0).unwrap();
    ticket.answered();
    ticket.opened();
    ticket.fault(CarrierSignal::DialTimeout);
    assert!(matches!(state(id, net, 0), CarrierState::Cooling { .. }));
    ticket.answered();
    assert_eq!(state(id, net, 0), CarrierState::Closed);
    ticket.fault(CarrierSignal::DialTimeout);
    assert!(!ticket.lost());
    ticket.fault(CarrierSignal::DialTimeout);
    assert!(ticket.lost(), "two in a row still end it");
    ticket.answered();
    assert!(ticket.lost(), "a loss is never taken back");
}

#[test]
fn an_unattempted_trial_and_an_unsettled_ticket_release_as_neutral() {
    let id = identity("trial");
    let net = network(6);
    let mut quick = policy();
    quick.base_cooldown_ms = 100;
    quick.max_cooldown_ms = 100;
    let carriers = SessionCarriers::plan(id, Some(&quick), 2, net).unwrap();
    carriers
        .ticket(0)
        .unwrap()
        .fault(CarrierSignal::DialRefused);
    drop(carriers);
    std::thread::sleep(Duration::from_millis(150));
    // Cooled down: one build probes it first, single flight.
    let probing = SessionCarriers::plan(id, Some(&quick), 2, net).unwrap();
    assert_eq!(probing.order(), &[0, 1]);
    assert_eq!(state(id, net, 0), CarrierState::TrialInFlight);
    let concurrent = SessionCarriers::plan(id, Some(&quick), 2, net).unwrap();
    assert_eq!(concurrent.order(), &[1, 0], "the trial is reserved");
    drop(concurrent);
    // The probing build ended before it tried: the trial is released.
    drop(probing);
    assert_eq!(state(id, net, 0), CarrierState::TrialReady);
    // A ticket dropped unsettled is neutral too.
    let probing = SessionCarriers::plan(id, Some(&quick), 2, net).unwrap();
    let ticket = probing.ticket(0).unwrap();
    drop(ticket);
    assert_eq!(state(id, net, 0), CarrierState::TrialReady);
    drop(probing);
    // A trial that opens closes the breaker.
    let probing = SessionCarriers::plan(id, Some(&quick), 2, net).unwrap();
    probing.ticket(0).unwrap().opened();
    assert_eq!(state(id, net, 0), CarrierState::Closed);
}

#[test]
fn the_liveness_policy_sets_the_collapse_threshold() {
    let id = identity("liveness");
    let carriers = SessionCarriers::plan(id, Some(&policy()), 2, network(7)).unwrap();
    assert_eq!(
        carriers.ticket(0).unwrap().collapse_rtt(),
        Some(Duration::from_millis(4_000))
    );
    let mut off = policy();
    off.liveness_interval_ms = 0;
    let id = identity("liveness-off");
    let carriers = SessionCarriers::plan(id, Some(&off), 2, network(7)).unwrap();
    assert_eq!(carriers.ticket(0).unwrap().collapse_rtt(), None);
}

#[test]
fn a_profile_keeps_one_controller_and_a_changed_pool_size_is_refused() {
    let id = identity("registry");
    let net = network(8);
    let carriers = SessionCarriers::plan(id, Some(&policy()), 2, net).unwrap();
    carriers
        .ticket(0)
        .unwrap()
        .fault(CarrierSignal::EdgeRefused);
    drop(carriers);
    let again = SessionCarriers::plan(id, Some(&policy()), 2, net).unwrap();
    assert_eq!(again.order(), &[1, 0], "the same controller remembers");
    assert!(SessionCarriers::plan(id, Some(&policy()), 3, net).is_err());
    assert_ne!(profile_identity("a"), profile_identity("b"));
}

fn io(kind: io::ErrorKind) -> anyhow::Error {
    anyhow::Error::new(io::Error::from(kind))
}

fn judged(error: &anyhow::Error) -> &(dyn StdError + 'static) {
    error.as_ref()
}

#[tokio::test]
async fn outer_failures_map_to_the_linux_clients_signals_and_identity_or_tls_refusals_to_none() {
    let cut = [
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::UnexpectedEof,
        io::ErrorKind::BrokenPipe,
        io::ErrorKind::NotConnected,
    ];
    for kind in cut {
        assert_eq!(
            outer_signal(judged(&io(kind))),
            Some(CarrierSignal::HandshakeReset),
            "{kind:?}"
        );
    }
    let message = anyhow::anyhow!("held carrier connect deadline exhausted");
    assert_eq!(
        outer_signal(judged(&message)),
        None,
        "a message alone is no class"
    );
    // connect_h2_from_held's own deadline, as it reports it.
    let elapsed = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
        .await
        .unwrap_err();
    let deadline = anyhow::Error::new(elapsed).context("held carrier connect deadline exhausted");
    assert_eq!(
        outer_signal(judged(&deadline)),
        Some(CarrierSignal::EstablishmentTimeout)
    );
    let timed_out = io(io::ErrorKind::TimedOut);
    assert_eq!(
        outer_signal(judged(&timed_out)),
        Some(CarrierSignal::EstablishmentTimeout)
    );
    for refusal in [
        "secure carrier rejected with HTTP 403 Forbidden",
        "invalid secure carrier content type",
        "secure carrier requires HTTP/2",
    ] {
        assert_eq!(
            outer_signal(judged(&anyhow::anyhow!(refusal))),
            Some(CarrierSignal::EdgeRefused),
            "{refusal}"
        );
        assert_eq!(
            stream_refusal_signal(judged(&anyhow::anyhow!(refusal))),
            Some(CarrierSignal::EdgeRefused)
        );
    }
    assert_eq!(
        outer_signal(judged(&anyhow::anyhow!(
            "H2 driver ended before carrier response: Ok(())"
        ))),
        Some(CarrierSignal::HandshakeReset)
    );
    let lost = anyhow::Error::new(crate::flow_pool::CarrierLost {
        end: crate::flow_pool::ConnEnd::LocalClose,
        unprocessed: true,
    });
    assert_eq!(
        outer_signal(judged(&lost)),
        Some(CarrierSignal::HandshakeReset)
    );
    let reset = anyhow::Error::new(h2::Error::from(h2::Reason::REFUSED_STREAM));
    assert_eq!(
        outer_signal(judged(&reset)),
        Some(CarrierSignal::EdgeRefused)
    );
    // After the session opened, a reset or a connection end under a stream
    // is the pool's own retry, never a fault of the pin.
    assert_eq!(stream_refusal_signal(judged(&reset)), None);
    assert_eq!(stream_refusal_signal(judged(&lost)), None);
    assert_eq!(
        stream_refusal_signal(judged(&io(io::ErrorKind::ConnectionReset))),
        None
    );
    // A TLS error (certificate, alert, ECH rejection) and a refused required
    // ECH stay terminal: never a carrier signal.
    let tls = anyhow::Error::new(io::Error::new(
        io::ErrorKind::InvalidData,
        tokio_rustls::rustls::Error::AlertReceived(
            tokio_rustls::rustls::AlertDescription::BadCertificate,
        ),
    ));
    assert_eq!(outer_signal(judged(&tls)), None);
    assert_eq!(stream_refusal_signal(judged(&tls)), None);
    let ech = anyhow::anyhow!("required ECH was not accepted by the relay (status=Rejected)");
    assert_eq!(outer_signal(judged(&ech)), None);
    assert_eq!(stream_refusal_signal(judged(&ech)), None);
    assert_eq!(outer_signal(judged(&anyhow::anyhow!("local policy"))), None);
    assert_eq!(dial_signal(true), CarrierSignal::DialTimeout);
    assert_eq!(dial_signal(false), CarrierSignal::DialRefused);
}

// v46: the controller's on-disk memory (`carrier_memory`).

use crate::carrier_memory::tests::private_temp;
use aegis_client::carrier_session::memory_file;
use std::path::Path;

/// Cooldowns no test outlasts, four remembered networks.
fn lasting() -> CarrierFailoverSettings {
    CarrierFailoverSettings {
        base_cooldown_ms: 30_000,
        max_cooldown_ms: 60_000,
        ..policy()
    }
}

fn remembering(
    id: [u8; 32],
    policy: &CarrierFailoverSettings,
    carriers: usize,
    net: NetworkKey,
    dir: &Path,
) -> SessionCarriers {
    SessionCarriers::plan_with_memory(id, Some(policy), carriers, net, Some(dir.to_path_buf()))
        .unwrap()
}

/// Every name in `dir`.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn a_restarted_provider_starts_from_what_the_last_one_learned() {
    let dir = private_temp("restart", 0o700);
    let id = identity("memory-restart");
    let net = network(30);
    let carriers = remembering(id, &lasting(), 2, net, &dir);
    assert_eq!(carriers.order(), &[0, 1]);
    carriers
        .ticket(0)
        .unwrap()
        .fault(CarrierSignal::DialRefused);
    drop(carriers);
    let file = memory_file(&dir, &id);
    assert_eq!(
        names(&dir),
        [file.file_name().unwrap().to_string_lossy().into_owned()],
        "one file, under the profile identity"
    );
    let meta = std::fs::symlink_metadata(&file).unwrap();
    assert!(meta.file_type().is_file());
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o7777,
        0o600
    );
    // The file holds indexes and the salted key, no address or name.
    let text = std::fs::read_to_string(&file).unwrap();
    for absent in ["203.0.113", "192.0.2", "server", "relay", "host"] {
        assert!(!text.contains(absent), "{absent}");
    }
    // A new process: the controller is built again and loads the file.
    forget(id);
    let restarted = remembering(id, &lasting(), 2, net, &dir);
    assert_eq!(restarted.order(), &[1, 0], "the blocked pin is tried last");
    assert!(matches!(state(id, net, 0), CarrierState::Cooling { .. }));
    assert_eq!(
        inspect(id, |controller| controller.last_signal(net, 0)).unwrap(),
        Some(CarrierSignal::DialRefused)
    );
    drop(restarted);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn only_a_carrier_transition_or_a_failure_is_written() {
    let dir = private_temp("writes", 0o700);
    let id = identity("memory-writes");
    let net = network(20);
    let file = memory_file(&dir, &id);
    // The first open switches the active pin: a transition, written.
    let carriers = remembering(id, &policy(), 2, net, &dir);
    let ticket = carriers.ticket(0).unwrap();
    ticket.opened();
    assert!(file.exists());
    std::fs::remove_file(&file).unwrap();
    // A healthy end and a neutral release change no breaker.
    ticket.closed(false);
    drop((ticket, carriers));
    assert!(!file.exists(), "a healthy end is not written");
    let carriers = remembering(id, &policy(), 2, net, &dir);
    let ticket = carriers.ticket(0).unwrap();
    ticket.opened();
    assert!(
        !file.exists(),
        "opening the active pin again is not written"
    );
    // An attempt that ends with no carrier signal (a certificate, ECH or
    // identity refusal never reaches the ticket) settles neutral.
    let unsignalled = carriers.ticket(1).unwrap();
    unsignalled.closed(false);
    drop(unsignalled);
    assert!(!file.exists(), "a stop is not written");
    // One post-authentication degradation (below the threshold) is a
    // failure: written, so the count survives a restart.
    ticket.degraded(CarrierSignal::SessionFreeze);
    assert!(file.exists());
    std::fs::remove_file(&file).unwrap();
    ticket.closed(false);
    drop((ticket, carriers));
    assert!(!file.exists());
    // A pre-authentication failure opens the breaker: written.
    let carriers = remembering(id, &policy(), 2, net, &dir);
    carriers
        .ticket(0)
        .unwrap()
        .fault(CarrierSignal::HandshakeReset);
    assert!(file.exists());
    drop(carriers);
    // No temporary file is left behind.
    assert_eq!(names(&dir).len(), 1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_new_network_salt_after_a_restart_starts_in_profile_order_and_keeps_the_file_valid() {
    let dir = private_temp("salt", 0o700);
    let id = identity("memory-salt");
    let file = memory_file(&dir, &id);
    // Each "process" derives the same access network's key with its own
    // salt, so every restart sees a network it never saw.
    let mut keys = Vec::new();
    for process in 0..6u8 {
        let net = NetworkKey::derive(&[process; 32], &[b"macos-path", b"en0"]);
        keys.push(net);
        let carriers = remembering(id, &lasting(), 2, net, &dir);
        assert_eq!(
            carriers.order(),
            &[0, 1],
            "process {process}: nothing remembered for this key"
        );
        assert!(
            inspect(id, |controller| controller.remembered_networks()).unwrap() <= 4,
            "the policy's network bound holds"
        );
        carriers
            .ticket(0)
            .unwrap()
            .fault(CarrierSignal::DialTimeout);
        drop(carriers);
        assert!(file.exists(), "process {process}: written");
        forget(id);
    }
    // The last process's file loads whole: its own key is remembered, the
    // oldest keys were dropped by the bound, and the file stays.
    let last = *keys.last().unwrap();
    let carriers = remembering(id, &lasting(), 2, last, &dir);
    assert_eq!(carriers.order(), &[1, 0]);
    assert_eq!(
        inspect(id, |controller| controller.remembered_networks()).unwrap(),
        4
    );
    assert!(file.exists(), "a file of earlier salts is never refused");
    drop(carriers);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_refused_memory_file_is_removed_and_the_build_plans_in_profile_order() {
    let dir = private_temp("refused", 0o700);
    let outside = private_temp("refused-outside", 0o700);
    let net = NetworkKey::UNKNOWN;
    let target = outside.join("target");
    std::fs::write(&target, b"kept").unwrap();
    // How each case puts a refused file in place.
    type Plant<'a> = &'a dyn Fn(&Path);
    let cases: [(&str, Plant); 4] = [
        ("garbage", &|file| {
            std::fs::write(file, b"{not json").unwrap()
        }),
        ("oversized", &|file| {
            std::fs::write(file, vec![b' '; 16 * 1024 + 1]).unwrap()
        }),
        ("other-pool", &|file| {
            std::fs::write(file, br#"{"schema":1,"carriers":3,"networks":[]}"#).unwrap()
        }),
        ("link", &|file| {
            std::os::unix::fs::symlink(&target, file).unwrap()
        }),
    ];
    for (name, plant) in cases {
        let id = identity(&format!("memory-refused-{name}"));
        let file = memory_file(&dir, &id);
        plant(&file);
        let carriers = remembering(id, &policy(), 2, net, &dir);
        assert_eq!(carriers.order(), &[0, 1], "{name}");
        assert!(
            std::fs::symlink_metadata(&file).is_err(),
            "{name}: the refused file is removed"
        );
        drop(carriers);
    }
    assert_eq!(
        std::fs::read(&target).unwrap(),
        b"kept",
        "a link is not followed"
    );
    std::fs::remove_dir_all(dir).unwrap();
    std::fs::remove_dir_all(outside).unwrap();
}

#[test]
fn a_memory_directory_that_is_no_longer_private_is_neither_read_nor_written() {
    let dir = private_temp("unprivate", 0o700);
    let id = identity("memory-unprivate");
    let net = NetworkKey::UNKNOWN;
    let carriers = remembering(id, &policy(), 2, net, &dir);
    carriers
        .ticket(0)
        .unwrap()
        .fault(CarrierSignal::DialRefused);
    drop(carriers);
    let file = memory_file(&dir, &id);
    let written = std::fs::read(&file).unwrap();
    forget(id);
    std::fs::set_permissions(
        &dir,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
    )
    .unwrap();
    // Not read: the restarted controller starts empty.
    let carriers = remembering(id, &policy(), 2, net, &dir);
    assert_eq!(carriers.order(), &[0, 1]);
    // Not written: the file keeps the bytes of the last private write.
    carriers
        .ticket(1)
        .unwrap()
        .fault(CarrierSignal::DialRefused);
    drop(carriers);
    assert_eq!(std::fs::read(&file).unwrap(), written);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_single_pin_or_a_pool_without_a_policy_never_touches_the_memory() {
    let dir = private_temp("single", 0o700);
    let id = identity("memory-single");
    // A file a pool of this identity would refuse stays untouched: it is
    // neither read nor removed nor replaced.
    let file = memory_file(&dir, &id);
    std::fs::write(&file, b"{not json").unwrap();
    for pins in [1, 2] {
        let carriers = SessionCarriers::plan_with_memory(
            id,
            None,
            pins,
            NetworkKey::UNKNOWN,
            Some(dir.clone()),
        )
        .unwrap();
        assert_eq!(carriers.order(), (0..pins).collect::<Vec<_>>());
        assert!(carriers.ticket(0).is_none());
    }
    assert_eq!(std::fs::read(&file).unwrap(), b"{not json");
    assert_eq!(names(&dir).len(), 1);
    std::fs::remove_dir_all(dir).unwrap();
}
