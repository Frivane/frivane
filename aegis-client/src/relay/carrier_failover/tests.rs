use super::*;
use aegis_client::carrier_session::memory_file;

pub(super) fn pool(shaping: bool) -> RelaySettings {
    let endpoint = |server: &str, name: &str| aegis_core::RelayEndpointSettings {
        server: server.into(),
        server_name: name.into(),
        masque_server: None,
        masque_server_name: None,
    };
    RelaySettings {
        server: "192.0.2.10:443".into(),
        server_name: "relay.test".into(),
        endpoints: vec![
            endpoint("192.0.2.10:443", "relay.test"),
            endpoint("198.51.100.20:443", "edge.test"),
        ],
        inner_tls: Some(aegis_core::secure_channel::ClientSettings {
            kx_floor: None,
            server_name: "inner.test".into(),
            server_ca: "/nonexistent/inner-ca.pem".into(),
            cert: format!("/nonexistent/{shaping}/device.pem").into(),
            key: "/nonexistent/device.key".into(),
        }),
        carrier_failover: Some(CarrierFailoverSettings::default()),
        authenticated_shaping: shaping.then_some(aegis_core::carrier_runtime::PrivacySettings {
            payload_bytes: 1024,
            cadence_ms: 10,
            buffer_bytes: 4096,
            max_wire_bytes: 8_388_608,
            io_timeout_ms: 1000,
            session_timeout_ms: 10_000,
            max_queue_delay_ms: 10_000,
            poisson_pacing: None,
            net_shaper: None,
            adaptive_channel: None,
            arrival_envelope: None,
            cover_stream: None,
            bit_traps: None,
            liu_channel: None,
        }),
        ..RelaySettings::default()
    }
}

#[test]
fn liveness_probe_is_off_for_authenticated_shaping_profiles() {
    for shaping in [false, true] {
        let settings = pool(shaping);
        let endpoints = super::super::effective_relay_endpoints(&settings);
        let session = Session::prepare(&settings, &endpoints).unwrap().unwrap();
        assert_eq!(session.order(), &[0, 1]);
        assert_eq!(session.ticket(0).liveness().is_some(), !shaping);
    }
    let mut absent = pool(false);
    absent.carrier_failover = None;
    let endpoints = super::super::effective_relay_endpoints(&absent);
    assert!(Session::prepare(&absent, &endpoints).unwrap().is_none());
}

#[test]
fn transition_fields_name_the_index_and_omit_addresses() {
    let fields = transition_fields(&CarrierTransition::CooldownStarted {
        carrier: 0,
        signal: CarrierSignal::HandshakeReset,
        cooldown: Duration::from_millis(5_000),
    });
    let text = fields.to_string();
    assert_eq!(fields["carrier_index"], 0);
    assert_eq!(fields["signal_scope"], "pre_auth");
    assert_eq!(fields["cooldown_ms"], 5_000);
    assert!(!text.contains("192.0.2.1"));
    assert!(fields.get("carrier_server").is_none());
    let fields = transition_fields(&CarrierTransition::ActiveSwitched {
        from: Some(0),
        to: 1,
    });
    assert!(fields.get("from_server").is_none());
    assert!(fields.get("carrier_server").is_none());
    assert_eq!(fields["carrier_index"], 1);
}

#[test]
fn stored_memory_reloads_the_block_and_the_file_has_no_address() {
    let dir = std::env::temp_dir().join(format!(
        "aegis-carrier-memory-{}-{}",
        std::process::id(),
        u128::from(rand::random::<u64>())
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let identity = [4u8; 32];
    let policy = CarrierFailoverSettings {
        base_cooldown_ms: 5_000,
        ..Default::default()
    };
    let mut brain = CarrierFailover::new(policy.clone(), 2).unwrap();
    let now = Instant::now();
    let network = NetworkKey::derive(&[8; 32], &[b"198.51.100.9:443"]);
    brain.record(
        network,
        0,
        CarrierOutcome::Failed(CarrierSignal::EdgeRefused),
        now,
    );
    store_carrier_memory(&dir, &identity, &brain, now).unwrap();
    let text = std::fs::read_to_string(memory_file(&dir, &identity)).unwrap();
    assert!(!text.contains("198.51.100"));
    assert!(!text.contains("server"));
    let mut restored = CarrierFailover::new(policy, 2).unwrap();
    load_carrier_memory(&dir, &identity, &mut restored, now).unwrap();
    assert_eq!(restored.plan(network, now).order, vec![1, 0]);
    let _ = std::fs::remove_dir_all(&dir);
}

fn memory_test_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "aegis-carrier-memory-{tag}-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn blocked_first_carrier(now: Instant) -> CarrierFailover {
    let mut brain = CarrierFailover::new(CarrierFailoverSettings::default(), 2).unwrap();
    brain.record(
        NetworkKey::UNKNOWN,
        0,
        CarrierOutcome::Failed(CarrierSignal::DialRefused),
        now,
    );
    brain
}

#[cfg(unix)]
#[test]
fn memory_store_never_writes_through_a_planted_link() {
    use std::os::unix::fs::PermissionsExt;
    let dir = memory_test_dir("store-link");
    let outside = memory_test_dir("store-link-outside");
    let identity = [5u8; 32];
    let target = memory_file(&dir, &identity);
    let victims = [
        outside.join("victim-temporary"),
        outside.join("victim-final"),
    ];
    for victim in &victims {
        std::fs::write(victim, b"keep").unwrap();
    }
    std::os::unix::fs::symlink(&victims[0], target.with_extension("json.tmp")).unwrap();
    std::os::unix::fs::symlink(&victims[1], &target).unwrap();
    let now = Instant::now();
    let _ = store_carrier_memory(&dir, &identity, &blocked_first_carrier(now), now);
    for victim in &victims {
        assert_eq!(std::fs::read(victim).unwrap(), b"keep", "{victim:?}");
    }
    let meta = std::fs::symlink_metadata(&target).unwrap();
    assert!(
        meta.file_type().is_file(),
        "the memory file is a regular file"
    );
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&outside);
}

#[cfg(unix)]
#[test]
fn memory_load_refuses_and_resets_a_link_a_fifo_an_oversized_or_corrupt_file() {
    use std::os::unix::ffi::OsStrExt;
    let dir = memory_test_dir("load");
    let outside = memory_test_dir("load-outside");
    let identity = [6u8; 32];
    let path = memory_file(&dir, &identity);
    let now = Instant::now();
    let fresh = || CarrierFailover::new(CarrierFailoverSettings::default(), 2).unwrap();

    // A valid memory file elsewhere, linked into the directory.
    store_carrier_memory(&outside, &identity, &blocked_first_carrier(now), now).unwrap();
    let elsewhere = memory_file(&outside, &identity);
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    let mut brain = fresh();
    assert!(load_carrier_memory(&dir, &identity, &mut brain, now).is_err());
    assert_eq!(brain.plan(NetworkKey::UNKNOWN, now).order, vec![0, 1]);
    assert!(
        std::fs::symlink_metadata(&path).is_err(),
        "the link is reset"
    );
    assert!(elsewhere.exists(), "the link target is untouched");

    for bad in [
        vec![b' '; aegis_core::brain::carrier_failover::MAX_MEMORY_BYTES + 1],
        b"{not json".to_vec(),
    ] {
        std::fs::write(&path, &bad).unwrap();
        let mut brain = fresh();
        assert!(load_carrier_memory(&dir, &identity, &mut brain, now).is_err());
        assert_eq!(brain.plan(NetworkKey::UNKNOWN, now).order, vec![0, 1]);
        assert!(!path.exists(), "a refused file is reset");
    }

    // A FIFO neither blocks the loader nor loads.
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: a valid NUL-terminated path; mkfifo only creates a node.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let (sender, receiver) = std::sync::mpsc::channel();
    let fifo_dir = dir.clone();
    std::thread::spawn(move || {
        let mut brain = CarrierFailover::new(CarrierFailoverSettings::default(), 2).unwrap();
        let refused =
            load_carrier_memory(&fifo_dir, &identity, &mut brain, Instant::now()).is_err();
        let _ = sender.send(refused);
    });
    assert_eq!(receiver.recv_timeout(Duration::from_secs(5)), Ok(true));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn memory_trim_removes_only_memory_files() {
    // The macOS extension supplies its own container. Other JSON files
    // there are not carrier memory and are never removed.
    let dir = memory_test_dir("trim");
    for index in 0..40 {
        std::fs::write(dir.join(format!("settings-{index}.json")), b"{}").unwrap();
    }
    let now = Instant::now();
    for index in 0..40u8 {
        store_carrier_memory(&dir, &[index; 32], &blocked_first_carrier(now), now).unwrap();
    }
    for index in 0..40 {
        assert!(
            dir.join(format!("settings-{index}.json")).exists(),
            "{index}"
        );
    }
    let memory = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|entry| !entry.file_name().to_string_lossy().starts_with("settings-"))
        .count();
    assert!(memory <= 32, "{memory} memory files kept");
    assert!(memory_file(&dir, &[39; 32]).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_a_breaker_change_writes_the_memory_file() {
    let dir = memory_test_dir("writes");
    let identity = [7u8; 32];
    let path = memory_file(&dir, &identity);
    let settings = pool(false);
    let shared = SessionShared {
        quic_v2: quic_v2::Evidence::new(
            &settings,
            &super::super::effective_relay_endpoints(&settings),
        ),
        controller: Arc::new(Mutex::new(
            CarrierFailover::new(CarrierFailoverSettings::default(), 2).unwrap(),
        )),
        network: Network::Known(NetworkKey::UNKNOWN),
        identity,
        policy: CarrierFailoverSettings::default(),
        liveness_allowed: true,
        carriers: 2,
        memory: Some(dir.clone()),
        salt_epoch: None,
        pending_trial: None,
    };
    shared.record_now(0, CarrierOutcome::Opened);
    assert!(path.exists(), "a new active carrier is written");
    std::fs::remove_file(&path).unwrap();
    for unchanged in [
        CarrierOutcome::Opened,
        CarrierOutcome::Healthy,
        CarrierOutcome::Neutral,
    ] {
        shared.record_now(0, unchanged);
        assert!(!path.exists(), "{unchanged:?} changed nothing");
    }
    shared.record_now(1, CarrierOutcome::Failed(CarrierSignal::HandshakeReset));
    assert!(path.exists(), "a block is written");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
fn salted_pool(tag: &str) -> RelaySettings {
    let mut settings = pool(false);
    settings.server_name = format!("relay-{tag}-{:016x}.test", rand::random::<u64>());
    settings.endpoints[0].server_name = settings.server_name.clone();
    settings.carrier_failover = Some(CarrierFailoverSettings {
        persistent_network_salt: true,
        ..CarrierFailoverSettings::default()
    });
    settings
}

/// A refused salt file disables the memory both ways: nothing is loaded
/// and a breaker change is not written to the memory directory.
#[cfg(unix)]
#[test]
fn a_refused_salt_writes_no_memory_file() {
    let dir = memory_test_dir("refused-write");
    std::fs::write(dir.join("network-salt"), b"substituted").unwrap();
    let settings = salted_pool("refused");
    let endpoints = super::super::effective_relay_endpoints(&settings);
    let identity = profile_identity(&settings, &endpoints);
    let session = Session::prepare_in(&settings, &endpoints, Some(dir.clone()), SystemTime::now())
        .unwrap()
        .unwrap();
    assert_eq!(session.order(), &[0, 1], "the session still opens");
    session
        .shared
        .record_now(0, CarrierOutcome::Failed(CarrierSignal::DialRefused));
    assert!(
        !memory_file(&dir, &identity).exists(),
        "a refused salt must not write carrier memory"
    );
    assert_eq!(
        std::fs::read(dir.join("network-salt")).unwrap(),
        b"substituted"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Rotation clears the memory of a process that is already running, not
/// only the files: the next session starts from an empty controller, so
/// the old records cannot be written back. The key is pinned so that a
/// record that survived would still match.
#[cfg(unix)]
#[test]
fn salt_rotation_resets_the_live_controller() {
    let dir = memory_test_dir("rotate-live");
    let settings = salted_pool("rotate");
    let endpoints = super::super::effective_relay_endpoints(&settings);
    let identity = profile_identity(&settings, &endpoints);
    let network = NetworkKey::derive(&[5; 32], &[b"rotation"]);
    set_test_network(&settings, network);
    let start = SystemTime::now();
    let first = Session::prepare_in(&settings, &endpoints, Some(dir.clone()), start)
        .unwrap()
        .unwrap();
    first
        .shared
        .record_now(0, CarrierOutcome::Failed(CarrierSignal::DialRefused));
    assert!(memory_file(&dir, &identity).exists());
    let old = first.shared.controller.clone();
    drop(first);
    let same = Session::prepare_in(&settings, &endpoints, Some(dir.clone()), start)
        .unwrap()
        .unwrap();
    assert_eq!(same.order(), &[1, 0], "the same salt keeps the memory");
    drop(same);
    let later = start + aegis_client::carrier_session::NETWORK_SALT_ROTATION;
    let second = Session::prepare_in(&settings, &endpoints, Some(dir.clone()), later)
        .unwrap()
        .unwrap();
    assert!(!memory_file(&dir, &identity).exists(), "files are wiped");
    assert_eq!(second.order(), &[0, 1], "memory survived rotation");
    assert!(
        !Arc::ptr_eq(&old, &second.shared.controller),
        "the pre-rotation controller is still live"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The rotation test drops the pre-rotation session first. A session that
/// is still alive holds the old controller and can write it back after
/// the salt file and the memory have moved on.
#[cfg(unix)]
#[test]
fn a_live_session_does_not_write_memory_after_salt_rotation() {
    let dir = memory_test_dir("rotate-live-write");
    let settings = salted_pool("rotate-write");
    let endpoints = super::super::effective_relay_endpoints(&settings);
    let identity = profile_identity(&settings, &endpoints);
    let network = NetworkKey::derive(&[9; 32], &[b"live-rotation"]);
    set_test_network(&settings, network);
    let start = SystemTime::now();
    let old = Session::prepare_in(&settings, &endpoints, Some(dir.clone()), start)
        .unwrap()
        .unwrap();
    old.shared
        .record_now(0, CarrierOutcome::Failed(CarrierSignal::DialRefused));
    assert!(memory_file(&dir, &identity).exists());
    let later = start + aegis_client::carrier_session::NETWORK_SALT_ROTATION;
    let rotated = Session::prepare_in(&settings, &endpoints, Some(dir.clone()), later)
        .unwrap()
        .unwrap();
    assert!(!memory_file(&dir, &identity).exists(), "files are wiped");
    assert_eq!(rotated.order(), &[0, 1]);
    old.shared
        .record_now(1, CarrierOutcome::Failed(CarrierSignal::HandshakeReset));
    assert!(
        !memory_file(&dir, &identity).exists(),
        "the pre-rotation session wrote its memory back"
    );
    rotated
        .shared
        .record_now(0, CarrierOutcome::Failed(CarrierSignal::DialRefused));
    assert!(
        memory_file(&dir, &identity).exists(),
        "the session on the current salt still writes"
    );
    let again = Session::prepare_in(&settings, &endpoints, Some(dir.clone()), later)
        .unwrap()
        .unwrap();
    assert_eq!(again.order(), &[1, 0]);
    drop(old);
    let after_drop = Session::prepare_in(&settings, &endpoints, Some(dir.clone()), later)
        .unwrap()
        .unwrap();
    assert_eq!(
        after_drop.order(),
        &[1, 0],
        "dropping the pre-rotation session replaced the current memory"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_refused_salt_skips_memory_and_still_builds_the_session() {
    let dir = memory_test_dir("salt");
    std::fs::write(dir.join("network-salt"), b"substituted").unwrap();
    let off = CarrierFailoverSettings::default();
    assert!(matches!(
        salt_choice(&off, Some(&dir), std::time::SystemTime::now()),
        SaltChoice::Process
    ));
    let on = CarrierFailoverSettings {
        persistent_network_salt: true,
        ..CarrierFailoverSettings::default()
    };
    assert!(matches!(
        salt_choice(&on, Some(&dir), std::time::SystemTime::now()),
        SaltChoice::Refused
    ));
    assert!(matches!(
        salt_choice(&on, None, std::time::SystemTime::now()),
        SaltChoice::Refused
    ));
    let identity = rand::random::<[u8; 32]>();
    let shared = controller(identity, &on, 2, None, None).unwrap();
    assert_eq!(
        shared
            .lock()
            .unwrap()
            .plan(NetworkKey::UNKNOWN, Instant::now())
            .order,
        vec![0, 1]
    );
    let _ = std::fs::remove_dir_all(&dir);
}
