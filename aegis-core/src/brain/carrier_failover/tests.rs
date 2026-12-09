use super::*;

fn policy() -> CarrierFailoverSettings {
    CarrierFailoverSettings {
        base_cooldown_ms: 1_000,
        max_cooldown_ms: 8_000,
        degraded_threshold: 2,
        max_networks: 2,
        ..Default::default()
    }
}

fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

#[test]
fn defaults_validate_parse_from_empty_object_and_refuse_unknown_fields() {
    let parsed: CarrierFailoverSettings = serde_json::from_str("{}").unwrap();
    assert_eq!(parsed, CarrierFailoverSettings::default());
    parsed.validate().unwrap();
    assert!(serde_json::from_str::<CarrierFailoverSettings>(r#"{"fallback":"native"}"#).is_err());
    let round: CarrierFailoverSettings =
        serde_json::from_value(serde_json::to_value(&parsed).unwrap()).unwrap();
    assert_eq!(round, parsed);
    assert!(!serde_json::to_string(&parsed)
        .unwrap()
        .contains("persistent_network_salt"));
    let enabled = CarrierFailoverSettings {
        persistent_network_salt: true,
        ..CarrierFailoverSettings::default()
    };
    let restored: CarrierFailoverSettings =
        serde_json::from_str(&serde_json::to_string(&enabled).unwrap()).unwrap();
    assert!(restored.persistent_network_salt);
}

#[test]
fn out_of_bounds_policies_and_carrier_counts_refuse() {
    let base = CarrierFailoverSettings::default();
    for broken in [
        CarrierFailoverSettings {
            base_cooldown_ms: 0,
            ..base.clone()
        },
        CarrierFailoverSettings {
            max_cooldown_ms: base.base_cooldown_ms - 1,
            ..base.clone()
        },
        CarrierFailoverSettings {
            degraded_threshold: 0,
            ..base.clone()
        },
        CarrierFailoverSettings {
            liveness_interval_ms: 50,
            ..base.clone()
        },
        CarrierFailoverSettings {
            collapse_rtt_ms: base.liveness_timeout_ms,
            ..base.clone()
        },
        CarrierFailoverSettings {
            max_networks: 0,
            ..base.clone()
        },
    ] {
        assert!(broken.validate().is_err(), "{broken:?}");
        assert!(CarrierFailover::new(broken, 2).is_err());
    }
    assert!(CarrierFailover::new(base.clone(), 0).is_err());
    assert!(CarrierFailover::new(base.clone(), MAX_CARRIERS + 1).is_err());
    assert!(CarrierFailover::new(
        CarrierFailoverSettings {
            liveness_interval_ms: 0,
            ..base
        },
        MAX_CARRIERS
    )
    .is_ok());
}

#[test]
fn fresh_network_uses_profile_order_without_trial() {
    let mut brain = CarrierFailover::new(policy(), 3).unwrap();
    let plan = brain.plan(NetworkKey::UNKNOWN, Instant::now());
    assert_eq!(plan.order, vec![0, 1, 2]);
    assert_eq!(plan.trial, None);
}

#[test]
fn pre_auth_block_moves_carrier_to_last_resort_until_cooldown_expires() {
    let mut brain = CarrierFailover::new(policy(), 3).unwrap();
    let net = NetworkKey::UNKNOWN;
    let t0 = Instant::now();
    let transitions = brain.record(
        net,
        0,
        CarrierOutcome::Failed(CarrierSignal::DialTimeout),
        t0,
    );
    assert_eq!(
        transitions,
        vec![CarrierTransition::CooldownStarted {
            carrier: 0,
            signal: CarrierSignal::DialTimeout,
            cooldown: ms(1_000)
        }]
    );
    let plan = brain.plan(net, t0 + ms(10));
    assert_eq!(plan.order, vec![1, 2, 0], "blocked carrier is last resort");
    assert_eq!(plan.trial, None);
    assert_eq!(
        brain.record(net, 1, CarrierOutcome::Opened, t0 + ms(20)),
        vec![CarrierTransition::ActiveSwitched { from: None, to: 1 }]
    );
    assert_eq!(brain.active(net), Some(1));
    assert!(matches!(
        brain.state(net, 0, t0 + ms(30)),
        CarrierState::Cooling { .. }
    ));
}

#[test]
fn expired_preferred_carrier_gets_one_single_flight_trial_then_recovers() {
    let mut brain = CarrierFailover::new(policy(), 2).unwrap();
    let net = NetworkKey::UNKNOWN;
    let t0 = Instant::now();
    brain.record(
        net,
        0,
        CarrierOutcome::Failed(CarrierSignal::HandshakeReset),
        t0,
    );
    brain.record(net, 1, CarrierOutcome::Opened, t0);
    let after = t0 + ms(1_001);
    let first = brain.plan(net, after);
    assert_eq!(first.order, vec![0, 1]);
    assert_eq!(first.trial, Some(0));
    // A concurrent session must not pile onto the recovering carrier.
    let concurrent = brain.plan(net, after);
    assert_eq!(concurrent.order, vec![1, 0]);
    assert_eq!(concurrent.trial, None);
    assert_eq!(brain.state(net, 0, after), CarrierState::TrialInFlight);
    let transitions = brain.record(net, 0, CarrierOutcome::Opened, after);
    assert_eq!(
        transitions,
        vec![
            CarrierTransition::Recovered { carrier: 0 },
            CarrierTransition::ActiveSwitched {
                from: Some(1),
                to: 0
            }
        ]
    );
    assert_eq!(brain.plan(net, after).order, vec![0, 1]);
    assert_eq!(brain.state(net, 0, after), CarrierState::Closed);
}

#[test]
fn failed_trials_back_off_exponentially_and_cap_at_the_maximum() {
    let mut brain = CarrierFailover::new(policy(), 2).unwrap();
    let net = NetworkKey::UNKNOWN;
    let mut now = Instant::now();
    let mut observed = Vec::new();
    for _ in 0..6 {
        let plan = brain.plan(net, now);
        let transitions = brain.record(
            net,
            0,
            CarrierOutcome::Failed(CarrierSignal::DialTimeout),
            now,
        );
        let CarrierTransition::CooldownStarted { cooldown, .. } = transitions[0] else {
            panic!("{transitions:?}");
        };
        observed.push((plan.trial, cooldown.as_millis()));
        now += cooldown + ms(1);
    }
    assert_eq!(
        observed,
        vec![
            (None, 1_000),
            (Some(0), 2_000),
            (Some(0), 4_000),
            (Some(0), 8_000),
            (Some(0), 8_000),
            (Some(0), 8_000)
        ]
    );
    brain.record(net, 0, CarrierOutcome::Opened, now);
    let transitions = brain.record(
        net,
        0,
        CarrierOutcome::Failed(CarrierSignal::EdgeRefused),
        now,
    );
    assert!(matches!(
        transitions[0],
        CarrierTransition::CooldownStarted { cooldown, .. } if cooldown == ms(1_000)
    ));
}

#[test]
fn neutral_outcome_releases_a_reserved_trial_without_changing_health() {
    let mut brain = CarrierFailover::new(policy(), 2).unwrap();
    let net = NetworkKey::UNKNOWN;
    let t0 = Instant::now();
    brain.record(
        net,
        0,
        CarrierOutcome::Failed(CarrierSignal::DialRefused),
        t0,
    );
    let later = t0 + ms(1_500);
    assert_eq!(brain.plan(net, later).trial, Some(0));
    assert!(brain
        .record(net, 0, CarrierOutcome::Neutral, later)
        .is_empty());
    assert_eq!(brain.state(net, 0, later), CarrierState::TrialReady);
    assert_eq!(brain.plan(net, later).trial, Some(0));
}

#[test]
fn post_auth_degradation_opens_only_after_the_threshold_and_healthy_clears_it() {
    let mut brain = CarrierFailover::new(policy(), 2).unwrap();
    let net = NetworkKey::UNKNOWN;
    let t0 = Instant::now();
    brain.record(net, 0, CarrierOutcome::Opened, t0);
    assert!(brain
        .record(
            net,
            0,
            CarrierOutcome::Failed(CarrierSignal::SessionFreeze),
            t0
        )
        .is_empty());
    assert_eq!(brain.plan(net, t0).order, vec![0, 1]);
    // An intervening open does not erase the degradation count ...
    brain.record(net, 0, CarrierOutcome::Opened, t0);
    let transitions = brain.record(
        net,
        0,
        CarrierOutcome::Failed(CarrierSignal::ThroughputCollapse),
        t0,
    );
    assert!(matches!(
        transitions[0],
        CarrierTransition::CooldownStarted {
            signal: CarrierSignal::ThroughputCollapse,
            ..
        }
    ));
    assert_eq!(brain.active(net), None);
    assert_eq!(brain.plan(net, t0).order, vec![1, 0]);
    // ... but a healthy session end does.
    let mut fresh = CarrierFailover::new(policy(), 2).unwrap();
    fresh.record(
        net,
        0,
        CarrierOutcome::Failed(CarrierSignal::SessionReset),
        t0,
    );
    fresh.record(net, 0, CarrierOutcome::Healthy, t0);
    assert!(fresh
        .record(
            net,
            0,
            CarrierOutcome::Failed(CarrierSignal::SessionReset),
            t0
        )
        .is_empty());
    assert_eq!(fresh.plan(net, t0).order, vec![0, 1]);
}

#[test]
fn every_carrier_stays_in_the_plan_when_all_are_cooling() {
    let mut brain = CarrierFailover::new(policy(), 3).unwrap();
    let net = NetworkKey::UNKNOWN;
    let t0 = Instant::now();
    for (carrier, delay) in [(2, 0), (0, 100), (1, 200)] {
        brain.record(
            net,
            carrier,
            CarrierOutcome::Failed(CarrierSignal::DialTimeout),
            t0 + ms(delay),
        );
    }
    let plan = brain.plan(net, t0 + ms(300));
    assert_eq!(plan.order, vec![2, 0, 1], "soonest expiry first");
    assert_eq!(plan.trial, None);
}

#[test]
fn memory_is_per_network_and_bounded_least_recently_used() {
    let mut brain = CarrierFailover::new(policy(), 2).unwrap();
    let salt = [7; 32];
    let home = NetworkKey::derive(&salt, &[b"eth0", b"192.0.2.1", b"aa:bb"]);
    let office = NetworkKey::derive(&salt, &[b"wlan0", b"198.51.100.1", b"cc:dd"]);
    let cafe = NetworkKey::derive(&salt, &[b"wlan0", b"203.0.113.1", b"ee:ff"]);
    assert_ne!(home, office);
    assert_ne!(home, NetworkKey::UNKNOWN);
    assert_eq!(home.label().len(), 8);
    let t0 = Instant::now();
    brain.record(
        home,
        0,
        CarrierOutcome::Failed(CarrierSignal::HandshakeReset),
        t0,
    );
    assert_eq!(brain.plan(office, t0 + ms(1)).order, vec![0, 1]);
    assert_eq!(brain.plan(home, t0 + ms(2)).order, vec![1, 0]);
    // Office is now least recently used and is evicted for the cafe.
    assert_eq!(brain.plan(cafe, t0 + ms(3)).order, vec![0, 1]);
    assert_eq!(brain.remembered_networks(), 2);
    assert_eq!(brain.plan(home, t0 + ms(4)).order, vec![1, 0]);
    assert_eq!(
        brain.last_signal(home, 0),
        Some(CarrierSignal::HandshakeReset)
    );
    assert_eq!(brain.last_signal(office, 0), None);
}

#[test]
fn signal_classes_and_out_of_range_records_are_explicit() {
    for signal in [
        CarrierSignal::DialTimeout,
        CarrierSignal::DialRefused,
        CarrierSignal::HandshakeReset,
        CarrierSignal::EstablishmentTimeout,
        CarrierSignal::EdgeRefused,
    ] {
        assert!(signal.pre_auth(), "{}", signal.as_str());
    }
    for signal in [
        CarrierSignal::SessionFreeze,
        CarrierSignal::ThroughputCollapse,
        CarrierSignal::SessionReset,
    ] {
        assert!(!signal.pre_auth(), "{}", signal.as_str());
    }
    let mut brain = CarrierFailover::new(policy(), 2).unwrap();
    assert!(brain
        .record(
            NetworkKey::UNKNOWN,
            5,
            CarrierOutcome::Failed(CarrierSignal::DialTimeout),
            Instant::now()
        )
        .is_empty());
    assert_eq!(brain.remembered_networks(), 0);
}

#[test]
fn disk_memory_restores_cooldown_without_addresses_and_refuses_a_bad_file() {
    let now = Instant::now();
    let mut brain = CarrierFailover::new(policy(), 2).unwrap();
    let office = NetworkKey::derive(&[9; 32], &[b"192.0.2.44:443", b"edge.example"]);
    brain.record(
        office,
        0,
        CarrierOutcome::Failed(CarrierSignal::HandshakeReset),
        now,
    );
    let bytes = brain.export_memory(now).unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert!(!text.contains("192.0.2"));
    assert!(!text.contains("edge.example"));
    assert!(!text.contains("server"));
    assert!(bytes.len() <= MAX_MEMORY_BYTES);

    let mut restored = CarrierFailover::new(policy(), 2).unwrap();
    restored.import_memory(&bytes, now).unwrap();
    assert_eq!(restored.plan(office, now).order, vec![1, 0]);
    assert_eq!(
        restored.last_signal(office, 0),
        Some(CarrierSignal::HandshakeReset)
    );

    let before = restored.remembered_networks();
    for bad in [
        br#"{"schema":1,"carriers":2,"networks":[],"server":"192.0.2.44:443"}"#.as_slice(),
        br#"{"schema":1,"carriers":1,"networks":[]}"#.as_slice(),
        br#"{"schema":9,"carriers":2,"networks":[]}"#.as_slice(),
        &[0xff; 8],
    ] {
        assert!(restored.import_memory(bad, now).is_err(), "{bad:?}");
        assert_eq!(restored.remembered_networks(), before);
        assert_eq!(restored.plan(office, now).order[0], 1);
    }

    let mut too_many = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
    let one = too_many["networks"][0].clone();
    too_many["networks"] = serde_json::json!([one, one, one]);
    let bloated = serde_json::to_vec(&too_many).unwrap();
    assert!(restored.import_memory(&bloated, now).is_err());
    assert_eq!(restored.remembered_networks(), before);
    assert_eq!(
        restored.plan(office, now).order,
        vec![1, 0],
        "a refused file does not trim or replace the pool"
    );
}

#[test]
fn restored_memory_offers_an_unfinished_recovery_trial_again() {
    // A trial reserved by a plan is single-flight state of this process.
    // A file written while it was in flight must not leave the preferred
    // carrier parked behind the fallback after a restart.
    let now = Instant::now();
    let mut brain = CarrierFailover::new(policy(), 2).unwrap();
    let network = NetworkKey::derive(&[6; 32], &[b"synthetic-recovery-network"]);
    brain.record(
        network,
        0,
        CarrierOutcome::Failed(CarrierSignal::DialRefused),
        now,
    );
    let later = now + ms(1_000);
    let reserved = brain.plan(network, later);
    assert_eq!(reserved.trial, Some(0));
    let bytes = brain.export_memory(later).unwrap();

    let mut restored = CarrierFailover::new(policy(), 2).unwrap();
    restored.import_memory(&bytes, later).unwrap();
    let plan = restored.plan(network, later);
    assert_eq!(
        plan.order,
        vec![0, 1],
        "the preferred carrier is probed again"
    );
    assert_eq!(plan.trial, Some(0));
}

#[test]
fn export_fits_the_bound_with_a_full_pool_and_full_network_memory() {
    // Sixteen carriers and the largest network memory the policy allows
    // must still produce a file; the oldest networks give way first.
    let settings = CarrierFailoverSettings {
        max_networks: 64,
        ..Default::default()
    };
    let mut brain = CarrierFailover::new(settings.clone(), MAX_CARRIERS).unwrap();
    let start = Instant::now();
    let mut newest = NetworkKey::UNKNOWN;
    for index in 0..64u8 {
        let at = start + ms(u64::from(index));
        newest = NetworkKey::derive(&[index; 32], &[b"gateway"]);
        for carrier in 0..MAX_CARRIERS {
            brain.record(
                newest,
                carrier,
                CarrierOutcome::Failed(CarrierSignal::EstablishmentTimeout),
                at,
            );
        }
    }
    let now = start + ms(64);
    let bytes = brain
        .export_memory(now)
        .expect("a full memory still exports");
    assert!(bytes.len() <= MAX_MEMORY_BYTES);
    let mut restored = CarrierFailover::new(settings, MAX_CARRIERS).unwrap();
    restored.import_memory(&bytes, now).unwrap();
    assert_eq!(
        restored.last_signal(newest, 0),
        Some(CarrierSignal::EstablishmentTimeout),
        "the most recently used network is kept"
    );
}

#[test]
fn export_leaves_out_networks_the_import_would_refuse_as_stale() {
    // A long-running process keeps an old network in RAM. Writing it would
    // make the next start refuse the whole file, current network included.
    let start = Instant::now();
    let mut brain = CarrierFailover::new(policy(), 2).unwrap();
    let old = NetworkKey::derive(&[1; 32], &[b"old"]);
    let current = NetworkKey::derive(&[2; 32], &[b"current"]);
    brain.record(
        old,
        0,
        CarrierOutcome::Failed(CarrierSignal::DialRefused),
        start,
    );
    let now = start + Duration::from_secs(8 * 24 * 60 * 60);
    brain.record(
        current,
        0,
        CarrierOutcome::Failed(CarrierSignal::DialRefused),
        now,
    );
    let bytes = brain.export_memory(now).unwrap();
    let mut restored = CarrierFailover::new(policy(), 2).unwrap();
    restored
        .import_memory(&bytes, now)
        .expect("the current network survives a restart");
    assert_eq!(restored.plan(current, now).order, vec![1, 0]);
    assert_eq!(restored.remembered_networks(), 1, "old network left out");
}
