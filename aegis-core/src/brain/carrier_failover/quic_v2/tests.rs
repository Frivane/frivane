use super::*;

fn controller() -> CarrierFailover {
    CarrierFailover::new(CarrierFailoverSettings::default(), 2).unwrap()
}
fn network(value: u8) -> NetworkKey {
    NetworkKey::from_bytes([value; 16])
}
fn select(c: &mut CarrierFailover, key: NetworkKey, now: Instant) -> Selection {
    c.quic_v2_select(key, 0, true, true, 2, true, now)
}
fn blocked(c: &mut CarrierFailover, key: NetworkKey, now: Instant) {
    c.quic_v1_result(key, 0, true, now);
    c.quic_v1_result(key, 0, true, now);
}

#[test]
fn quic_v2_requires_consecutive_timeouts_and_same_session_h2() {
    let (mut c, key, now) = (controller(), network(1), Instant::now());
    assert_eq!(select(&mut c, key, now), Selection::V1);
    c.quic_v1_result(key, 0, true, now);
    assert_eq!(select(&mut c, key, now), Selection::V1);
    c.quic_v1_result(key, 0, false, now);
    c.quic_v1_result(key, 0, true, now);
    assert_eq!(select(&mut c, key, now), Selection::V1);
    c.quic_v1_result(key, 0, true, now);
    assert_eq!(
        c.quic_v2_select(key, 0, true, true, 2, false, now),
        Selection::V1
    );
    assert_eq!(select(&mut c, key, now), Selection::Probe);
    assert_eq!(
        select(&mut c, key, now),
        Selection::V1,
        "one probe reserved"
    );
}

#[test]
fn quic_v2_requires_both_flags_and_known_matching_network_and_server() {
    let (mut c, key, now) = (controller(), network(1), Instant::now());
    blocked(&mut c, key, now);
    assert_eq!(
        c.quic_v2_select(key, 0, false, true, 2, true, now),
        Selection::V1
    );
    assert_eq!(
        c.quic_v2_select(key, 0, true, false, 2, true, now),
        Selection::V1
    );
    assert_eq!(select(&mut c, network(2), now), Selection::V1);
    assert_eq!(
        c.quic_v2_select(key, 1, true, true, 2, true, now),
        Selection::V1
    );
    blocked(&mut c, NetworkKey::UNKNOWN, now);
    assert_eq!(select(&mut c, NetworkKey::UNKNOWN, now), Selection::V1);
    assert_eq!(select(&mut c, key, now), Selection::Probe);
}

#[test]
fn quic_v2_success_is_remembered_per_network_and_roundtrips_brain_memory() {
    let (mut c, key, now) = (controller(), network(1), Instant::now());
    blocked(&mut c, key, now);
    assert_eq!(select(&mut c, key, now), Selection::Probe);
    c.quic_v2_result(key, 0, true, now);
    assert_eq!(
        c.quic_v2_select(key, 0, true, true, 2, false, now),
        Selection::Remembered
    );
    assert_eq!(select(&mut c, network(2), now), Selection::V1);
    let bytes = c.export_memory(now).unwrap();
    let mut restored = controller();
    restored.import_memory(&bytes, now).unwrap();
    assert_eq!(
        restored.quic_v2_select(key, 0, true, true, 2, false, now),
        Selection::Remembered
    );
    assert_eq!(
        restored.quic_v2_select(key, 0, false, true, 2, false, now),
        Selection::V1
    );
}

#[test]
fn quic_v2_failure_cools_down_then_allows_one_new_probe() {
    let (mut c, key, now) = (controller(), network(1), Instant::now());
    blocked(&mut c, key, now);
    assert_eq!(select(&mut c, key, now), Selection::Probe);
    c.quic_v2_result(key, 0, false, now);
    blocked(&mut c, key, now);
    assert_eq!(select(&mut c, key, now), Selection::V1);
    let later = now + Duration::from_secs(5);
    assert_eq!(select(&mut c, key, later), Selection::Probe);
    c.quic_v2_result(key, 0, false, later);
    blocked(&mut c, key, later);
    assert_eq!(
        select(&mut c, key, later + Duration::from_secs(5)),
        Selection::V1
    );
    assert_eq!(
        select(&mut c, key, later + Duration::from_secs(10)),
        Selection::Probe
    );
}

#[test]
fn quic_v2_remembered_connections_can_open_concurrently() {
    let (mut c, key, now) = (controller(), network(5), Instant::now());
    blocked(&mut c, key, now);
    assert_eq!(select(&mut c, key, now), Selection::Probe);
    c.quic_v2_result(key, 0, true, now);
    for _ in 0..3 {
        assert_eq!(
            c.quic_v2_select(key, 0, true, true, 2, false, now),
            Selection::Remembered
        );
    }
    c.quic_v2_result(key, 0, false, now);
    c.quic_v2_result(key, 0, true, now);
    assert_eq!(
        select(&mut c, key, now),
        Selection::V1,
        "stale success cannot erase cooldown"
    );
}

#[test]
fn quic_v2_cooldown_survives_memory_reload_and_threshold_is_configurable() {
    let (mut c, key, now) = (controller(), network(6), Instant::now());
    c.quic_v1_result(key, 0, true, now);
    assert_eq!(
        c.quic_v2_select(key, 0, true, true, 1, true, now),
        Selection::Probe
    );
    c.quic_v2_result(key, 0, false, now);
    let bytes = c.export_memory(now).unwrap();
    let mut restored = controller();
    restored.import_memory(&bytes, now).unwrap();
    blocked(&mut restored, key, now);
    assert_eq!(select(&mut restored, key, now), Selection::V1);
    assert_eq!(
        select(&mut restored, key, now + Duration::from_secs(5)),
        Selection::Probe
    );
}

#[test]
fn quic_v2_overlapping_h2_sessions_do_not_repeat_a_successful_probe() {
    let (mut c, key, now) = (controller(), network(7), Instant::now());
    blocked(&mut c, key, now);
    assert_eq!(select(&mut c, key, now), Selection::Probe);
    c.quic_v2_result(key, 0, true, now);
    assert_eq!(select(&mut c, key, now), Selection::V1);
    assert_eq!(
        c.quic_v2_select(key, 0, true, true, 2, false, now),
        Selection::Remembered
    );
}
