use super::*;

#[test]
fn ownserver_rotation_v2_leaf_time_model_has_no_day_zero_warning_and_exact_due() {
    let start = 1000;
    for (days, warning, critical) in [
        (90u64, 18, 9),
        (91, 19, 10),
        (120, 24, 12),
        (199, 30, 14),
        (200, 30, 14),
    ] {
        let end = start + days * DAY;
        let at_start = observe(start, end, Kind::ServerLeaf, start).unwrap();
        assert_eq!(at_start.state, State::Valid);
        assert!(!at_start.renewal_due);
        // Fractions round in seconds, not up to whole days.
        let expected_warning = (days * DAY).div_ceil(5).min(30 * DAY);
        let expected_critical = (days * DAY).div_ceil(10).min(14 * DAY);
        assert!(at_start.warning_secs <= warning * DAY);
        assert!(at_start.critical_secs <= critical * DAY);
        assert_eq!(at_start.warning_secs, expected_warning);
        assert_eq!(at_start.critical_secs, expected_critical);
        let due = end - (end - start) / 3;
        assert_eq!(at_start.renew_at, due);
        assert!(
            !observe(start, end, Kind::ServerLeaf, due - 1)
                .unwrap()
                .renewal_due
        );
        assert!(
            observe(start, end, Kind::ServerLeaf, due)
                .unwrap()
                .renewal_due
        );
        for (now, state) in [
            (start - 1, State::NotYetValid),
            (end - expected_warning - 1, State::Valid),
            (end - expected_warning, State::Expiring),
            (end - expected_critical - 1, State::Expiring),
            (end - expected_critical, State::Critical),
            (end - 1, State::Critical),
            (end, State::Expired),
            (end + 1, State::Expired),
        ] {
            let observed = observe(start, end, Kind::ServerLeaf, now).unwrap();
            assert_eq!(observed.state, state);
            assert_eq!(observed.seconds_left, end.saturating_sub(now));
        }
    }
}

#[test]
fn ownserver_rotation_v2_ca_and_overflow_boundaries_are_deterministic() {
    let start = 100;
    let end = start + 730 * DAY;
    assert_eq!(
        observe(start, end, Kind::Ca, end - 180 * DAY)
            .unwrap()
            .state,
        State::Expiring
    );
    assert_eq!(
        observe(start, end, Kind::Ca, end - 120 * DAY)
            .unwrap()
            .state,
        State::Critical
    );
    assert!(observe(100, 100, Kind::ServerLeaf, 100).is_err());
    assert!(observe(101, 100, Kind::ServerLeaf, 100).is_err());
    let huge = observe(1, u64::MAX, Kind::ServerLeaf, u64::MAX - 1).unwrap();
    assert!(huge.renew_at < u64::MAX);
    assert_eq!(huge.state, State::Critical);
}
