use super::*;
use TunnelTransportFamily::{GrpcStream, HttpsWs, MasqueDerived};

fn records(rows: &[(&str, u64, u64)]) -> HashMap<String, StrategyRecord> {
    rows.iter()
        .map(|(name, trials, successes)| {
            (
                (*name).to_string(),
                StrategyRecord {
                    trials: *trials,
                    successes: *successes,
                    failure_streak: 0,
                },
            )
        })
        .collect()
}

#[test]
fn an_untried_family_never_goes_before_one_that_carried() {
    let mut order = vec![MasqueDerived, GrpcStream];
    assert!(reorder(
        &mut order,
        &records(&[("grpc_stream", 10, 10)]),
        None
    ));
    assert_eq!(order, vec![GrpcStream, MasqueDerived]);
}

#[test]
fn a_family_that_only_failed_goes_last() {
    let mut order = vec![MasqueDerived, HttpsWs, GrpcStream];
    let rows = records(&[
        ("masque_derived", 3, 0),
        ("https_ws", 1, 0),
        ("grpc_stream", 9, 9),
    ]);
    assert!(reorder(&mut order, &rows, None));
    assert_eq!(order, vec![GrpcStream, HttpsWs, MasqueDerived]);
}

#[test]
fn a_proven_first_family_and_a_cold_start_are_left_alone() {
    let mut order = vec![HttpsWs, GrpcStream, MasqueDerived];
    assert!(!reorder(&mut order, &records(&[("https_ws", 4, 1)]), None));
    assert!(!reorder(&mut order, &HashMap::new(), None));
    assert_eq!(order, vec![HttpsWs, GrpcStream, MasqueDerived]);
}

#[test]
fn a_family_with_one_success_is_not_deferred_while_it_carries() {
    let mut order = vec![MasqueDerived, GrpcStream];
    let rows = records(&[("masque_derived", 50, 1), ("grpc_stream", 50, 50)]);
    assert!(!reorder(&mut order, &rows, None));
}

#[test]
fn a_family_failing_three_times_in_a_row_stops_leading_until_it_carries() {
    let configured = vec![MasqueDerived, HttpsWs, GrpcStream];
    let streak = |masque: u64| {
        let mut rows = records(&[
            ("masque_derived", 40, 30),
            ("https_ws", 9, 9),
            ("grpc_stream", 2, 0),
        ]);
        rows.get_mut("masque_derived").unwrap().failure_streak = masque;
        rows
    };
    // Two failures in a row: it still carries and leads.
    let mut order = configured.clone();
    reorder(&mut order, &streak(2), None);
    assert_eq!(order[0], MasqueDerived);
    // Three: behind the carrying and the untried families, out of the
    // rotation whatever the epoch.
    for seed in [None, Some(0), Some(1), Some(2)] {
        let mut order = configured.clone();
        reorder(&mut order, &streak(3), seed);
        assert_eq!(order, vec![HttpsWs, GrpcStream, MasqueDerived], "{seed:?}");
    }
    // Its next success (as a fallback) brings it back.
    let mut order = configured.clone();
    reorder(&mut order, &streak(0), Some(0));
    assert_eq!(order[0], MasqueDerived);
}

#[test]
fn rotation_turns_only_the_families_that_carried() {
    let configured = vec![HttpsWs, GrpcStream, MasqueDerived];
    // QUIC dropped, gRPC and WebSocket carried: the shape drifts between
    // those two and the dropped family is never first.
    let rows = records(&[
        ("masque_derived", 6, 0),
        ("https_ws", 9, 9),
        ("grpc_stream", 9, 9),
    ]);
    let mut firsts = Vec::new();
    for seed in 0..8 {
        let mut order = configured.clone();
        reorder(&mut order, &rows, Some(seed));
        assert_eq!(order.last(), Some(&MasqueDerived), "seed {seed}: {order:?}");
        firsts.push(order[0]);
    }
    assert!(
        firsts.contains(&HttpsWs) && firsts.contains(&GrpcStream),
        "{firsts:?}"
    );
    // One proven family: nothing to turn.
    let rows = records(&[("masque_derived", 6, 0), ("grpc_stream", 9, 9)]);
    for seed in 0..4 {
        let mut order = configured.clone();
        reorder(&mut order, &rows, Some(seed));
        assert_eq!(
            order,
            vec![GrpcStream, HttpsWs, MasqueDerived],
            "seed {seed}"
        );
    }
    // A cold start keeps the configured order whatever the epoch.
    for seed in 0..4 {
        let mut order = configured.clone();
        assert!(!reorder(&mut order, &HashMap::new(), Some(seed)));
    }
}

mod trials {
    use super::*;
    use aegis_core::state_v2::AsyncStateStore;

    fn brain() -> Brain {
        Brain::new(
            0.0,
            vec![
                "https_ws".into(),
                "grpc_stream".into(),
                "masque_derived".into(),
            ],
            AsyncStateStore::ephemeral(),
        )
    }

    /// One flow: the order as `apply` builds it (rotation on), then the
    /// attempts in order until one carries; `down` families never carry.
    /// Returns the families tried, each with its connect deadline.
    fn flow(
        brain: &Brain,
        rows: &mut HashMap<String, StrategyRecord>,
        epoch: u64,
        down: &[TunnelTransportFamily],
    ) -> Vec<(TunnelTransportFamily, u64)> {
        let mut order = vec![HttpsWs, GrpcStream, MasqueDerived];
        reorder(&mut order, rows, Some(epoch));
        let trial = lead_trial(brain, &mut order, rows, epoch);
        let mut tried = Vec::new();
        for (index, family) in order.into_iter().enumerate() {
            let deadline = if index == 0 && trial == Some(family) {
                TRIAL_CONNECT_MS
            } else {
                5_000
            };
            tried.push((family, deadline));
            let row = rows
                .entry(crate::relay_transport_key(family).to_string())
                .or_default();
            row.trials += 1;
            if down.contains(&family) {
                row.failure_streak += 1;
                continue;
            }
            row.successes += 1;
            row.failure_streak = 0;
            break;
        }
        tried
    }

    #[test]
    fn on_a_clean_network_the_untried_families_get_proven_and_the_order_turns() {
        let brain = brain();
        let mut rows = HashMap::new();
        let mut firsts = Vec::new();
        for epoch in 0..12u64 {
            for _ in 0..5 {
                let tried = flow(&brain, &mut rows, epoch, &[]);
                assert_eq!(tried.len(), 1, "epoch {epoch}: {tried:?}");
                firsts.push((epoch, tried[0].0));
            }
        }
        let proven = [HttpsWs, GrpcStream, MasqueDerived]
            .into_iter()
            .filter(|family| record(&rows, *family).successes > 0)
            .count();
        assert!(proven >= 2, "{rows:?}");
        let mut late = Vec::new();
        for (epoch, family) in &firsts {
            if *epoch >= 4 && !late.contains(family) {
                late.push(*family);
            }
        }
        assert!(late.len() >= 2, "the order no longer turns: {firsts:?}");
    }

    #[test]
    fn with_quic_dropped_masque_leads_once_with_the_short_deadline_and_never_again() {
        let brain = brain();
        let mut rows = HashMap::new();
        let mut masque_leads = Vec::new();
        let mut masque_tries = 0;
        for epoch in 0..20u64 {
            for _ in 0..5 {
                let tried = flow(&brain, &mut rows, epoch, &[MasqueDerived]);
                if tried[0].0 == MasqueDerived {
                    masque_leads.push((epoch, tried[0].1));
                }
                masque_tries += tried.iter().filter(|(f, _)| *f == MasqueDerived).count();
                assert_ne!(tried.last().unwrap().0, MasqueDerived);
            }
        }
        assert_eq!(masque_leads.len(), 1, "{masque_leads:?}");
        assert!(masque_leads[0].1 <= 1_500, "{masque_leads:?}");
        assert_eq!(masque_tries, 1, "MASQUE was tried again after its trial");
    }
}

/// Review r3, N3: three failures in a row took the only carrying family off
/// the lead. The families never tried that go first get the trial deadline
/// at whatever place they hold; a cold start and a carrying family keep the
/// full deadline.
#[test]
fn families_never_tried_lead_with_the_trial_deadline_after_r1() {
    let configured = vec![HttpsWs, GrpcStream, MasqueDerived];
    let mut rows = records(&[("https_ws", 40, 30)]);
    rows.get_mut("https_ws").unwrap().failure_streak = DEMOTE_AFTER_FAILURES;
    let mut order = configured.clone();
    reorder(&mut order, &rows, None);
    assert_eq!(order, vec![GrpcStream, MasqueDerived, HttpsWs]);
    assert_eq!(
        unproven_lead(&order, &rows),
        vec![GrpcStream, MasqueDerived]
    );

    family_trial::set_unproven_lead(unproven_lead(&order, &rows));
    for family in [GrpcStream, MasqueDerived] {
        // Not taken: the next flow in the same state gets it as well.
        for _ in 0..2 {
            assert_eq!(
                family_trial::unproven_lead_ms(family),
                Some(TRIAL_CONNECT_MS)
            );
        }
    }
    assert_eq!(family_trial::unproven_lead_ms(HttpsWs), None);

    // Once one of them has failed it is no longer untried.
    rows.insert(
        "grpc_stream".to_string(),
        StrategyRecord {
            trials: 1,
            successes: 0,
            failure_streak: 1,
        },
    );
    assert_eq!(unproven_lead(&order, &rows), vec![MasqueDerived]);

    // A family carries again, or nothing ever carried: full deadlines.
    rows.get_mut("https_ws").unwrap().failure_streak = 0;
    assert!(unproven_lead(&configured, &rows).is_empty());
    assert!(unproven_lead(&configured, &HashMap::new()).is_empty());
    family_trial::set_unproven_lead(Vec::new());
    assert_eq!(family_trial::unproven_lead_ms(MasqueDerived), None);
}
