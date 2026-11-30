use super::*;
use aegis_core::research_export::{ResearchWork, SCHEMA, VERSION};

fn row(stream: u64, sequence: u64, event: Event) -> ExportRow {
    ExportRow {
        schema: SCHEMA.into(),
        version: VERSION,
        work: ResearchWork::NetShaper,
        stream,
        sequence,
        monotonic_ns: stream * 100 + sequence,
        event,
    }
}
fn add(streams: &mut BTreeMap<u64, Vec<ExportRow>>, id: u64, events: Vec<Event>) {
    streams.insert(
        id,
        events
            .into_iter()
            .enumerate()
            .map(|(i, e)| row(id, i as u64, e))
            .collect(),
    );
}
fn end(outcome: Outcome) -> Event {
    Event::LifecycleEnd { outcome }
}
fn fixture(
    net: bool,
) -> (
    BTreeMap<u64, Vec<ExportRow>>,
    aegis_core::traffic_privacy::netshaper::NetShaperConfig,
) {
    let profile = serde_json::from_value(serde_json::json!({
        "slots":64,"cadence_ms":10,"window_ms":1000,"io_timeout_ms":5,
        "queue_cap":64,"release_cap":64,"sigma_bytes":8,"rho_limit_n":"1000000","rho_limit_d":"1",
        "privacy_budget":{"name":"test","rho_limit_n":"4096","rho_limit_d":"1"}
    }))
    .unwrap();
    let mut s = BTreeMap::new();
    add(
        &mut s,
        0,
        vec![
            Event::Trial {
                profile: [1; 32],
                role: Role::Client,
            },
            end(Outcome::Incomplete),
        ],
    );
    // First reservation is retained even though agreement failed before attach.
    add(
        &mut s,
        1,
        vec![
            Event::Attempt { trial: 0, retry: 0 },
            end(Outcome::Incomplete),
        ],
    );
    if net {
        add(
            &mut s,
            2,
            vec![
                Event::Reservation {
                    attempt: Some(1),
                    profile: [1; 32],
                },
                Event::Budget {
                    scope_id: [2; 32],
                    epochs: 1,
                    directions: 2,
                    slots: 64,
                    reserved_releases: 128,
                    charged_n: "4096".into(),
                    charged_d: "1".into(),
                    admitted: true,
                },
                Event::End {
                    outcome: Outcome::Complete,
                    source_eof: false,
                    pending: 0,
                },
            ],
        );
    }
    add(
        &mut s,
        3,
        vec![
            Event::Attempt { trial: 0, retry: 1 },
            end(if net {
                Outcome::Incomplete
            } else {
                Outcome::Complete
            }),
        ],
    );
    if !net {
        add(
            &mut s,
            4,
            vec![
                Event::Session { attempt: 3 },
                Event::PeerSession { tag: [3; 32] },
                end(Outcome::Complete),
            ],
        );
    }
    if net {
        add(
            &mut s,
            4,
            vec![
                Event::Reservation {
                    attempt: Some(3),
                    profile: [1; 32],
                },
                Event::Budget {
                    scope_id: [2; 32],
                    epochs: 1,
                    directions: 2,
                    slots: 64,
                    reserved_releases: 128,
                    charged_n: "4096".into(),
                    charged_d: "1".into(),
                    admitted: false,
                },
                Event::End {
                    outcome: Outcome::Incomplete,
                    source_eof: false,
                    pending: 0,
                },
            ],
        );
    }
    // BIT-TRAPS worker cancellation retains both directions, including a sender
    // cancelled before it could emit Begin. No EOF/pending is invented.
    if !net {
        add(
            &mut s,
            6,
            vec![Event::Session { attempt: 3 }, Event::Aborted],
        );
        add(
            &mut s,
            7,
            vec![
                Event::Direction {
                    session: 6,
                    direction: Direction::Send,
                    reservation: None,
                },
                Event::Aborted,
            ],
        );
        add(
            &mut s,
            8,
            vec![
                Event::Direction {
                    session: 6,
                    direction: Direction::Receive,
                    reservation: None,
                },
                Event::Aborted,
            ],
        );
    }
    (s, profile)
}

#[test]
fn lifecycle_retains_failed_and_unstarted_reservations_and_refusals() {
    let (mut streams, p) = fixture(true);
    let e = extract(&mut streams, [1; 32], Some(&p)).unwrap().unwrap();
    assert_eq!((e.trials, e.attempts, e.failed_attempts), (1, 2, 2));
    assert_eq!(
        (
            e.reservations,
            e.refused_reservations,
            e.unstarted_reservations
        ),
        (2, 1, 1)
    );
    assert!(streams.is_empty());
}

#[test]
fn lifecycle_retains_cancelled_peer_session_and_both_directions() {
    let (mut streams, _) = fixture(false);
    let e = extract(&mut streams, [1; 32], None).unwrap().unwrap();
    assert_eq!(
        (e.sessions, e.aborted_sessions, e.aborted_directions),
        (1, 1, 2)
    );
    assert_eq!(e.peer_sessions.len(), 1);
    assert!(streams.is_empty());
}

#[test]
fn lifecycle_refuses_forged_links_omitted_population_reset_and_profile() {
    for net in [false, true] {
        for mutation in 0..7 {
            let (mut s, p) = fixture(net);
            match mutation {
                0 => {
                    s.get_mut(&3).unwrap()[0].event = Event::Attempt { trial: 0, retry: 2 };
                }
                1 => {
                    s.get_mut(&3).unwrap().pop();
                }
                2 => {
                    s.get_mut(&4).unwrap()[0].event = Event::Session { attempt: 99 };
                }
                3 => {
                    s.get_mut(&0).unwrap()[0].event = Event::Trial {
                        profile: [9; 32],
                        role: Role::Client,
                    };
                }
                4 => {
                    s.remove(&1);
                }
                5 if net => {
                    if let Event::Budget { charged_n, .. } = &mut s.get_mut(&4).unwrap()[1].event {
                        *charged_n = "0".into();
                    }
                }
                6 if net => {
                    if let Event::Reservation { attempt, .. } = &mut s.get_mut(&4).unwrap()[0].event
                    {
                        *attempt = Some(1);
                    }
                }
                _ => {
                    s.remove(&8);
                }
            }
            assert!(
                extract(&mut s, [1; 32], net.then_some(&p)).is_err(),
                "net={net} mutation={mutation}"
            );
        }
    }
}

#[test]
fn lifecycle_reservation_cannot_be_rebound_to_another_retry() {
    let (mut s, mut p) = fixture(true);
    p.privacy_budget = None;
    add(
        &mut s,
        5,
        vec![
            Event::Attempt { trial: 0, retry: 2 },
            end(Outcome::Complete),
        ],
    );
    add(
        &mut s,
        6,
        vec![
            Event::Reservation {
                attempt: Some(5),
                profile: [1; 32],
            },
            Event::Budget {
                scope_id: [2; 32],
                epochs: 1,
                directions: 2,
                slots: 64,
                reserved_releases: 256,
                charged_n: "8192".into(),
                charged_d: "1".into(),
                admitted: true,
            },
            Event::End {
                outcome: Outcome::Complete,
                source_eof: false,
                pending: 0,
            },
        ],
    );
    add(
        &mut s,
        7,
        vec![
            Event::Session { attempt: 5 },
            Event::PeerSession { tag: [3; 32] },
            end(Outcome::Complete),
        ],
    );
    add(
        &mut s,
        8,
        vec![Event::Session { attempt: 5 }, Event::Aborted],
    );
    for (id, direction) in [(9, Direction::Send), (10, Direction::Receive)] {
        add(
            &mut s,
            id,
            vec![
                Event::Direction {
                    session: 8,
                    direction,
                    reservation: Some(6),
                },
                Event::Aborted,
            ],
        );
    }
    assert!(extract(&mut s.clone(), [1; 32], Some(&p)).is_ok());
    s.get_mut(&10).unwrap()[0].event = Event::Direction {
        session: 8,
        direction: Direction::Receive,
        reservation: Some(2),
    };
    assert_eq!(
        extract(&mut s, [1; 32], Some(&p)).err(),
        Some("net_shaper_reservation_session_retry_link")
    );
}
