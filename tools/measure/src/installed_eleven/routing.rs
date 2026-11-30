//! Raw producer format, deliberately distinct from operator-normalized V1 rows.
use super::{Artifact, Work};
use aegis_core::routing_export::{
    ExportConfig, Record, RoutingEvent, Work as RawWork, SCHEMA, VERSION,
};
use serde_json::Value;

pub(super) fn raw_work(work: Work) -> Result<RawWork, &'static str> {
    match work {
        Work::NonStationaryBandits => Ok(RawWork::NonStationaryBandits),
        Work::ErrorAndAttackTolerance => Ok(RawWork::ErrorAndAttackTolerance),
        Work::CatastrophicCascade => Ok(RawWork::CatastrophicCascade),
        _ => Err("foreign_routing_work"),
    }
}

pub(super) fn parse(bytes: &[u8], works: &[RawWork]) -> Result<Vec<Record>, &'static str> {
    if bytes.is_empty() || bytes.len() > super::MAX_BINARY as usize || !bytes.ends_with(b"\n") {
        return Err("routing_export_incomplete");
    }
    let mut records = Vec::new();
    let mut last_ns = 0;
    for (sequence, line) in bytes[..bytes.len() - 1].split(|b| *b == b'\n').enumerate() {
        if sequence >= super::MAX_SAMPLES {
            return Err("routing_export_too_many_records");
        }
        let record: Record = serde_json::from_slice(line).map_err(|_| "routing_export_schema")?;
        if record.schema != SCHEMA || record.version != VERSION {
            return Err("routing_export_schema");
        }
        if !works.contains(&record.work) {
            return Err("foreign_routing_work");
        }
        if record.sequence != sequence as u64 || record.monotonic_ns < last_ns {
            return Err("routing_export_missing_or_reordered");
        }
        match (&record.work, &record.observation) {
            (
                _,
                RoutingEvent::Context { .. }
                | RoutingEvent::Attempt { .. }
                | RoutingEvent::Outcome { .. }
                | RoutingEvent::Evidence { .. },
            )
            | (RawWork::NonStationaryBandits, RoutingEvent::Rank { .. })
            | (RawWork::NonStationaryBandits, RoutingEvent::Abandoned { .. })
            | (RawWork::NonStationaryBandits, RoutingEvent::Dial { .. })
            | (RawWork::NonStationaryBandits, RoutingEvent::Establishment { .. })
            | (
                RawWork::ErrorAndAttackTolerance | RawWork::CatastrophicCascade,
                RoutingEvent::Connectivity { .. },
            ) => (),
            _ => return Err("routing_export_work_event_mismatch"),
        }
        last_ns = record.monotonic_ns;
        records.push(record);
    }
    Ok(records)
}

pub(super) fn check(
    work: Work,
    client: &Value,
    artifact: &Artifact,
    bytes: &[u8],
) -> Result<(), &'static str> {
    let config: ExportConfig = super::decode(
        client
            .pointer("/research/routing")
            .ok_or("routing_export_disabled")?,
    )?;
    config
        .validate()
        .map_err(|_| "routing_export_config_binding")?;
    if config.path != artifact.path || bytes.len() as u64 > config.max_bytes {
        return Err("routing_export_config_binding");
    }
    let selected = raw_work(work)?;
    if !config.works.contains(&selected) {
        return Err("foreign_routing_work");
    }
    let records = parse(bytes, &config.works)?;
    let records: Vec<_> = records
        .iter()
        .filter(|record| record.work == selected)
        .collect();
    match work {
        Work::NonStationaryBandits => super::non_stationary_bandits::check(client, &records),
        Work::ErrorAndAttackTolerance => super::error_and_attack_tolerance::check(client, &records),
        Work::CatastrophicCascade => super::catastrophic_cascade::check(client, &records),
        _ => Err("foreign_routing_work"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_client::{
        endpoint_learner::{EndpointLearner, Registry},
        relay_endpoint_policy::EndpointId,
        routing_export::RoutingExport,
    };
    use aegis_core::{
        brain::recent_routes::paper_bandit::PaperAlgorithm,
        research_topology::{GraphInput, LiveDependencyPolicy},
        RelayEndpointBanditSettings,
    };
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    // Positive bytes are written by the actual learner + actual private sink.
    // No hand-written positive records, no sockets or claimed installed custody.
    fn fixture(algorithm: PaperAlgorithm) -> (tempfile::TempDir, Artifact, Value, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("producer.jsonl");
        let export_config = ExportConfig {
            path: path.clone(),
            max_bytes: 4 * 1024 * 1024,
            works: vec![
                RawWork::NonStationaryBandits,
                RawWork::ErrorAndAttackTolerance,
                RawWork::CatastrophicCascade,
            ],
        };
        let graph = GraphInput {
            nodes: vec![0, 1],
            edges: vec![[0, 1]],
        };
        let policy = RelayEndpointBanditSettings {
            algorithm,
            max_profiles: 4,
            max_contexts_per_profile: 4,
            pre_auth_block_ms: 1000,
            dependency_policy: Some(LiveDependencyPolicy {
                a: graph.clone(),
                b: graph,
                dependency_pairs: vec![[0, 0], [1, 1]],
                endpoint_nodes: vec![0, 1],
                anchor_a: 0,
                anchor_b: 0,
                unavailable_a: vec![],
                unavailable_b: vec![],
            }),
            topology_snapshot: None,
        };
        let state = Registry::default()
            .admit([1; 32], [2; 32], &policy)
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let learner = EndpointLearner::from_admitted(
            state,
            vec![EndpointId(1), EndpointId(0)],
            policy.clone(),
            [1; 32],
            deadline,
            2,
        )
        .with_research_export(Arc::new(RoutingExport::open(&export_config).unwrap()));
        for _ in 0..64 {
            let ranked = learner
                .rank(&[EndpointId(1), EndpointId(0)], Instant::now())
                .unwrap();
            let attempt = learner.begin_attempt(ranked[0], deadline).unwrap();
            attempt.accepted_sent();
            attempt.observed_response();
            // Both clone and late notifications must not create another reward.
            attempt.clone().observed_response();
        }
        let ranked = learner
            .rank(&[EndpointId(1), EndpointId(0)], Instant::now())
            .unwrap();
        let abandoned = learner.begin_attempt(ranked[0], deadline).unwrap();
        abandoned.accepted_sent();
        let clone = abandoned.clone();
        drop(abandoned);
        drop(clone);
        let cancelled = learner.begin_attempt(ranked[0], deadline).unwrap();
        cancelled.observe(aegis_core::brain::AttemptEvidence::Cancelled);
        drop(cancelled);
        let bytes = std::fs::read(&path).unwrap();
        let artifact = Artifact {
            path,
            sha256: super::super::digest(&bytes),
        };
        let client = serde_json::json!({ "research": { "routing": export_config }, "relay": { "endpoint_bandit": policy, "endpoints": [{}, {}] } });
        (dir, artifact, client, bytes)
    }

    fn sw() -> PaperAlgorithm {
        PaperAlgorithm::SlidingWindow {
            rounds: 16,
            xi: 1.0,
        }
    }

    #[test]
    fn real_learner_exports_feed_three_distinct_bounded_adapters() {
        for algorithm in [
            sw(),
            PaperAlgorithm::Discounted {
                gamma: 0.9,
                xi: 1.0,
            },
        ] {
            let (_dir, artifact, client, bytes) = fixture(algorithm);
            for work in [
                Work::NonStationaryBandits,
                Work::ErrorAndAttackTolerance,
                Work::CatastrophicCascade,
            ] {
                assert_eq!(check(work, &client, &artifact, &bytes), Ok(()));
            }
        }
    }

    #[test]
    fn abandoned_population_is_typed_and_omissions_or_double_settlement_refuse() {
        let (_dir, artifact, client, bytes) = fixture(sw());
        let records = parse(
            &bytes,
            &[
                RawWork::NonStationaryBandits,
                RawWork::ErrorAndAttackTolerance,
                RawWork::CatastrophicCascade,
            ],
        )
        .unwrap();
        let bandits: Vec<_> = records
            .iter()
            .filter(|r| r.work == RawWork::NonStationaryBandits)
            .collect();
        let evidence =
            super::super::non_stationary_bandits::check_process(&client, &bandits).unwrap();
        assert_eq!(
            (
                evidence.attempts,
                evidence.rewarded,
                evidence.cancelled,
                evidence.abandoned
            ),
            (66, 64, 1, 1)
        );
        let original: Vec<Value> = bytes
            .split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        // Synthetic interleaving: admit the abandoned ticket before 64 other
        // rewards, then drop it afterwards. This is not listener custody.
        let mut interleaved = original.clone();
        let abandoned = interleaved
            .iter()
            .find(|r| r["observation"]["event"] == "abandoned")
            .unwrap()["observation"]["attempt"]
            .clone();
        let start = interleaved
            .iter()
            .position(|r| {
                r["work"] == "non_stationary_bandits"
                    && r["observation"]["event"] == "attempt"
                    && r["observation"]["attempt"] == abandoned
            })
            .unwrap();
        let mut admission = interleaved.remove(start);
        let rank = interleaved
            .iter()
            .position(|r| r["observation"]["event"] == "rank")
            .unwrap();
        admission["monotonic_ns"] = interleaved[rank]["monotonic_ns"].clone();
        interleaved.insert(rank + 1, admission);
        for (sequence, row) in interleaved.iter_mut().enumerate() {
            row["sequence"] = (sequence as u64).into();
            if row["observation"]["event"] == "abandoned" {
                row["observation"]["round"] = 0.into();
            }
        }
        assert_eq!(
            check(
                Work::NonStationaryBandits,
                &client,
                &artifact,
                &jsonl(&interleaved)
            ),
            Ok(())
        );
        for mutation in 0..4 {
            let mut rows = original.clone();
            let index = rows
                .iter()
                .position(|r| r["observation"]["event"] == "abandoned")
                .unwrap();
            match mutation {
                0 => {
                    rows.remove(index);
                }
                1 => {
                    rows.insert(index, rows[index].clone());
                }
                2 => rows[index]["observation"]["attempt"] = 99999.into(),
                _ => rows[index]["observation"]["round"] = 65.into(),
            }
            for (sequence, row) in rows.iter_mut().enumerate() {
                row["sequence"] = (sequence as u64).into();
            }
            assert!(
                check(
                    Work::NonStationaryBandits,
                    &client,
                    &artifact,
                    &jsonl(&rows)
                )
                .is_err(),
                "mutation {mutation}"
            );
        }
    }

    #[test]
    fn socket_prefix_deadline_and_no_replay_controls_refuse() {
        let (_dir, artifact, client, bytes) = fixture(sw());
        let original: Vec<Value> = bytes
            .split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        let attempt_index = original
            .iter()
            .position(|r| {
                r["work"] == "non_stationary_bandits" && r["observation"]["event"] == "attempt"
            })
            .unwrap();
        let base = &original[attempt_index];
        let event = |observation: Value| {
            let mut row = base.clone();
            row["observation"] = observation;
            row
        };
        let endpoint = base["observation"]["endpoint"].clone();
        let attempt = base["observation"]["attempt"].clone();
        let dial = |stage: &str, remaining_ns: u64| {
            event(serde_json::json!({
                "event": "dial", "endpoint": endpoint, "attempt": attempt,
                "dial": 0, "stage": stage, "remaining_ns": remaining_ns,
            }))
        };
        let boundary = |name: &str| {
            event(serde_json::json!({
                "event": "establishment", "endpoint": endpoint, "attempt": attempt,
                "boundary": name, "remaining_ns": 1,
            }))
        };
        // Schema/state-machine positive only: explicitly synthetic local rows,
        // not a positive installed custody fixture or acceptance receipt.
        let mut local_positive = original.clone();
        local_positive.splice(
            attempt_index + 1..attempt_index + 1,
            [
                dial("started", 10),
                dial("connected", 9),
                boundary("inner_authenticated"),
                boundary("open_accepted"),
            ],
        );
        for (sequence, row) in local_positive.iter_mut().enumerate() {
            row["sequence"] = (sequence as u64).into();
        }
        assert_eq!(
            check(
                Work::NonStationaryBandits,
                &client,
                &artifact,
                &jsonl(&local_positive),
            ),
            Ok(()),
        );
        // These inserted rows are explicitly synthetic negative controls. They
        // cannot establish that an installed socket or independent listener ran.
        for additions in [
            vec![dial("started", 0)],
            vec![dial("started", 10)],
            vec![dial("connected", 9)],
            vec![dial("started", 10), dial("connected", 11)],
            vec![dial("started", 10), dial("connected", 9), dial("failed", 8)],
            vec![boundary("inner_authenticated"), dial("started", 10)],
            vec![boundary("open_accepted")],
            vec![
                boundary("inner_authenticated"),
                boundary("inner_authenticated"),
            ],
        ] {
            let mut rows = original.clone();
            rows.splice(attempt_index + 1..attempt_index + 1, additions);
            for (sequence, row) in rows.iter_mut().enumerate() {
                row["sequence"] = (sequence as u64).into();
            }
            assert!(check(
                Work::NonStationaryBandits,
                &client,
                &artifact,
                &jsonl(&rows)
            )
            .is_err());
        }
    }

    #[test]
    fn raw_export_refuses_schema_gaps_foreign_work_and_outer_packet_fields() {
        let (_dir, artifact, client, bytes) = fixture(sw());
        let original: Vec<Value> = bytes
            .split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        for mutation in 0..5 {
            let mut records = original.clone();
            match mutation {
                0 => records[0]["version"] = 99.into(),
                1 => {
                    records.remove(1);
                }
                2 => records[0]["work"] = "bit_traps".into(),
                3 => records[0]["physical_packets"] = 64.into(),
                _ => records[0]["schema"] = "operator-invented".into(),
            }
            let changed = jsonl(&records);
            assert!(
                check(Work::NonStationaryBandits, &client, &artifact, &changed).is_err(),
                "mutation {mutation}"
            );
        }
        assert!(check(
            Work::NonStationaryBandits,
            &client,
            &artifact,
            &bytes[..bytes.len() - 1]
        )
        .is_err());
        let mut duplicate = original.clone();
        let outcome = original
            .iter()
            .find(|row| {
                row["work"] == "non_stationary_bandits" && row["observation"]["event"] == "outcome"
            })
            .unwrap()
            .clone();
        duplicate.push(outcome);
        let last_time = duplicate[duplicate.len() - 2]["monotonic_ns"].clone();
        let last_index = duplicate.len() - 1;
        duplicate[last_index]["sequence"] = (last_index as u64).into();
        duplicate[last_index]["monotonic_ns"] = last_time;
        assert_eq!(
            check(
                Work::NonStationaryBandits,
                &client,
                &artifact,
                &jsonl(&duplicate)
            ),
            Err("bandit_duplicate_or_foreign_outcome")
        );
    }

    #[test]
    fn real_export_mutations_refuse_unqualified_duplicate_reward_rank_and_graph_stage() {
        let (_dir, artifact, client, bytes) = fixture(sw());
        let original: Vec<Value> = bytes
            .split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        for mutation in 0..5 {
            let mut records = original.clone();
            let event = if mutation < 2 {
                "outcome"
            } else if mutation == 2 {
                "rank"
            } else {
                "connectivity"
            };
            let row = records
                .iter_mut()
                .find(|row| row["observation"]["event"] == event)
                .unwrap();
            let work = match mutation {
                0 => {
                    row["observation"]["inbound"] = false.into();
                    Work::NonStationaryBandits
                }
                1 => {
                    row["observation"]["round"] = 2.into();
                    Work::NonStationaryBandits
                }
                2 => {
                    row["observation"]["ranked"] = serde_json::json!([99]);
                    Work::NonStationaryBandits
                }
                3 => {
                    row["observation"]["stages"][0]["surviving_a"] = serde_json::json!([]);
                    Work::ErrorAndAttackTolerance
                }
                _ => {
                    let row = records
                        .iter_mut()
                        .find(|row| {
                            row["work"] == "catastrophic_cascade"
                                && row["observation"]["event"] == "connectivity"
                        })
                        .unwrap();
                    row["observation"]["anchors"] = serde_json::json!([false, false]);
                    Work::CatastrophicCascade
                }
            };
            assert!(
                check(work, &client, &artifact, &jsonl(&records)).is_err(),
                "mutation {mutation}"
            );
        }
    }

    fn jsonl(rows: &[Value]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for row in rows {
            serde_json::to_writer(&mut bytes, row).unwrap();
            bytes.push(b'\n');
        }
        bytes
    }
}
