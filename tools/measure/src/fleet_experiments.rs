//! Causal controlled trials: policies consume only their own selected outcomes.
//! Synthetic times, independently observed loopback responses, model exclusions
//! and installed acceptance are distinct. There is no counterfactual regret.
use aegis_core::brain::recent_routes::{paper_bandit::PaperAlgorithm, RecentRoutesSettings};
use aegis_core::brain::{Brain, StrategyKey};
use aegis_core::research_topology::{
    attack, AttackMode, AttackReport, Graph, GraphInput, Interdependent,
};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::Path;
use std::time::Instant;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Source {
    Synthetic,
    ObservedLoopback,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    source: Source,
    seed: u64,
    rounds: usize,
    change_round: usize,
    recovery_run: usize,
    cancel_every: usize,
}
impl Request {
    fn validate(&self) -> Result<(), &'static str> {
        if !(2..=1024).contains(&self.rounds)
            || self.change_round == 0
            || self.change_round >= self.rounds
            || !(1..=32).contains(&self.recovery_run)
            || self.cancel_every == 1
            || self.cancel_every > 1024
        {
            return Err("fleet scenario bounds");
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
struct PolicyReport {
    policy: &'static str,
    choices: Vec<usize>,
    response_qualified_successes: usize,
    dial_count: usize,
    cancellations_before_dial: usize,
    adaptation_rounds: Option<usize>,
    /// Only observed_loopback has a wall clock; synthetic elapsed is separate.
    wall_clock_recovery_us: Option<u64>,
    synthetic_recovery_us: Option<u64>,
    successful_response_latency_us_p50_p95_p99: [Option<u64>; 3],
    goodput_delivered_bytes_per_second: f64,
}

#[derive(Debug, Serialize)]
struct CascadeEvent {
    cause: &'static str,
    initial_failed_a: Vec<u32>,
    model_survivors: Vec<u32>,
    model_exclusions: Vec<u32>,
    /// Independent probes, including excluded nodes. Not copied from prediction.
    listener_responses: Vec<bool>,
    anchor_event_scope: &'static str,
    anchor_lost: bool,
    anchor_restored: bool,
}

#[derive(Debug, Serialize)]
struct Report {
    schema: &'static str,
    source: Source,
    seed: u64,
    scenario: Request,
    installed_acceptance: bool,
    assumptions: &'static str,
    policies: Vec<PolicyReport>,
    goodput_clock: &'static str,
    albert_scope: &'static str,
    albert_graphs: [GraphInput; 2],
    albert_equal_size_equal_edge_count: Vec<Vec<AttackReport>>,
    cascade: Vec<CascadeEvent>,
}

async fn sample(
    source: Source,
    responds: bool,
    seed: u64,
    round: usize,
    route: usize,
) -> Result<aegis_transport_lab::fleet_experiments::Sample, Box<dyn std::error::Error>> {
    if source == Source::ObservedLoopback {
        return Ok(aegis_transport_lab::fleet_experiments::probe(responds).await?);
    }
    // Deterministic paired potential timing; never exported as observed latency.
    let jitter = seed
        .wrapping_add(round as u64 * 17)
        .wrapping_add(route as u64 * 31)
        % 100;
    Ok(aegis_transport_lab::fleet_experiments::Sample {
        response: responds,
        elapsed_us: if responds {
            1000 + jitter
        } else {
            5000 + jitter
        },
        delivered_bytes: if responds { 256 } else { 0 },
    })
}

async fn policy(
    c: &Request,
    algorithm: Option<PaperAlgorithm>,
) -> Result<PolicyReport, Box<dyn std::error::Error>> {
    let names = vec!["arm_0".to_string(), "arm_1".to_string()];
    let brain = Brain::new(
        0.0,
        names.clone(),
        aegis_core::state_v2::AsyncStateStore::ephemeral(),
    )
    .with_recent_routes(
        algorithm
            .as_ref()
            .map(|_| RecentRoutesSettings {
                window_ms: 3_600_000,
                max_observations: 4096,
                diversity_penalty: 0.0,
                paper_algorithm: algorithm.clone(),
                failure_domains: Default::default(),
            })
            .as_ref(),
    )?;
    let key = StrategyKey::for_dst(4);
    let mut out = PolicyReport {
        policy: match algorithm {
            None => "fixed_order",
            Some(PaperAlgorithm::SlidingWindow { .. }) => "sw_ucb",
            Some(PaperAlgorithm::Discounted { .. }) => "d_ucb",
        },
        choices: Vec::new(),
        response_qualified_successes: 0,
        dial_count: 0,
        cancellations_before_dial: 0,
        adaptation_rounds: None,
        wall_clock_recovery_us: None,
        synthetic_recovery_us: None,
        successful_response_latency_us_p50_p95_p99: [None; 3],
        goodput_delivered_bytes_per_second: 0.0,
    };
    let mut successful_latencies = Vec::new();
    let mut elapsed = 0;
    let mut bytes = 0;
    let mut run = 0;
    let mut change_clock = Instant::now();
    let mut change_elapsed = 0;
    for round in 0..c.rounds {
        if round == c.change_round {
            change_clock = Instant::now();
            change_elapsed = elapsed;
        }
        if c.cancel_every != 0 && (round + 1) % c.cancel_every == 0 {
            out.cancellations_before_dial += 1;
            run = 0;
            continue; // No fabricated failure or trial; no dial occurred.
        }
        let selected = if algorithm.is_none() {
            0
        } else {
            let order = brain.select_order_trace(&key).await.reward_selected_order;
            names
                .iter()
                .position(|name| order.first() == Some(name))
                .ok_or("empty native ranking")?
        };
        out.choices.push(selected);
        let responds = selected == usize::from(round >= c.change_round);
        let s = sample(c.source, responds, c.seed, round, selected).await?;
        out.dial_count += 1;
        elapsed += s.elapsed_us;
        bytes += s.delivered_bytes;
        if s.response {
            out.response_qualified_successes += 1;
            successful_latencies.push(s.elapsed_us);
        }
        // Native recent kernel, one trial per completed attempt. Success with
        // zero progress earns zero, without inventing a runtime outage signal.
        if algorithm.is_some() {
            brain
                .record_outcome(
                    &key,
                    &names[selected],
                    aegis_core::signals::FailSignal::Success,
                    None,
                    s.delivered_bytes as usize,
                    None,
                )
                .await;
        }
        if round >= c.change_round {
            run = if s.response { run + 1 } else { 0 };
            if run == c.recovery_run && out.adaptation_rounds.is_none() {
                out.adaptation_rounds = Some(round - c.change_round + 1);
                if c.source == Source::ObservedLoopback {
                    out.wall_clock_recovery_us = Some(change_clock.elapsed().as_micros() as u64);
                } else {
                    out.synthetic_recovery_us = Some(elapsed - change_elapsed);
                }
            }
        }
    }
    successful_latencies.sort_unstable();
    for (slot, percentile) in out
        .successful_response_latency_us_p50_p95_p99
        .iter_mut()
        .zip([50, 95, 99])
    {
        if !successful_latencies.is_empty() {
            *slot = Some(
                successful_latencies[(successful_latencies.len() * percentile).div_ceil(100) - 1],
            );
        }
    }
    out.goodput_delivered_bytes_per_second = bytes as f64 * 1_000_000.0 / elapsed.max(1) as f64;
    Ok(out)
}

async fn experiment(c: Request) -> Result<Report, Box<dyn std::error::Error>> {
    c.validate()?;
    let mut policies = Vec::new();
    for algorithm in [
        None,
        Some(PaperAlgorithm::SlidingWindow {
            rounds: 16,
            xi: 1.0,
        }),
        Some(PaperAlgorithm::Discounted {
            gamma: 0.9,
            xi: 1.0,
        }),
    ] {
        policies.push(policy(&c, algorithm).await?);
    }
    // Controlled Albert comparison: same N=6 and M=6, different degree pattern.
    let ring = Graph::new(GraphInput {
        nodes: (0..6).collect(),
        edges: vec![[0, 1], [1, 2], [2, 3], [3, 4], [4, 5], [5, 0]],
    })?;
    let hub = Graph::new(GraphInput {
        nodes: (0..6).collect(),
        edges: vec![[0, 1], [0, 2], [0, 3], [0, 4], [0, 5], [1, 2]],
    })?;
    let attacks = [&ring, &hub]
        .into_iter()
        .map(|graph| {
            [
                AttackMode::Random,
                AttackMode::InitialDegree,
                AttackMode::AdaptiveDegree,
            ]
            .into_iter()
            .map(|mode| attack(graph, mode, 3, c.seed))
            .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;
    let graph = Graph::new(GraphInput {
        nodes: vec![0, 1, 2],
        edges: vec![[0, 1], [1, 2]],
    })?;
    let system = Interdependent::new(graph.clone(), graph, &[[0, 0], [1, 1], [2, 2]])?;
    let mut cascade = Vec::new();
    for failed in [vec![1], vec![]] {
        let model = system.cascade(&failed, &[])?;
        let survivors = model.final_a.largest_component;
        let mut responses = Vec::new();
        for node in 0..3 {
            responses.push(
                sample(c.source, !failed.contains(&node), c.seed, 0, node as usize)
                    .await?
                    .response,
            );
        }
        let lost = !survivors.contains(&2);
        cascade.push(CascadeEvent {
            cause: if failed.is_empty() {
                "listener_restoration"
            } else {
                "middle_listener_response_loss"
            },
            initial_failed_a: failed,
            model_exclusions: (0..3).filter(|n| !survivors.contains(n)).collect(),
            model_survivors: survivors,
            listener_responses: responses,
            anchor_event_scope: "model_admission_only",
            anchor_lost: lost,
            anchor_restored: !lost && !cascade.is_empty(),
        });
    }
    Ok(Report { schema: "aegis_fleet_experiments_v1", source: c.source, seed: c.seed,
        installed_acceptance: false,
        scenario: c, goodput_clock: "sum_of_selected_probe_elapsed_us",
        albert_scope: "synthetic_declared_finite_graphs", albert_graphs: [ring.input(), hub.input()],
        assumptions: "two controlled arms; one dial per noncancelled round; fixed-order always selects first arm; abrupt response loss/recovery; cancellation before dial; recovery is first consecutive response run, not an optimal-arm comparison; Albert N=6 M=6; cascade declared bijection, anchor=2; model anchor loss is not listener failure; loopback is not Internet reachability",
        policies, albert_equal_size_equal_edge_count: attacks, cascade })
}

pub fn run(input: &Path, output: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let file = std::fs::File::open(input)?;
    if !file.metadata()?.is_file() || file.metadata()?.len() > 65536 {
        return Err("fleet input bounds".into());
    }
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err("fleet input read budget".into());
    }
    // Serde diagnostics include rejected keys and enum values. Never echo an
    // untrusted private target/secret, even on the refusal path.
    let request = serde_json::from_slice(&bytes).map_err(|_| "fleet input schema refused")?;
    let report = tokio::runtime::Runtime::new()?.block_on(experiment(request))?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?;
    serde_json::to_writer_pretty(&mut file, &report)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config(source: Source) -> Request {
        Request {
            source,
            seed: 7,
            rounds: 192,
            change_round: 96,
            recovery_run: 3,
            cancel_every: 13,
        }
    }

    #[tokio::test]
    async fn causal_native_policies_adapt_and_cancel_without_teacher_forcing() {
        let a = experiment(config(Source::Synthetic)).await.unwrap();
        let b = experiment(config(Source::Synthetic)).await.unwrap();
        assert_eq!(
            serde_json::to_value(&a).unwrap(),
            serde_json::to_value(&b).unwrap()
        );
        assert_eq!(a.policies[0].adaptation_rounds, None);
        for p in &a.policies[1..] {
            assert!(p.adaptation_rounds.is_some());
            assert_eq!(p.dial_count + p.cancellations_before_dial, 192);
            assert_eq!(p.cancellations_before_dial, 14);
            assert_eq!(p.choices.len(), p.dial_count);
            assert!(p.wall_clock_recovery_us.is_none());
            assert!(p.synthetic_recovery_us.is_some());
        }
        for attacks in a.albert_equal_size_equal_edge_count {
            assert_eq!(attacks.len(), 3);
            assert!(attacks
                .iter()
                .all(|a| a.steps[0].metrics.surviving_nodes == 6));
        }
    }

    #[tokio::test]
    async fn independent_listener_outcomes_disagree_with_cascade_exclusions() {
        let a = experiment(config(Source::ObservedLoopback)).await.unwrap();
        assert_eq!(a.cascade[0].model_exclusions, [1, 2]);
        assert_eq!(a.cascade[0].listener_responses, [true, false, true]);
        assert!(a.cascade[1].anchor_restored);
        assert!(!a.installed_acceptance);
        assert!(a.policies.iter().all(|p| p.synthetic_recovery_us.is_none()));
    }

    #[test]
    fn parser_rejects_prediction_as_observation_and_installed_claims() {
        for extra in [
            ",\"model_survivors\":[1]",
            ",\"installed_acceptance\":true",
            ",\"target\":\"private\"",
        ] {
            let value = format!("{{\"source\":\"synthetic\",\"seed\":7,\"rounds\":96,\"change_round\":48,\"recovery_run\":3,\"cancel_every\":13{extra}}}");
            assert!(serde_json::from_str::<Request>(&value).is_err());
        }
        assert!(serde_json::from_str::<Source>("\"installed\"").is_err());
        let mut c = config(Source::Synthetic);
        c.rounds = 1025;
        assert!(c.validate().is_err());
    }
}
