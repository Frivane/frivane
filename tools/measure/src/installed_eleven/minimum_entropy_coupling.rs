use super::privacy_export;
use aegis_core::traffic_privacy::{
    cover_stream::CoverStreamSettings,
    general_coupling::{FiniteDistribution, IterativeCoupling},
    research_export::{Event, ExportWork, Row},
};
use serde_json::Value;

pub(super) fn check(settings: &Value, data: &Value) -> Result<(), &'static str> {
    diagnostic(settings, data)?;
    Err("client_export_missing")
}

pub(super) fn full_criterion(
    o: &super::Observation,
    p: &super::preregistration::VerifiedPlan,
) -> Result<super::acceptance::FullCriterionEvidence, &'static str> {
    super::privacy_criterion::full(super::Work::MinimumEntropyCoupling, o, p)
}

pub(super) fn diagnostic(settings: &Value, data: &Value) -> Result<usize, &'static str> {
    let s: CoverStreamSettings = super::decode(settings)?;
    privacy_export::diagnostic_sessions(data, ExportWork::MinimumEntropyCoupling, |rows| {
        diagnostic_session(&s, rows)
    })
    .map(|counts| counts.into_iter().sum())
}

fn diagnostic_session(s: &CoverStreamSettings, rows: &[Row]) -> Result<usize, &'static str> {
    let profile = privacy_export::hex(&s.descriptor().map_err(|_| "mec_profile")?);
    let (initial, weights, next) = match &s.conditional_model {
        Some(m) => (
            m.initial_state,
            m.state_weights.clone(),
            m.next_states.clone(),
        ),
        None => (0, vec![s.weights.clone()], vec![vec![0; s.weights.len()]]),
    };
    let mut profiles = [false; 2];
    let mut ends = [false; 2];
    let mut counts = [
        vec![vec![0u64; s.weights.len()]; weights.len()],
        vec![vec![0u64; s.weights.len()]; weights.len()],
    ];
    let mut tokens = std::collections::BTreeMap::new();
    let mut steps = std::collections::BTreeMap::new();
    let mut posteriors = std::collections::BTreeMap::new();
    let mut records = [0u64; 2];
    let mut decodes = std::collections::BTreeMap::new();
    for row in rows {
        let d = row.direction as usize;
        match &row.observation {
            Event::CoverProfile {
                profile: actual,
                horizon,
                token_width,
                capacity,
                initial_state,
                state_weights,
                next_states,
            } if !profiles[d] => {
                if *actual != profile
                    || *horizon != s.horizon
                    || *token_width != s.tokens[0].len()
                    || *capacity != s.capacity
                    || *initial_state != initial
                    || *state_weights != weights
                    || *next_states != next
                {
                    return Err("mec_profile_or_conditional_model");
                }
                profiles[d] = true;
            }
            Event::CodecStep {
                record,
                received,
                slot,
                state,
                block,
                resolved_blocks,
                token,
            } if profiles[d] && !ends[d] && *received == (d == 0) => {
                if *slot >= s.horizon
                    || *state >= weights.len()
                    || *token >= s.weights.len()
                    || *block >= s.capacity + 18
                    || *resolved_blocks > s.capacity + 18
                    || steps
                        .insert((d, *record, *slot), (*state, *token))
                        .is_some()
                {
                    return Err("mec_codec_step");
                }
                if let std::collections::btree_map::Entry::Vacant(entry) =
                    posteriors.entry((d, *record))
                {
                    entry.insert((
                        IterativeCoupling::new(s.capacity + 18, 256)
                            .map_err(|_| "mec_posterior_initialization")?,
                        initial,
                        0,
                    ));
                }
                let (posterior, cover_state, expected_slot) = posteriors
                    .get_mut(&(d, *record))
                    .ok_or("mec_posterior_initialization")?;
                if *record != records[d]
                    || *slot != *expected_slot
                    || *state != *cover_state
                    || *block != posterior.next_block()
                {
                    return Err("mec_posterior_evolution");
                }
                posterior
                    .decode_step(
                        FiniteDistribution::new(weights[*state].clone())
                            .map_err(|_| "mec_cover_weights")?,
                        *token,
                    )
                    .map_err(|_| "mec_posterior_evolution")?;
                if posterior
                    .posteriors()
                    .iter()
                    .filter(|p| p.resolved_symbol().is_some())
                    .count()
                    != *resolved_blocks
                {
                    return Err("mec_posterior_resolution_counter");
                }
                *cover_state = next[*state][*token];
                *expected_slot += 1;
            }
            Event::Token {
                record,
                received,
                slot,
                state,
                token,
            } if profiles[d] && !ends[d] && *received == (d == 0) => {
                let key = (d, *record, *slot);
                if *record != records[d]
                    || *slot >= s.horizon
                    || *state >= weights.len()
                    || *token >= s.weights.len()
                    || steps.get(&key) != Some(&(*state, *token))
                    || tokens.insert(key, (*state, *token)).is_some()
                    || weights[*state][*token] == 0
                {
                    return Err("mec_token_or_codec_correspondence");
                }
                let expected_state = if *slot == 0 {
                    initial
                } else {
                    let (previous, token) =
                        tokens.get(&(d, *record, slot - 1)).ok_or("mec_token_gap")?;
                    next[*previous][*token]
                };
                if *state != expected_state {
                    return Err("mec_conditional_state");
                }
                counts[d][*state][*token] += 1;
            }
            Event::Decode { record, data_bytes } if d == 0 && !ends[0] => {
                if *record != records[0]
                    || decodes.insert(*record, *data_bytes).is_some()
                    || *data_bytes > s.payload_bytes()
                    || posteriors.get(&(d, *record)).is_none_or(|(p, _, slot)| {
                        *slot != s.horizon || p.resolved_message().is_err()
                    })
                {
                    return Err("mec_decode_sequence");
                }
            }
            Event::Record {
                record,
                received,
                data_bytes,
            } if *received == (d == 0) && !ends[d] => {
                if *record != records[d]
                    || *data_bytes > s.payload_bytes()
                    || (0..s.horizon).any(|slot| !tokens.contains_key(&(d, *record, slot)))
                    || (d == 0 && decodes.get(record) != Some(data_bytes))
                {
                    return Err("mec_incomplete_record");
                }
                records[d] += 1;
            }
            Event::End { record, received } if *received == (d == 0) && !ends[d] => {
                // Sender records its END too; receiver uses Decode then End.
                if (d == 1 && record.checked_add(1) != Some(records[d]))
                    || (d == 0 && (*record != records[d] || decodes.get(record) != Some(&0)))
                    || (0..s.horizon).any(|slot| !tokens.contains_key(&(d, *record, slot)))
                {
                    return Err("mec_incomplete_end");
                }
                ends[d] = true;
            }
            Event::Started | Event::Outcome { .. } => {}
            _ => return Err("mec_foreign_event_or_direction"),
        }
    }
    if !profiles.iter().all(|v| *v) || !ends.iter().all(|v| *v) || steps.len() != tokens.len() {
        return Err("mec_missing_profile_end_or_emission");
    }
    for direction in &counts {
        for (state, observed) in direction.iter().enumerate() {
            let n: u64 = observed.iter().sum();
            if n < super::MIN_SAMPLES as u64 {
                return Err("mec_insufficient_conditional_state");
            }
            let total: u64 = weights[state].iter().sum();
            for (token, count) in observed.iter().enumerate() {
                if (*count as f64 / n as f64 - weights[state][token] as f64 / total as f64).abs()
                    > 0.10
                {
                    return Err("mec_conditional_frequency");
                }
            }
        }
    }
    Ok(tokens.len())
}
