//! Только позиция выбранного endpoint и основание ранжирования.
use super::{ContextState, EndpointId, EndpointLearner};
use aegis_core::brain::recent_routes::paper_bandit::PaperAlgorithm;
use aegis_explain::{emit, Decision, Metrics, Module, Reason};

pub(super) fn ranked(learner: &EndpointLearner, state: &ContextState, ranked: &[EndpointId]) {
    if !aegis_explain::enabled() {
        return;
    }
    let first = ranked.first();
    let cold = first.is_some_and(|id| {
        state
            .estimator
            .estimate(&format!("{:02}", id.0))
            .effective_trials
            == 0.0
    });
    let reason = if first.is_none() {
        Reason::SelectionRefused
    } else if cold {
        Reason::ColdStart
    } else {
        match learner.config.algorithm {
            PaperAlgorithm::SlidingWindow { .. } => Reason::RecentWindow,
            PaperAlgorithm::Discounted { .. } => Reason::RecentDiscounted,
        }
    };
    emit(
        Module::EndpointBandit,
        Decision::Ranked,
        reason,
        Metrics {
            index: first
                .and_then(|id| learner.pool.iter().position(|candidate| candidate == id))
                .unwrap_or(0),
            count: ranked.len(),
            ..Metrics::default()
        },
    );
}
