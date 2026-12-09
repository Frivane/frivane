//! Проекция результата Brain: никаких хешей назначения и названий стратегий.
use super::explanation::DirectPlannerSelectionTrace;
use aegis_explain::{emit, Decision, Metrics, Module, Reason};

pub(super) fn selected(trace: &DirectPlannerSelectionTrace, preferred: &[String]) {
    let reason = match trace.selector_mode {
        "epsilon_randomized_preferred_order" => Reason::EpsilonExplore,
        "ucb1_contextual_reward" => Reason::ContextualUcb,
        "garivier_moulines_discounted_ucb" => Reason::RecentDiscounted,
        _ => Reason::RecentWindow,
    };
    let reason = if trace
        .recent_selection
        .as_ref()
        .is_some_and(|r| r.selection_error.is_some())
    {
        Reason::SelectionRefused
    } else {
        reason
    };
    let module = if trace.recent_selection.is_some() {
        Module::RecentRoutes
    } else {
        Module::Brain
    };
    emit(
        module,
        Decision::Ranked,
        reason,
        Metrics {
            index: trace
                .reward_selected_order
                .first()
                .and_then(|name| preferred.iter().position(|p| p == name))
                .unwrap_or(0),
            count: trace.reward_selected_order.len(),
            ..Metrics::default()
        },
    );
}

pub(super) fn observed(signal: &crate::signals::FailSignal, latency_ms: Option<u64>, bytes: usize) {
    let reason = match signal {
        crate::signals::FailSignal::SessionFreeze { .. } => Reason::SessionFreeze,
        crate::signals::FailSignal::ThroughputCollapse => Reason::ThroughputCollapse,
        _ => return,
    };
    emit(
        Module::Brain,
        Decision::Observed,
        reason,
        Metrics {
            duration_ms: latency_ms.unwrap_or(0),
            bytes,
            ..Metrics::default()
        },
    );
}
