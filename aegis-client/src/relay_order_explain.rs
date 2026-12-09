//! Фактически применённый транспортный порядок после защит Brain.
use aegis_core::{RelaySettings, TunnelTransportFamily};
use aegis_explain::{emit, Decision, Metrics, Module, Reason};

pub(crate) fn retained(settings: &RelaySettings, cold: bool) {
    emit(
        Module::Brain,
        Decision::Selected,
        if cold {
            Reason::ColdStart
        } else {
            Reason::NotConfigured
        },
        Metrics {
            count: settings.transport_priority.len(),
            ..Metrics::default()
        },
    );
}

pub(crate) fn applied(original: &[TunnelTransportFamily], selected: &[TunnelTransportFamily]) {
    emit(
        Module::Brain,
        Decision::Applied,
        Reason::LearnedOrder,
        Metrics {
            index: selected
                .first()
                .and_then(|f| original.iter().position(|v| v == f))
                .unwrap_or(0),
            count: selected.len(),
            ..Metrics::default()
        },
    );
}
