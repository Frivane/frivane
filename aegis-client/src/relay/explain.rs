//! Объяснение попыток и native-веток. Сюда не передаются цели соединений.
use aegis_core::TunnelTransportFamily;
use aegis_explain::{emit, Decision, Metrics, Module, Reason};

pub(super) fn transport(family: TunnelTransportFamily, index: usize, count: usize) {
    let reason = match family {
        TunnelTransportFamily::MasqueDerived => Reason::QuicAttempt,
        TunnelTransportFamily::GrpcStream | TunnelTransportFamily::GrpcDatagram => {
            Reason::H2Attempt
        }
        _ => Reason::OtherTransport,
    };
    emit(
        Module::Brain,
        Decision::Selected,
        reason,
        Metrics {
            index,
            count,
            ..Metrics::default()
        },
    );
}

pub(super) fn failed(
    family: TunnelTransportFamily,
    index: usize,
    count: usize,
    signal: Option<aegis_core::brain::carrier_failover::CarrierSignal>,
) {
    use aegis_core::brain::carrier_failover::CarrierSignal;
    let reason = match signal {
        Some(CarrierSignal::DialTimeout) => Reason::DialTimeout,
        Some(CarrierSignal::DialRefused) => Reason::DialRefused,
        Some(CarrierSignal::HandshakeReset) => Reason::HandshakeReset,
        Some(CarrierSignal::EstablishmentTimeout) => Reason::EstablishmentTimeout,
        Some(CarrierSignal::EdgeRefused) => Reason::EdgeRefused,
        _ => Reason::TransportFailed,
    };
    emit(
        if family == TunnelTransportFamily::MasqueDerived {
            Module::Quic
        } else {
            Module::Brain
        },
        Decision::Rejected,
        reason,
        Metrics {
            index,
            count,
            ..Metrics::default()
        },
    );
}

pub(super) fn geneva(decision: Decision, reason: Reason, count: usize) {
    emit(
        Module::Geneva,
        decision,
        reason,
        Metrics {
            count,
            ..Metrics::default()
        },
    );
}

pub(super) fn liveness(frozen: bool, elapsed: std::time::Duration, threshold: std::time::Duration) {
    emit(
        Module::Brain,
        Decision::Observed,
        if frozen {
            Reason::SessionFreeze
        } else {
            Reason::ThroughputCollapse
        },
        Metrics {
            duration_ms: elapsed.as_millis() as u64,
            count: threshold.as_millis() as usize,
            ..Metrics::default()
        },
    );
}
