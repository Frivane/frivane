//! State v2: расширенная схема + async batch persistence.
//!
//! Сосуществует с `state.rs` (v1) до полной миграции Brain в M5.
//! Сейчас `state_v2` уже является основным runtime store, а `state.rs` сохраняется
//! как legacy-формат для совместимости и миграции старых state-файлов.

mod blocking_admission;
mod bounds;
pub mod persist;
pub mod schema;

pub use persist::AsyncStateStore;
pub use schema::{
    migrate_latency_semantics, HybridRouteStats, KeyObservation, LatencySemanticsMigration,
    ObservationContract, ObservedWireChoreographyHint, ObservedWireIpv4HeaderShaping,
    ObservedWireNegotiatedOptions, StallProbeStats, StateSnapshot, StrategyStatsV2, TransportStats,
    LATENCY_SEMANTICS_LEGACY, LATENCY_SEMANTICS_RELAY_OPENING_V1, RELAY_TRANSPORT_STRATEGIES,
};
