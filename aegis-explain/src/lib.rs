//! Приватные объяснения: только закрытые коды и числовые агрегаты.
//! Канал запрашивается явно через RUST_LOG=aegis::explain=info.

macro_rules! codes {
    ($name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name { $($variant),+ }
        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }
    };
}

codes!(Module {
    BrowserProfile => "browser_profile", Quic => "quic", Geneva => "geneva",
    Brain => "brain", Carrier => "carrier_failover", EndpointBandit => "endpoint_bandit",
    RecentRoutes => "recent_routes", Memory => "network_memory"
});
codes!(Decision {
    Selected => "selected", Prepared => "prepared", Rejected => "rejected",
    Skipped => "skipped", Cooldown => "cooldown", Probe => "probe",
    Opened => "opened", Recovered => "recovered", Observed => "observed",
    Loaded => "loaded", Missing => "missing", Saved => "saved", Reset => "reset",
    Ranked => "ranked", Applied => "applied", RustlsFallback => "rustls_fallback",
    Closed => "closed"
});
codes!(Reason {
    LegacyCatalog => "legacy_catalog", SignedCatalog => "signed_catalog",
    UnknownProfile => "unknown_profile", ChromeRecipe => "chrome_recipe",
    EchRequired => "ech_required", EchGrease => "ech_grease",
    EchAccepted => "ech_accepted", EchRejected => "ech_rejected",
    HandshakeComplete => "handshake_complete", ProfileOrder => "profile_order",
    StartupMemory => "startup_memory", CooldownActive => "cooldown_active",
    CooldownExpired => "cooldown_expired", ProbeInFlight => "probe_in_flight", Authenticated => "authenticated",
    DialTimeout => "dial_timeout", DialRefused => "dial_refused",
    HandshakeReset => "handshake_reset", EstablishmentTimeout => "establishment_timeout",
    EdgeRefused => "edge_refused", SessionFreeze => "session_freeze",
    ThroughputCollapse => "throughput_collapse", SessionReset => "session_reset",
    SameFailureBatch => "same_failure_batch", BelowThreshold => "below_threshold",
    NotConfigured => "not_configured", NativeUnavailable => "native_unavailable",
    SelectedDriver => "selected_driver", DriverRefused => "driver_refused",
    TriggerMatched => "trigger_matched", TriggerMiss => "trigger_miss",
    PathValidated => "path_validated", NetworkUnknown => "network_unknown",
    NetworkUnresolved => "network_unresolved", NetworkKnown => "network_known",
    MemoryValid => "memory_valid", MemoryAbsent => "memory_absent",
    MemoryRefused => "memory_refused", MemoryDisabled => "memory_disabled",
    StateChanged => "state_changed", ExplicitReset => "explicit_reset",
    EpsilonExplore => "epsilon_explore", ContextualUcb => "contextual_ucb",
    RecentWindow => "recent_window", RecentDiscounted => "recent_discounted",
    ColdStart => "cold_start", SelectionRefused => "selection_refused",
    QuicV1BlockedH2Ok => "quic_v1_blocked_h2_ok",
    QuicV2Probe => "quic_v2_probe", QuicV2Remembered => "quic_v2_remembered",
    QuicAttempt => "quic_attempt", H2Attempt => "h2_attempt",
    OtherTransport => "other_transport", TransportFailed => "transport_failed",
    SendIncomplete => "send_incomplete", PathRefused => "path_refused",
    LearnedOrder => "learned_order", BackendUnavailable => "backend_unavailable",
    BackendRefused => "backend_refused", ExplicitRustls => "explicit_rustls",
    AdmissionRefused => "admission_refused", RawCapabilityMissing => "missing_raw_capability",
    AddressFamilyUnsupported => "unsupported_address_family",
    ConnectionEnded => "connection_ended", ConnectionFailed => "connection_failed",
    SendStall => "send_stall"
});

#[derive(Clone, Copy, Debug, Default)]
pub struct Metrics {
    /// Позиция в локальном списке, не идентификатор устройства или сети.
    pub index: usize,
    /// Непостоянный порядковый номер потока внутри одного процесса.
    pub flow: u64,
    pub count: usize,
    pub limit: usize,
    pub duration_ms: u64,
    pub bytes: usize,
    pub ciphers: usize,
    pub extensions: usize,
    pub groups: usize,
    pub alpn: usize,
    pub grease: bool,
    pub ech: bool,
    pub outbound: bool,
}

/// Глобальное info не включает объяснения: требуется точный opt-in канала.
pub fn enabled() -> bool {
    std::env::var("RUST_LOG").is_ok_and(|filter| requested(&filter))
}

fn requested(filter: &str) -> bool {
    filter
        .split(',')
        .filter_map(|directive| {
            let (target, level) = directive.trim().split_once('=')?;
            (target.trim() == "aegis::explain").then_some(level.trim())
        })
        .next_back()
        .is_some_and(|level| matches!(level, "info" | "debug" | "trace"))
}

/// Здесь нет аргументов со строками, адресами или исходными ошибками.
pub fn emit(module: Module, decision: Decision, reason: Reason, metrics: Metrics) {
    if !enabled() {
        return;
    }
    tracing::info!(target: "aegis::explain",
        module = module.as_str(), decision = decision.as_str(), reason = reason.as_str(),
        index = metrics.index as u64, flow = metrics.flow, count = metrics.count as u64, limit = metrics.limit as u64,
        duration_ms = metrics.duration_ms, bytes = metrics.bytes as u64,
        ciphers = metrics.ciphers as u64, extensions = metrics.extensions as u64,
        groups = metrics.groups as u64, alpn = metrics.alpn as u64,
        grease = metrics.grease, ech = metrics.ech, outbound = metrics.outbound,
    );
}

/// Повторная закрытая проверка на границе частного форматтера клиента.
pub fn known_code(field: &str, value: &str) -> bool {
    match field {
        "module" => Module::ALL.iter().any(|code| code.as_str() == value),
        "decision" => Decision::ALL.iter().any(|code| code.as_str() == value),
        "reason" => Reason::ALL.iter().any(|code| code.as_str() == value),
        _ => false,
    }
}

pub fn bounded_counter(field: &str, value: u64) -> bool {
    match field {
        "index" => value <= 128,
        "count" | "limit" => value <= 65536,
        "flow" => value <= 1_000_000,
        "ciphers" | "extensions" | "groups" | "alpn" => value <= 256,
        "duration_ms" => value <= 7 * 24 * 60 * 60 * 1000,
        "bytes" => value <= 1024 * 1024 * 1024,
        _ => false,
    }
}
