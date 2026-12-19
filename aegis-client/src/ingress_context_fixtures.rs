fn sample_ingress_context() -> IngressLateRuntimeContext {
    IngressLateRuntimeContext {
        backend_id: "socks5_fallback".into(),
        backend_runtime_id: "socks5_fallback_runtime".into(),
        backend_kind: "Socks5Fallback".into(),
        backend_kind_code: "socks5_fallback",
        requested_primary: "Wide".into(),
        requested_primary_code: "wide",
        mode: "Relay".into(),
        mode_code: "relay",
        wide_supported: Some(true),
        wide_platform_family_supported: Some(true),
        wide_runtime_readiness: Some(crate::ingress::preflight::WideRuntimeReadiness::Ready),
        rollout_profile: Some("TransparentPrivileged".into()),
        rollout_profile_code: Some("transparent_privileged"),
        prerouting_interface: Some("lo".into()),
        path_code: "wide_bind_failed_fallback_started",
        fallback_reason_code: None,
        fallback_reason: None,
        bind_error_code: Some(RuntimeProbeCode::ListenerBusy),
    }
}

fn sample_wide_primary_ingress_context(prerouting_interface: &str) -> IngressLateRuntimeContext {
    IngressLateRuntimeContext {
        backend_id: "wide_primary".into(),
        backend_runtime_id: "wide_primary_linux".into(),
        backend_kind: "WidePrimary".into(),
        backend_kind_code: "wide_primary",
        requested_primary: "Wide".into(),
        requested_primary_code: "wide",
        mode: "Relay".into(),
        mode_code: "relay",
        wide_supported: Some(true),
        wide_platform_family_supported: Some(true),
        wide_runtime_readiness: Some(crate::ingress::preflight::WideRuntimeReadiness::Ready),
        rollout_profile: Some("TransparentPrivileged".into()),
        rollout_profile_code: Some("transparent_privileged"),
        prerouting_interface: Some(prerouting_interface.into()),
        path_code: "wide_primary_started",
        fallback_reason_code: None,
        fallback_reason: None,
        bind_error_code: None,
    }
}
