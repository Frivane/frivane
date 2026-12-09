use super::*;

#[test]
fn only_threshold_freezes_activate_the_same_route_and_explicit_disable_wins() {
    let settings = TcpRotationSettings {
        on_session_freeze: true,
        ..Default::default()
    };
    let route = "rotation-policy.test";
    assert!(!effective(route, &settings).enabled);
    for signal in [
        FailSignal::Timeout,
        FailSignal::RemoteReset,
        FailSignal::Success,
        FailSignal::SessionFreeze {
            bytes_before_stall: 16383,
        },
    ] {
        observe(route, &signal);
        assert!(!effective(route, &settings).enabled);
    }
    observe(
        route,
        &FailSignal::SessionFreeze {
            bytes_before_stall: 16384,
        },
    );
    assert!(effective(route, &settings).enabled);
    assert!(!effective("other-rotation-policy.test", &settings).enabled);
    let disabled = TcpRotationSettings {
        on_session_freeze: false,
        ..settings.clone()
    };
    assert!(!effective(route, &disabled).enabled);
    let explicit = TcpRotationSettings {
        enabled: true,
        ..disabled
    };
    assert!(effective("other-rotation-policy.test", &explicit).enabled);
}

#[test]
fn freeze_memory_is_bounded_and_expires_without_extending_other_routes() {
    let mut memory = Memory::new();
    let now = Instant::now();
    remember(&mut memory, "old.test", now);
    remember(&mut memory, "new.test", now + MEMORY_TTL);
    assert_eq!(memory.len(), 1);
    for count in 0..MAX_ROUTES + 1 {
        remember(
            &mut memory,
            &format!("route-{count}.test"),
            now + MEMORY_TTL,
        );
    }
    assert_eq!(memory.len(), MAX_ROUTES);
    assert_eq!(memory.front().unwrap().0, "route-1.test");
}
