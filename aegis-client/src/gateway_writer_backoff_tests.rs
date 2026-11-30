use super::*;

fn facts(now: u64) -> Issuance {
    Issuance {
        generation: Some(1),
        snapshot: Some("snapshot".into()),
        device: "d".into(),
        expected_device: "d".into(),
        certificate: "certificate".into(),
        not_before: 0,
        not_after: 30 * 86400,
        now,
    }
}

#[test]
fn f32_backoff_survives_oneshot_restarts_doubles_caps_and_jitters() {
    let mut stored = None;
    let mut now = 20 * 86400;
    for n in 1..=8u32 {
        let mut saved = None;
        assert!(
            reserve(stored.clone(), "binding", &facts(now), 0.5, |state| {
                saved = Some(state.clone());
                Ok(())
            })
            .unwrap()
        );
        let reserved = saved.unwrap();
        assert!(reserved.next_attempt > now + 125);
        let state = failed_at(reserved, now);
        let delay = state.next_attempt - now;
        assert_eq!(delay, (60u64 << (n - 1)).min(1800));
        assert!(!reserve(
            Some(state.clone()),
            "binding",
            &facts(now + delay - 1),
            0.5,
            |_| panic!("cooldown must not rewrite state or start a request")
        )
        .unwrap());
        now = state.next_attempt;
        stored = Some(state);
    }
    let delay = |unit| {
        let mut next = 0;
        reserve(None, "binding", &facts(20 * 86400), unit, |state| {
            next = state.next_attempt;
            Ok(())
        })
        .unwrap();
        next - 20 * 86400 - 125
    };
    assert_eq!(delay(0.0), 48);
    assert_eq!(delay(1.0), 72);
}

#[test]
fn f32_retry_reservation_write_failure_refuses_before_network_admission() {
    let error = reserve(None, "binding", &facts(20 * 86400), 0.5, |_| {
        anyhow::bail!("injected private state write failure")
    });
    assert!(error.is_err());
}
