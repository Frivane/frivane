use super::*;

#[test]
fn certificate_states_map_to_what_the_user_must_do() {
    let end = NOW + 86_400 * 2;
    assert_eq!(
        cert_facet(&cert("valid", end), NOW),
        CertFacet::Valid {
            not_before: Some(end - 3 * 86_400),
            not_after: Some(end)
        }
    );
    // The clock wins over a stale "valid".
    assert_eq!(
        cert_facet(&cert("valid", NOW - 1), NOW),
        CertFacet::Expired {
            not_after: Some(NOW - 1)
        }
    );
    assert!(cert_facet(&cert("expired", end), NOW).needs_new_identity());
    assert!(cert_facet(&cert("superseded", end), NOW).needs_new_identity());
    assert_eq!(cert_facet(&cert("pending", end), NOW), CertFacet::Pending);
    assert_eq!(
        cert_facet(&cert("failed:connect_timeout", end), NOW),
        CertFacet::Failing {
            class: "connect_timeout".into(),
            not_after: Some(end)
        }
    );
    assert_eq!(
        cert_facet(&cert("deferred:guarded", end), NOW),
        CertFacet::Deferred {
            not_after: Some(end)
        }
    );
    assert_eq!(
        cert_facet(&cert("renewed_pending_ack", end), NOW),
        CertFacet::Renewing {
            not_before: Some(end - 3 * 86_400),
            not_after: Some(end)
        }
    );
    assert_eq!(cert_facet(&cert("strange", end), NOW), CertFacet::Unknown);
    assert!(CertFacet::Valid {
        not_before: None,
        not_after: Some(NOW + 3600)
    }
    .text(NOW)
    .contains("renews at the next connect"));
}

#[test]
fn utc_times_are_shown_to_the_minute() {
    assert_eq!(friendly_utc(0), "1970-01-01 00:00 UTC");
    assert_eq!(friendly_utc(1_793_094_414), "2026-10-27 09:46 UTC");
}

#[test]
fn an_expired_certificate_blocks_or_asks_for_a_new_invitation() {
    let up = Observation {
        cert: Some(cert("expired", NOW - 10)),
        ..with_status(4, NOW - 300)
    };
    let view = derive(&up, NOW);
    assert_eq!(view.primary, Primary::CertificateExpired { blocked: true });
    assert!(view.actions.force_stop && view.actions.disconnect);
    let down = Observation {
        cert: Some(cert("superseded", NOW + 10)),
        ..ready()
    };
    let view = derive(&down, NOW);
    assert_eq!(view.primary, Primary::CertificateExpired { blocked: false });
    assert!(!view.actions.connect && view.actions.import);
    // The provider's refusal says so even without a certificate record.
    let refused = Observation {
        cert: None,
        provider: Probe::Ok(StatusReport {
            session_phase: "none".into(),
            session_refusal: Some("session_identity_expired".into()),
        }),
        ..ready()
    };
    assert_eq!(
        derive(&refused, NOW).primary,
        Primary::CertificateExpired { blocked: false }
    );
}

#[test]
fn join_is_prominent_without_an_identity_or_with_a_dead_certificate() {
    let no_identity = Observation {
        identity_present: Some(false),
        profiles: Probe::Ok(Vec::new()),
        ..ready()
    };
    let view = derive(&no_identity, NOW);
    assert_eq!(view.primary, Primary::Setup(SetupStep::ImportIdentity));
    assert_eq!(view.title, "Setup needed: join with your invitation");
    assert!(view.actions.join && view.actions.join_prominent);
    assert!(no_identity.identity_replaceable(NOW));

    let expired = Observation {
        cert: Some(cert("expired", NOW - 10)),
        ..ready()
    };
    let view = derive(&expired, NOW);
    assert_eq!(view.primary, Primary::CertificateExpired { blocked: false });
    assert_eq!(view.title, "Certificate expired: ask for a new invitation");
    assert!(view.actions.join && view.actions.join_prominent);
    assert!(expired.identity_replaceable(NOW));
    assert!(view
        .details
        .iter()
        .any(|d| d.contains("ask for a new invitation")));

    // A working identity: Join stays in the More submenu and asks first.
    let view = derive(&ready(), NOW);
    assert!(view.actions.join && !view.actions.join_prominent);
    assert!(!ready().identity_replaceable(NOW));
    let unknown = Observation {
        identity_present: None,
        cert: None,
        ..ready()
    };
    assert!(!unknown.identity_replaceable(NOW));

    // Never while a tunnel is up or an action runs.
    let up = derive(&with_status(3, NOW - 60), NOW);
    assert!(!up.actions.join);
    let busy = Observation {
        activity: Some(Activity::Joining(JoinStep::Contacting)),
        ..ready()
    };
    let view = derive(&busy, NOW);
    assert_eq!(view.title, "Joining: contacting the Frivane server…");
    assert!(!view.actions.join && !view.actions.connect);
}

/// Audit 32 (macOS renewal): like the Linux and Windows clients, the menu
/// warns three days before expiry and names the time left whenever renewal
/// failed, waits for a connect or the certificate expires soon.
#[test]
fn certificate_line_names_time_left_and_warns_three_days_ahead() {
    use crate::menu_l10n::{with, Lang};
    let day = 86_400;
    let soon = CertFacet::Valid {
        not_before: None,
        not_after: Some(NOW + 2 * day + 60),
    }
    .text(NOW);
    assert!(
        soon.contains("expires soon") && soon.contains("2 days left"),
        "{soon}"
    );
    assert!(soon.contains("renews at the next connect"), "{soon}");
    let failing = CertFacet::Failing {
        class: "connect_timeout".into(),
        not_after: Some(NOW + 9 * day + 5),
    }
    .text(NOW);
    assert!(failing.contains("9 days left"), "{failing}");
    let deferred = CertFacet::Deferred {
        not_after: Some(NOW + 5 * 3600 + 7),
    }
    .text(NOW);
    assert!(deferred.contains("5 hours left"), "{deferred}");
    let parked = CertFacet::Parked {
        not_after: Some(NOW + day),
    }
    .text(NOW);
    assert!(parked.contains("1 day left"), "{parked}");
    let far = CertFacet::Valid {
        not_before: None,
        not_after: Some(NOW + 20 * day),
    }
    .text(NOW);
    assert!(!far.contains("left") && !far.contains("soon"), "{far}");
    with(Lang::Ru, || {
        let failing = CertFacet::Failing {
            class: "connect_timeout".into(),
            not_after: Some(NOW + 9 * day + 5),
        }
        .text(NOW);
        assert!(failing.contains("осталось 9 дней"), "{failing}");
        let soon = CertFacet::Valid {
            not_before: None,
            not_after: Some(NOW + 2 * day + 60),
        }
        .text(NOW);
        assert!(
            soon.contains("скоро истечёт") && soon.contains("осталось 2 дня"),
            "{soon}"
        );
    });
    with(Lang::Es, || {
        let failing = CertFacet::Failing {
            class: "connect_timeout".into(),
            not_after: Some(NOW + 9 * day + 5),
        }
        .text(NOW);
        assert!(failing.contains("quedan 9 días"), "{failing}");
        assert!(failing.contains("no se completa"), "{failing}");
        let soon = CertFacet::Valid {
            not_before: None,
            not_after: Some(NOW + 2 * day + 60),
        }
        .text(NOW);
        assert!(
            soon.contains("caduca pronto") && soon.contains("quedan 2 días"),
            "{soon}"
        );
        let deferred = CertFacet::Deferred {
            not_after: Some(NOW + 5 * 3600 + 7),
        }
        .text(NOW);
        assert!(deferred.contains("quedan 5 horas"), "{deferred}");
        let parked = CertFacet::Parked {
            not_after: Some(NOW + day),
        }
        .text(NOW);
        assert!(parked.contains("queda 1 día"), "{parked}");
    });
}

/// reviewer review of 14e76ba1 (NE-RENEWAL-1): the menu, the host line and
/// the Linux/Windows clients warn from the same instant,
/// `near_expiry_at` = not_after - min(3 days, lifetime/10). A 7-day
/// certificate with 2 days left is not yet "expiring soon"; with 10 hours
/// left it is.
#[test]
fn a_short_lived_certificate_warns_with_the_shared_near_expiry_rule() {
    let day = 86_400;
    let report = |left: u64| CertStatusReport {
        state: "valid".into(),
        not_before: Some(NOW + left - 7 * day),
        not_after: Some(NOW + left),
        renew_at: Some(NOW + left - 7 * day + 7 * day * 2 / 3),
        attempts: 0,
        last_attempt_at: None,
        next_attempt_at: None,
        last_failure: None,
        failing_since: None,
        check: None,
    };
    let two_days = cert_facet(&report(2 * day), NOW).text(NOW);
    assert!(
        !two_days.contains("expires soon") && !two_days.contains("left"),
        "{two_days}"
    );
    let ten_hours = cert_facet(&report(10 * 3600), NOW).text(NOW);
    assert!(
        ten_hours.contains("expires soon") && ten_hours.contains("10 hours left"),
        "{ten_hours}"
    );
}
