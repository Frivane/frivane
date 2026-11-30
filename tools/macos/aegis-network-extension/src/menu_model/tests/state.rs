use super::*;

#[test]
fn v13_lan_menu_truth_is_the_single_valid_idle_or_connected_profile() {
    let mut obs = Observation::default();
    assert!(!lan_menu(&obs).enabled);
    for lan_access in [
        crate::configuration::LanAccess::Allow,
        crate::configuration::LanAccess::Block,
    ] {
        for status in 0..=6 {
            let mut saved = profile(status);
            saved.lan_access = lan_access;
            saved.intent_valid = true;
            obs.profiles = Probe::Ok(vec![saved.clone()]);
            assert_eq!(lan_menu(&obs).checked, lan_access.allowed());
            assert_eq!(lan_menu(&obs).enabled, matches!(status, 0 | 1 | 3));
            assert_eq!(lan_menu(&obs).reconnect, status == 3);
            saved.intent_valid = false;
            obs.profiles = Probe::Ok(vec![saved.clone()]);
            assert!(!lan_menu(&obs).enabled);
            obs.profiles = Probe::Ok(vec![saved.clone(), saved]);
            assert!(!lan_menu(&obs).enabled);
        }
    }
    obs.profiles = Probe::Ok(vec![profile(1)]);
    obs.activity = Some(Activity::SavingProfile);
    assert!(!lan_menu(&obs).enabled);
}

#[test]
fn the_guard_state_follows_the_filter_outcome() {
    let view = |outcome: &str, mode: Option<&str>| FilterView {
        outcome: outcome.into(),
        mode: mode.map(str::to_owned),
    };
    assert_eq!(
        view("ok", Some("guarding")).guard(),
        GuardState::On { guarding: true }
    );
    assert_eq!(
        view("ok", Some("open")).guard(),
        GuardState::On { guarding: false }
    );
    for off in ["not_configured", "disabled", "field_mismatch"] {
        assert_eq!(view(off, None).guard(), GuardState::Off, "{off}");
    }
    for not_running in ["not_attached", "provider_unavailable"] {
        assert_eq!(view(not_running, None).guard(), GuardState::NotRunning);
    }
    assert_eq!(view("timeout", None).guard(), GuardState::Failed);
}

#[test]
fn before_the_first_refresh_the_menu_is_checking() {
    let view = derive(&Observation::default(), NOW);
    assert_eq!(view.primary, Primary::Checking);
    assert_eq!(view.actions, Actions::default());
}

#[test]
fn outside_applications_nothing_else_is_offered() {
    let obs = Observation {
        in_applications: false,
        ..ready()
    };
    let view = derive(&obs, NOW);
    assert_eq!(view.primary, Primary::MoveToApplications);
    assert!(!view.actions.connect && view.actions.setup.is_none());
}

#[test]
fn approval_states_point_to_system_settings() {
    for obs in [
        Observation {
            extension: ExtensionState::AwaitingApproval,
            ..ready()
        },
        Observation {
            extension: ExtensionState::NotFound,
            approval_requested: true,
            ..ready()
        },
        Observation {
            extension: ExtensionState::Disabled,
            ..ready()
        },
    ] {
        let view = derive(&obs, NOW);
        assert_eq!(view.primary, Primary::NeedsApproval);
        assert_eq!(view.title, "Needs approval in System Settings");
        assert!(view.actions.open_settings);
        assert_eq!(view.actions.setup, Some(SetupStep::ActivateExtension));
        assert!(!view.actions.connect);
    }
}

#[test]
fn a_missing_extension_starts_setup() {
    let obs = Observation {
        extension: ExtensionState::NotFound,
        ..ready()
    };
    let view = derive(&obs, NOW);
    assert_eq!(view.primary, Primary::Setup(SetupStep::ActivateExtension));
    assert_eq!(next_setup_step(&view), Some(SetupStep::ActivateExtension));
    assert!(!view.actions.import && !view.actions.connect);
}

#[test]
fn a_ready_mac_is_disconnected_and_can_connect_or_import() {
    let view = derive(&ready(), NOW);
    assert_eq!(view.primary, Primary::Disconnected);
    assert_eq!(view.symbol, "shield");
    assert!(view.actions.connect && view.actions.import);
    assert!(!view.actions.disconnect && !view.actions.force_stop);
    assert!(view.details.iter().any(|d| d == "Leak guard: on"));
    assert!(view
        .details
        .iter()
        .any(|d| d.starts_with("Certificate: valid until")));
}

#[test]
fn connecting_turns_into_blocked_after_the_grace() {
    let fresh = derive(&with_status(2, NOW - 5), NOW);
    assert_eq!(fresh.primary, Primary::Connecting);
    assert!(fresh.actions.disconnect && !fresh.actions.connect && !fresh.actions.import);
    let stuck = derive(&with_status(2, NOW - CONNECTING_GRACE_SECS - 1), NOW);
    assert_eq!(
        stuck.primary,
        Primary::Blocked(BlockReason::StillConnecting)
    );
    assert!(stuck.actions.force_stop && stuck.actions.disconnect);
}

#[test]
fn connected_and_reasserting_tunnels() {
    let connected = Observation {
        filter: filter("ok", Some("guarding")),
        ..with_status(3, NOW - 600)
    };
    let view = derive(&connected, NOW);
    assert_eq!(view.primary, Primary::Connected);
    assert_eq!(view.symbol, "lock.shield.fill");
    assert!(view.actions.disconnect && !view.actions.connect && !view.actions.import);
    assert!(view
        .details
        .iter()
        .any(|d| d == "Leak guard: on, guarding traffic"));
    let blocked = derive(&with_status(4, NOW - 3), NOW);
    assert_eq!(blocked.primary, Primary::Blocked(BlockReason::Reconnecting));
    assert_eq!(blocked.title, "Blocked by leak guard (reconnecting)");
    assert!(blocked.actions.force_stop);
}

#[test]
fn setup_steps_follow_their_order() {
    let guard_off = Observation {
        filter: filter("not_configured", None),
        identity_present: Some(false),
        profiles: Probe::Ok(Vec::new()),
        ..ready()
    };
    let view = derive(&guard_off, NOW);
    assert_eq!(view.primary, Primary::Setup(SetupStep::TurnOnLeakGuard));
    assert!(view.actions.enable_guard);
    let no_identity = Observation {
        identity_present: Some(false),
        profiles: Probe::Ok(Vec::new()),
        ..ready()
    };
    let view = derive(&no_identity, NOW);
    assert_eq!(view.primary, Primary::Setup(SetupStep::ImportIdentity));
    assert!(!view.actions.connect && view.actions.import);
    let no_profile = Observation {
        profiles: Probe::Ok(Vec::new()),
        ..ready()
    };
    let view = derive(&no_profile, NOW);
    assert_eq!(view.primary, Primary::Setup(SetupStep::AddVpnConfiguration));
    // Connect saves the profile itself (the same `--save-profile`).
    assert!(view.actions.connect);
}

#[test]
fn a_newer_app_asks_to_finish_its_update_only_when_disconnected() {
    let obs = Observation {
        extension: ExtensionState::Enabled {
            build: Some("38".into()),
        },
        ..ready()
    };
    assert_eq!(
        derive(&obs, NOW).primary,
        Primary::Setup(SetupStep::UpdateExtension)
    );
    let up = Observation {
        extension: ExtensionState::Enabled {
            build: Some("38".into()),
        },
        ..with_status(3, NOW - 60)
    };
    let view = derive(&up, NOW);
    assert_eq!(view.primary, Primary::Connected);
    assert!(view.details.iter().any(|d| d.starts_with("Update ready")));
}

#[test]
fn an_unreachable_provider_is_reported() {
    let obs = Observation {
        provider: Probe::Failed {
            exit: Some(69),
            code: Some("xpc_connection_invalid".into()),
        },
        ..ready()
    };
    let view = derive(&obs, NOW);
    assert_eq!(view.primary, Primary::ExtensionNotResponding);
    assert!(!view.actions.connect);
}

#[test]
fn a_running_action_disables_every_other_action() {
    let obs = Observation {
        activity: Some(Activity::Connecting),
        ..ready()
    };
    let view = derive(&obs, NOW);
    assert_eq!(view.primary, Primary::Busy(Activity::Connecting));
    assert_eq!(view.title, "Connecting…");
    assert!(!view.actions.connect && !view.actions.disconnect && !view.actions.import);
    assert!(view.actions.setup.is_none() && !view.actions.force_stop);
}

#[test]
fn a_pending_renewal_is_shown_and_connect_retries_it() {
    let obs = Observation {
        cert: Some(cert("pending", NOW + 86_400)),
        ..ready()
    };
    let view = derive(&obs, NOW);
    assert_eq!(view.primary, Primary::CertificateRenewing);
    assert!(view.actions.connect);
}

#[test]
fn a_stuck_disconnect_offers_the_forced_stop() {
    let fresh = derive(&with_status(5, NOW - 2), NOW);
    assert_eq!(fresh.primary, Primary::Disconnecting);
    assert!(!fresh.actions.force_stop);
    let stuck = derive(&with_status(5, NOW - DISCONNECTING_GRACE_SECS - 1), NOW);
    assert!(stuck.actions.force_stop);
}

#[test]
fn the_status_age_restarts_when_the_status_changes() {
    let mut obs = with_status(2, NOW - 300);
    obs.note_status(NOW);
    assert_eq!(obs.status_since, Some((2, NOW - 300)));
    obs.profiles = Probe::Ok(vec![profile(3)]);
    obs.note_status(NOW);
    assert_eq!(obs.status_since, Some((3, NOW)));
    obs.profiles = Probe::Ok(Vec::new());
    obs.note_status(NOW);
    assert_eq!(obs.status_since, None);
}

#[test]
fn completed_activation_without_new_service_explains_restart_and_finish_setup() {
    use crate::menu_l10n::{with, Lang};
    for (language, restart, finish) in [
        (Lang::En, "Restart the Mac", "Finish Setup again"),
        (Lang::Ru, "Перезагрузите Mac", "«Завершить настройку…»"),
    ] {
        let message = with(language, || explain::activation(Some(15), None));
        assert!(message.contains(restart), "{message}");
        assert!(message.contains(finish), "{message}");
        assert!(!message.contains("could not turn on"));
        assert!(!message.contains("не удалось включить"));
        let older = with(language, || {
            explain::activation(Some(15), Some("stale_aegis_provider"))
        });
        assert!(older.contains(restart), "{older}");
        assert!(older.contains(finish), "{older}");
        let foreign = with(language, || {
            explain::activation(Some(15), Some("peer_requirement_unsatisfied"))
        });
        assert!(!foreign.contains(restart), "{foreign}");
        assert!(
            foreign.contains("does not replace") || foreign.contains("не поможет"),
            "{foreign}"
        );
        let incompatible = with(language, || {
            explain::activation(Some(15), Some("provider_readiness_reply_incompatible"))
        });
        assert!(!incompatible.contains(restart), "{incompatible}");
        assert!(
            incompatible.contains("does not replace") || incompatible.contains("не поможет"),
            "{incompatible}"
        );
    }
}

/// After the identity is committed, one old profile of this provider
/// (`intent_valid=false`) still offers Connect. The notice is the
/// "identity is ready" text, not "Joining failed".
#[test]
fn an_old_profile_after_join_offers_connect() {
    let mut saved = profile(1);
    saved.intent_valid = false;
    let notice = explain::join(Some(47), Some("existing_profile_not_idle"));
    let obs = Observation {
        profiles: Probe::Ok(vec![saved]),
        notice: Some(format!("Last action: {notice}")),
        ..ready()
    };
    let view = derive(&obs, NOW);
    assert_eq!(view.primary, Primary::Disconnected);
    assert!(view.actions.connect);
    assert!(view
        .details
        .iter()
        .any(|line| line.contains("Choose Connect")));
    assert!(view
        .details
        .iter()
        .all(|line| !line.contains("Joining failed")));
}
