//! S17b: a tunnel the provider holds blocked is named, explained and can
//! always be ended from the menu.
use super::*;
use crate::{
    menu_l10n::{with, Lang},
    session_rebuild::{Recovery, REFUSALS},
};

fn held(status: isize, refusal: &str) -> Observation {
    Observation {
        provider: Probe::Ok(StatusReport {
            session_phase: "joined".into(),
            session_refusal: Some(refusal.into()),
        }),
        ..with_status(status, NOW - 3)
    }
}

#[test]
fn a_switched_off_filter_says_so_and_offers_disconnect() {
    for status in [3, 4] {
        for guard in ["disabled", "not_configured", "not_attached"] {
            let obs = Observation {
                filter: filter(guard, None),
                ..held(status, "held:leak_guard_filter_stopped")
            };
            let view = derive(&obs, NOW);
            assert_eq!(view.primary, Primary::Blocked(BlockReason::ProtectionOff));
            assert_eq!(
                view.title,
                "Protection was switched off: traffic is blocked"
            );
            assert!(view.details[0].contains("Disconnect"), "{:?}", view.details);
            assert!(view.actions.disconnect && view.actions.force_stop);
            assert!(view.actions.enable_guard, "{guard}");
            assert!(!view.actions.connect);
        }
    }
    // The filter is on again: only its own return is awaited.
    let back = held(4, "held:leak_guard_filter_stopped");
    let view = derive(&back, NOW);
    assert!(view.actions.disconnect && !view.actions.enable_guard);
}

#[test]
fn a_refusal_that_is_never_rebuilt_is_not_called_reconnecting() {
    let terminal = REFUSALS
        .iter()
        .filter(|(_, recovery)| *recovery == Recovery::Terminal)
        .map(|(code, _)| format!("held:{code}"));
    for code in terminal.chain(["held:custody_code_of_a_capture".to_owned()]) {
        let view = derive(&held(4, &code), NOW);
        assert_eq!(
            view.primary,
            Primary::Blocked(BlockReason::Refused),
            "{code}"
        );
        assert_eq!(view.title, "Connection refused: traffic is blocked");
        assert!(view.details[0].contains("Disconnect"));
        assert!(view.actions.disconnect && view.actions.force_stop);
    }
    // Without the mark the epoch is being rebuilt.
    let rebuilding = derive(&held(4, "leak_guard_filter_stopped"), NOW);
    assert_eq!(
        rebuilding.primary,
        Primary::Blocked(BlockReason::Reconnecting)
    );
}

#[test]
fn a_hold_outranks_an_expired_certificate_and_ends_with_the_tunnel() {
    let obs = Observation {
        cert: Some(cert("expired", NOW - 10)),
        ..held(4, "held:leak_guard_filter_stopped")
    };
    assert_eq!(
        derive(&obs, NOW).primary,
        Primary::Blocked(BlockReason::ProtectionOff)
    );
    // A report read before the stop never blocks a disconnected menu.
    for status in [1, 2, 5] {
        let view = derive(&held(status, "held:leak_guard_filter_stopped"), NOW);
        assert!(
            !matches!(
                view.primary,
                Primary::Blocked(BlockReason::ProtectionOff | BlockReason::Refused)
            ),
            "{status}"
        );
    }
}

#[test]
fn the_block_is_explained_in_every_menu_language() {
    for (lang, filter_off, refused, leave) in [
        (
            Lang::Ru,
            "Защита была выключена: трафик заблокирован",
            "Подключение отклонено: трафик заблокирован",
            "«Отключить»",
        ),
        (
            Lang::Es,
            "Se desactivó la protección: el tráfico está bloqueado",
            "Conexión rechazada: el tráfico está bloqueado",
            "Desconectar",
        ),
    ] {
        for (code, title) in [
            ("held:leak_guard_filter_stopped", filter_off),
            ("held:session_identity_refused", refused),
        ] {
            let view = with(lang, || derive(&held(4, code), NOW));
            assert_eq!(view.title, title);
            assert!(view.details[0].contains(leave), "{:?}", view.details);
        }
    }
}
