//! Platform-neutral owner-result behavior; no Win32/SSH/installer execution.
use super::{
    l10n::Lang,
    screen::{Button, Phase, Screen, Tone},
};
use aegis_provision::{ErrorCode, ProvisionError};

#[test]
fn ownserver_lifecycle_owner_result_restores_form_and_uses_concrete_status_text() {
    super::l10n::with(Lang::En, || {
        for ok in [true, false] {
            let mut screen = Screen::new(Lang::En, true, false);
            assert!(screen.submit(Ok(())));
            assert_eq!(screen.phase, Phase::Working);
            if ok {
                screen.owner_finished();
            } else {
                let lang = aegis_provision::Lang::En;
                screen.owner_failed(&ProvisionError::new(ErrorCode::AuthMissing, "", lang));
            }
            assert_eq!(screen.phase, Phase::Form);
            let view = screen.view();
            assert_eq!(view.tone, if ok { Tone::Success } else { Tone::Error });
            assert!(view.form_enabled && screen.closable());
            assert!(view.buttons.contains(&Button::Devices));
            // A failure says why in this window; only an answer opens another.
            assert_eq!(view.status.contains("separate window"), ok);
            assert_eq!(view.status.contains(ErrorCode::AuthMissing.as_str()), !ok);
        }
    });
}
