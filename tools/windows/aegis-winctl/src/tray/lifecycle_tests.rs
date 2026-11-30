//! Platform-neutral owner-result behavior; no Win32/SSH/installer execution.
use super::{
    l10n::Lang,
    screen::{Button, Phase, Screen, Tone},
};

#[test]
fn ownserver_lifecycle_owner_finished_restores_form_and_uses_concrete_status_text() {
    super::l10n::with(Lang::En, || {
        for ok in [true, false] {
            let mut screen = Screen::new(Lang::En, true, false);
            assert!(screen.submit(Ok(())));
            assert_eq!(screen.phase, Phase::Working);
            screen.owner_finished(ok);
            assert_eq!(screen.phase, Phase::Form);
            let view = screen.view();
            assert_eq!(view.tone, if ok { Tone::Success } else { Tone::Error });
            assert!(view.form_enabled && screen.closable());
            assert!(view.buttons.contains(&Button::Devices));
            assert!(view.status.contains("Owner action finished"));
        }
    });
}
