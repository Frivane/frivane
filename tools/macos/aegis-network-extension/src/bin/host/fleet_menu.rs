//! Explicit paste/file actions. The clipboard is read only after Paste.
use super::*;
use aegis_network_extension::{
    menu_l10n::fleet::{text, Text},
    own_fleet::exchange,
};

fn choose(mtm: MainThreadMarker) -> Option<PathBuf> {
    modal(mtm, || {
        let panel = NSOpenPanel::openPanel(mtm);
        panel.setCanChooseFiles(true);
        panel.setCanChooseDirectories(false);
        panel.setAllowsMultipleSelection(false);
        panel.setCanCreateDirectories(false);
        if panel.runModal() != MODAL_RESPONSE_OK {
            return None;
        }
        Some(PathBuf::from(panel.URL()?.path()?.to_string()))
    })
}

pub(super) fn dialog(mtm: MainThreadMarker, paste: bool) {
    let document = if paste {
        match alert(
            mtm,
            false,
            text(Text::PasteAddresses),
            text(Text::Help),
            &[
                text(Text::Paste),
                text(Text::ChooseFile),
                text(Text::Cancel),
            ],
        ) {
            Some(0) => NSPasteboard::generalPasteboard(mtm)
                .stringForType(&NSString::from_str(PASTEBOARD_TYPE_STRING))
                .map(|value| value.to_string().into_bytes()),
            Some(1) => {
                choose(mtm).and_then(|path| super::super::native::fleet_commands::read(&path).ok())
            }
            _ => return,
        }
    } else {
        choose(mtm).and_then(|path| super::super::native::fleet_commands::read(&path).ok())
    };
    let staged = document.and_then(|document| {
        let request = exchange::file_request(&document, paste).ok()?;
        exchange::stage(&request).ok()
    });
    if let Some(path) = staged {
        enqueue(Job::Fleet { path });
    } else {
        notify(mtm, true, text(Text::Refused), text(Text::RefusedHelp));
    }
}

pub(super) fn run_job(path: PathBuf, runner: &mut ProcessRunner) {
    let outcome = action(runner, Activity::Checking, |_| {
        let result = menu_flow::run_bounded(
            &info().exe,
            &[
                "--fleet-request".into(),
                path.to_string_lossy().into_owned(),
            ],
            Duration::from_secs(170),
            &mut |_| {},
        );
        let _ = std::fs::remove_file(path);
        let ok = result.ok();
        Outcome {
            ok,
            message: text(if ok {
                Text::AppliedHelp
            } else {
                Text::RefusedHelp
            })
            .into(),
            events: vec![result.summary("fleet")],
            approval_needed: false,
        }
    });
    let ok = outcome.ok;
    on_main(move |mtm| {
        show_when_free(mtm, move |mtm| {
            notify(
                mtm,
                !ok,
                text(if ok { Text::Applied } else { Text::Refused }),
                text(if ok {
                    Text::AppliedHelp
                } else {
                    Text::RefusedHelp
                }),
            )
        })
    });
}
