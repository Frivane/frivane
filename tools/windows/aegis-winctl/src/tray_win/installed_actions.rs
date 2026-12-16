//! Update, uninstall and change of profile for the installed service. The
//! elevated part is aegis-winctl; this module asks, starts it and reports.
use super::*;
use crate::tray::maintenance::{self, Hold, Kit, Refusal};

fn refuse(action: &'static str, refusal: Refusal) {
    with_app(|app| app.history.push(now(), action, refusal.code()));
    sys::message(message_owner(), "Frivane", refusal.text(), Kind::Error);
}

pub(super) fn update() {
    let picked = sys::open_file(
        message_owner(),
        tr("New Frivane kit", "Новый комплект Frivane"),
        &[("manifest.json", "manifest.json")],
    );
    let Some(manifest) = picked else {
        return;
    };
    let copied = sys::paste_text(message_owner());
    let kit = match maintenance::kit(&manifest, copied.as_deref()) {
        Ok(kit) => kit,
        Err(refusal) => return refuse("update", refusal),
    };
    if !sys::ask(message_owner(), "Frivane", maintenance::update_question()) {
        return;
    }
    let Kit {
        dir,
        trust,
        winctl,
        hold,
    } = kit;
    let program = dir.join("aegis-tray.exe");
    let started = with_app(|app| {
        let root = app.root.clone()?;
        let new_root = command::free_root(&sys::program_data()?, |path| {
            path.symlink_metadata().is_ok()
        })?;
        let winctl = winctl.or_else(|| app.kit_winctl());
        let verb = Verb::Upgrade {
            root,
            new_root,
            kit: dir,
            trust,
        };
        run(app, Job::Update, verb, winctl, Next::Program(program), hold);
        Some(())
    });
    if started.flatten().is_none() {
        refuse("update", Refusal::Unreadable);
    }
}

pub(super) fn remove() {
    if !sys::ask(message_owner(), "Frivane", maintenance::remove_question()) {
        return;
    }
    // Only a version with its own driver has a certificate the user trusted by hand.
    let own_driver = with_app(|app| app.root.as_deref().is_some_and(maintenance::has_own_driver))
        .unwrap_or(false);
    let certificate = own_driver
        && sys::ask(
            message_owner(),
            "Frivane",
            maintenance::certificate_question(),
        );
    uninstall(Next::Nothing, certificate);
}

pub(super) fn change_profile() {
    if !sys::ask(message_owner(), "Frivane", maintenance::change_question()) {
        return;
    }
    let Some(path) = pick_invitation() else {
        return;
    };
    // Nothing is taken away for a file that cannot replace it.
    if let Err(code) = readable_invitation(&path) {
        with_app(|app| app.history.push(now(), "join", code));
        let title = tr("Joining did not start", "Присоединение не началось");
        return sys::message(message_owner(), title, invite::text(code), Kind::Error);
    }
    uninstall(Next::Join(path), false);
}

fn uninstall(next: Next, remove_certificate: bool) {
    with_app(|app| {
        let Some(root) = app.root.clone() else {
            return;
        };
        // The installed copy cannot delete itself.
        let winctl = app.kit_winctl();
        run(
            app,
            Job::Remove,
            Verb::Uninstall {
                root,
                remove_certificate,
            },
            winctl,
            next,
            None,
        );
    });
}

/// `hold` keeps a checked kit winctl unchanged until the elevated run ends.
fn run(
    app: &mut App,
    job: Job,
    verb: Verb,
    winctl: Option<PathBuf>,
    next: Next,
    hold: Option<Hold>,
) {
    app.job = Some(job);
    app.update_icon();
    let action = verb.code();
    spawn_elevated(
        winctl,
        verb,
        Arc::clone(&app.done),
        app.hwnd as isize,
        move |outcome| {
            drop(hold);
            Done::Installed {
                action,
                outcome,
                next,
            }
        },
    );
}

pub(super) fn finished(action: &'static str, outcome: Outcome, next: Next) {
    with_app(|app| {
        app.job = None;
        app.history.push(now(), action, outcome.code());
        app.update_icon();
    });
    refresh();
    if outcome != Outcome::Done {
        let verb = if action == "update" {
            "client upgrade"
        } else {
            "client uninstall"
        };
        let kind = match outcome {
            Outcome::Declined | Outcome::TimedOut => Kind::Info,
            _ => Kind::Error,
        };
        return sys::message(message_owner(), "Frivane", &outcome.text(verb), kind);
    }
    match next {
        Next::Join(path) => join(path),
        Next::Nothing => {
            let text = maintenance::removed_text();
            sys::message(message_owner(), "Frivane", text, Kind::Info);
        }
        Next::Program(program) => {
            let own_driver =
                with_app(|app| app.root.as_deref().is_some_and(maintenance::has_own_driver))
                    .unwrap_or(false);
            let text = if own_driver {
                format!(
                    "{} {}",
                    maintenance::updated_text(),
                    maintenance::certificate_reminder()
                )
            } else {
                maintenance::updated_text().to_owned()
            };
            sys::message(message_owner(), "Frivane", &text, Kind::Info);
            hand_over(program);
        }
    }
}

/// The old kit may now be deleted: the icon and its autostart move to the new
/// one.
fn hand_over(program: PathBuf) {
    if !program.is_file() {
        return;
    }
    with_app(|app| {
        if app.autostart {
            if let Some(value) = autostart::run_value(&program) {
                sys::set_autostart(Some(&value));
            }
        }
    });
    SUCCESSOR.with(|cell| *cell.borrow_mut() = Some(program));
    quit();
}
