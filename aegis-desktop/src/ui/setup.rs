use super::{dialog, helper, language::tr, local};
use aegis_desktop::{
    action::Action,
    model::{Status, Step},
    Result,
};

pub fn continue_setup(gui: bool) -> Result<Status> {
    let mut status: Status = serde_json::from_str(&helper::call(Action::Status, None, gui)?)?;
    if nothing_to_continue(status.step) {
        // Without an imported invitation there is no step to run. Leaving the
        // login autostart behind would ask for the administrator password at
        // every sign-in only to report this same error.
        local::autostart(false)?;
        return Err("no setup step pending".into());
    }
    local::autostart(true)?;
    for _ in 0..20 {
        if status.invitation_consumed {
            local::consumed()?;
        }
        if status.step == Step::Installed {
            local::autostart(false)?;
            return Ok(status);
        }
        if status.step == Step::AwaitReboot {
            let next: Status = serde_json::from_str(&helper::call(Action::Advance, None, gui)?)?;
            if next.step == Step::AwaitReboot {
                if gui && dialog::show("--question", tr(
                    "Restart the computer to continue Frivane setup? Save your work first. Frivane will continue after you sign in.",
                    "Перезагрузить компьютер для продолжения настройки Frivane? Сохраните работу. После входа Frivane продолжит настройку."))? {
                    helper::call(Action::Reboot, None, gui)?;
                }
                return Ok(next);
            }
            status = next;
        } else {
            status = serde_json::from_str(&helper::call(Action::Advance, None, gui)?)?;
        }
    }
    Err("setup step limit exceeded".into())
}

pub fn join(path: &std::path::Path, gui: bool) -> Result<Status> {
    let raw = local::invitation(path)?;
    local::autostart(true)?;
    helper::call(Action::Import, Some(&raw), gui)?;
    drop(raw);
    continue_setup(gui)
}

fn nothing_to_continue(step: Step) -> bool {
    matches!(step, Step::Welcome | Step::Removing | Step::Removed)
}

#[cfg(test)]
mod tests {
    use super::nothing_to_continue;
    use aegis_desktop::model::Step;

    #[test]
    fn resume_without_pending_step_does_not_reach_the_helper() {
        assert!(nothing_to_continue(Step::Welcome));
        assert!(nothing_to_continue(Step::Removing));
        assert!(nothing_to_continue(Step::Removed));
        for step in [
            Step::PrepareDistro,
            Step::AwaitReboot,
            Step::Redeem,
            Step::Install,
            Step::Installed,
        ] {
            assert!(!nothing_to_continue(step));
        }
    }
}
