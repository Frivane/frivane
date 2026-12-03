use super::{dialog, helper, language::tr, local};
use aegis_desktop::{
    action::Action,
    model::{Status, Step},
    Result,
};

pub fn continue_setup(gui: bool) -> Result<Status> {
    local::autostart(true)?;
    let mut status: Status = serde_json::from_str(&helper::call(Action::Status, None, gui)?)?;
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
                    "Restart the computer to continue AEGIS setup? Save your work first. AEGIS will continue after you sign in.",
                    "Перезагрузить компьютер для продолжения настройки AEGIS? Сохраните работу. После входа AEGIS продолжит настройку."))? {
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
