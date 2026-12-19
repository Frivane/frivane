use super::{dialog, helper, language::tr, local};
use aegis_desktop::{action::Action, Result};
use std::path::Path;

pub fn run() -> Result<()> {
    let text = helper::call(Action::Diagnostics, None, true)?;
    let report: aegis_desktop::connection::Report =
        serde_json::from_str(text.lines().last().ok_or("missing diagnostics")?)?;
    let message = super::connection::results(&report);
    if !dialog::show("--question", &message)? {
        return Ok(());
    }
    if let Some(path) = dialog::file(true)? {
        local::save_diagnostics(Path::new(&path), &text)?;
        dialog::show(
            "--info",
            tr("Diagnostics saved.", "Журнал диагностики сохранён."),
        )?;
    }
    Ok(())
}
