use super::{dialog, helper, language::tr, local};
use aegis_desktop::{action::Action, Result};
use std::path::Path;

pub fn run() -> Result<()> {
    if let Some(path) = dialog::file(true)? {
        let text = helper::call(Action::Diagnostics, None, true)?;
        local::save_diagnostics(Path::new(&path), &text)?;
        dialog::show(
            "--info",
            tr("Diagnostics saved.", "Журнал диагностики сохранён."),
        )?;
    }
    Ok(())
}
