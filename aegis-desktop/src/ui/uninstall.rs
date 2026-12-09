use super::{dialog, helper, language::tr, local};
use aegis_desktop::{action::Action, model::Status, Result};

pub fn run() -> Result<()> {
    if dialog::show("--question", tr("Uninstall Frivane and erase this device's enrollment? Ordinary networking will be restored.",
        "Удалить Frivane и регистрацию этого устройства? Обычная сеть будет восстановлена."))? {
        let status: Status = serde_json::from_str(&helper::call(Action::Uninstall, None, true)?)?;
        if status.invitation_consumed { local::consumed()?; }
        local::removed()?;
    }
    Ok(())
}
