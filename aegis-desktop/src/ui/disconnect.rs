use super::{dialog, helper, language::tr};
use aegis_desktop::{action::Action, Result};

pub fn run() -> Result<()> {
    if dialog::show("--question", tr("Disconnect? Network protection stays enabled; ordinary Internet access will be blocked.",
        "Отключить? Защита останется включённой; обычный доступ в Интернет будет заблокирован."))? {
        helper::call(Action::Disconnect, None, true)?;
    }
    Ok(())
}
