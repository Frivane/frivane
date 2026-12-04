use super::helper;
use aegis_desktop::{action::Action, Result};

pub fn run() -> Result<()> {
    helper::call(Action::Connect, None, true)?;
    Ok(())
}
