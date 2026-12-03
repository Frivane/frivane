use super::{dialog, language::tr, setup};
use aegis_desktop::Result;
use std::path::Path;

pub fn run() -> Result<()> {
    if !dialog::show("--question", tr(
        "AEGIS will prepare boot-time network protection and ask you to restart the computer. Continue?",
        "AEGIS подготовит защиту сети при загрузке и попросит перезагрузить компьютер. Продолжить?"))? { return Ok(()); }
    if let Some(path) = dialog::file(false)? {
        setup::join(Path::new(&path), true)?;
    }
    Ok(())
}
