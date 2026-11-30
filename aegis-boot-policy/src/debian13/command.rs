//! Общий узкий CLI API. Он не выдаёт разрешения runtime и не публикует initrd.
use super::error::{refuse, Result};

pub const PROTOCOL: &str = "aegis-debian13-qualification-v2";

pub struct Output {
    pub bytes: Vec<u8>,
    pub binary: bool,
}

#[cfg(target_os = "linux")]
#[path = "command_linux.rs"]
mod linux;

/// Фиксированный разбор без переменных среды, shell и пользовательского --root.
pub fn run(arguments: &[String]) -> Result<Output> {
    if arguments == ["version"] {
        return Ok(Output {
            bytes: format!("{PROTOCOL}\n").into_bytes(),
            binary: false,
        });
    }
    #[cfg(target_os = "linux")]
    {
        linux::run(arguments)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(refuse("unsupported_platform"))
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn json(value: &impl serde::Serialize) -> Result<Output> {
    let mut bytes = serde_json::to_vec(value).map_err(|_| refuse("receipt_encoding"))?;
    bytes.push(b'\n');
    Ok(Output {
        bytes,
        binary: false,
    })
}
