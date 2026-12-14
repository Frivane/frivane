#[cfg(unix)]
pub mod config;
#[cfg(unix)]
pub mod containment;
#[cfg(unix)]
pub mod controller;
#[cfg(unix)]
pub mod devices;
#[cfg(unix)]
pub mod dns;
#[cfg(unix)]
pub mod egress;
#[cfg(unix)]
pub mod fastpath;
#[cfg(unix)]
pub mod guard;
#[cfg(unix)]
pub mod inspect;
#[cfg(unix)]
pub mod policy;
#[cfg(unix)]
pub mod process;
#[cfg(unix)]
pub mod readiness;
#[cfg(unix)]
pub mod resolver_runtime;
#[cfg(unix)]
pub mod routing;
#[cfg(unix)]
pub mod system;
#[cfg(unix)]
pub mod timing;

/// Диагностика намеренно не содержит внешних строк и адресов.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error(pub &'static str);
pub type Result<T> = std::result::Result<T, Error>;

pub fn need(value: bool, reason: &'static str) -> Result<()> {
    if value {
        Ok(())
    } else {
        Err(Error(reason))
    }
}

pub fn json(raw: &str) -> Result<serde_json::Value> {
    serde_json::from_str(raw)
        .map_err(|_| Error("Invalid JSON in system response\nНекорректный JSON системного ответа"))
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Error {}
