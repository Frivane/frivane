//! Состав RPM и проект допуска. Сборщик использует только модуль payload.
//! admission оценивает уже собранные факты и пока не подключён к установке.
pub mod admission;
pub mod boot;
pub mod carrier;
pub mod client_policy;
pub mod coexistence;
pub mod command;
pub mod database;
pub mod lab_facts;
pub mod lab_guest;
pub mod lab_observe;
pub mod lab_payload;
pub mod nft_filter;
pub mod package;
pub mod payload;
pub mod rpm_header;
pub mod signature;
mod strict_json;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Format,
    Limit,
    Digest,
    Signature,
    Ownership,
    Lock,
    Changed,
    Boot,
    Firewall,
    Selinux,
    CloudInitPresent,
    CloudRebootRequired,
    OrdinaryBootRequired,
    Tool,
    Io,
    Interrupted,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "rpm_policy_{self:?}")
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}
pub type Result<T> = std::result::Result<T, Error>;

pub fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}
