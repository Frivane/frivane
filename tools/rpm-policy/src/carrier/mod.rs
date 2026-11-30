//! RPM client generation. The scriptlet calls this; it does not admit full mode.
mod cli;
mod evr;
mod machine;
#[cfg(target_os = "linux")]
mod store;
#[cfg(target_os = "linux")]
pub mod system;

pub use cli::parse;
pub use machine::{transition, Outcome, PackageId, Phase, Record, Request, Step};

pub const HELPER: &str = "/usr/lib/aegis/alma-carrier";
pub const STORE_PARENT: &str = "/var/lib/aegis-install";
pub const STORE_DIR: &str = "alma-carrier";

#[cfg(test)]
#[path = "logic_tests.rs"]
mod logic_tests;
