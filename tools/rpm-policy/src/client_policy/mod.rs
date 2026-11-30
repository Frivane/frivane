//! Reviewed client domain. The carrier installs and removes this module.
mod argv;
mod decide;
mod listing;
mod text;

#[cfg(target_os = "linux")]
pub mod host;

pub use argv::{firewalld_remains_argv, parse, PolicyRequest};
pub use decide::{decide, Action, Facts, Verdict, MODULE, PRIORITY};
pub use listing::parse_modules;
pub use text::{review, SOURCE};

#[cfg(test)]
#[path = "argv_tests.rs"]
mod argv_tests;
#[cfg(test)]
#[path = "decide_tests.rs"]
mod decide_tests;
#[cfg(test)]
#[path = "text_tests.rs"]
mod text_tests;
