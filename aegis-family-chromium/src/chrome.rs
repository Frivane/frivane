//! Chrome profile schema version 1: types, TOML parsing and the checked-in
//! Chrome 157 data (moved unchanged from `aegis-chrome-profile`), plus the
//! lossless conversion to the family-neutral profile and the Chrome
//! `FamilyRules` (step E1).

mod convert;
mod data;
mod parse;
mod rules;
mod schema;

pub use convert::{to_browser_profile, to_chrome_profile};
pub use rules::*;

pub use data::*;
pub use parse::*;
pub use schema::*;

#[cfg(test)]
mod parse_tests;

#[cfg(test)]
mod parser_fuzz;

#[cfg(test)]
mod rules_tests;
