//! Browser-profile building blocks shared by every browser family: the
//! family-neutral schema (interface v1 with v1.1, v1.1a and v1.1b), plans,
//! the `FamilyRules` trait, stock limits, TLS code points and the HTTP/2
//! connection preface, and the schema 2 parser (`parse_profile`). No family
//! rules and no FFI live here.

pub mod codepoints;
pub mod family;
pub mod limits;
pub mod parse;
pub mod plan;
pub mod preface;
pub mod schema;

pub use codepoints::*;
pub use family::*;
pub use parse::parse_profile;
pub use plan::*;
pub use schema::*;

#[cfg(test)]
mod parse_tests;
