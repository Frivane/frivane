//! Chromium-family browser profiles (Chrome, Edge and Opera).

pub mod base;
pub mod chrome;

mod capture;
pub mod edge;
pub mod opera;
mod wire;

pub use capture::{parse, profile_content_id};
pub use wire::{connection_preface, decode_hex, record_extensions};
