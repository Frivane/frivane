//! The fixed product mode's bounded growth; adaptive remains opt-in.
use super::{WindowMode, STREAM_WINDOW_MAX};

pub(super) const FIXED_MAX: u32 = 256 * 1024;

pub(super) fn maximum(mode: WindowMode) -> u32 {
    match mode {
        WindowMode::Fixed => FIXED_MAX,
        WindowMode::Adaptive => STREAM_WINDOW_MAX,
    }
}

#[cfg(test)]
#[path = "stream_window_fixed_tests.rs"]
mod tests;
