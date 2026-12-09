//! Bounded, process-local freeze memory for subsequent web-response sessions.
use aegis_core::{signals::FailSignal, tcp_rotation::TcpRotationSettings};
use std::{
    collections::VecDeque,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

const MEMORY_TTL: Duration = Duration::from_secs(600);
const MAX_ROUTES: usize = 32;
type Memory = VecDeque<(String, Instant)>;
static FREEZES: OnceLock<Mutex<Memory>> = OnceLock::new();

fn remember(memory: &mut Memory, authority: &str, now: Instant) {
    memory.retain(|(name, at)| name != authority && now.duration_since(*at) < MEMORY_TTL);
    if memory.len() == MAX_ROUTES {
        memory.pop_front();
    }
    memory.push_back((authority.to_owned(), now));
}

/// Record only the byte-threshold freeze signal, never small empty requests,
/// synthetic probes, timeouts, resets, target refusals or successful sessions.
pub fn observe(authority: &str, signal: &FailSignal) {
    if !matches!(signal, FailSignal::SessionFreeze { bytes_before_stall } if *bytes_before_stall >= 16384)
    {
        return;
    }
    if let Ok(mut memory) = FREEZES.get_or_init(|| Mutex::new(Memory::new())).lock() {
        remember(&mut memory, authority, Instant::now());
    }
}

/// Does not alter an already-open stream, replay a target open, change TLS
/// policy or add an unsigned ingress. State expires and is never persisted.
pub fn effective(authority: &str, configured: &TcpRotationSettings) -> TcpRotationSettings {
    let mut result = configured.clone();
    if !result.enabled && result.on_session_freeze {
        let now = Instant::now();
        if let Ok(mut memory) = FREEZES.get_or_init(|| Mutex::new(Memory::new())).lock() {
            memory.retain(|(_, at)| now.duration_since(*at) < MEMORY_TTL);
            result.enabled = memory.iter().any(|(name, _)| name == authority);
        }
    }
    result
}

#[cfg(test)]
#[path = "tcp_rotation_tests.rs"]
mod tests;
