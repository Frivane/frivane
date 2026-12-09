//! Explicit byte budget for short-lived outer TCP connections.
use serde::{Deserialize, Serialize};

/// Accounting for unique TCP stream bytes below TLS.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TcpRotationAccounting {
    #[default]
    Total,
    PerDirection,
}

/// The budget includes TLS and H2. TCP/IP headers and retransmissions are
/// outside this counter. Total accounting is the conservative default.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct TcpRotationSettings {
    pub enabled: bool,
    pub on_session_freeze: bool,
    pub byte_limit: usize,
    pub accounting: TcpRotationAccounting,
}

impl Default for TcpRotationSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            on_session_freeze: false,
            byte_limit: 12 * 1024,
            accounting: TcpRotationAccounting::Total,
        }
    }
}

impl TcpRotationSettings {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(10 * 1024..16 * 1024).contains(&self.byte_limit) {
            return Err("TCP rotation budget must be between 10240 and 16383 bytes");
        }
        Ok(())
    }

    /// The high bit distinguishes total accounting from the original
    /// directional protocol. Mismatched peers refuse OPEN before admission.
    pub fn negotiation_limit(&self) -> u32 {
        self.byte_limit as u32
            | if self.accounting == TcpRotationAccounting::Total {
                1 << 31
            } else {
                0
            }
    }

    /// Leave room for the original Chrome TLS handshake, certificate chain,
    /// fresh HPACK context and HTTP/2 control traffic. The wire guard remains
    /// authoritative if a peer's handshake or control traffic exceeds this.
    pub fn frame_bytes(&self) -> usize {
        let payload = self.byte_limit.saturating_sub(8 * 1024);
        match self.accounting {
            TcpRotationAccounting::Total => payload / 2,
            TcpRotationAccounting::PerDirection => payload,
        }
    }
}
