//! Plans handed to the apply modules. `required_stack_patches` carries the
//! capability IDs of the fork patch registry (`AEGIS-PATCH:<fork>/<name>`,
//! v1.1b); an apply module refuses before the handshake when the linked
//! library does not declare one of them.

use crate::family::Transport;
use crate::preface::connection_preface;
use crate::schema::{HeadersPriority, PseudoHeader, QuicInitialPlan, QuicTransportPlan, TlsHello};

/// Prefix of a registered capability ID.
pub const PATCH_ID_PREFIX: &str = "AEGIS-PATCH:";
/// Prefix of a capability that is not registered yet; always refused.
pub const PENDING_PATCH_PREFIX: &str = "AEGIS-PATCH-PENDING:";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsPlan {
    pub transport: Transport,
    pub hello: TlsHello,
    pub carrier_alpn_http11: Vec<String>,
    pub carrier_alpn_h2: Vec<String>,
    pub required_stack_patches: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicPlan {
    pub hello: TlsHello,
    pub transport: QuicTransportPlan,
    pub initial: QuicInitialPlan,
    pub required_stack_patches: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct H2Plan {
    pub settings: Vec<(u16, u32)>,
    pub connection_window_increment: u32,
    pub stream_window_increment: Option<u32>,
    pub pseudo_header_order: [PseudoHeader; 4],
    /// v1.1a.
    pub first_stream_id: u32,
    /// Empty = this request kind is not measured; no order is imposed.
    pub header_order: Vec<String>,
    pub priority: Option<HeadersPriority>,
    pub required_stack_patches: Vec<String>,
}

impl H2Plan {
    pub fn connection_preface(&self) -> Vec<u8> {
        connection_preface(&self.settings, self.connection_window_increment)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpIdentity {
    pub user_agent: String,
    /// None = the carrier policy decides.
    pub accept: Option<String>,
    pub accept_language: Option<String>,
    pub accept_encoding: Option<String>,
    pub cache_control: Option<String>,
    /// sec-ch-ua*, sec-fetch-*, priority (Apple), te (Firefox), origin.
    pub extra_headers: Vec<(String, IdentityValue)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityValue {
    Fixed(String),
    /// Taken from the carrier request, e.g. origin.
    FromRequest,
}

/// `true` when every required capability is registered and declared by the
/// linked stacks. A pending or unknown ID is refused (fail closed).
pub fn stack_patches_satisfied(required: &[String], declared: &[&str]) -> bool {
    required
        .iter()
        .all(|id| id.starts_with(PATCH_ID_PREFIX) && declared.contains(&id.as_str()))
}
