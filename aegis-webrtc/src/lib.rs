//! Real ICE/DTLS/SCTP carrier for an existing inner TLS device channel.
//!
//! Owned signaling admission is an additional gate, never device authentication.
//! This crate does not implement Tor Snowflake or media/codec substitution.

mod chrome_carrier;
mod chrome_profile_binding;
mod endpoint;
mod policy;
pub mod runtime_settings;
#[cfg(feature = "sfu-media-vp8")]
pub mod sfu_livekit;
pub mod sfu_media;
#[cfg(feature = "sfu-media-vp8")]
pub mod sfu_peer;
pub mod sfu_signal_codec;
pub mod sfu_simulcast;
// Only the VP8 media path (sfu_peer, sfu_vp8) sends RTP; without the feature
// the module is dead code and the Windows Clippy job (-D warnings) refuses it.
#[cfg(feature = "sfu-media-vp8")]
mod chrome_rtp;
#[cfg(feature = "sfu-media-vp8")]
mod sfu_feedback;
#[cfg(feature = "sfu-media-vp8")]
mod sfu_rtp;
#[cfg(feature = "sfu-media-vp8")]
pub mod sfu_vp8;
mod signaling;
mod stream;

pub use chrome_carrier::{
    append_chrome_signal_request_line, append_chrome_websocket_headers,
    append_chrome_websocket_headers_for_profile, append_chrome_websocket_headers_for_selection,
    chrome_permessage_deflate_negotiated, chrome_signal_request_line_len,
};
pub use chrome_profile_binding::{admit_d6_profile_selection, with_admitted_d6_profile};
pub use endpoint::{
    accept, accept_for_profile, connect, connect_for_profile, Cancellation, CarrierConfig,
};
pub use policy::{IcePolicy, PathEvidence, TurnServer};
#[cfg(feature = "sfu-media-vp8")]
pub use sfu_rtp::{PacedFrame, RtpStreamIdentity, Vp8RtpSender};
pub use signaling::{
    begin_media_device_v2, AdmissionKey, BrokerLimits, MediaDeviceAuthorization, MediaDeviceLease,
    MediaGrantIssuer, Operation, OwnedBroker, Role, SessionId, Signal, Signaling, SignalingReply,
    SignalingRequest, TlsSignalingClient,
};
pub use stream::WebRtcStream;

/// Errors intentionally omit SDP, ICE addresses, credentials and upstream text.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("WebRTC configuration rejected")]
    Configuration,
    #[error("signaling admission refused")]
    Admission,
    #[error("signaling capacity exhausted")]
    Capacity,
    #[error("signaling session unavailable")]
    Session,
    #[error("WebRTC deadline exceeded")]
    Deadline,
    #[error("WebRTC operation cancelled")]
    Cancelled,
    #[error("WebRTC carrier negotiation failed")]
    Negotiation,
    #[error("WebRTC data channel contract rejected")]
    Channel,
    #[error("WebRTC selected path rejected")]
    Path,
    #[error("bounded signaling protocol rejected")]
    Signaling,
    #[error("SFU media session adapter is not implemented")]
    UnsupportedSfu,
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod chrome_dtls_reference;
#[cfg(all(test, feature = "sfu-media-vp8"))]
mod sfu_rtp_identity_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod pq_audit_tests;

#[cfg(all(test, feature = "sfu-media-vp8", target_os = "linux"))]
mod sfu_host_candidates_tests;
