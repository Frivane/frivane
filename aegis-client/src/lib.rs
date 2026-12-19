//! Actual shared packet engine mechanics; OS capture and identity/renewal
//! admission remain independently owned by callers. No provider factory here.
extern crate self as aegis_client;
pub mod capture_lease_gate;
#[cfg(feature = "chrome-like-quic")]
pub mod chrome_enrolled_quic;
#[cfg(all(feature = "chrome-like-tls", any(unix, windows)))]
pub mod chrome_outer_tls;
pub mod device_bundle_profile;
pub mod device_signer;
pub mod endpoint_learner;
pub mod enrolled_quic_failure;
pub mod enrolled_udp_datagram;
pub mod exit_timezone;
#[cfg(feature = "browser-family-firefox")]
pub mod firefox_lab;
#[cfg(unix)]
pub mod flock_fork;
pub mod floor_invite;
pub mod floor_profile;
pub mod issuance_binding;
pub mod macos_relay_pins;
#[cfg(all(target_os = "macos", feature = "apple-native"))]
pub mod native_outer_tls;
pub mod observed_policy_ack;
pub mod online_ack_observation;
pub mod online_expectation;
pub mod online_renewal_monitor;
pub mod online_renewal_plan;
pub mod online_renewal_schedule;
pub mod online_session_observation;
#[cfg(test)]
mod own_server_wire_tests;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "android",
    windows
))]
pub mod packet_engine;
pub mod packet_engine_io;
pub mod policy_ack_binding;
pub mod policy_ack_exchange;
pub mod prepared_enrolled_quic;
pub mod prepared_outer_tls;
#[cfg(all(
    test,
    any(feature = "browser-family-firefox", feature = "chrome-like-quic")
))]
mod quic_first_flight_decode_tests;
pub mod vm_runtime;

pub mod protected_identity_file;
#[cfg(unix)]
pub mod protected_identity_store;
#[cfg(unix)]
pub mod protected_online_expectation;
pub mod public_profile_file;
#[cfg(feature = "chrome-like-quic")]
pub mod quic_driver;
pub mod relay_endpoint_policy;
pub mod relay_runtime_types;
pub mod relay_session_control;
pub mod routing_export;
pub mod runtime_errors;
pub mod session_expiry;
#[cfg(all(test, any(unix, windows)))]
mod tls_wire_claim_tests;
pub use packet_engine_io::{PacketIo, TunnelStats};

pub mod brain_state;
pub mod browser_profile_admission;
pub mod browser_transition_witness;
mod carrier_protection;
pub mod carrier_session;
pub mod connection;
pub mod credential_path_policy;
pub mod device_web_response;
pub mod ech_policy;
pub mod mimicry_runtime_surface;
pub mod research_control;
pub mod runtime_event_stream;
pub mod runtime_events;
pub mod runtime_paths;
pub mod tcp_rotation;
pub mod tls_record_split_research;

#[cfg(test)]
mod parser_fuzz;

pub mod own_fleet;
pub mod quic_v2_admission;

pub mod android_connection_guard;
pub mod android_import;
pub mod android_invite_preview;
#[cfg(target_os = "android")]
pub mod android_keystore;
pub mod android_qr;
#[cfg(unix)]
pub mod android_refusal_store;
pub mod android_routes;
pub mod android_screen;
pub mod android_split_tunnel;
pub mod device_certificate_status;
pub mod device_invite;
pub mod device_key_ops;
#[cfg(test)]
mod floor_profile_tests;
pub mod foreign_server;
#[cfg(unix)]
pub mod group_enrollment;

// Relay control boxes its startup future. Host builds define that helper in
// the binary. Android compiles the same relay into this library.
#[cfg(target_os = "android")]
#[path = "startup_frame.rs"]
mod startup_frame;
#[cfg(target_os = "android")]
pub(crate) use startup_frame::boxed_startup;

// The enrollment store and the relay session live in the binary's source
// files. The Android cdylib links this library, not that binary, so those
// files are compiled into the library on Android only. Host builds keep
// compiling them as the binary, which is where their tests already run.
// `#[path = "."]` keeps submodule lookup beside those files (`relay/secure.rs`,
// not `secure.rs`). The crate-root aliases preserve `crate::relay` and the
// other paths those files already use.
#[cfg(target_os = "android")]
#[path = "."]
mod android_sources {
    #![allow(dead_code, unused_imports)]
    pub(crate) mod device_bundle;
    pub(crate) mod device_enrollment;
    pub(crate) mod device_identity;
    pub(crate) mod flow_timing;
    #[path = "android_host_shims.rs"]
    pub(crate) mod host_shims;
    pub(crate) mod relay;
    pub(crate) mod socks5;
    pub(crate) mod socks_credentials;
}
#[cfg(target_os = "android")]
use android_sources::host_shims::{device_renewal, ingress};
#[cfg(target_os = "android")]
use android_sources::{
    device_bundle, device_enrollment, device_identity, flow_timing, relay, socks5,
    socks_credentials,
};
#[cfg(target_os = "android")]
pub mod android_protect;
#[cfg(target_os = "android")]
pub mod android_session;
