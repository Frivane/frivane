//! Exercise the actual production source without rebuilding unrelated native
//! ingress/TLS backends. Full product CI remains required before merging.

// The product files name their siblings through `super::`, so they are mounted
// under one parent, as in aegis-client's relay.rs. The directory `#[path]`
// keeps nested modules (identity/android.rs, identity/tests.rs) where the
// product build finds them. Nothing here is a stand-in: the two authority
// helpers are the client library's own, exactly as relay.rs re-exports them.
#[allow(dead_code)]
#[path = "../../../aegis-client/src/relay"]
mod relay {
    mod identity;
    // policy.rs pauses through pacing_timer and paces bulk uploads with
    // uplink_pace, both its siblings in relay.rs.
    mod pacing_timer;
    mod policy;
    mod request_shape;
    mod uplink_pace;

    use aegis_client::relay_endpoint_policy::{format_authority_host, relay_transport_authority};
    use request_shape::{
        apply_grpc_request_shape_headers, apply_masque_request_shape_headers,
        apply_websocket_request_shape_headers,
    };
}

#[allow(dead_code)]
#[path = "../../measure/src/traffic_shape.rs"]
mod traffic_shape;
