//! Shared schema limits: what the stock stacks (AWS-LC with the Chrome patch,
//! vendored h2 and quinn without family options) can express. A family whose
//! plan declares the matching fork capability in `required_stack_patches`
//! may lift a limit in its own `validate`; everyone else is refused here.

use crate::schema::{
    BrowserProfile, CertCompression, CipherSupport, EchGreasePlan, ExtensionOrder, Param, TlsHello,
    STOCK_PSEUDO_HEADER_ORDER,
};

/// Names of the stock limits a profile exceeds; empty = expressible on the
/// stock stacks.
pub fn stock_violations(p: &BrowserProfile) -> Vec<&'static str> {
    let mut out = Vec::new();
    hello_violations(&p.tls.hello, &mut out);
    hello_violations(&p.quic.hello, &mut out);
    let h2 = &p.http2;
    if h2.settings.iter().any(|(id, _)| !(1..=6).contains(id)) {
        out.push("http2_settings_id_outside_1_6");
    }
    if h2.stream_window_increment.is_some() {
        out.push("http2_stream_window_increment");
    }
    if h2.pseudo_header_order != STOCK_PSEUDO_HEADER_ORDER {
        out.push("http2_pseudo_header_order");
    }
    if h2.first_stream_id != 1 {
        out.push("http2_first_stream_id");
    }
    let tp = &p.quic.transport;
    if !tp.extra.is_empty() || !tp.extra_tail.is_empty() {
        out.push("quic_extra_transport_parameters");
    }
    if matches!(tp.min_ack_delay, Param::Value(_))
        || matches!(tp.active_connection_id_limit, Param::Value(_))
        || matches!(tp.max_udp_payload_size, Param::Value(_))
        || matches!(tp.google_initial_rtt, Param::Value(_))
    {
        out.push("quic_transport_value_not_written_by_stack");
    }
    out
}

fn hello_violations(hello: &TlsHello, out: &mut Vec<&'static str>) {
    if matches!(
        hello.extension_order,
        ExtensionOrder::Fixed(_) | ExtensionOrder::PermuteWithFixedTail(_)
    ) {
        out.push("tls_extension_order");
    }
    if hello.key_shares.len() > 2 {
        out.push("tls_more_than_two_key_shares");
    }
    if hello.x25519_shared_with_hybrid == Some(true) {
        out.push("tls_shared_x25519_key_share");
    }
    if hello
        .tls12_ciphers
        .iter()
        .any(|entry| entry.support == CipherSupport::AdvertiseOnly)
    {
        out.push("tls_advertise_only_cipher");
    }
    if !hello.advertise_only_groups.is_empty() {
        out.push("tls_advertise_only_group");
    }
    if hello
        .signature_algorithms_wire
        .as_ref()
        .is_some_and(|wire| *wire != hello.signature_algorithms)
    {
        out.push("tls_wire_signature_algorithms");
    }
    if hello.record_size_limit.is_some() {
        out.push("tls_record_size_limit");
    }
    if !hello.delegated_credentials.is_empty() {
        out.push("tls_delegated_credentials");
    }
    if hello
        .cert_compression
        .iter()
        .any(|method| *method != CertCompression::Brotli)
    {
        out.push("tls_cert_compression_other_than_brotli");
    }
    if matches!(hello.ech_grease, EchGreasePlan::Explicit { .. }) {
        out.push("tls_explicit_ech_grease");
    }
}
