use aegis_client::mimicry_runtime_surface::add_runtime_baseline_mimicry_fields_compact;
use aegis_core::{RelaySettings, TunnelTransportFamily, WireMimicryMode};
use serde_json::Value;
use std::net::SocketAddr;

use super::policy::{self, SurfaceBias};
use aegis_core::mimicry::StackProfileId;

#[derive(Clone, Copy, Debug)]
pub(crate) struct RelayMimicryContext {
    pub target_addr: SocketAddr,
    pub stack_profile: Option<StackProfileId>,
    pub wire_mode: WireMimicryMode,
    /// Brain-derived bias for surface profile selection. `SurfaceBias`
    /// defaults to neutral, in which case the behavior matches pre-2.5
    /// deterministic mod-of-seed surface picking. A non-neutral bias is
    /// produced by `direct.rs` from the current session's `BrainAdvisory`
    /// and routes through `build_session_profile_with_brain_bias`.
    pub surface_bias: SurfaceBias,
}

pub(super) fn maybe_add_runtime_mimicry_fields(
    fields: &mut Value,
    mimicry_context: Option<RelayMimicryContext>,
) {
    let Some(context) = mimicry_context else {
        return;
    };
    add_runtime_baseline_mimicry_fields_compact(
        fields,
        context.stack_profile,
        context.wire_mode,
        context.target_addr,
    );
}

pub(super) fn maybe_add_relay_surface_fields(
    fields: &mut Value,
    profile: Option<&policy::RelaySessionProfile>,
    settings: &RelaySettings,
) {
    let Some(profile) = profile else {
        return;
    };
    let Some(map) = fields.as_object_mut() else {
        return;
    };
    map.insert(
        "relay_surface_profile_id".into(),
        Value::String(profile.profile_id.to_string()),
    );
    map.insert(
        "relay_surface_websocket_path".into(),
        Value::String(profile.websocket_path.clone()),
    );
    map.insert(
        "relay_surface_grpc_path".into(),
        Value::String(profile.grpc_path.clone()),
    );
    map.insert(
        "relay_surface_masque_path".into(),
        Value::String(profile.masque_path.clone()),
    );
    map.insert(
        "relay_surface_accept_language".into(),
        profile
            .accept_language_header
            .map(|value| Value::String(value.to_string()))
            .unwrap_or(Value::Null),
    );
    map.insert(
        "relay_surface_cache_control".into(),
        profile
            .cache_control_header
            .map(|value| Value::String(value.to_string()))
            .unwrap_or(Value::Null),
    );
    map.insert(
        "relay_surface_websocket_origin".into(),
        profile
            .websocket_origin_header
            .as_ref()
            .map(|value| Value::String(value.clone()))
            .unwrap_or(Value::Null),
    );
    map.insert(
        "relay_surface_grpc_accept_encoding".into(),
        profile
            .grpc_accept_encoding_header
            .map(|value| Value::String(value.to_string()))
            .unwrap_or(Value::Null),
    );
    map.insert(
        "relay_surface_grpc_encoding".into(),
        profile
            .grpc_encoding_header
            .map(|value| Value::String(value.to_string()))
            .unwrap_or(Value::Null),
    );
    map.insert(
        "relay_surface_grpc_timeout".into(),
        profile
            .grpc_timeout_header
            .map(|value| Value::String(value.to_string()))
            .unwrap_or(Value::Null),
    );
    map.insert(
        "relay_surface_grpc_message_type".into(),
        profile
            .grpc_message_type_header
            .map(|value| Value::String(value.to_string()))
            .unwrap_or(Value::Null),
    );
    map.insert(
        "relay_surface_masque_alt_used".into(),
        profile
            .masque_alt_used_header
            .as_ref()
            .map(|value| Value::String(value.clone()))
            .unwrap_or(Value::Null),
    );
    map.insert(
        "relay_surface_write_chunk_size".into(),
        Value::from(profile.write_chunk_size as u64),
    );
    map.insert(
        "relay_surface_inter_chunk_delay_ms".into(),
        Value::from(profile.inter_chunk_delay_ms),
    );
    // Emit the surface profile's distribution bounds alongside the sampled
    // scalars. This proves on the wire-event timeline that two sessions
    // landing on the same profile carried different sampled instances, and
    // that the per-chunk jitter window was non-zero where declared.
    let (chunk_min, chunk_max) = profile.surface_chunk_size_range;
    map.insert(
        "relay_surface_write_chunk_size_range_min".into(),
        Value::from(chunk_min as u64),
    );
    map.insert(
        "relay_surface_write_chunk_size_range_max".into(),
        Value::from(chunk_max as u64),
    );
    let (delay_min, delay_max) = profile.surface_delay_ms_range;
    map.insert(
        "relay_surface_inter_chunk_delay_ms_range_min".into(),
        Value::from(delay_min),
    );
    map.insert(
        "relay_surface_inter_chunk_delay_ms_range_max".into(),
        Value::from(delay_max),
    );
    map.insert(
        "relay_surface_inter_chunk_jitter_ms_window".into(),
        Value::from(profile.inter_chunk_jitter_ms_window),
    );
    // Phase 2.5: emitted so closed-loop adaptation is observable in
    // evidence — when a Brain-supplied SurfaceBias materially changes the
    // surface selection (i.e. the weighted picker landed on a different
    // family than the neutral mod-of-seed default would have), this flag
    // marks it on the relay_session_started event.
    map.insert(
        "relay_surface_bias_applied".into(),
        Value::from(profile.surface_bias_applied),
    );
    // Phase 5 Phase 2: padding-as-split policy. `padding_probability_milli`
    // is the per-write per-mille chance a chunk is split into two TLS
    // records; `padding_split_ratio_milli_range` bounds the ratio used.
    // Emitting both lets evidence captures show which sessions had
    // packet-size-widening enabled and at what intensity.
    map.insert(
        "relay_surface_padding_probability_milli".into(),
        Value::from(profile.padding_probability_milli),
    );
    let (pad_lo, pad_hi) = profile.padding_split_ratio_milli_range;
    map.insert(
        "relay_surface_padding_split_ratio_milli_range_min".into(),
        Value::from(pad_lo),
    );
    map.insert(
        "relay_surface_padding_split_ratio_milli_range_max".into(),
        Value::from(pad_hi),
    );
    map.insert(
        "relay_surface_tls_profile_target_class".into(),
        profile
            .tls_profile_target_class
            .as_ref()
            .map(|value| Value::String(value.clone()))
            .unwrap_or(Value::Null),
    );
    map.insert(
        "relay_surface_tls_profile_target_alpn".into(),
        profile
            .tls_profile_target_class
            .as_deref()
            .and_then(|target| {
                aegis_chrome_profile::profile_for_selection(settings.browser_profile_id.as_deref())
                    .ok()
                    .map(|browser| tls_profile_target_alpn_value_for_profile(browser, target))
            })
            .unwrap_or(Value::Null),
    );
}

pub(super) fn tls_profile_target_alpn_value_for_profile(
    profile: &aegis_chrome_profile::ChromeProfile,
    target_class: &str,
) -> Value {
    let values = match target_class {
        "legacy_tls" => match profile.tls.carrier_http11_offer() {
            Some(offer) => offer.to_vec(),
            None => return Value::Null,
        },
        "https_ws" => profile.tls.alpn_h2_http11.clone(),
        "grpc_stream" => match profile.tls.carrier_h2_offer() {
            Some(offer) => offer.to_vec(),
            None => return Value::Null,
        },
        // MASQUE offers the profile's QUIC ALPN. `masque` stays beside it
        // because the relay template advertises that extra protocol.
        "masque_derived" => {
            let mut values = profile.quic.alpn.clone();
            values.push("masque".to_string());
            values
        }
        _ => Vec::new(),
    };
    Value::Array(values.into_iter().map(Value::String).collect())
}

pub(super) fn chrome_h2_http11_alpn_for_settings(
    settings: &RelaySettings,
) -> anyhow::Result<Vec<Vec<u8>>> {
    let profile =
        aegis_chrome_profile::profile_for_selection(settings.browser_profile_id.as_deref())
            .map_err(anyhow::Error::msg)?;
    Ok(profile.tls.wire(&profile.tls.alpn_h2_http11))
}

/// HTTP/2 client whose SETTINGS, order and connection window come from the
/// Chrome profile. The default h2 window is 65535, so the connection
/// WINDOW_UPDATE increment is `target - 65535`.
#[cfg(test)]
pub(super) fn chrome_like_h2_builder() -> h2::client::Builder {
    chrome_like_h2_builder_with_priority(true)
}

/// Select the same catalog entry as the outer connector before the H2
/// preface. The legacy no-argument helper remains for unsigned sessions.
pub(super) fn chrome_like_h2_builder_for_settings(
    settings: &RelaySettings,
) -> anyhow::Result<h2::client::Builder> {
    chrome_like_h2_builder_with_priority_for_settings(settings, true)
}

/// Extended CONNECT has no measured Chrome HEADERS weight. Fetch POST keeps
/// the profile weight. This handshake uses the same SETTINGS and window and
/// does not set the PRIORITY flag.
#[cfg(test)]
pub(super) fn chrome_like_h2_extended_connect_builder() -> h2::client::Builder {
    chrome_like_h2_builder_with_priority(false)
}

pub(super) fn chrome_like_h2_extended_connect_builder_for_settings(
    settings: &RelaySettings,
) -> anyhow::Result<h2::client::Builder> {
    chrome_like_h2_builder_with_priority_for_settings(settings, false)
}

fn chrome_like_h2_builder_with_priority_for_settings(
    settings: &RelaySettings,
    priority: bool,
) -> anyhow::Result<h2::client::Builder> {
    let profile =
        aegis_chrome_profile::profile_for_selection(settings.browser_profile_id.as_deref())
            .map_err(anyhow::Error::msg)?;
    Ok(aegis_client::prepared_outer_tls::chrome_like_h2_builder_for(profile, priority))
}

#[cfg(test)]
fn chrome_like_h2_builder_with_priority(priority: bool) -> h2::client::Builder {
    aegis_client::prepared_outer_tls::chrome_like_h2_builder(priority)
}

/// ALPN offered by the explicit legacy framed-stream transport. Its encrypted
/// payload is AEGIS frames rather than HTTP; offering `http/1.1` does not prove
/// HTTP-like camouflage or browser equivalence.
pub(super) fn legacy_tls_wire_alpn(
    _profile: &policy::RelaySessionProfile,
    browser: &aegis_chrome_profile::ChromeProfile,
) -> Option<&'static [u8]> {
    browser.tls.carrier_http11_offer().map(|_| &b"http/1.1"[..])
}

/// A signed browser selection must not silently drop the legacy TLS offer
/// when its measured ALPN list cannot be represented by this adapter.
pub(super) fn checked_legacy_tls_wire_alpn(
    surface: &policy::RelaySessionProfile,
    browser: &aegis_chrome_profile::ChromeProfile,
    signed_browser_id: bool,
) -> anyhow::Result<Option<&'static [u8]>> {
    let alpn = legacy_tls_wire_alpn(surface, browser);
    anyhow::ensure!(
        !signed_browser_id || alpn.is_some(),
        "selected browser legacy TLS ALPN is unsupported"
    );
    Ok(alpn)
}

/// Report the adapter's offered ALPN list, not an observed negotiated protocol.
pub(super) fn maybe_add_tls_wire_adapter_fields(
    fields: &mut Value,
    family: TunnelTransportFamily,
    profile: Option<&policy::RelaySessionProfile>,
    settings: &RelaySettings,
) {
    let Ok(browser) =
        aegis_chrome_profile::profile_for_selection(settings.browser_profile_id.as_deref())
    else {
        if let Some(map) = fields.as_object_mut() {
            map.insert(
                "relay_surface_tls_wire_adapter".into(),
                Value::String("unsupported_browser_profile".into()),
            );
            map.insert("relay_surface_tls_wire_alpn".into(), Value::Null);
            map.insert(
                "relay_surface_tls_wire_alpn_semantics".into(),
                Value::String("unavailable".into()),
            );
        }
        return;
    };
    add_tls_wire_adapter_fields_for_profile(
        fields,
        family,
        profile,
        browser,
        settings.browser_profile_id.is_some(),
    );
}

fn add_tls_wire_adapter_fields_for_profile(
    fields: &mut Value,
    family: TunnelTransportFamily,
    profile: Option<&policy::RelaySessionProfile>,
    chrome: &aegis_chrome_profile::ChromeProfile,
    signed_browser_id: bool,
) {
    let Some(map) = fields.as_object_mut() else {
        return;
    };
    let unsupported_policy = match family {
        TunnelTransportFamily::LegacyTls => {
            signed_browser_id && chrome.tls.carrier_http11_offer().is_none()
        }
        TunnelTransportFamily::GrpcStream | TunnelTransportFamily::GrpcDatagram => {
            chrome.tls.carrier_h2_offer().is_none()
        }
        _ => false,
    };
    if unsupported_policy {
        map.insert(
            "relay_surface_tls_wire_adapter".into(),
            Value::String("unsupported_browser_profile_alpn".into()),
        );
        map.insert("relay_surface_tls_wire_alpn".into(), Value::Null);
        map.insert(
            "relay_surface_tls_wire_alpn_semantics".into(),
            Value::String("unavailable".into()),
        );
        return;
    }
    let h2 = chrome.tls.alpn_h2.clone();
    let h2_http11 = chrome.tls.alpn_h2_http11.clone();
    let http11 = chrome.tls.alpn_http11.clone();
    let h3 = chrome.quic.alpn.clone();
    let (adapter, alpn): (&str, Vec<String>) = match family {
        TunnelTransportFamily::LegacyTls => {
            if profile
                .and_then(|surface| legacy_tls_wire_alpn(surface, chrome))
                .is_some()
            {
                ("legacy_tls_target_http11", http11)
            } else {
                ("legacy_tls_default", Vec::new())
            }
        }
        TunnelTransportFamily::HttpsWs => ("websocket_h2_extended_connect_offer", h2_http11),
        TunnelTransportFamily::GrpcStream => ("grpc_h2_fixed", h2.clone()),
        TunnelTransportFamily::GrpcDatagram => ("grpc_datagram_h2_fixed", h2),
        TunnelTransportFamily::MasqueDerived => ("masque_h3_fixed", h3),
    };
    map.insert(
        "relay_surface_tls_wire_adapter".into(),
        Value::String(adapter.to_string()),
    );
    map.insert(
        "relay_surface_tls_wire_alpn".into(),
        Value::Array(alpn.into_iter().map(Value::String).collect()),
    );
    map.insert(
        "relay_surface_tls_wire_alpn_semantics".into(),
        Value::String("offered".into()),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn websocket_adapter_reports_offered_h2_and_http11() {
        let mut fields = serde_json::json!({});
        maybe_add_tls_wire_adapter_fields(
            &mut fields,
            TunnelTransportFamily::HttpsWs,
            None,
            &RelaySettings::default(),
        );

        assert_eq!(
            fields["relay_surface_tls_wire_adapter"],
            "websocket_h2_extended_connect_offer"
        );
        assert_eq!(
            fields["relay_surface_tls_wire_alpn"],
            serde_json::json!(["h2", "http/1.1"])
        );
        assert_eq!(fields["relay_surface_tls_wire_alpn_semantics"], "offered");
    }

    #[test]
    fn synthetic_second_profile_changes_reported_alpn() {
        let mut second = aegis_chrome_profile::chrome_stable().clone();
        second.tls.alpn_h2_http11 = vec!["h2-second".into(), "http/1.1".into()];
        second.quic.alpn = vec!["h3-second".into()];

        assert_eq!(
            tls_profile_target_alpn_value_for_profile(&second, "https_ws"),
            serde_json::json!(["h2-second", "http/1.1"])
        );
        assert_eq!(
            tls_profile_target_alpn_value_for_profile(&second, "masque_derived"),
            serde_json::json!(["h3-second", "masque"])
        );

        let mut fields = serde_json::json!({});
        add_tls_wire_adapter_fields_for_profile(
            &mut fields,
            TunnelTransportFamily::HttpsWs,
            None,
            &second,
            false,
        );
        assert_eq!(
            fields["relay_surface_tls_wire_alpn"],
            serde_json::json!(["h2-second", "http/1.1"])
        );
    }

    #[test]
    fn unsupported_browser_id_does_not_report_chrome_157_alpn() {
        let settings = RelaySettings {
            browser_profile_id: Some("chrome-158.0.8127.18-unqualified".into()),
            ..RelaySettings::default()
        };
        let mut fields = serde_json::json!({});
        maybe_add_tls_wire_adapter_fields(
            &mut fields,
            TunnelTransportFamily::HttpsWs,
            None,
            &settings,
        );
        assert!(fields["relay_surface_tls_wire_alpn"].is_null());
        assert_eq!(
            fields["relay_surface_tls_wire_alpn_semantics"],
            "unavailable"
        );
    }

    #[test]
    fn signed_unrepresentable_legacy_alpn_is_not_reported_as_offered() {
        let mut second = aegis_chrome_profile::chrome_stable().clone();
        second.tls.alpn_http11 = vec!["h2".into()];
        let mut fields = serde_json::json!({});
        add_tls_wire_adapter_fields_for_profile(
            &mut fields,
            TunnelTransportFamily::LegacyTls,
            None,
            &second,
            true,
        );
        assert_eq!(
            fields["relay_surface_tls_wire_adapter"],
            "unsupported_browser_profile_alpn"
        );
        assert!(fields["relay_surface_tls_wire_alpn"].is_null());
        assert_eq!(
            fields["relay_surface_tls_wire_alpn_semantics"],
            "unavailable"
        );
    }

    #[test]
    fn grpc_carrier_policy_mismatch_is_never_reported_as_offered() {
        let mut changed = aegis_chrome_profile::chrome_stable().clone();
        assert_eq!(
            tls_profile_target_alpn_value_for_profile(&changed, "grpc_stream"),
            serde_json::json!(["h2"])
        );
        changed.tls.alpn_h2.push("http/1.1".into());
        assert!(tls_profile_target_alpn_value_for_profile(&changed, "grpc_stream").is_null());
        let mut fields = serde_json::json!({});
        add_tls_wire_adapter_fields_for_profile(
            &mut fields,
            TunnelTransportFamily::GrpcStream,
            None,
            &changed,
            true,
        );
        assert!(fields["relay_surface_tls_wire_alpn"].is_null());
        assert_eq!(
            fields["relay_surface_tls_wire_alpn_semantics"],
            "unavailable"
        );
    }

    #[tokio::test]
    async fn h2_preface_matches_the_profile_fixture() {
        use tokio::io::AsyncReadExt;

        let expected = aegis_chrome_profile::chrome_stable().http2_preface();
        let (client, mut server) = tokio::io::duplex(16 * 1024);
        let drive = tokio::spawn(async move {
            let (send, mut connection) = chrome_like_h2_builder()
                .handshake::<_, bytes::Bytes>(client)
                .await
                .expect("h2 handshake");
            let _ =
                tokio::time::timeout(std::time::Duration::from_millis(300), &mut connection).await;
            drop(send);
        });
        let mut got = Vec::new();
        let mut buf = [0u8; 256];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while got.len() < expected.len() && tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(std::time::Duration::from_millis(300), server.read(&mut buf))
                .await
            {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
                _ => break,
            }
        }
        let _ = drive.await;
        assert!(
            got.starts_with(&expected),
            "HTTP/2 preface diverged from the profile: {:02x?}",
            got
        );
    }

    #[tokio::test]
    async fn h2_headers_priority_matches_the_profile() {
        let profile = aegis_chrome_profile::chrome_stable();
        let priority = profile
            .http2
            .headers_priority
            .clone()
            .expect("profile records HEADERS priority");
        let mut word = priority.dependency;
        if priority.exclusive {
            word |= 0x8000_0000;
        }
        let mut prefix = word.to_be_bytes().to_vec();
        prefix.push(priority.weight);
        assert_eq!(priority.weight, 219, "fetch POST wire octet, netlog 220");
        assert_headers_priority(
            chrome_like_h2_builder(),
            profile.http2_preface().len(),
            Some(&prefix),
        )
        .await;
    }

    /// A builder value other than the profile must appear on the wire. This
    /// fails while HEADERS priority is a constant inside h2.
    #[tokio::test]
    async fn h2_headers_priority_uses_the_builder_value() {
        let preface = aegis_chrome_profile::chrome_stable().http2_preface();
        let mut builder = chrome_like_h2_builder();
        builder.headers_priority(0, 200, true);
        let mut prefix = 0x8000_0000u32.to_be_bytes().to_vec();
        prefix.push(200);
        assert_headers_priority(builder, preface.len(), Some(&prefix)).await;
    }

    /// Extended CONNECT has no measured Chrome weight, so that handshake
    /// writes no PRIORITY flag. Fetch POST still uses the profile weight.
    #[tokio::test]
    async fn extended_connect_builder_writes_no_headers_priority() {
        let preface = aegis_chrome_profile::chrome_stable().http2_preface();
        assert_headers_priority(
            chrome_like_h2_extended_connect_builder(),
            preface.len(),
            None,
        )
        .await;
    }

    /// The secure WebSocket carrier is RFC 8441 extended CONNECT as well. It
    /// used the fetch POST builder and wrote weight 219 on its CONNECT.
    #[tokio::test]
    async fn secure_websocket_carrier_writes_no_headers_priority() {
        let preface = aegis_chrome_profile::chrome_stable().http2_preface();
        assert_headers_priority(
            super::super::secure::secure_ws_h2_builder(),
            preface.len(),
            None,
        )
        .await;
    }

    /// The gRPC secure carrier sends Chrome's SETTINGS and connection window.
    #[tokio::test]
    async fn secure_grpc_carrier_preface_is_the_chrome_window() {
        use tokio::io::AsyncReadExt;

        let source = include_str!("secure.rs");
        let outer_at = source.find("async fn outer_grpc").expect("outer_grpc");
        let outer_end = source[outer_at..]
            .find("pub(super) fn carrier_h2_builder")
            .map(|at| outer_at + at)
            .expect("carrier_h2_builder");
        let outer = &source[outer_at..outer_end];
        assert!(
            outer.contains("establish_shared("),
            "outer_grpc must open the pooled handshake"
        );
        assert!(
            !outer.contains("Builder::new()"),
            "outer_grpc still uses h2's default 64 KiB window"
        );
        let handshake_at = source
            .find("async fn establish_shared")
            .expect("establish_shared");
        let handshake_end = source[handshake_at..]
            .find("async fn outer_grpc")
            .map(|at| handshake_at + at)
            .expect("outer_grpc");
        let handshake = &source[handshake_at..handshake_end];
        assert!(
            handshake.contains("carrier_h2_builder_for_settings(settings)?"),
            "outer_grpc must select the browser profile's receive window"
        );
        assert!(
            !handshake.contains("Builder::new()"),
            "the pooled handshake still uses h2's default 64 KiB window"
        );

        let expected = aegis_chrome_profile::chrome_stable().http2_preface();
        let (client, mut server) = tokio::io::duplex(16 * 1024);
        let drive = tokio::spawn(async move {
            let (send, mut connection) = super::super::secure::carrier_h2_builder()
                .handshake::<_, bytes::Bytes>(client)
                .await
                .expect("h2 handshake");
            let _ =
                tokio::time::timeout(std::time::Duration::from_millis(300), &mut connection).await;
            drop(send);
        });
        let mut got = Vec::new();
        let mut buf = [0u8; 256];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while got.len() < expected.len() && tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(std::time::Duration::from_millis(300), server.read(&mut buf))
                .await
            {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
                _ => break,
            }
        }
        let _ = drive.await;
        assert!(
            got.starts_with(&expected),
            "secure carrier preface is not the Chrome window: {:02x?}",
            got
        );
    }

    /// The server's 128 KiB send buffer must not pin the carrier at one
    /// window per round trip once the client has advertised Chrome's window.
    #[tokio::test]
    async fn chrome_window_lets_the_server_send_past_its_settings_window() {
        let (client_io, server_io) = tokio::io::duplex(8 * 1024 * 1024);
        let server = tokio::spawn(async move {
            let mut builder = h2::server::Builder::new();
            builder
                .initial_window_size(128 * 1024)
                .initial_connection_window_size(4 * 1024 * 1024)
                .max_send_buffer_size(128 * 1024);
            let mut connection = builder
                .handshake::<_, bytes::Bytes>(server_io)
                .await
                .expect("server handshake");
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let drive = tokio::spawn(async move { while connection.accept().await.is_some() {} });
            let mut send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            let _body = request.into_body();
            let chunk = bytes::Bytes::from(vec![0u8; 16 * 1024]);
            let mut sent = 0usize;
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(400);
            while tokio::time::Instant::now() < deadline && sent < 2 * 1024 * 1024 {
                send.reserve_capacity(chunk.len());
                let granted = tokio::time::timeout(
                    std::time::Duration::from_millis(30),
                    std::future::poll_fn(|cx| send.poll_capacity(cx)),
                )
                .await;
                let Ok(Some(Ok(n))) = granted else {
                    break;
                };
                if n == 0 {
                    break;
                }
                let n = n.min(chunk.len());
                send.send_data(chunk.slice(..n), false).unwrap();
                sent += n;
            }
            drop(drive);
            sent
        });
        let (mut client, connection) = super::super::secure::carrier_h2_builder()
            .handshake::<_, bytes::Bytes>(client_io)
            .await
            .expect("client handshake");
        let drive = tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = http::Request::builder()
            .uri("https://relay.example/aegis.v1.Tunnel/Open")
            .body(())
            .unwrap();
        let (response, _send) = client.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        // Leave the body unread so only flow control, not the application, limits the server.
        tokio::time::sleep(std::time::Duration::from_millis(450)).await;
        let sent = server.await.unwrap();
        drop(response);
        drop(drive);
        assert!(
            sent > 128 * 1024,
            "server stopped at {sent} bytes with Chrome's receive window"
        );
    }

    /// The secure gRPC carrier is a POST with the same content type as the
    /// plain gRPC carrier, so its HEADERS carry the same fetch POST priority.
    /// It used the extended CONNECT builder and wrote no PRIORITY flag: a
    /// request HEADERS frame Chrome 157 does not send.
    #[tokio::test]
    async fn secure_grpc_carrier_headers_carry_the_fetch_post_priority() {
        let profile = aegis_chrome_profile::chrome_stable();
        let priority = profile
            .http2
            .headers_priority
            .clone()
            .expect("profile records HEADERS priority");
        let mut word = priority.dependency;
        if priority.exclusive {
            word |= 0x8000_0000;
        }
        let mut prefix = word.to_be_bytes().to_vec();
        prefix.push(priority.weight);
        assert_headers_priority(
            super::super::secure::carrier_h2_builder(),
            profile.http2_preface().len(),
            Some(&prefix),
        )
        .await;
        assert_headers_priority(
            aegis_client::prepared_outer_tls::secure_carrier_h2_builder(),
            profile.http2_preface().len(),
            Some(&prefix),
        )
        .await;
    }

    /// The NetworkExtension opens the same secure carrier through
    /// `connect_h2_from_held`. It used a bare h2 builder: an empty SETTINGS
    /// frame, no WINDOW_UPDATE and the 64 KiB receive window this change
    /// removes from the CLI relay.
    #[test]
    fn held_secure_carrier_uses_the_secure_carrier_builder() {
        let source = include_str!("../prepared_outer_tls.rs");
        let start = source
            .find("pub async fn connect_h2_from_held")
            .expect("connect_h2_from_held");
        let end = source[start..]
            .find("#[cfg(test)]")
            .map(|at| start + at)
            .expect("end of connect_h2_from_held");
        let body = &source[start..end];
        assert!(
            body.contains("secure_carrier_h2_builder_for(connector.browser_profile())"),
            "held secure carrier does not use the Chrome secure carrier builder"
        );
        assert!(
            !body.contains("Builder::new()"),
            "held secure carrier still uses a bare h2 builder"
        );
    }

    /// The send capacity one secure-carrier stream reaches once the peer has
    /// granted `grant` bytes on it and the client reserved all of them.
    async fn secure_carrier_send_capacity(builder: h2::client::Builder, grant: usize) -> usize {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut builder = h2::server::Builder::new();
            builder
                .initial_window_size(128 * 1024)
                .initial_connection_window_size(4 * 1024 * 1024);
            let mut connection = builder
                .handshake::<_, bytes::Bytes>(server_io)
                .await
                .expect("server handshake");
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let drive = tokio::spawn(async move { while connection.accept().await.is_some() {} });
            let mut body = request.into_body();
            {
                let flow = body.flow_control();
                let open = flow.available_capacity() + flow.used_capacity() as isize;
                let room = grant as isize - open;
                if room > 0 {
                    flow.grow_window(room as usize)
                        .expect("grow to the tunnel window");
                }
            }
            respond
                .send_response(http::Response::new(()), false)
                .expect("response");
            // Hold the recv stream so the grant stays until the client drops.
            let _ = drive.await;
            drop(body);
        });
        let (mut client, connection) = builder
            .handshake::<_, bytes::Bytes>(client_io)
            .await
            .expect("client handshake");
        let drive = tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = http::Request::builder()
            .uri("https://relay.example/aegis.v1.Tunnel/Open")
            .body(())
            .unwrap();
        let (response, mut send) = client.send_request(request, false).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), response)
            .await
            .expect("response headers")
            .expect("headers");
        send.reserve_capacity(grant);
        let wanted = grant.min(SEND_BUFFER);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while send.capacity() < wanted {
                tokio::task::yield_now().await;
            }
        })
        .await;
        // Let any further WINDOW_UPDATE land before the final reading.
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        let capacity = send.capacity();
        drop(send);
        drop(client);
        drop(drive);
        // The server task ends when this connection drops. Don't wait on it
        // past the assertion: a peer that never reads must not hang the test.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), server).await;
        capacity
    }

    const SEND_BUFFER: usize = aegis_client::prepared_outer_tls::SECURE_CARRIER_SEND_BUFFER;

    /// h2's default send buffer is 400 KiB. `capacity()` is the minimum of
    /// that and the peer window, so the server's 1 MiB grant used to stop
    /// at 400 KiB. The CLI relay and the NetworkExtension's held carrier
    /// share one builder; both must report the whole grant and no more.
    #[tokio::test]
    async fn carrier_send_capacity_reaches_the_tunnel_window() {
        const TUNNEL: usize = 1024 * 1024;
        assert_eq!(SEND_BUFFER, TUNNEL, "send buffer is not the tunnel grant");
        type Build = fn() -> h2::client::Builder;
        let builders: [(&str, Build); 2] = [
            ("cli", super::super::secure::carrier_h2_builder),
            (
                "held",
                aegis_client::prepared_outer_tls::secure_carrier_h2_builder,
            ),
        ];
        for (name, builder) in builders {
            let capacity = secure_carrier_send_capacity(builder(), TUNNEL).await;
            assert!(
                capacity >= TUNNEL,
                "{name}: send buffer still caps the 1 MiB grant at {capacity}"
            );
            // A larger grant must not turn into a larger local queue.
            let capped = secure_carrier_send_capacity(builder(), 2 * TUNNEL).await;
            assert_eq!(
                capped, SEND_BUFFER,
                "{name}: a 2 MiB grant queued {capped} bytes"
            );
        }
    }

    /// A bare h2 builder writes no PRIORITY flag. Before, an unset weight
    /// wrote dependency 0, weight octet 0, not exclusive: a prefix no browser
    /// or HTTP library sends.
    #[tokio::test]
    async fn h2_builder_without_the_profile_writes_no_headers_priority() {
        const CLIENT_MAGIC: usize = 24;
        assert_headers_priority(h2::client::Builder::new(), CLIENT_MAGIC, None).await;
    }

    async fn assert_headers_priority(
        builder: h2::client::Builder,
        preface_len: usize,
        prefix: Option<&[u8]>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let drive = tokio::spawn(async move {
            let (mut send, connection) = builder
                .handshake::<_, bytes::Bytes>(client)
                .await
                .expect("h2 handshake");
            let request = http::Request::builder()
                .method("GET")
                .uri("https://example.com/")
                .body(())
                .unwrap();
            let (_response, _stream) = send.send_request(request, true).expect("queue request");
            let _ = tokio::time::timeout(std::time::Duration::from_secs(1), connection).await;
        });
        let mut got = Vec::new();
        let mut buf = [0u8; 1024];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while got.len() < preface_len && tokio::time::Instant::now() < deadline {
            let n =
                tokio::time::timeout(std::time::Duration::from_millis(300), server.read(&mut buf))
                    .await
                    .expect("preface read")
                    .expect("preface socket");
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        server
            .write_all(&hex_settings_frame())
            .await
            .expect("server settings");
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(std::time::Duration::from_millis(300), server.read(&mut buf))
                .await
            {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
                Ok(Err(_)) => break,
            }
        }
        let _ = drive.await;
        let headers = frames_after_preface(&got[preface_len..])
            .into_iter()
            .find(|frame| frame.0 == 1)
            .expect("HEADERS frame");
        let Some(prefix) = prefix else {
            assert_eq!(headers.1 & 0x20, 0, "unexpected PRIORITY flag");
            return;
        };
        assert_eq!(headers.1 & 0x20, 0x20, "PRIORITY flag");
        assert!(
            headers.2.starts_with(prefix),
            "priority prefix {:02x?} != {:02x?}",
            &headers.2[..headers.2.len().min(5)],
            prefix
        );
    }

    fn hex_settings_frame() -> [u8; 9] {
        // Empty SETTINGS, the server connection preface.
        [0, 0, 0, 4, 0, 0, 0, 0, 0]
    }

    fn frames_after_preface(mut data: &[u8]) -> Vec<(u8, u8, Vec<u8>)> {
        let mut frames = Vec::new();
        while data.len() >= 9 {
            let length = u32::from_be_bytes([0, data[0], data[1], data[2]]) as usize;
            let kind = data[3];
            let flags = data[4];
            if data.len() < 9 + length {
                break;
            }
            frames.push((kind, flags, data[9..9 + length].to_vec()));
            data = &data[9 + length..];
        }
        frames
    }
}
