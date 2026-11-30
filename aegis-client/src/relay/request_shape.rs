//! Request-shape headers for the WebSocket, gRPC and MASQUE openings.
//! A leaf beside `policy` and `identity`: no sockets, no transport state.
use super::{identity, policy};
use aegis_core::RelaySettings;
use anyhow::Context;
use http::{HeaderMap, HeaderValue};

pub(super) fn apply_transport_camouflage_headers(
    headers: &mut HeaderMap,
    profile: &policy::RelaySessionProfile,
) -> anyhow::Result<()> {
    insert_transport_header(headers, "user-agent", profile.user_agent)?;
    insert_transport_header(headers, "accept", profile.accept_header)?;
    if let Some(value) = profile.accept_language_header {
        insert_transport_header(headers, "accept-language", value)?;
    }
    if let Some(value) = profile.cache_control_header {
        insert_transport_header(headers, "cache-control", value)?;
    }
    Ok(())
}

/// Put ordinary headers in the order the Chrome profile measured for a fetch
/// POST. Names the profile does not list keep their relative order after the
/// listed ones. Only POST request shapes call this: the measurement says
/// nothing about a WebSocket upgrade, an extended CONNECT or a MASQUE
/// CONNECT, so those keep the order in which they were built.
pub(super) fn order_headers_like_chrome_fetch_post(
    headers: &mut HeaderMap,
    selected_id: Option<&str>,
) -> anyhow::Result<()> {
    // Select before draining headers: an unsupported signed ID must not
    // silently apply the current Chrome version or partially rewrite a POST.
    let preferred = &aegis_chrome_profile::profile_for_selection(selected_id)
        .map_err(anyhow::Error::msg)?
        .http2
        .header_order;
    let mut current: Option<http::HeaderName> = None;
    let mut indexed = Vec::new();
    for (index, (name, value)) in headers.drain().enumerate() {
        if let Some(name) = name {
            current = Some(name);
        }
        let Some(name) = current.clone() else {
            continue;
        };
        indexed.push((index, name, value));
    }
    indexed.sort_by(|(left_index, left_name, _), (right_index, right_name, _)| {
        let rank = |name: &http::HeaderName| {
            preferred
                .iter()
                .position(|wanted| wanted.eq_ignore_ascii_case(name.as_str()))
                .unwrap_or(usize::MAX)
        };
        rank(left_name)
            .cmp(&rank(right_name))
            .then(left_index.cmp(right_index))
    });
    for (_, name, value) in indexed {
        headers.append(name, value);
    }
    Ok(())
}

pub(super) fn apply_websocket_request_shape_headers(
    headers: &mut HeaderMap,
    profile: &policy::RelaySessionProfile,
) -> anyhow::Result<()> {
    apply_transport_camouflage_headers(headers, profile)?;
    if let Some(value) = profile.websocket_origin_header.as_deref() {
        insert_transport_header(headers, "origin", value)?;
    }
    Ok(())
}

pub(super) fn apply_grpc_request_shape_headers(
    headers: &mut HeaderMap,
    profile: &policy::RelaySessionProfile,
    settings: &RelaySettings,
) -> anyhow::Result<()> {
    // Reject before any header mutation; the TLS/H2 builder has the same
    // signed selection and may never borrow Chrome 157 as a fallback.
    aegis_chrome_profile::profile_for_selection(settings.browser_profile_id.as_deref())
        .map_err(anyhow::Error::msg)?;
    let chrome_headers = identity::chrome_post_identity_headers(settings)?;
    apply_transport_camouflage_headers(headers, profile)?;
    if let Some(value) = profile.grpc_accept_encoding_header {
        insert_transport_header(headers, "grpc-accept-encoding", value)?;
    }
    if let Some(value) = profile.grpc_encoding_header {
        insert_transport_header(headers, "grpc-encoding", value)?;
    }
    if let Some(value) = profile.grpc_timeout_header {
        insert_transport_header(headers, "grpc-timeout", value)?;
    }
    if let Some(value) = profile.grpc_message_type_header {
        insert_transport_header(headers, "grpc-message-type", value)?;
    }
    headers.extend(chrome_headers);
    order_headers_like_chrome_fetch_post(headers, settings.browser_profile_id.as_deref())?;
    Ok(())
}

pub(super) fn apply_masque_request_shape_headers(
    headers: &mut HeaderMap,
    profile: &policy::RelaySessionProfile,
) -> anyhow::Result<()> {
    apply_transport_camouflage_headers(headers, profile)?;
    if let Some(value) = profile.masque_alt_used_header.as_deref() {
        insert_transport_header(headers, "alt-used", value)?;
    }
    Ok(())
}

fn insert_transport_header(
    headers: &mut HeaderMap,
    name: &'static str,
    value: &str,
) -> anyhow::Result<()> {
    headers.insert(
        name,
        HeaderValue::from_str(value).with_context(|| format!("parse relay header {name}"))?,
    );
    Ok(())
}
