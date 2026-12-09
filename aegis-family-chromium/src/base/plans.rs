//! Общие планы Chromium; значения берутся из проверенного семейного профиля.

use aegis_browser_profile::{BrowserProfile, H2Plan, QuicPlan, RequestKind, TlsPlan, Transport};

/// The Chrome 157 AWS-LC patch: signature GREASE, custom extensions inside
/// the permutation, no system AWS-LC (marker `…-chrome157-r2`).
pub const PATCH_AWS_LC_CHROME: &str = "AEGIS-PATCH:aws-lc/chrome157-r2";
/// The quinn Chrome Initial constants (`AEGIS-CHROME-*.diff`).
pub const PATCH_QUINN_CHROME_INITIAL: &str = "AEGIS-PATCH:quinn-proto/chrome-initial";
/// h2 header order and HEADERS priority (`AEGIS-PATCH.diff`,
/// `AEGIS-PRIORITY-*.diff`).
pub const PATCH_H2_CHROME_HEADERS: &str = "AEGIS-PATCH:h2/chrome-headers";

pub fn tls_plan(p: &BrowserProfile, t: Transport) -> TlsPlan {
    let hello = match t {
        Transport::Tcp => p.tls.hello.clone(),
        Transport::Quic => p.quic.hello.clone(),
    };
    TlsPlan {
        transport: t,
        hello,
        carrier_alpn_http11: p.tls.carrier_alpn_http11.clone(),
        carrier_alpn_h2: p.tls.carrier_alpn_h2.clone(),
        required_stack_patches: vec![PATCH_AWS_LC_CHROME.to_owned()],
    }
}

pub fn quic_plan(p: &BrowserProfile) -> QuicPlan {
    QuicPlan {
        hello: p.quic.hello.clone(),
        transport: p.quic.transport.clone(),
        initial: p.quic.initial.clone(),
        required_stack_patches: vec![
            PATCH_AWS_LC_CHROME.to_owned(),
            PATCH_QUINN_CHROME_INITIAL.to_owned(),
        ],
    }
}

pub fn h2_plan(p: &BrowserProfile, kind: RequestKind) -> H2Plan {
    let shape = p.http2.request(kind);
    H2Plan {
        settings: p.http2.settings.clone(),
        connection_window_increment: p.http2.connection_window_increment,
        stream_window_increment: p.http2.stream_window_increment,
        pseudo_header_order: p.http2.pseudo_header_order,
        first_stream_id: p.http2.first_stream_id,
        header_order: shape.map(|s| s.header_order.clone()).unwrap_or_default(),
        priority: shape.and_then(|s| s.priority),
        required_stack_patches: vec![PATCH_H2_CHROME_HEADERS.to_owned()],
    }
}
