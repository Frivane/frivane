//! Сводка реально подготовленной TLS-записи без SNI и тела ClientHello.
use crate::protocols::tls;
use aegis_explain::{emit, Decision, Metrics, Module, Reason};

pub(super) fn hello(bytes: &[u8], ech: bool) {
    emit_hello(bytes, ech, Reason::ChromeRecipe);
}

#[cfg(feature = "browser-family-firefox")]
pub(super) fn hello_firefox(bytes: &[u8], ech: bool) {
    emit_hello(bytes, ech, Reason::ProfileOrder);
}

fn emit_hello(bytes: &[u8], ech: bool, reason: Reason) {
    if !aegis_explain::enabled() || !tls::is_likely_tls_client_hello(bytes) {
        return;
    }
    if let Some(hello) = tls::parse_client_hello_core(bytes) {
        emit(
            Module::BrowserProfile,
            Decision::Prepared,
            reason,
            Metrics {
                bytes: bytes.len(),
                ciphers: hello.cipher_suites.len(),
                extensions: hello.extension_types.len(),
                groups: tls::client_hello_supported_groups(bytes).map_or(0, |g| g.len()),
                alpn: tls::client_hello_alpn_protocols(bytes).map_or(0, |a| a.len()),
                grease: hello.cipher_suites.iter().any(|v| {
                    let [a, b] = v.to_be_bytes();
                    a == b && a & 15 == 10
                }),
                ech,
                ..Metrics::default()
            },
        );
    }
}
