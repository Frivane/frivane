//! Агрегаты сформированного ClientHello. Имя из parser не форматируется.
use aegis_explain::{emit, Decision, Metrics, Module, Reason};

pub(super) fn started(version: u32, ech: bool) {
    emit(
        Module::Quic,
        Decision::Selected,
        if ech {
            Reason::EchRequired
        } else {
            Reason::EchGrease
        },
        Metrics {
            count: version as usize,
            ..Metrics::default()
        },
    );
}

pub(super) fn hello(bytes: &[u8], ech: bool) {
    if !aegis_explain::enabled() {
        return;
    }
    if let Ok(hello) = crate::fingerprint::clienthello::parse(bytes) {
        emit(
            Module::Quic,
            Decision::Prepared,
            Reason::ChromeRecipe,
            Metrics {
                bytes: bytes.len(),
                ciphers: hello.cipher_suites.len(),
                extensions: hello.extensions.len(),
                groups: hello.supported_groups.len(),
                alpn: hello.alpn.len(),
                grease: hello
                    .cipher_suites
                    .iter()
                    .any(|v| crate::fingerprint::clienthello::is_grease(*v)),
                ech,
                ..Metrics::default()
            },
        );
    }
}

pub(super) fn finished(required: bool, accepted: bool) {
    let (decision, reason) = if !accepted {
        (Decision::Rejected, Reason::EchRejected)
    } else if required {
        (Decision::Opened, Reason::EchAccepted)
    } else {
        (Decision::Opened, Reason::HandshakeComplete)
    };
    emit(Module::Quic, decision, reason, Metrics::default());
}
