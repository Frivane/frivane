//! Live assertions used by held-device and enrollment/renewal tests.
//! Exceptions: docs/security/pq-channels.md.
pub(crate) fn hybrid(state: &tokio_rustls::rustls::CommonState) {
    use tokio_rustls::rustls::{HandshakeKind, NamedGroup, ProtocolVersion};
    assert_eq!(
        state.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(state.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(state.protocol_version(), Some(ProtocolVersion::TLSv1_3));
}
