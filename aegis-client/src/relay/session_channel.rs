use super::CarrierChannel;

pub(super) fn enrolled_session_channel(channel: Option<CarrierChannel>) -> Option<CarrierChannel> {
    // android_session exists only in the Android library. Host builds keep
    // the signed route's own channel.
    #[cfg(target_os = "android")]
    if crate::android_session::enrolled_quic_selected() {
        return Some(CarrierChannel::MasqueQuic);
    }
    channel
}

pub(super) fn enrolled_udp_session_channel(
    channel: Option<CarrierChannel>,
) -> Option<CarrierChannel> {
    udp_channel(channel, enrolled_session_channel(None).is_some())
}

fn udp_channel(channel: Option<CarrierChannel>, quic_selected: bool) -> Option<CarrierChannel> {
    // DATAGRAM follows each admitted route. A session-wide QUIC preference
    // must not turn its H2 fallback into another QUIC attempt. Legacy profiles
    // without an admitted QUIC role keep their H2 UDP path.
    if cfg!(feature = "udp-quic-datagram") {
        channel
    } else if quic_selected {
        Some(CarrierChannel::MasqueQuic)
    } else {
        channel
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_udp_fallback_keeps_the_signed_h2_role_with_explicit_quic() {
        let channel = Some(CarrierChannel::DirectH2);
        let expected = if cfg!(feature = "udp-quic-datagram") {
            channel
        } else {
            Some(CarrierChannel::MasqueQuic)
        };
        assert_eq!(udp_channel(channel, true), expected);
    }

    #[test]
    fn android_udp_never_adds_an_unsigned_quic_role() {
        for channel in [
            None,
            Some(CarrierChannel::OwnHttpsBridge),
            Some(CarrierChannel::MasqueQuic),
        ] {
            assert_eq!(udp_channel(channel, false), channel);
        }
    }
}
