//! Opt-in enrolled H3 DATAGRAM negotiation and pre-authentication phase budget.
use aegis_core::secure_channel::quic_datagram::{Binding, HEADER, VERSION};

pub fn request(builder: http::request::Builder, enabled: bool) -> http::request::Builder {
    if enabled {
        builder.header(HEADER, VERSION)
    } else {
        builder
    }
}

pub fn response(
    headers: &http::HeaderMap,
    connection: quinn::Connection,
    stream_id: u64,
    peer_enabled: bool,
) -> std::io::Result<Option<Binding>> {
    if peer_enabled
        && cfg!(feature = "udp-quic-datagram")
        && headers.get(HEADER).is_some_and(|value| value == VERSION)
    {
        Binding::new(connection, stream_id).map(Some)
    } else {
        Ok(None)
    }
}

/// Poll H3 control streams until peer SETTINGS arrive, under the caller's
/// existing dial deadline. No timer polling or extra driver task is needed.
pub async fn peer_enabled(
    owner: &mut h3::client::Connection<h3_quinn::Connection, bytes::Bytes>,
) -> anyhow::Result<bool> {
    use h3::ConnectionState;
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(error) = owner.poll_close(cx) {
            return std::task::Poll::Ready(Err(error.into()));
        }
        if let std::borrow::Cow::Borrowed(settings) = owner.settings() {
            return std::task::Poll::Ready(Ok(settings.enable_datagram()));
        }
        std::task::Poll::Pending
    })
    .await
}

// Leave room to classify a silent UDP handshake before the enclosing
// carrier deadline. An authenticated H3 timeout remains terminal.
pub fn handshake_deadline(
    deadline: tokio::time::Instant,
    timeout: std::time::Duration,
) -> tokio::time::Instant {
    if cfg!(feature = "udp-quic-datagram") {
        deadline - timeout / 10
    } else {
        deadline
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_header_follows_the_build_flag() {
        let request = request(
            http::Request::builder(),
            cfg!(feature = "udp-quic-datagram"),
        )
        .body(())
        .unwrap();
        assert_eq!(
            request.headers().contains_key(HEADER),
            cfg!(feature = "udp-quic-datagram")
        );
    }
}
