use super::*;
use crate::crypto::rustls::QuicClientConfig;
use crate::{ClientConfig, Dir, Endpoint, EndpointConfig, Side, StreamId, TransportConfig, VarInt};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

fn connection(enabled: bool) -> Connection {
    let mut transport = TransportConfig::default();
    if enabled {
        transport
            .firefox_receive_limits(20, [120u32.into(), 40u32.into(), 60u32.into()])
            .unwrap();
    }
    let mut client = ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(
            rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        )
        .unwrap(),
    ));
    client.transport_config(Arc::new(transport));
    let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
    endpoint
        .connect(
            Instant::now(),
            client,
            "127.0.0.1:4433".parse().unwrap(),
            "localhost",
        )
        .unwrap()
        .1
}

#[test]
fn firefox_local_ack_deadline_keeps_peer_default() {
    for enabled in [false, true] {
        let conn = connection(enabled);
        assert_eq!(
            conn.ack_frequency.max_ack_delay,
            Duration::from_millis(if enabled { 20 } else { 25 })
        );
        assert_eq!(
            conn.ack_frequency.peer_max_ack_delay,
            Duration::from_millis(25)
        );
    }
}

#[test]
fn firefox_receive_windows_follow_stream_direction() {
    let conn = connection(true);
    for (side, dir, expected) in [
        (Side::Client, Dir::Bi, 120),
        (Side::Server, Dir::Bi, 40),
        (Side::Server, Dir::Uni, 60),
    ] {
        assert_eq!(
            conn.streams.receive_window_for(StreamId::new(side, dir, 0)),
            expected
        );
    }
}

#[test]
fn firefox_ack_parameter_bounds() {
    let mut config = TransportConfig::default();
    for valid in [1, 20, 16383] {
        assert!(
            config
                .firefox_receive_limits(valid, [VarInt::MAX; 3])
                .is_ok()
        );
    }
    let before = config.firefox_receive_limits;
    for invalid in [0, 16384, u16::MAX] {
        assert!(
            config
                .firefox_receive_limits(invalid, [0u32.into(); 3])
                .is_err()
        );
    }
    assert_eq!(config.firefox_receive_limits, before);
}

#[test]
fn firefox_ack_timer_is_armed_for_twenty_ms() {
    use crate::{
        connection::{SpaceId, Timer},
        packet::{Header, Packet, PacketNumber},
    };
    for enabled in [false, true] {
        let mut conn = connection(enabled);
        let now = Instant::now();
        let packet = Packet {
            header: Header::Short {
                dst_cid: crate::ConnectionId::new(&[]),
                number: PacketNumber::new(0, 0),
                spin: false,
                key_phase: false,
            },
            header_data: bytes::Bytes::new(),
            payload: bytes::BytesMut::from(&[1u8][..]),
        };
        conn.spaces[SpaceId::Data].dedup.insert(0);
        conn.spaces[SpaceId::Data].pending_acks.insert_one(0, now);
        conn.process_payload(now, conn.path.remote, 0, packet)
            .unwrap();
        assert_eq!(
            conn.timers.get(Timer::MaxAckDelay),
            Some(now + Duration::from_millis(if enabled { 20 } else { 25 }))
        );
        conn.handle_timeout(now + Duration::from_millis(19));
        assert!(!conn.spaces[SpaceId::Data].pending_acks.can_send());
        conn.handle_timeout(now + Duration::from_millis(if enabled { 20 } else { 25 }));
        // Inserted packet ranges normally come from decrypt/dispatch. The
        // timer has fired even though this seam intentionally bypasses them.
        assert_eq!(conn.timers.get(Timer::MaxAckDelay), None);
    }
}

#[test]
fn firefox_stream_flow_control_and_reset_boundaries() {
    use crate::{TransportErrorCode, frame, transport_parameters::TransportParameters};
    for (side, dir, window) in [
        (Side::Client, Dir::Bi, 120),
        (Side::Server, Dir::Bi, 40),
        (Side::Server, Dir::Uni, 60),
    ] {
        for reset in [false, true] {
            let mut conn = connection(true);
            let id = StreamId::new(side, dir, 0);
            if side == Side::Client {
                conn.streams.set_params(&TransportParameters {
                    initial_max_streams_bidi: 1u32.into(),
                    ..TransportParameters::default()
                });
                assert_eq!(conn.streams().open(dir), Some(id));
            }
            let receive = |conn: &mut Connection, limit| {
                if reset {
                    conn.streams
                        .received_reset(frame::ResetStream {
                            id,
                            error_code: 0u32.into(),
                            final_offset: VarInt::from_u32(limit),
                        })
                        .map(|_| ())
                } else {
                    conn.streams
                        .received(
                            frame::Stream {
                                id,
                                offset: u64::from(limit - 1),
                                fin: false,
                                data: bytes::Bytes::from_static(b"x"),
                            },
                            1,
                        )
                        .map(|_| ())
                }
            };
            assert!(receive(&mut conn, window).is_ok());
            // RESET_STREAM fixes the final size; a fresh connection isolates
            // flow-control overflow from the separate final-size check.
            if reset {
                let mut fresh = connection(true);
                if side == Side::Client {
                    fresh.streams.set_params(&TransportParameters {
                        initial_max_streams_bidi: 1u32.into(),
                        ..TransportParameters::default()
                    });
                    fresh.streams().open(dir).unwrap();
                }
                assert_eq!(
                    receive(&mut fresh, window + 1).unwrap_err().code,
                    TransportErrorCode::FLOW_CONTROL_ERROR
                );
            } else {
                assert_eq!(
                    receive(&mut conn, window + 1).unwrap_err().code,
                    TransportErrorCode::FLOW_CONTROL_ERROR
                );
            }
        }
    }
}

#[test]
fn firefox_stream_window_updates_and_reused_receive_buffer() {
    use crate::connection::{SpaceId, spaces::ThinRetransmits};
    use crate::{frame, transport_parameters::TransportParameters};
    let mut conn = connection(true);
    conn.streams.set_params(&TransportParameters {
        initial_max_streams_bidi: 2u32.into(),
        ..TransportParameters::default()
    });
    let large = conn.streams().open(Dir::Bi).unwrap();
    let _ = conn
        .streams
        .received(
            frame::Stream {
                id: large,
                offset: 0,
                fin: true,
                data: bytes::Bytes::from_static(b"done"),
            },
            4,
        )
        .unwrap();
    conn.recv_stream(large).stop(0u32.into()).unwrap();
    conn.streams.set_max_concurrent(Dir::Uni, 101u32.into());
    let remote = StreamId::new(Side::Server, Dir::Uni, 100);
    let _ = conn
        .streams
        .received(
            frame::Stream {
                id: remote,
                offset: 0,
                fin: false,
                data: bytes::Bytes::from_static(&[0; 60]),
            },
            60,
        )
        .unwrap();
    let mut stream = conn.recv_stream(remote);
    let mut chunks = stream.read(true).unwrap();
    assert_eq!(chunks.next(60).unwrap().unwrap().bytes.len(), 60);
    assert!(chunks.finalize().should_transmit());
    let mut buf = Vec::new();
    conn.streams.write_control_frames(
        &mut buf,
        &mut conn.spaces[SpaceId::Data].pending,
        &mut ThinRetransmits::default(),
        &mut crate::connection::FrameStats::default(),
        256,
    );
    assert!(frame::Iter::new(buf.into()).unwrap().any(|f| matches!(f.unwrap(),frame::Frame::MaxStreamData {id,offset} if id==remote && offset==120)));
    let small = conn.streams().open(Dir::Bi).unwrap();
    let _ = conn
        .streams
        .received(
            frame::Stream {
                id: small,
                offset: 119,
                fin: false,
                data: bytes::Bytes::from_static(b"x"),
            },
            1,
        )
        .unwrap();
}

#[test]
fn firefox_transport_parameters_ignore_server_opt_in() {
    use crate::{
        RandomConnectionIdGenerator, ServerConfig, transport_parameters::TransportParameters,
    };
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server = ServerConfig::with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let mut config = TransportConfig::default();
    config
        .firefox_receive_limits(20, [120u32.into(), 40u32.into(), 60u32.into()])
        .unwrap();
    for server_config in [None, Some(&server)] {
        let params = TransportParameters::new(
            &config,
            &EndpointConfig::default(),
            &RandomConnectionIdGenerator::new(3),
            crate::ConnectionId::new(&[1, 2, 3]),
            server_config,
            &mut rand::rng(),
        );
        let client = server_config.is_none();
        let windows = [
            params.initial_max_stream_data_bidi_local,
            params.initial_max_stream_data_bidi_remote,
            params.initial_max_stream_data_uni,
        ];
        assert_eq!(
            windows,
            if client {
                [120u32.into(), 40u32.into(), 60u32.into()]
            } else {
                [config.stream_receive_window; 3]
            }
        );
        assert_eq!(
            params.max_ack_delay.into_inner(),
            if client { 20 } else { 25 }
        );
    }
}
