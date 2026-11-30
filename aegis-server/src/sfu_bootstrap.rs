//! Private SFU issuer, pinned signaling and feature-gated media transactions.
//! Production admission uses the v2 device lease on both broker roles before
//! issuing a token; protocol-only unbound transaction helpers are test-only.

use aegis_core::chrome_outer_tls::{ChromeOuterConnector, ChromeTlsStream as TlsStream};
#[cfg(test)]
use aegis_webrtc::Signal;
use aegis_webrtc::{sfu_media::ProvisionedSession, sfu_signal_codec::RoomBinding, OwnedBroker};
#[cfg(any(test, feature = "sfu-media-vp8"))]
use aegis_webrtc::{AdmissionKey, Role, SessionId};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
#[cfg(feature = "sfu-media-vp8")]
use futures::SinkExt;
use futures::StreamExt;
use hmac::{Hmac, Mac};
use prost::Message as _;
use rand::RngCore;
use rustls::{pki_types::CertificateDer, pki_types::ServerName, RootCertStore};
use serde::Deserialize;
use sha2::Sha256;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::tungstenite::protocol::{
    Message as WsMessage, Role as WsRole, WebSocketConfig,
};
use url::Url;
use zeroize::Zeroizing;

const MAX_KEY: usize = 128;
const MAX_SECRET: usize = 256;
const MAX_ROOT_DER: usize = 16 * 1024;
const TLS_DEADLINE: Duration = Duration::from_secs(5);
const SIGNAL_DEADLINE: Duration = Duration::from_secs(5);
const MAX_SIGNAL_MESSAGE: usize = 256 * 1024;
const MAX_JOIN_MESSAGE: usize = 64 * 1024;
const MAX_UPGRADE_HEADER: usize = 8 * 1024;
const MAX_UPGRADE_REQUEST: usize = 8 * 1024;
#[cfg(feature = "sfu-media-vp8")]
mod device_admission;
#[cfg(feature = "sfu-media-vp8")]
pub(crate) use device_admission::DeviceMediaSession;
#[cfg(feature = "sfu-media-vp8")]
const MEDIA_NEGOTIATION_DEADLINE: Duration = Duration::from_secs(20);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SfuBootstrapSettings {
    pub endpoint: String,
    pub tls_name: String,
    /// Optional local numeric dial target. The WSS origin and TLS authority
    /// remain the exact DNS name above; only a loopback address is accepted.
    pub connect_addr: Option<SocketAddr>,
    pub api_key_file: PathBuf,
    pub api_secret_file: PathBuf,
    pub tls_root_der_file: PathBuf,
}

/// Private SFU signing inputs, separate from broker and device credentials.
/// Debug deliberately omits the endpoint, file paths and secret material.
pub struct SfuBootstrap {
    endpoint: Url,
    tls_name: String,
    connect_addr: Option<SocketAddr>,
    api_key: Zeroizing<Vec<u8>>,
    api_secret: Zeroizing<Vec<u8>>,
    client_tls: ChromeOuterConnector,
    issuer_id: [u8; 32],
}

/// Inert, protected result: token and media key stay together off wire.
/// No product transport or public signaling response can construct this.
#[allow(dead_code)]
pub struct IssuedMedia {
    token: Zeroizing<String>,
    descriptor: ProvisionedSession,
    issuer_id: [u8; 32],
}

/// A signal connection does not itself join media tracks. The descriptor is
/// retained with the socket so a future media worker cannot substitute one.
#[allow(dead_code)]
pub struct AuthenticatedSignal<S = TlsStream<tokio::net::TcpStream>> {
    socket: Option<tokio_tungstenite::WebSocketStream<S>>,
    descriptor: ProvisionedSession,
    /// Our own participant sid from the verified join response.
    local_sid: String,
    room: RoomBinding,
    terminated: bool,
}

// A narrow view of the published LiveKit SignalResponse.join schema. Unknown
// nested fields remain forward-compatible; critical fields are checked below.
#[derive(prost::Message)]
struct JoinResponseView {
    #[prost(message, optional, tag = "1")]
    room: Option<RoomView>,
    #[prost(message, optional, tag = "2")]
    participant: Option<ParticipantView>,
    #[prost(string, tag = "7")]
    alternative_url: String,
}

#[derive(prost::Message)]
struct RoomView {
    #[prost(string, tag = "1")]
    sid: String,
    #[prost(string, tag = "2")]
    name: String,
}

#[derive(prost::Message)]
struct ParticipantView {
    #[prost(string, tag = "1")]
    sid: String,
    #[prost(string, tag = "2")]
    identity: String,
}

#[derive(prost::Message)]
struct SessionDescriptionView {
    #[prost(string, tag = "1")]
    kind: String,
    #[prost(string, tag = "2")]
    sdp: String,
    #[prost(uint32, tag = "3")]
    id: u32,
    #[prost(map = "string, string", tag = "4")]
    mid_to_track_id: HashMap<String, String>,
}

#[derive(prost::Message)]
struct TrickleView {
    #[prost(string, tag = "1")]
    candidate_init: String,
    #[prost(int32, tag = "2")]
    target: i32,
    #[prost(bool, tag = "3")]
    final_candidate: bool,
}

#[derive(prost::Message)]
struct TrackInfoView {
    #[prost(string, tag = "1")]
    sid: String,
    #[prost(int32, tag = "2")]
    kind: i32,
    #[prost(string, tag = "3")]
    name: String,
    #[prost(uint32, tag = "5")]
    width: u32,
    #[prost(uint32, tag = "6")]
    height: u32,
    #[prost(int32, tag = "9")]
    source: i32,
}

#[derive(prost::Message)]
struct TrackPublishedView {
    #[prost(string, tag = "1")]
    cid: String,
    #[prost(message, optional, tag = "2")]
    track: Option<TrackInfoView>,
}

#[derive(prost::Message)]
struct ParticipantUpdateView {
    #[prost(message, repeated, tag = "1")]
    participants: Vec<ParticipantTracksView>,
}

#[derive(prost::Message)]
struct ParticipantTracksView {
    #[prost(string, tag = "1")]
    sid: String,
    #[prost(string, tag = "2")]
    identity: String,
    /// LiveKit ParticipantInfo.State: JOINING, JOINED, ACTIVE, DISCONNECTED.
    #[prost(int32, tag = "3")]
    state: i32,
    #[prost(message, repeated, tag = "4")]
    tracks: Vec<TrackInfoView>,
}

/// LiveKit `ParticipantInfo.State.DISCONNECTED`.
#[cfg(feature = "sfu-media-vp8")]
const PARTICIPANT_DISCONNECTED: i32 = 3;

#[cfg(feature = "sfu-media-vp8")]
#[derive(prost::Message)]
struct AddVideoTrackView {
    #[prost(string, tag = "1")]
    cid: String,
    #[prost(string, tag = "2")]
    name: String,
    #[prost(int32, tag = "3")]
    kind: i32,
    #[prost(uint32, tag = "4")]
    width: u32,
    #[prost(uint32, tag = "5")]
    height: u32,
    #[prost(int32, tag = "8")]
    source: i32,
}

#[cfg(feature = "sfu-media-vp8")]
#[derive(prost::Message)]
struct SubscribeTrackView {
    #[prost(string, repeated, tag = "1")]
    track_sids: Vec<String>,
    #[prost(bool, tag = "2")]
    subscribe: bool,
}

/// A parsed SFU signal is still untrusted input. A future media worker must
/// validate path policy and selected ICE pair before applying it to a peer.
#[allow(dead_code)]
enum NegotiationSignal {
    PublisherAnswer(Zeroizing<String>),
    SubscriberOffer {
        sdp: Zeroizing<String>,
        id: u32,
        mid_to_track_id: HashMap<String, String>,
    },
    Trickle {
        candidate_init: Zeroizing<String>,
        target: i32,
        final_candidate: bool,
    },
    TrackPublished {
        cid: String,
        track: TrackInfoView,
    },
    ParticipantUpdate(ParticipantUpdateView),
    #[cfg(feature = "sfu-media-vp8")]
    ControlNotice(aegis_webrtc::sfu_peer::SfuControlNotice),
    /// LiveKit's token notice does not renew the issuer grant or deadline.
    RefreshToken,
    /// Field 22, `request_response`. The body is dropped. No media is granted
    /// and the socket stays up.
    OperationRefusal,
    /// Field 19, `reconnect`. It does not open another session or grant media.
    ReconnectNotice,
    /// Terminal disconnect only. Resume and reconnect require a fresh grant.
    Leave,
}

/// LiveKit's signaling server sends a WebSocket Ping every 10 seconds for the
/// whole session. tungstenite queues the Pong itself and flushes it on the
/// next socket poll. A keepalive carries no SignalResponse and grants nothing;
/// this bound covers the 300 second media lifetime with margin.
#[cfg(feature = "sfu-media-vp8")]
const MAX_READY_KEEPALIVES: usize = 64;

/// One post-READY signaling socket message. Only a typed notice, a token
/// notice or a bounded WebSocket keepalive is accepted; every other frame or
/// SignalResponse ends the media session.
#[cfg(feature = "sfu-media-vp8")]
fn observe_ready_message(
    window: &mut aegis_webrtc::sfu_peer::SfuControlNoticeWindow,
    notices: &mut usize,
    keepalives: &mut usize,
    identities: (&str, &str),
    message: WsMessage,
) -> Result<(), BootstrapError> {
    match message {
        WsMessage::Binary(bytes) => match decode_negotiation_signal(&bytes)? {
            NegotiationSignal::ParticipantUpdate(update) => {
                observe_ready_update(window, notices, identities, &update)
            }
            signal => observe_ready_signal(window, notices, signal),
        },
        WsMessage::Ping(_) | WsMessage::Pong(_) if *keepalives < MAX_READY_KEEPALIVES => {
            *keepalives += 1;
            Ok(())
        }
        _ => Err(BootstrapError::Configuration),
    }
}

/// LiveKit announces both participants' JOINED to ACTIVE transition after
/// their transports connect, which is after media readiness. Such an update
/// shares the notice budget and grants nothing. Our own identity keeps the
/// sid bound at the first record; a disconnect or a rejoin ends the session.
/// The counterpart must keep its bound participant and track, and any other
/// identity in this one-use room ends the session.
#[cfg(feature = "sfu-media-vp8")]
fn observe_ready_update(
    window: &mut aegis_webrtc::sfu_peer::SfuControlNoticeWindow,
    count: &mut usize,
    (local_identity, counterpart_identity): (&str, &str),
    update: &ParticipantUpdateView,
) -> Result<(), BootstrapError> {
    if *count >= aegis_webrtc::sfu_signal_codec::MAX_READY_NOTICES {
        return Err(BootstrapError::Configuration);
    }
    *count += 1;
    for participant in &update.participants {
        if participant.identity == local_identity {
            window
                .observe_local(
                    &participant.sid,
                    participant.state == PARTICIPANT_DISCONNECTED,
                )
                .map_err(|_| BootstrapError::Configuration)?;
            continue;
        }
        if participant.identity != counterpart_identity {
            return Err(BootstrapError::Configuration);
        }
        let tracks: Vec<&str> = participant.tracks.iter().map(|t| t.sid.as_str()).collect();
        window
            .observe_counterpart(
                &participant.sid,
                participant.state == PARTICIPANT_DISCONNECTED,
                &tracks,
            )
            .map_err(|_| BootstrapError::Configuration)?;
    }
    Ok(())
}

#[cfg(feature = "sfu-media-vp8")]
fn observe_ready_signal(
    window: &mut aegis_webrtc::sfu_peer::SfuControlNoticeWindow,
    count: &mut usize,
    signal: NegotiationSignal,
) -> Result<(), BootstrapError> {
    if *count >= aegis_webrtc::sfu_signal_codec::MAX_READY_NOTICES {
        return Err(BootstrapError::Configuration);
    }
    *count += 1;
    match signal {
        NegotiationSignal::ControlNotice(notice) => window
            .observe(notice)
            .map_err(|_| BootstrapError::Configuration),
        NegotiationSignal::RefreshToken
        | NegotiationSignal::OperationRefusal
        | NegotiationSignal::ReconnectNotice => Ok(()),
        _ => Err(BootstrapError::Configuration),
    }
}

impl std::fmt::Debug for NegotiationSignal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NegotiationSignal([redacted])")
    }
}

/// Require one complete length-delimited SignalResponse oneof field. Protobuf
/// decoders otherwise permit a later field to silently replace an earlier one.
fn signal_payload(message: &[u8]) -> Result<(u8, &[u8]), BootstrapError> {
    let (field, rest) = match message {
        // Fields 16, 19, 22 and 23 use their canonical two-byte keys. Every
        // supported lower field has a one-byte key. A longer encoding of the
        // same key is a refusal. Fields 19 and 22 are notices only.
        [0x82, 0x01, rest @ ..] => (16, rest),
        [0x9a, 0x01, rest @ ..] => (19, rest),
        [0xb2, 0x01, rest @ ..] => (22, rest),
        [0xba, 0x01, rest @ ..] => (23, rest),
        [key, rest @ ..] if *key & 0x80 == 0 && *key & 7 == 2 => (*key >> 3, rest),
        _ => {
            if message.len() <= MAX_SIGNAL_MESSAGE {
                #[cfg(feature = "sfu-media-vp8")]
                eprintln!(
                    "sfu_signal_refused role=server field={}",
                    aegis_webrtc::sfu_peer::refused_signal_coordinate(message)
                );
            }
            return Err(BootstrapError::Configuration);
        }
    };
    if message.len() > MAX_SIGNAL_MESSAGE {
        return Err(BootstrapError::Configuration);
    }
    if !matches!(field, 2 | 3 | 4 | 5 | 6 | 8 | 16 | 19 | 22)
        && !(cfg!(feature = "sfu-media-vp8") && matches!(field, 9..=15 | 23))
    {
        #[cfg(feature = "sfu-media-vp8")]
        eprintln!(
            "sfu_signal_refused role=server field={}",
            aegis_webrtc::sfu_peer::refused_signal_coordinate(message)
        );
        return Err(BootstrapError::Configuration);
    }
    let mut size = 0usize;
    let mut prefix = 0usize;
    for shift in [0, 7, 14] {
        let byte = *rest.get(prefix).ok_or(BootstrapError::Configuration)?;
        prefix += 1;
        size |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            let end = prefix
                .checked_add(size)
                .ok_or(BootstrapError::Configuration)?;
            if (size == 0 && !matches!(field, 8 | 19 | 22)) || end != rest.len() {
                return Err(BootstrapError::Configuration);
            }
            return Ok((field, &rest[prefix..end]));
        }
    }
    Err(BootstrapError::Configuration)
}

/// LeaveRequest action must not be discarded: RESUME and RECONNECT would need
/// a fresh issuer grant plus expiry and location revalidation. Until that
/// transaction exists, only an unambiguous terminal disconnect is accepted.
fn terminal_leave(payload: &[u8]) -> Result<NegotiationSignal, BootstrapError> {
    // Regions and any other extra field do not choose a new room. Only
    // action 0 with no reconnect hint is a terminal disconnect.
    aegis_webrtc::sfu_signal_codec::require_terminal_leave(payload)
        .map_err(|_| BootstrapError::Configuration)?;
    Ok(NegotiationSignal::Leave)
}

fn decode_negotiation_signal(message: &[u8]) -> Result<NegotiationSignal, BootstrapError> {
    let (field, payload) = signal_payload(message)?;
    match field {
        2 | 3 => {
            let sdp = SessionDescriptionView::decode(payload)
                .map_err(|_| BootstrapError::Configuration)?;
            let expected = if field == 2 { "answer" } else { "offer" };
            if sdp.kind != expected
                || !sdp.sdp.starts_with("v=0\r\n")
                || sdp.sdp.len() > 128 * 1024
                || sdp.sdp.bytes().any(|byte| byte == 0)
            {
                return Err(BootstrapError::Configuration);
            }
            if field == 2 {
                Ok(NegotiationSignal::PublisherAnswer(Zeroizing::new(sdp.sdp)))
            } else {
                Ok(NegotiationSignal::SubscriberOffer {
                    sdp: Zeroizing::new(sdp.sdp),
                    id: sdp.id,
                    mid_to_track_id: sdp.mid_to_track_id,
                })
            }
        }
        4 => {
            let trickle =
                TrickleView::decode(payload).map_err(|_| BootstrapError::Configuration)?;
            if !matches!(trickle.target, 0 | 1) || trickle.candidate_init.len() > 4096 {
                return Err(BootstrapError::Configuration);
            }
            if !trickle.final_candidate {
                let value: serde_json::Value = serde_json::from_str(&trickle.candidate_init)
                    .map_err(|_| BootstrapError::Configuration)?;
                let candidate = value
                    .get("candidate")
                    .and_then(serde_json::Value::as_str)
                    .ok_or(BootstrapError::Configuration)?;
                if candidate.is_empty() || candidate.len() > 2048 {
                    return Err(BootstrapError::Configuration);
                }
            }
            Ok(NegotiationSignal::Trickle {
                candidate_init: Zeroizing::new(trickle.candidate_init),
                target: trickle.target,
                final_candidate: trickle.final_candidate,
            })
        }
        5 => {
            let update = ParticipantUpdateView::decode(payload)
                .map_err(|_| BootstrapError::Configuration)?;
            if update.participants.len() > 8
                || update.participants.iter().any(|p| p.tracks.len() > 8)
            {
                return Err(BootstrapError::Configuration);
            }
            Ok(NegotiationSignal::ParticipantUpdate(update))
        }
        6 => {
            let event =
                TrackPublishedView::decode(payload).map_err(|_| BootstrapError::Configuration)?;
            if event.cid.is_empty() || event.cid.len() > 96 {
                return Err(BootstrapError::Configuration);
            }
            Ok(NegotiationSignal::TrackPublished {
                cid: event.cid,
                track: event.track.ok_or(BootstrapError::Configuration)?,
            })
        }
        8 => terminal_leave(payload),
        19 | 22 => {
            aegis_webrtc::sfu_signal_codec::require_ignored_protobuf(payload, 4096)
                .map_err(|_| BootstrapError::Configuration)?;
            if field == 19 {
                Ok(NegotiationSignal::ReconnectNotice)
            } else {
                Ok(NegotiationSignal::OperationRefusal)
            }
        }
        #[cfg(feature = "sfu-media-vp8")]
        9..=15 => Ok(NegotiationSignal::ControlNotice(
            aegis_webrtc::sfu_peer::parse_control_notice(field, payload)
                .map_err(|_| BootstrapError::Configuration)?,
        )),
        #[cfg(feature = "sfu-media-vp8")]
        23 => Ok(NegotiationSignal::ControlNotice(
            aegis_webrtc::sfu_peer::parse_local_track_subscribed(payload)
                .map_err(|_| BootstrapError::Configuration)?,
        )),
        16 => {
            // Validate the protobuf string without allocating, retaining, or
            // logging the bearer. The descriptor remains authoritative.
            let token = std::str::from_utf8(payload).map_err(|_| BootstrapError::Configuration)?;
            if token.is_empty()
                || token.len() > 4096
                || !token.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(BootstrapError::Configuration);
            }
            Ok(NegotiationSignal::RefreshToken)
        }
        _ => Err(BootstrapError::Configuration),
    }
}

fn join_payload(message: &[u8]) -> Result<&[u8], BootstrapError> {
    // SignalResponse is a oneof. Require the first and only field to be join
    // (field 1, length-delimited); do not silently ignore a leave/redirect or
    // a second oneof alternative as a partial protobuf decoder would.
    if message.len() > MAX_JOIN_MESSAGE || message.first() != Some(&0x0a) {
        return Err(BootstrapError::Configuration);
    }
    let mut size = 0usize;
    let mut index = 1;
    for shift in [0, 7, 14] {
        let byte = *message.get(index).ok_or(BootstrapError::Configuration)?;
        index += 1;
        size |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            let end = index
                .checked_add(size)
                .ok_or(BootstrapError::Configuration)?;
            if size == 0 || end != message.len() {
                return Err(BootstrapError::Configuration);
            }
            return Ok(&message[index..end]);
        }
    }
    Err(BootstrapError::Configuration)
}

enum ClassifiedJoin {
    /// Room sid is present. Media admission may use the participant sid.
    Bound(String, RoomBinding),
    /// Protocol 15 may omit `room.sid` until a later room update. The
    /// participant is bound, but READY still requires the room SID update.
    RoomSidDeferred(String, RoomBinding),
}

fn classify_join(
    message: &[u8],
    room_name: &str,
    identity: &str,
) -> Result<ClassifiedJoin, BootstrapError> {
    let join = JoinResponseView::decode(join_payload(message)?)
        .map_err(|_| BootstrapError::Configuration)?;
    let room = join.room.ok_or(BootstrapError::Configuration)?;
    let participant = join.participant.ok_or(BootstrapError::Configuration)?;
    if !join.alternative_url.is_empty()
        || participant.sid.is_empty()
        || room.name != room_name
        || participant.identity != identity
    {
        return Err(BootstrapError::Configuration);
    }
    let binding =
        RoomBinding::new(&room.name, &room.sid).map_err(|_| BootstrapError::Configuration)?;
    if room.sid.is_empty() {
        Ok(ClassifiedJoin::RoomSidDeferred(participant.sid, binding))
    } else {
        Ok(ClassifiedJoin::Bound(participant.sid, binding))
    }
}

fn retain_classified_join(join: ClassifiedJoin) -> (String, RoomBinding) {
    match join {
        ClassifiedJoin::Bound(sid, room) | ClassifiedJoin::RoomSidDeferred(sid, room) => {
            (sid, room)
        }
    }
}

/// Returns our own participant sid, which later records must keep.
/// A deferred room is retained and cannot reach READY until room_update binds it.
fn verify_join(
    message: &[u8],
    descriptor: &ProvisionedSession,
) -> Result<(String, RoomBinding), BootstrapError> {
    Ok(retain_classified_join(classify_join(
        message,
        descriptor.room_for_issuer(),
        &descriptor.identity_for_issuer(),
    )?))
}

/// Parse only the bounded HTTP Upgrade response. No request header or bearer
/// material is passed to a logger, parser or error formatter here.
///
/// The bool is true when LiveKit negotiated permessage-deflate with both
/// no-context-takeover flags. Any other extension value is refused. A response
/// without the header stays uncompressed.
fn verify_upgrade_response(
    input: &[u8],
    expected_accept: &str,
) -> Result<Option<(usize, bool)>, BootstrapError> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut response = httparse::Response::new(&mut headers);
    let end = match response
        .parse(input)
        .map_err(|_| BootstrapError::Configuration)?
    {
        httparse::Status::Partial => return Ok(None),
        httparse::Status::Complete(end) => end,
    };
    if response.version != Some(1) || response.code != Some(101) {
        return Err(BootstrapError::Configuration);
    }
    let mut upgrade = false;
    let mut connection = false;
    let mut accept = false;
    let mut deflate = false;
    for header in response.headers.iter() {
        let value = std::str::from_utf8(header.value)
            .map_err(|_| BootstrapError::Configuration)?
            .trim();
        if header.name.eq_ignore_ascii_case("Upgrade") {
            if upgrade || !value.eq_ignore_ascii_case("websocket") {
                return Err(BootstrapError::Configuration);
            }
            upgrade = true;
        } else if header.name.eq_ignore_ascii_case("Connection") {
            if connection
                || !value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("upgrade"))
            {
                return Err(BootstrapError::Configuration);
            }
            connection = true;
        } else if header.name.eq_ignore_ascii_case("Sec-WebSocket-Accept") {
            if accept || value != expected_accept {
                return Err(BootstrapError::Configuration);
            }
            accept = true;
        } else if header.name.eq_ignore_ascii_case("Sec-WebSocket-Extensions") {
            if deflate || !aegis_webrtc::chrome_permessage_deflate_negotiated(value) {
                return Err(BootstrapError::Configuration);
            }
            deflate = true;
        } else if header.name.eq_ignore_ascii_case("Sec-WebSocket-Protocol")
            || header.name.eq_ignore_ascii_case("Content-Length")
            || header.name.eq_ignore_ascii_case("Transfer-Encoding")
        {
            return Err(BootstrapError::Configuration);
        }
    }
    if upgrade && connection && accept {
        Ok(Some((end, deflate)))
    } else {
        Err(BootstrapError::Configuration)
    }
}

impl<S> std::fmt::Debug for AuthenticatedSignal<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthenticatedSignal([redacted])")
    }
}

#[allow(dead_code)]
impl<S: AsyncRead + AsyncWrite + Unpin> AuthenticatedSignal<S> {
    /// One bounded post-Join signal read. This does not apply SDP or candidates,
    /// create a peer connection, or grant media readiness.
    async fn read_next_negotiation(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<NegotiationSignal, BootstrapError> {
        if self.terminated || self.socket.is_none() {
            return Err(BootstrapError::Configuration);
        }
        let result = async {
            if self.descriptor.remaining_for_issuer().is_zero() {
                return Err(BootstrapError::Configuration);
            }
            let limit = deadline.min(tokio::time::Instant::now() + SIGNAL_DEADLINE);
            let frame = tokio::time::timeout_at(
                limit,
                self.socket
                    .as_mut()
                    .ok_or(BootstrapError::Configuration)?
                    .next(),
            )
            .await
            .map_err(|_| BootstrapError::Configuration)?
            .ok_or(BootstrapError::Configuration)?
            .map_err(|_| BootstrapError::Configuration)?;
            if self.descriptor.remaining_for_issuer().is_zero() {
                return Err(BootstrapError::Configuration);
            }
            match frame {
                WsMessage::Binary(bytes) => decode_negotiation_signal(&bytes),
                _ => Err(BootstrapError::Configuration),
            }
        }
        .await;
        if result.is_err() || matches!(result, Ok(NegotiationSignal::Leave)) {
            // Terminal state is set before waiting for a bounded close handshake.
            // Even a peer that ignores close cannot induce another read/retry.
            self.terminated = true;
            if let Some(mut socket) = self.socket.take() {
                let _ = tokio::time::timeout(Duration::from_millis(250), socket.close(None)).await;
                // Drop even if the peer blocked the Close write or flush.
            }
        }
        result
    }
}

/// Server-internal transaction. The broker owns role/claim admission and the
/// one-use descriptor; the loaded private-file issuer owns the signing key.
/// The product uses its device-bound media path; unbound protocol helpers are test-only.
#[allow(dead_code)]
pub(crate) struct MediaTransaction<'a> {
    broker: &'a OwnedBroker,
    issuer: &'a SfuBootstrap,
}

#[derive(Debug, thiserror::Error)]
#[allow(dead_code)]
pub(crate) enum MediaTransactionError {
    #[error("media admission refused")]
    Admission(#[from] aegis_webrtc::Error),
    #[error("media grant refused")]
    Issuer(#[from] BootstrapError),
}

#[allow(dead_code)]
impl<'a> MediaTransaction<'a> {
    pub(crate) fn new(broker: &'a OwnedBroker, issuer: &'a SfuBootstrap) -> Self {
        Self { broker, issuer }
    }

    /// Reserve both roles under the broker's pending lock before Answer is
    /// visible to Poll. A wrong key or claim does not spend either role.
    #[cfg(test)]
    pub(crate) fn start(
        &self,
        key: &AdmissionKey,
        session: SessionId,
        claim: SessionId,
        answer: Signal,
    ) -> Result<(), MediaTransactionError> {
        self.broker.start_media_v1(key, session, claim, answer)?;
        Ok(())
    }

    /// Consume one role's broker descriptor before signing. If signing fails,
    /// the descriptor stays spent; no retry can reuse that issuance slot.
    #[cfg(test)]
    pub(crate) fn take(
        &self,
        role: Role,
        key: &AdmissionKey,
        session: SessionId,
        claim: Option<SessionId>,
    ) -> Result<IssuedMedia, MediaTransactionError> {
        let descriptor = self.broker.take_media_v1(role, key, session, claim)?;
        Ok(self.issuer.issue_for_authenticated_v1(descriptor)?)
    }

    /// Consume the authenticated role before any network I/O. A TLS, WebSocket,
    /// or Join failure leaves the broker capability spent and cannot retry the
    /// same grant. This is signaling custody only; it does not enable media.
    #[cfg(test)]
    pub(crate) async fn take_and_connect(
        &self,
        role: Role,
        key: &AdmissionKey,
        session: SessionId,
        claim: Option<SessionId>,
    ) -> Result<AuthenticatedSignal, MediaTransactionError> {
        let issued = self.take(role, key, session, claim)?;
        Ok(self.issuer.connect_authenticated_signal(issued).await?)
    }

    /// Product media construction requires the exact session's live device
    /// proof from v2 broker mTLS before minting the token or starting Join.
    #[cfg(feature = "sfu-media-vp8")]
    pub(crate) async fn take_connect_device_media(
        &self,
        role: Role,
        key: &AdmissionKey,
        session: SessionId,
        claim: Option<SessionId>,
        path: aegis_webrtc::sfu_peer::SfuPath,
    ) -> Result<DeviceMediaSession, MediaTransactionError> {
        device_admission::connect(self.broker, self.issuer, role, key, session, claim, path).await
    }
}

/// A joined, broker-owned LiveKit participant. This type is internal until a
/// device-authenticated installed server endpoint can bind both participant
/// roles to the existing inner TLS lease and expose a safe stream lifecycle.
#[cfg(feature = "sfu-media-vp8")]
pub(crate) struct LiveMediaSession {
    socket: tokio_tungstenite::WebSocketStream<TlsStream<tokio::net::TcpStream>>,
    peer: aegis_webrtc::sfu_peer::SfuMediaPeer,
    local_identity: String,
    /// Our own participant sid from the verified join response.
    local_participant_sid: String,
    counterpart_identity: String,
    local_name: String,
    remote_name: String,
    remote_sid: Option<String>,
    /// LiveKit participant SID of the counterpart identity, bound together
    /// with `remote_sid` from one authenticated ParticipantUpdate. LiveKit
    /// names the subscribed MSID stream after it, never after the identity.
    remote_participant_sid: Option<String>,
    control_notices: aegis_webrtc::sfu_peer::SfuControlNoticeWindow,
    deadline: tokio::time::Instant,
}

#[cfg(feature = "sfu-media-vp8")]
fn bounded_signal_field(
    field: u8,
    message: impl prost::Message,
) -> Result<Vec<u8>, BootstrapError> {
    let payload = message.encode_to_vec();
    if payload.is_empty() || payload.len() > MAX_SIGNAL_MESSAGE - 4 {
        return Err(BootstrapError::Configuration);
    }
    let mut wire = Vec::with_capacity(payload.len() + 4);
    wire.push(field);
    let mut length = payload.len();
    while length >= 0x80 {
        wire.push((length as u8 & 0x7f) | 0x80);
        length >>= 7;
    }
    wire.push(length as u8);
    wire.extend_from_slice(&payload);
    Ok(wire)
}

#[cfg(feature = "sfu-media-vp8")]
fn media_track_ok(track: &TrackInfoView, expected_name: &str) -> bool {
    !track.sid.is_empty()
        && track.sid.len() <= 96
        && track.sid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && track.name == expected_name
        && track.kind == 1 // LiveKit TrackType::VIDEO
        && track.source == 1 // LiveKit TrackSource::CAMERA
        // LiveKit may acknowledge publication before the first RTP sample
        // supplies dimensions. Otherwise it reports the declared picture,
        // which is the one the decoder later requires.
        && matches!(
            (track.width, track.height),
            (0, 0) | (PICTURE_WIDTH, PICTURE_HEIGHT)
        )
}

/// The declared camera picture. It is the size of every encoded frame, so
/// the SFU sees a track description that matches its own RTP stream.
#[cfg(feature = "sfu-media-vp8")]
const PICTURE_WIDTH: u32 = aegis_webrtc::sfu_media::FRAME_WIDTH as u32;
#[cfg(feature = "sfu-media-vp8")]
const PICTURE_HEIGHT: u32 = aegis_webrtc::sfu_media::FRAME_HEIGHT as u32;

#[cfg(feature = "sfu-media-vp8")]
fn add_video_track(name: &str) -> AddVideoTrackView {
    AddVideoTrackView {
        cid: name.to_owned(),
        name: name.to_owned(),
        kind: 1,
        width: PICTURE_WIDTH,
        height: PICTURE_HEIGHT,
        source: 1,
    }
}

#[cfg(feature = "sfu-media-vp8")]
impl LiveMediaSession {
    async fn from_authenticated(
        signal: AuthenticatedSignal,
        path: aegis_webrtc::sfu_peer::SfuPath,
    ) -> Result<Self, BootstrapError> {
        if signal.terminated {
            return Err(BootstrapError::Configuration);
        }
        let remaining = signal.descriptor.remaining_for_issuer();
        if remaining.is_zero() {
            return Err(BootstrapError::Configuration);
        }
        let local_identity = signal.descriptor.identity_for_issuer();
        let local_participant_sid = signal.local_sid.clone();
        let counterpart_identity = signal.descriptor.counterpart_identity_for_issuer();
        let local_name = match signal.descriptor.role() {
            aegis_webrtc::sfu_media::Role::Client => signal.descriptor.track_names().0.to_owned(),
            aegis_webrtc::sfu_media::Role::Intermediary => {
                signal.descriptor.track_names().1.to_owned()
            }
        };
        let remote_name = match signal.descriptor.role() {
            aegis_webrtc::sfu_media::Role::Client => signal.descriptor.track_names().1.to_owned(),
            aegis_webrtc::sfu_media::Role::Intermediary => {
                signal.descriptor.track_names().0.to_owned()
            }
        };
        let deadline = tokio::time::Instant::now() + remaining.min(MEDIA_NEGOTIATION_DEADLINE);
        let peer = aegis_webrtc::sfu_peer::SfuMediaPeer::new(signal.descriptor, path)
            .await
            .map_err(|_| BootstrapError::Configuration)?;
        let mut control_notices = aegis_webrtc::sfu_peer::SfuControlNoticeWindow::default();
        control_notices
            .bind_room(signal.room)
            .map_err(|_| BootstrapError::Configuration)?;
        Ok(Self {
            socket: signal.socket.ok_or(BootstrapError::Configuration)?,
            peer,
            local_identity,
            local_participant_sid,
            counterpart_identity,
            local_name,
            remote_name,
            remote_sid: None,
            remote_participant_sid: None,
            control_notices,
            deadline,
        })
    }

    async fn send_request(
        &mut self,
        field: u8,
        message: impl prost::Message,
    ) -> Result<(), BootstrapError> {
        let wire = bounded_signal_field(field, message)?;
        tokio::time::timeout_at(self.deadline, self.socket.send(WsMessage::Binary(wire)))
            .await
            .map_err(|_| BootstrapError::Configuration)?
            .map_err(|_| BootstrapError::Configuration)
    }

    async fn read_response(&mut self) -> Result<NegotiationSignal, BootstrapError> {
        for _ in 0..32 {
            let response = tokio::time::timeout_at(self.deadline, self.socket.next())
                .await
                .map_err(|_| BootstrapError::Configuration)?
                .ok_or(BootstrapError::Configuration)?
                .map_err(|_| BootstrapError::Configuration)?;
            match response {
                WsMessage::Binary(bytes) => {
                    let decoded = decode_negotiation_signal(&bytes);
                    if decoded.is_err() {
                        let kind = match bytes.first() {
                            Some(0x12) => "publisher_answer",
                            Some(0x1a) => "subscriber_offer",
                            Some(0x22) => "trickle",
                            Some(0x2a) => "participant_update",
                            Some(0x32) => "track_published",
                            Some(0x42) => "leave",
                            Some(0x82) => "refresh_token",
                            _ => "unknown",
                        };
                        eprintln!("sfu_media_signal_refused role=server kind={kind}");
                    }
                    return decoded;
                }
                WsMessage::Ping(payload) => {
                    tokio::time::timeout_at(
                        self.deadline,
                        self.socket.send(WsMessage::Pong(payload)),
                    )
                    .await
                    .map_err(|_| BootstrapError::Configuration)?
                    .map_err(|_| BootstrapError::Configuration)?;
                }
                WsMessage::Pong(_) => {}
                _ => {
                    eprintln!("sfu_media_signal_refused role=server kind=nonbinary");
                    return Err(BootstrapError::Configuration);
                }
            }
        }
        eprintln!("sfu_media_signal_refused role=server kind=control-budget");
        Err(BootstrapError::Configuration)
    }

    /// Apply publisher Answer, subscriber Offer, bounded ICE trickle, and the
    /// opposite broker identity's exact video track. A media path is not ready
    /// until both selected RTP ICE pairs have been checked against the private
    /// numeric SFU allowlist by `SfuMediaPeer`.
    pub(crate) async fn negotiate(&mut self) -> Result<(), BootstrapError> {
        let mut step = "add_track";
        let result = self.negotiate_inner(&mut step).await;
        if result.is_err() {
            eprintln!("sfu_media_refused role=server step={step}");
        }
        result
    }

    async fn negotiate_inner(&mut self, step: &mut &'static str) -> Result<(), BootstrapError> {
        self.send_request(0x22, add_video_track(&self.local_name))
            .await?;
        *step = "publisher_offer";
        let offer = self
            .peer
            .publisher_offer()
            .await
            .map_err(|_| BootstrapError::Configuration)?;
        *step = "send_publisher_offer";
        self.send_request(
            0x0a,
            SessionDescriptionView {
                kind: "offer".into(),
                sdp: offer,
                id: 0,
                mid_to_track_id: HashMap::new(),
            },
        )
        .await?;
        *step = "read_signal";
        // One absolute signal deadline. ICE gathering can consume the issuer
        // remainder, so this bound starts here and is not refreshed per signal.
        self.deadline = tokio::time::Instant::now() + MEDIA_NEGOTIATION_DEADLINE;
        let mut published = false;
        let mut publisher_answer = false;
        let mut subscriber_answer = false;
        let mut subscribed = false;
        let mut subscriber_offers = aegis_webrtc::sfu_peer::SubscriberOfferWindow::new();
        let mut pending_trickles = aegis_webrtc::sfu_peer::PendingTrickles::default();
        let mut control_notices = std::mem::take(&mut self.control_notices);
        control_notices
            .bind_local(&self.local_participant_sid)
            .map_err(|_| BootstrapError::Configuration)?;
        for _ in 0..aegis_webrtc::sfu_signal_codec::MAX_NEGOTIATION_SIGNALS {
            if published
                && publisher_answer
                && subscriber_answer
                && subscribed
                && subscriber_offers.ready()
                && control_notices.room_bound()
            {
                break;
            }
            let signal = self.read_response().await?;
            match signal {
                NegotiationSignal::TrackPublished { cid, track } => {
                    *step = "track_published";
                    if published
                        || cid != self.local_name
                        || !media_track_ok(&track, &self.local_name)
                    {
                        return Err(BootstrapError::Configuration);
                    }
                    control_notices
                        .bind_published(&track.sid)
                        .map_err(|_| BootstrapError::Configuration)?;
                    published = true;
                }
                NegotiationSignal::PublisherAnswer(sdp) => {
                    *step = "publisher_answer";
                    if publisher_answer {
                        return Err(BootstrapError::Configuration);
                    }
                    self.peer
                        .apply_publisher_answer(sdp.to_string())
                        .await
                        .map_err(|_| BootstrapError::Configuration)?;
                    publisher_answer = true;
                    pending_trickles
                        .flush(&self.peer, true)
                        .await
                        .map_err(|_| BootstrapError::Configuration)?;
                }
                NegotiationSignal::SubscriberOffer {
                    sdp,
                    id,
                    mid_to_track_id,
                } => {
                    *step = "subscriber_offer";
                    subscriber_offers
                        .begin_offer(&sdp, id)
                        .map_err(|_| BootstrapError::Configuration)?;
                    if self.remote_sid.as_ref().is_some_and(|sid| {
                        !mid_to_track_id.is_empty()
                            && !aegis_webrtc::sfu_peer::approved_offer_video_mid(
                                &sdp,
                                &mid_to_track_id,
                                sid,
                            )
                    }) {
                        return Err(BootstrapError::Configuration);
                    }
                    let answer = self
                        .peer
                        .answer_subscriber_offer(sdp.to_string())
                        .await
                        .map_err(|_| BootstrapError::Configuration)?;
                    self.send_request(
                        0x12,
                        SessionDescriptionView {
                            kind: "answer".into(),
                            sdp: answer,
                            id,
                            mid_to_track_id: HashMap::new(),
                        },
                    )
                    .await?;
                    subscriber_answer = true;
                    pending_trickles
                        .flush(&self.peer, false)
                        .await
                        .map_err(|_| BootstrapError::Configuration)?;
                    let (count, video, receiver_identity) = self.subscriber_state().await;
                    if self.remote_sid.is_none() {
                        subscriber_offers
                            .defer_offer(sdp, mid_to_track_id, count, video)
                            .map_err(|_| BootstrapError::Configuration)?;
                        continue;
                    }
                    let approved_track = self.remote_sid.as_ref().is_some_and(|sid| {
                        aegis_webrtc::sfu_peer::approved_offer_track(
                            &sdp,
                            &mid_to_track_id,
                            sid,
                            receiver_identity,
                        )
                    });
                    subscriber_offers
                        .applied_offer(count, video, approved_track)
                        .map_err(|_| BootstrapError::Configuration)?;
                }
                NegotiationSignal::ParticipantUpdate(update) => {
                    *step = "participant_update";
                    for participant in update.participants {
                        let counterpart = aegis_webrtc::sfu_peer::admit_pre_ready_identity(
                            (&self.local_identity, &self.local_participant_sid),
                            &self.counterpart_identity,
                            (
                                &participant.identity,
                                &participant.sid,
                                participant.state == PARTICIPANT_DISCONNECTED,
                            ),
                        )
                        .map_err(|_| BootstrapError::Configuration)?;
                        if !counterpart {
                            continue;
                        }
                        for track in participant.tracks {
                            if !media_track_ok(&track, &self.remote_name) {
                                continue;
                            }
                            control_notices
                                .bind_remote(&participant.sid, &track.sid)
                                .map_err(|_| BootstrapError::Configuration)?;
                            if let Some(existing) = &self.remote_sid {
                                if existing != &track.sid {
                                    return Err(BootstrapError::Configuration);
                                }
                            } else {
                                self.remote_sid = Some(track.sid.clone());
                                self.remote_participant_sid = Some(participant.sid.clone());
                                self.send_request(
                                    0x32,
                                    SubscribeTrackView {
                                        track_sids: vec![track.sid],
                                        subscribe: true,
                                    },
                                )
                                .await?;
                                subscriber_offers
                                    .request_subscription()
                                    .map_err(|_| BootstrapError::Configuration)?;
                                subscribed = true;
                                let (count, video, receiver_identity) =
                                    self.subscriber_state().await;
                                subscriber_offers
                                    .resolve_pending(
                                        self.remote_sid
                                            .as_deref()
                                            .ok_or(BootstrapError::Configuration)?,
                                        count,
                                        video,
                                        receiver_identity,
                                    )
                                    .map_err(|_| BootstrapError::Configuration)?;
                            }
                        }
                    }
                }
                NegotiationSignal::Trickle {
                    candidate_init,
                    target,
                    final_candidate,
                } => {
                    *step = "trickle";
                    if final_candidate && candidate_init.is_empty() {
                        continue;
                    }
                    let publisher = target == 0;
                    if (publisher && !publisher_answer) || (!publisher && !subscriber_answer) {
                        pending_trickles
                            .queue(&self.peer, candidate_init, publisher)
                            .map_err(|_| BootstrapError::Configuration)?;
                    } else {
                        self.peer
                            .apply_trickle_json(&candidate_init, publisher)
                            .await
                            .map_err(|_| BootstrapError::Configuration)?;
                    }
                }
                NegotiationSignal::Leave => {
                    *step = "leave";
                    return Err(BootstrapError::Configuration);
                }
                NegotiationSignal::RefreshToken => {
                    // A server token notice cannot renew this issuer grant.
                }
                NegotiationSignal::OperationRefusal | NegotiationSignal::ReconnectNotice => {
                    // A failed signal op or a reconnect offer grants no media.
                }
                NegotiationSignal::ControlNotice(notice) => {
                    *step = "control_notice";
                    control_notices
                        .observe(notice)
                        .map_err(|_| BootstrapError::Configuration)?;
                }
            }
            *step = "read_signal";
        }
        *step = "required_signals";
        if !(published
            && publisher_answer
            && subscriber_answer
            && subscribed
            && subscriber_offers.ready()
            && control_notices.room_bound())
        {
            return Err(BootstrapError::Configuration);
        }
        *step = "selected_ice";
        tokio::time::timeout_at(self.deadline, self.peer.wait_connected())
            .await
            .map_err(|_| BootstrapError::Configuration)?
            .map_err(|_| BootstrapError::Configuration)?;
        self.control_notices = control_notices;
        self.deadline = self.peer.media_deadline().into();
        Ok(())
    }

    // The session owns the Chrome TLS stream. Its AWS-LC pointers are Send
    // and are not Sync. `negotiate` runs on the multi-thread runtime inside
    // `JoinSet::spawn`, so this borrow is exclusive and the future stays Send
    // on platforms whose generated bindings leave those pointers `!Sync`.
    async fn subscriber_state(&mut self) -> (usize, bool, Option<bool>) {
        self.peer
            .subscriber_receiver_state(
                self.remote_sid.as_deref(),
                self.remote_participant_sid.as_deref().unwrap_or_default(),
            )
            .await
    }

    /// Compilation is the assertion: `negotiate` runs inside `JoinSet::spawn`.
    #[cfg(test)]
    #[allow(dead_code)]
    fn negotiate_future_is_send(session: &mut LiveMediaSession) {
        fn require_send<T: Send>(_: &T) {}
        require_send(&session.negotiate());
    }

    pub(crate) async fn send_frame(
        &mut self,
        kind: aegis_webrtc::sfu_media::FrameKind,
        payload: &[u8],
        ack: aegis_webrtc::sfu_media::AckStamp,
        duration: Duration,
    ) -> Result<([u8; aegis_webrtc::sfu_media::WIRE], usize), BootstrapError> {
        if self.remote_sid.is_none() || tokio::time::Instant::now() >= self.deadline {
            return Err(BootstrapError::Configuration);
        }
        self.peer
            .send_frame(kind, payload, ack, duration)
            .await
            .map_err(|_| BootstrapError::Configuration)
    }

    pub(crate) async fn retransmit(
        &mut self,
        wire: &[u8; aegis_webrtc::sfu_media::WIRE],
        duration: Duration,
    ) -> Result<usize, BootstrapError> {
        self.peer
            .retransmit(wire, duration)
            .await
            .map_err(|_| BootstrapError::Configuration)
    }

    /// Run one slot of the call-shaped video clock: send exactly the frame
    /// the shaper chose and report its encoded size back to it.
    async fn send_slot(
        &mut self,
        shaper: &mut aegis_webrtc::sfu_media::CallShaper,
        exchange: &mut aegis_webrtc::sfu_media::CarrierExchange,
    ) -> Result<(), BootstrapError> {
        use aegis_webrtc::sfu_media::{significant_len, FrameKind, Outgoing, SlotAction};
        if self.remote_sid.is_none() || tokio::time::Instant::now() >= self.deadline {
            return Err(BootstrapError::Configuration);
        }
        let started = std::time::Instant::now();
        let slot = shaper
            .plan(exchange, started)
            .map_err(|_| BootstrapError::Configuration)?;
        let (size, significant) = match slot.action {
            SlotAction::Retransmit(wire) => (
                self.retransmit(&wire, slot.duration).await?,
                Some(significant_len(&wire)),
            ),
            SlotAction::Send(outgoing) => {
                let stamp = exchange.ack_stamp();
                let (kind, payload) = match &outgoing {
                    Outgoing::Data(bytes) => (FrameKind::Data, bytes.as_slice()),
                    Outgoing::Fin => (FrameKind::Fin, &[][..]),
                    Outgoing::Ack => (FrameKind::Ack, &[][..]),
                    Outgoing::FinAck => (FrameKind::FinAck, &[][..]),
                };
                let (wire, size) = self.send_frame(kind, payload, stamp, slot.duration).await?;
                if matches!(kind, FrameKind::Data | FrameKind::Fin) {
                    exchange
                        .bind_wire(wire, started)
                        .map_err(|_| BootstrapError::Configuration)?;
                }
                (size, Some(significant_len(&wire)))
            }
            SlotAction::KeepAlive => {
                // A silent TCP application still publishes authenticated
                // media. This does not grant a new target or renew expiry.
                let stamp = exchange.ack_stamp();
                let (wire, size) = self
                    .send_frame(FrameKind::KeepAlive, &[], stamp, slot.duration)
                    .await?;
                exchange.stamp_sent();
                (size, Some(significant_len(&wire)))
            }
            SlotAction::Filler(target) => {
                if self.peer.picture_refresh_pending() {
                    self.peer.request_structure();
                    let stamp = exchange.ack_stamp();
                    let (wire, size) = self
                        .send_frame(FrameKind::KeepAlive, &[], stamp, slot.duration)
                        .await?;
                    exchange.stamp_sent();
                    (size, Some(significant_len(&wire)))
                } else {
                    (
                        self.peer
                            .send_filler(target, slot.duration)
                            .await
                            .map_err(|_| BootstrapError::Configuration)?,
                        None,
                    )
                }
            }
        };
        shaper.record(started, size, significant);
        Ok(())
    }

    pub(crate) async fn receive_frame(
        &mut self,
    ) -> Result<aegis_webrtc::sfu_media::ReceivedFrame, BootstrapError> {
        let sid = self
            .remote_sid
            .as_deref()
            .ok_or(BootstrapError::Configuration)?;
        let participant_sid = self
            .remote_participant_sid
            .as_deref()
            .ok_or(BootstrapError::Configuration)?;
        self.peer
            .receive_frame(sid, participant_sid)
            .await
            .map_err(|_| BootstrapError::Configuration)
    }

    /// Adapt the authenticated video tracks to the existing inner TLS byte
    /// admission. This adapter is private and remains feature gated. The
    /// caller must await the worker result after `serve_device_carrier` ends;
    /// dropping the owner aborts it and closes both WebRTC peers.
    pub(crate) async fn into_inner_tls_carrier(
        mut self,
    ) -> Result<
        (
            tokio::io::DuplexStream,
            tokio::task::JoinHandle<Result<(), BootstrapError>>,
        ),
        BootstrapError,
    > {
        self.negotiate().await?;
        let (device_side, media_side) = tokio::io::duplex(64 * 1024);
        let worker = tokio::spawn(async move { self.pump_bytes(media_side).await });
        Ok((device_side, worker))
    }

    async fn pump_bytes(
        &mut self,
        media_side: tokio::io::DuplexStream,
    ) -> Result<(), BootstrapError> {
        use aegis_webrtc::sfu_media::{
            CallShaper, CarrierExchange, FrameKind, ReceivedFrame, MAX_PLAIN,
        };
        let (mut outbound, mut inbound) = tokio::io::split(media_side);
        let mut exchange = CarrierExchange::new();
        let mut read_buf = vec![0u8; MAX_PLAIN];
        let mut shaper = CallShaper::new(std::time::Instant::now());
        let remote_sid = self
            .remote_sid
            .clone()
            .ok_or(BootstrapError::Configuration)?;
        let remote_participant_sid = self
            .remote_participant_sid
            .clone()
            .ok_or(BootstrapError::Configuration)?;
        let mut post_ready_notices = 0usize;
        let mut post_ready_keepalives = 0usize;
        let publisher_feedback = self.peer.publisher_feedback();
        while tokio::time::Instant::now() < self.deadline {
            if exchange.is_complete() {
                return Ok(());
            }
            let space = exchange.outbound_space();
            // Every slot sends one frame, like a camera that never stops: a
            // retransmission, a carrier frame, a keepalive or a filler.
            let slot_at = tokio::time::Instant::from_std(shaper.next_slot());
            tokio::select! {
                biased;
                feedback = publisher_feedback.poll() => {
                    if let Some(packets) = feedback.map_err(|_| BootstrapError::Configuration)? {
                        self.peer.observe_publisher_feedback(&packets);
                    }
                }
                received = self.peer.receive_frame(&remote_sid, &remote_participant_sid) => {
                    match received.map_err(|_| BootstrapError::Configuration)? {
                        ReceivedFrame::Fresh(frame) => {
                            exchange.observe(frame).map_err(|_| BootstrapError::Configuration)?;
                            let bytes = exchange.take_deliver();
                            if !bytes.is_empty() {
                                tokio::time::timeout_at(self.deadline, inbound.write_all(&bytes)).await
                                    .map_err(|_| BootstrapError::Configuration)?
                                    .map_err(|_| BootstrapError::Configuration)?;
                            }
                            if exchange.poll_inbound_fin() {
                                tokio::time::timeout_at(self.deadline, inbound.shutdown()).await
                                    .map_err(|_| BootstrapError::Configuration)?
                                    .map_err(|_| BootstrapError::Configuration)?;
                            }
                        }
                        ReceivedFrame::Duplicate { kind, .. }
                            if matches!(kind, FrameKind::Data | FrameKind::Fin) => {
                            exchange.note_duplicate(kind);
                        }
                        ReceivedFrame::Duplicate { .. } => {}
                        // Already outside the authenticated replay window.
                        // Never deliver it or acknowledge it.
                        ReceivedFrame::Stale => {}
                    }
                }
                signal = self.socket.next() => {
                    let message = signal.ok_or(BootstrapError::Configuration)?
                        .map_err(|_| BootstrapError::Configuration)?;
                    observe_ready_message(&mut self.control_notices, &mut post_ready_notices,
                        &mut post_ready_keepalives,
                        (&self.local_identity, &self.counterpart_identity), message)?;
                }
                read = outbound.read(&mut read_buf[..space]), if space > 0 => {
                    let count = read.map_err(|_| BootstrapError::Configuration)?;
                    if count == 0 {
                        exchange.close_outbound();
                    } else {
                        exchange.push_outbound(&read_buf[..count]);
                    }
                }
                _ = tokio::time::sleep_until(slot_at) => {
                    self.send_slot(&mut shaper, &mut exchange).await?;
                }
            }
        }
        Err(BootstrapError::Configuration)
    }

    /// The broker/media key proves only media custody. The existing inner
    /// device TLS registry, revocation, lease and target authorization are
    /// still executed by the ordinary server path before target resolution.
    /// The SFU address is not attributed to the enrolled device for IP bans.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn serve_inner_tls(
        self,
        authorization: aegis_webrtc::MediaDeviceLease,
        server: aegis_core::secure_channel::Server,
        policy: &crate::config::TargetPolicyConfig,
        rate_limiter: &crate::rate_limit::RateLimiter,
        privacy: Option<&aegis_core::carrier_runtime::PrivacySettings>,
        operational_log: crate::operational_log::OperationalLogPolicy,
    ) -> Result<(), BootstrapError> {
        authorization
            .check_current()
            .map_err(|_| BootstrapError::Configuration)?;
        let (carrier, mut worker) = tokio::select! {
            biased;
            () = authorization.revoked() => return Err(BootstrapError::Configuration),
            result = self.into_inner_tls_carrier() => result?,
        };
        let _abort_worker = device_admission::AbortWorker(worker.abort_handle());
        let forwarding = crate::session::serve_device_carrier_with_logging(
            carrier,
            server,
            policy,
            rate_limiter,
            None,
            || Ok(()),
            privacy,
            operational_log,
        );
        let admission = tokio::select! {
            biased;
            () = authorization.revoked() => Err(anyhow::anyhow!("SFU device authorization ended")),
            result = forwarding => result,
        };
        if admission.is_err() {
            worker.abort();
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut worker).await;
            return Err(BootstrapError::Configuration);
        }
        match tokio::time::timeout(Duration::from_secs(2), &mut worker).await {
            Ok(Ok(result)) => result,
            _ => {
                worker.abort();
                Err(BootstrapError::Configuration)
            }
        }
    }
}

impl std::fmt::Debug for IssuedMedia {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IssuedMedia([redacted])")
    }
}

fn bounded_ttl_seconds(remaining: Duration) -> Result<u64, BootstrapError> {
    let seconds = remaining.as_secs().min(30);
    if seconds == 0 {
        return Err(BootstrapError::Configuration);
    }
    Ok(seconds)
}

impl SfuBootstrap {
    /// Consume a broker-issued role and open LiveKit's signaling WebSocket
    /// through the exact pinned SFU TLS identity. The bearer is percent-encoded
    /// into the request target of a zeroizing buffer and is not copied into an
    /// error or Debug output. No media track is published by this method.
    #[allow(dead_code)]
    pub async fn connect_authenticated_signal(
        &self,
        issued: IssuedMedia,
    ) -> Result<AuthenticatedSignal, BootstrapError> {
        self.connect_authenticated_signal_on_path(issued, None)
            .await
    }

    async fn connect_authenticated_signal_on_path(
        &self,
        issued: IssuedMedia,
        allowed_ips: Option<&[IpAddr]>,
    ) -> Result<AuthenticatedSignal, BootstrapError> {
        if issued.issuer_id != self.issuer_id || issued.descriptor.remaining_for_issuer().is_zero()
        {
            return Err(BootstrapError::Configuration);
        }
        let tls = self.dial_verified_wss_tls().await?;
        if let Some(allowed) = allowed_ips {
            let selected = tls
                .get_ref()
                .peer_addr()
                .map_err(|_| BootstrapError::Configuration)?
                .ip();
            if !allowed.contains(&selected) {
                return Err(BootstrapError::Configuration);
            }
        }
        let mut socket = self.upgrade_private_signal(tls, &issued).await?;
        let (local_sid, room) = Self::read_join(&mut socket, &issued.descriptor).await?;
        if issued.issuer_id != self.issuer_id || issued.descriptor.remaining_for_issuer().is_zero()
        {
            return Err(BootstrapError::Configuration);
        }
        Ok(AuthenticatedSignal {
            socket: Some(socket),
            descriptor: issued.descriptor,
            local_sid,
            room,
            terminated: false,
        })
    }

    /// Form the secret-bearing upgrade in a zeroizing application buffer.
    /// The third-party handshake generator logs the fully serialized request
    /// at Trace and cannot be used with a bearer token.
    fn private_upgrade_request(
        &self,
        issued: &IssuedMedia,
    ) -> Result<(Zeroizing<Vec<u8>>, String), BootstrapError> {
        if issued.issuer_id != self.issuer_id || issued.descriptor.remaining_for_issuer().is_zero()
        {
            return Err(BootstrapError::Configuration);
        }
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| BootstrapError::Configuration)?;
        let key = STANDARD.encode(nonce);
        let expected = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
        let mut host = self
            .endpoint
            .host_str()
            .ok_or(BootstrapError::Configuration)?
            .to_owned();
        if let Some(port) = self.endpoint.port() {
            host.push(':');
            host.push_str(&port.to_string());
        }
        let mut headers = Vec::new();
        aegis_webrtc::append_chrome_websocket_headers(&mut headers, &host, &key);
        let line_len = aegis_webrtc::chrome_signal_request_line_len(
            issued.token.as_str(),
            env!("CARGO_PKG_VERSION"),
        )
        .ok_or(BootstrapError::Configuration)?;
        if line_len
            .checked_add(headers.len())
            .and_then(|len| len.checked_add(4))
            .filter(|len| *len <= MAX_UPGRADE_REQUEST)
            .is_none()
        {
            return Err(BootstrapError::Configuration);
        }
        // Capacity is reserved before the bearer is copied, so the zeroizing
        // buffer does not reallocate and leave the token in a dropped allocation.
        let mut request = Zeroizing::new(Vec::with_capacity(MAX_UPGRADE_REQUEST));
        if !aegis_webrtc::append_chrome_signal_request_line(
            &mut request,
            issued.token.as_str(),
            env!("CARGO_PKG_VERSION"),
        ) {
            return Err(BootstrapError::Configuration);
        }
        request.extend_from_slice(&headers);
        request.extend_from_slice(b"\r\n\r\n");
        if request.len() > MAX_UPGRADE_REQUEST {
            return Err(BootstrapError::Configuration);
        }
        Ok((request, expected))
    }

    async fn upgrade_private_signal<S>(
        &self,
        mut stream: S,
        issued: &IssuedMedia,
    ) -> Result<tokio_tungstenite::WebSocketStream<S>, BootstrapError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (request, expected) = self.private_upgrade_request(issued)?;
        let deadline = tokio::time::Instant::now() + SIGNAL_DEADLINE;
        tokio::time::timeout_at(deadline, stream.write_all(&request))
            .await
            .map_err(|_| BootstrapError::Configuration)?
            .map_err(|_| BootstrapError::Configuration)?;
        tokio::time::timeout_at(deadline, stream.flush())
            .await
            .map_err(|_| BootstrapError::Configuration)?
            .map_err(|_| BootstrapError::Configuration)?;
        drop(request);
        let mut response = [0u8; MAX_UPGRADE_HEADER];
        let mut used = 0usize;
        let (header_end, negotiated_deflate) = loop {
            if let Some((end, deflate)) = verify_upgrade_response(&response[..used], &expected)? {
                break (end, deflate);
            }
            if used == response.len() {
                return Err(BootstrapError::Configuration);
            }
            let count = tokio::time::timeout_at(deadline, stream.read(&mut response[used..]))
                .await
                .map_err(|_| BootstrapError::Configuration)?
                .map_err(|_| BootstrapError::Configuration)?;
            if count == 0 {
                return Err(BootstrapError::Configuration);
            }
            used += count;
        };
        let config = WebSocketConfig {
            max_message_size: Some(MAX_SIGNAL_MESSAGE),
            max_frame_size: Some(MAX_SIGNAL_MESSAGE),
            max_write_buffer_size: MAX_SIGNAL_MESSAGE * 2,
            permessage_deflate: negotiated_deflate,
            ..Default::default()
        };
        let trailing = response[header_end..used].to_vec();
        Ok(tokio_tungstenite::WebSocketStream::from_partially_read(
            stream,
            trailing,
            WsRole::Client,
            Some(config),
        )
        .await)
    }

    async fn read_join<S>(
        socket: &mut tokio_tungstenite::WebSocketStream<S>,
        descriptor: &ProvisionedSession,
    ) -> Result<(String, RoomBinding), BootstrapError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let frame = tokio::time::timeout(SIGNAL_DEADLINE, socket.next())
            .await
            .map_err(|_| BootstrapError::Configuration)?
            .ok_or(BootstrapError::Configuration)?
            .map_err(|_| BootstrapError::Configuration)?;
        match frame {
            WsMessage::Binary(bytes) => verify_join(&bytes, descriptor),
            _ => Err(BootstrapError::Configuration),
        }
    }

    /// Direct, bounded TLS to the configured self-hosted WSS origin. The
    /// private pinned root and exact DNS name are checked by rustls WebPKI in
    /// the shared Chrome TLS backend before a caller could send any token.
    /// This does not perform a WebSocket upgrade.
    #[allow(dead_code)]
    pub async fn dial_verified_wss_tls(
        &self,
    ) -> Result<TlsStream<tokio::net::TcpStream>, BootstrapError> {
        let host = self
            .endpoint
            .host_str()
            .ok_or(BootstrapError::Configuration)?;
        let port = self
            .endpoint
            .port_or_known_default()
            .ok_or(BootstrapError::Configuration)?;
        let stream = if let Some(addr) = self.connect_addr {
            tokio::time::timeout(TLS_DEADLINE, crate::tcp_nodelay::connect(addr))
                .await
                .map_err(|_| BootstrapError::RelayTls {
                    reason: RelayTlsFailure::DialTimeout,
                })?
                .map_err(|_| BootstrapError::RelayTls {
                    reason: RelayTlsFailure::Dial,
                })?
        } else {
            tokio::time::timeout(TLS_DEADLINE, crate::tcp_nodelay::connect((host, port)))
                .await
                .map_err(|_| BootstrapError::RelayTls {
                    reason: RelayTlsFailure::DialTimeout,
                })?
                .map_err(|_| BootstrapError::RelayTls {
                    reason: RelayTlsFailure::Dial,
                })?
        };
        self.verify_wss_tls(stream).await
    }

    /// Test seam for an already-connected stream. It retains the same pinned
    /// client configuration as the direct dialer and sends no bearer bytes.
    #[allow(dead_code)]
    async fn verify_wss_tls<S>(&self, stream: S) -> Result<TlsStream<S>, BootstrapError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let name = ServerName::try_from(self.tls_name.clone())
            .map_err(|_| BootstrapError::Configuration)?;
        tokio::time::timeout(TLS_DEADLINE, self.client_tls.connect(name, stream))
            .await
            .map_err(|_| BootstrapError::RelayTls {
                reason: RelayTlsFailure::HandshakeTimeout,
            })?
            .map_err(|error| BootstrapError::RelayTls {
                reason: RelayTlsFailure::from_handshake(&error),
            })
    }

    /// Consume a broker-issued descriptor; never accept room, role or identity
    /// from the caller. The broker must have authenticated the role and claim.
    /// JWT issuance is not SFU one-use admission: replay remains possible until
    /// expiry, so the future transport still needs replay/room policy tests.
    #[allow(dead_code)]
    fn issue_for_authenticated_v1(
        &self,
        descriptor: ProvisionedSession,
    ) -> Result<IssuedMedia, BootstrapError> {
        // The production caller cannot choose or extend the token clock.
        let now = SystemTime::now();
        let seconds = bounded_ttl_seconds(descriptor.remaining_for_issuer())?;
        let issued = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| BootstrapError::Configuration)?
            .as_secs();
        let expires = issued
            .checked_add(seconds)
            .ok_or(BootstrapError::Configuration)?;
        let api_key =
            std::str::from_utf8(&self.api_key).map_err(|_| BootstrapError::Configuration)?;
        let identity = descriptor.identity_for_issuer();
        let payload = serde_json::json!({
            "iss": api_key,
            "sub": identity,
            "iat": issued,
            "nbf": issued,
            "exp": expires,
            "video": {
                "roomJoin": true,
                "room": descriptor.room_for_issuer(),
                "canPublish": true,
                "canSubscribe": true,
                "canPublishData": false,
                "canPublishSources": ["camera"],
                "canUpdateOwnMetadata": false
            }
        });
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let body = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&payload).map_err(|_| BootstrapError::Configuration)?);
        let signing_input = format!("{header}.{body}");
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.api_secret)
            .map_err(|_| BootstrapError::Configuration)?;
        mac.update(signing_input.as_bytes());
        let signature = Zeroizing::new(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()));
        let token = Zeroizing::new(format!("{signing_input}.{}", signature.as_str()));
        Ok(IssuedMedia {
            token,
            descriptor,
            issuer_id: self.issuer_id,
        })
    }
}

impl std::fmt::Debug for SfuBootstrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SfuBootstrap([redacted])")
    }
}

#[cfg(feature = "sfu-media-vp8")]
impl aegis_webrtc::MediaGrantIssuer for SfuBootstrap {
    fn issue_client(
        &self,
        descriptor: ProvisionedSession,
    ) -> aegis_webrtc::Result<aegis_webrtc::sfu_media::ProtectedMediaGrant> {
        let issued = self
            .issue_for_authenticated_v1(descriptor)
            .map_err(|_| aegis_webrtc::Error::Signaling)?;
        issued
            .descriptor
            .into_protected_client_grant(issued.token)
            .map_err(|_| aegis_webrtc::Error::Signaling)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    #[error("SFU bootstrap configuration rejected")]
    Configuration,
    #[error("sfu_relay_tls_failed: {reason}")]
    RelayTls { reason: RelayTlsFailure },
}

/// Static diagnostics only: no endpoint, bearer, certificate or backend text.
#[derive(Debug, thiserror::Error)]
pub enum RelayTlsFailure {
    #[error("dial_timeout")]
    DialTimeout,
    #[error("dial_failed")]
    Dial,
    #[error("handshake_timeout")]
    HandshakeTimeout,
    #[error("handshake_rejected")]
    HandshakeRejected,
    #[error("certificate_name_ca_or_validity_rejected")]
    CertificateRejected,
    #[error("tls_version_or_signature_incompatible")]
    ProtocolIncompatible,
    #[error("peer_tls_alert")]
    PeerAlert,
    #[error("handshake_transport_failed")]
    HandshakeTransport,
}

impl RelayTlsFailure {
    fn from_handshake(error: &std::io::Error) -> Self {
        match error
            .get_ref()
            .and_then(|e| e.downcast_ref::<rustls::Error>())
        {
            Some(rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented) => {
                Self::CertificateRejected
            }
            Some(rustls::Error::PeerIncompatible(_)) => Self::ProtocolIncompatible,
            Some(rustls::Error::AlertReceived(_)) => Self::PeerAlert,
            _ if error.kind() != std::io::ErrorKind::InvalidData => Self::HandshakeTransport,
            _ => Self::HandshakeRejected,
        }
    }
}

fn name_ok(name: &str) -> bool {
    if name.len() > 253 || name.is_empty() || !name.is_ascii() || name != name.to_ascii_lowercase()
    {
        return false;
    }
    if name.parse::<IpAddr>().is_ok() || !name.contains('.') {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn path_ok(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|part| !matches!(part, Component::CurDir | Component::ParentDir))
}

fn line(raw: &[u8], min: usize, max: usize) -> Result<&[u8], BootstrapError> {
    let value = raw.strip_suffix(b"\n").unwrap_or(raw);
    if !(min..=max).contains(&value.len()) || value.iter().any(|b| !b.is_ascii_graphic()) {
        return Err(BootstrapError::Configuration);
    }
    Ok(value)
}

impl SfuBootstrapSettings {
    /// Read only through Aegis's descriptor-checked secret-file owner. The
    /// exact endpoint TLS name still has to be checked by the future dialer.
    pub fn load(&self) -> Result<SfuBootstrap, BootstrapError> {
        if !name_ok(&self.tls_name)
            || !path_ok(&self.api_key_file)
            || !path_ok(&self.api_secret_file)
            || !path_ok(&self.tls_root_der_file)
            || self.api_key_file == self.api_secret_file
            || self.api_key_file == self.tls_root_der_file
            || self.api_secret_file == self.tls_root_der_file
        {
            return Err(BootstrapError::Configuration);
        }
        let endpoint = Url::parse(&self.endpoint).map_err(|_| BootstrapError::Configuration)?;
        if endpoint.scheme() != "wss"
            || endpoint.host_str() != Some(self.tls_name.as_str())
            || endpoint.username() != ""
            || endpoint.password().is_some()
            || endpoint.path() != "/"
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || endpoint.origin().ascii_serialization() != self.endpoint
            || self.connect_addr.is_some_and(|addr| {
                !addr.ip().is_loopback() || Some(addr.port()) != endpoint.port_or_known_default()
            })
        {
            return Err(BootstrapError::Configuration);
        }
        aegis_core::secret_file::trusted_read_parent(&self.api_key_file)
            .map_err(|_| BootstrapError::Configuration)?;
        aegis_core::secret_file::trusted_read_parent(&self.api_secret_file)
            .map_err(|_| BootstrapError::Configuration)?;
        aegis_core::secret_file::trusted_read_parent(&self.tls_root_der_file)
            .map_err(|_| BootstrapError::Configuration)?;
        let mut api_key = aegis_core::secret_file::read(&self.api_key_file, (MAX_KEY + 2) as u64)
            .map_err(|_| BootstrapError::Configuration)?;
        let mut api_secret =
            aegis_core::secret_file::read(&self.api_secret_file, (MAX_SECRET + 2) as u64)
                .map_err(|_| BootstrapError::Configuration)?;
        let root_der = aegis_core::secret_file::read(&self.tls_root_der_file, MAX_ROOT_DER as u64)
            .map_err(|_| BootstrapError::Configuration)?;
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(root_der.to_vec()))
            .map_err(|_| BootstrapError::Configuration)?;
        // The device's Chrome-class backend, but the WebSocket ALPN only:
        // WSS offers http/1.1 and no h2 ALPS. Trust
        // remains exactly this private root and the configured DNS name.
        let client_tls = ChromeOuterConnector::new(roots, &[b"http/1.1".to_vec()], None)
            .map_err(|_| BootstrapError::Configuration)?;
        let key_len = line(&api_key, 8, MAX_KEY)?.len();
        let secret_len = line(&api_secret, 32, MAX_SECRET)?.len();
        api_key.truncate(key_len);
        api_secret.truncate(secret_len);
        if *api_key == *api_secret {
            return Err(BootstrapError::Configuration);
        }
        let mut issuer_id = [0u8; 32];
        rand::rngs::OsRng
            .try_fill_bytes(&mut issuer_id)
            .map_err(|_| BootstrapError::Configuration)?;
        Ok(SfuBootstrap {
            endpoint,
            tls_name: self.tls_name.clone(),
            connect_addr: self.connect_addr,
            api_key,
            api_secret,
            client_tls,
            issuer_id,
        })
    }
}

#[cfg(all(test, unix))]
#[path = "sfu_bootstrap_tls_tests.rs"]
mod tls_tests;

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[cfg(feature = "sfu-media-vp8")]
    #[test]
    fn permission_notice_is_typed_but_not_media_readiness() {
        let mut payload = vec![0x0a, 9];
        payload.extend_from_slice(b"PA_remote");
        payload.extend_from_slice(&[0x12, 9]);
        payload.extend_from_slice(b"TR_remote");
        payload.extend_from_slice(&[0x18, 1]);
        let mut frame = vec![0x7a, payload.len() as u8];
        frame.extend_from_slice(&payload);
        assert!(matches!(
            decode_negotiation_signal(&frame).unwrap(),
            NegotiationSignal::ControlNotice(_)
        ));
        frame[0] = 0x78;
        assert!(decode_negotiation_signal(&frame).is_err());
    }

    #[cfg(feature = "sfu-media-vp8")]
    #[test]
    fn local_track_subscribed_is_typed_and_does_not_grant_media() {
        let mut payload = vec![0x0a, 8];
        payload.extend_from_slice(b"TR_local");
        let mut frame = vec![0xba, 0x01, payload.len() as u8];
        frame.extend_from_slice(&payload);
        let decoded = decode_negotiation_signal(&frame).unwrap();
        assert!(matches!(decoded, NegotiationSignal::ControlNotice(_)));
        assert_eq!(format!("{decoded:?}"), "NegotiationSignal([redacted])");
        let mut window = aegis_webrtc::sfu_peer::SfuControlNoticeWindow::default();
        assert!(window
            .observe(match decoded {
                NegotiationSignal::ControlNotice(notice) => notice,
                _ => unreachable!(),
            })
            .is_err());
        window.bind_published("TR_local").unwrap();
        let again = decode_negotiation_signal(&frame).unwrap();
        let notice = match again {
            NegotiationSignal::ControlNotice(notice) => notice,
            _ => unreachable!(),
        };
        window.observe(notice).unwrap();
        assert!(decode_negotiation_signal(&[0xba, 0x81, 0x00, 0x01, b'x']).is_err());
    }

    #[cfg(feature = "sfu-media-vp8")]
    #[test]
    fn ready_signaling_bounds_refresh_and_closes_on_permission_change() {
        let mut window = aegis_webrtc::sfu_peer::SfuControlNoticeWindow::default();
        window.bind_remote("PA_remote", "TR_remote").unwrap();
        let refresh = b"header.payload.signature";
        let mut frame = vec![0x82, 0x01, refresh.len() as u8];
        frame.extend_from_slice(refresh);
        let mut count = 0;
        for _ in 0..aegis_webrtc::sfu_signal_codec::MAX_READY_NOTICES {
            observe_ready_signal(
                &mut window,
                &mut count,
                decode_negotiation_signal(&frame).unwrap(),
            )
            .unwrap();
        }
        assert!(observe_ready_signal(
            &mut window,
            &mut count,
            decode_negotiation_signal(&frame).unwrap()
        )
        .is_err());

        let mut permission = vec![0x7a, 24, 0x0a, 9];
        permission.extend_from_slice(b"PA_remote");
        permission.extend_from_slice(&[0x12, 9]);
        permission.extend_from_slice(b"TR_remote");
        permission.extend_from_slice(&[0x18, 1]);
        let mut count = 0;
        observe_ready_signal(
            &mut window,
            &mut count,
            decode_negotiation_signal(&permission).unwrap(),
        )
        .unwrap();
        assert!(observe_ready_signal(
            &mut window,
            &mut count,
            decode_negotiation_signal(&permission).unwrap()
        )
        .is_err());
        let mut wrong = permission.clone();
        wrong[7] = b'f';
        let mut fresh = aegis_webrtc::sfu_peer::SfuControlNoticeWindow::default();
        fresh.bind_remote("PA_remote", "TR_remote").unwrap();
        let mut count = 0;
        assert!(observe_ready_signal(
            &mut fresh,
            &mut count,
            decode_negotiation_signal(&wrong).unwrap()
        )
        .is_err());
        let last = permission.len() - 1;
        permission[last] = 0;
        assert!(decode_negotiation_signal(&permission).is_err());
    }

    #[cfg(feature = "sfu-media-vp8")]
    const IDS: (&str, &str) = ("room_intermediary", "room_client");

    #[cfg(feature = "sfu-media-vp8")]
    fn ready_update(entries: &[(&str, &str, i32, &[&str])]) -> WsMessage {
        let update = ParticipantUpdateView {
            participants: entries
                .iter()
                .map(|(sid, identity, state, tracks)| ParticipantTracksView {
                    sid: (*sid).into(),
                    identity: (*identity).into(),
                    state: *state,
                    tracks: tracks
                        .iter()
                        .map(|sid| TrackInfoView {
                            sid: (*sid).into(),
                            kind: 1,
                            name: "client".into(),
                            width: 256,
                            height: 256,
                            source: 1,
                        })
                        .collect(),
                })
                .collect(),
        }
        .encode_to_vec();
        let mut frame = vec![0x2a];
        let mut size = update.len();
        while size >= 0x80 {
            frame.push((size as u8 & 0x7f) | 0x80);
            size >>= 7;
        }
        frame.push(size as u8);
        frame.extend_from_slice(&update);
        WsMessage::Binary(frame)
    }

    #[cfg(feature = "sfu-media-vp8")]
    #[test]
    fn ready_participant_update_keeps_binding_and_grants_nothing() {
        let mut window = aegis_webrtc::sfu_peer::SfuControlNoticeWindow::default();
        window.bind_remote("PA_remote", "TR_remote").unwrap();
        window.bind_local("PA_local").unwrap();
        let (mut notices, mut keepalives) = (0, 0);
        // LiveKit 1.13.9 sends both JOINED to ACTIVE transitions right
        // after readiness.
        for update in [
            ready_update(&[("PA_local", "room_intermediary", 2, &["TR_local"])]),
            ready_update(&[("PA_remote", "room_client", 2, &["TR_remote"])]),
            ready_update(&[
                ("PA_local", "room_intermediary", 2, &["TR_local"]),
                ("PA_remote", "room_client", 2, &["TR_remote"]),
            ]),
        ] {
            observe_ready_message(&mut window, &mut notices, &mut keepalives, IDS, update).unwrap();
        }
        assert_eq!((notices, keepalives), (3, 0));
        for refused in [
            ready_update(&[("PA_remote", "room_client", 3, &["TR_remote"])]),
            ready_update(&[("PA_rejoined", "room_client", 2, &["TR_remote"])]),
            ready_update(&[("PA_remote", "room_client", 2, &["TR_other"])]),
            ready_update(&[("PA_remote", "room_client", 2, &[])]),
            ready_update(&[("PA_third", "room_third", 2, &[])]),
            ready_update(&[("PA_local", "room_intermediary", 3, &["TR_local"])]),
            ready_update(&[("PA_rejoined", "room_intermediary", 2, &["TR_local"])]),
        ] {
            assert!(observe_ready_message(
                &mut window,
                &mut notices,
                &mut keepalives,
                IDS,
                refused
            )
            .is_err());
        }
        // Updates share the bounded post-READY notice budget.
        let mut notices = aegis_webrtc::sfu_signal_codec::MAX_READY_NOTICES;
        assert!(observe_ready_message(
            &mut window,
            &mut notices,
            &mut keepalives,
            IDS,
            ready_update(&[("PA_local", "room_intermediary", 2, &[])])
        )
        .is_err());
    }

    #[cfg(feature = "sfu-media-vp8")]
    #[test]
    fn ready_signaling_accepts_bounded_websocket_keepalive_only() {
        let mut window = aegis_webrtc::sfu_peer::SfuControlNoticeWindow::default();
        window.bind_remote("PA_remote", "TR_remote").unwrap();
        // LiveKit pings the signaling socket every 10 s for the whole
        // session; a 300 s media lifetime sees about 30 of them.
        let (mut notices, mut keepalives) = (0, 0);
        for _ in 0..MAX_READY_KEEPALIVES {
            observe_ready_message(
                &mut window,
                &mut notices,
                &mut keepalives,
                IDS,
                WsMessage::Ping(Vec::new()),
            )
            .unwrap();
        }
        assert_eq!(notices, 0);
        for keepalive in [WsMessage::Ping(Vec::new()), WsMessage::Pong(Vec::new())] {
            assert!(observe_ready_message(
                &mut window,
                &mut notices,
                &mut keepalives,
                IDS,
                keepalive
            )
            .is_err());
        }
        let refresh = b"header.payload.signature";
        let mut frame = vec![0x82, 0x01, refresh.len() as u8];
        frame.extend_from_slice(refresh);
        let (mut notices, mut keepalives) = (0, 0);
        observe_ready_message(
            &mut window,
            &mut notices,
            &mut keepalives,
            IDS,
            WsMessage::Pong(b"x".to_vec()),
        )
        .unwrap();
        observe_ready_message(
            &mut window,
            &mut notices,
            &mut keepalives,
            IDS,
            WsMessage::Binary(frame),
        )
        .unwrap();
        assert_eq!((notices, keepalives), (1, 1));
        // A keepalive never admits another socket frame or a negotiation
        // signal after READY.
        for message in [
            WsMessage::Text("x".into()),
            WsMessage::Close(None),
            WsMessage::Binary(vec![0x2a, 0x02, 0x0a, 0x00]),
            WsMessage::Binary(vec![0x9a, 0x01, 0x01, b'x']),
        ] {
            assert!(observe_ready_message(
                &mut window,
                &mut notices,
                &mut keepalives,
                IDS,
                message
            )
            .is_err());
        }
    }
    use futures::SinkExt;
    use rcgen::generate_simple_self_signed;
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
        pin::Pin,
        sync::atomic::{AtomicBool, Ordering},
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio_tungstenite::tungstenite::{
        client::IntoClientRequest,
        http::{header::AUTHORIZATION, HeaderValue},
    };

    struct StallWrite<S> {
        inner: S,
        stalled: Arc<AtomicBool>,
        dropped: Arc<AtomicBool>,
    }

    impl<S> Drop for StallWrite<S> {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for StallWrite<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for StallWrite<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.stalled.load(Ordering::SeqCst) {
                Poll::Pending
            } else {
                Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
            }
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            if self.stalled.load(Ordering::SeqCst) {
                Poll::Pending
            } else {
                Pin::new(&mut self.get_mut().inner).poll_flush(cx)
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            if self.stalled.load(Ordering::SeqCst) {
                Poll::Pending
            } else {
                Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
            }
        }
    }

    pub(super) fn fixture() -> (tempfile::TempDir, SfuBootstrapSettings) {
        let dir = tempfile::tempdir().unwrap();
        // The loader rejects a group-writable parent. A 002 umask would leave
        // this directory at 0775, so the fixture pins the mode the check requires.
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let key = dir.path().join("api-key");
        let secret = dir.path().join("api-secret");
        let root = dir.path().join("tls-root.der");
        let cert = generate_simple_self_signed(vec!["sfu.example.org".into()]).unwrap();
        fs::write(&root, cert.cert.der().as_ref()).unwrap();
        fs::write(&key, b"fixture_key_12345\n").unwrap();
        fs::write(
            &secret,
            b"fixture_secret_abcdefghijklmnopqrstuvwxyz_123456\n",
        )
        .unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o600)).unwrap();
        (
            dir,
            SfuBootstrapSettings {
                endpoint: "wss://sfu.example.org".into(),
                tls_name: "sfu.example.org".into(),
                connect_addr: None,
                api_key_file: key,
                api_secret_file: secret,
                tls_root_der_file: root,
            },
        )
    }

    fn encoded_join(room: &str, identity: &str, alternative_url: &str) -> Vec<u8> {
        let join = JoinResponseView {
            room: Some(RoomView {
                sid: "RM_fixture".into(),
                name: room.into(),
            }),
            participant: Some(ParticipantView {
                sid: "PA_fixture".into(),
                identity: identity.into(),
            }),
            alternative_url: alternative_url.into(),
        };
        let payload = join.encode_to_vec();
        let mut response = vec![0x0a];
        let mut remaining = payload.len();
        while remaining >= 0x80 {
            response.push((remaining as u8 & 0x7f) | 0x80);
            remaining >>= 7;
        }
        response.push(remaining as u8);
        response.extend(payload);
        response
    }

    fn encoded_signal(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut response = vec![tag];
        let mut remaining = payload.len();
        while remaining >= 0x80 {
            response.push((remaining as u8 & 0x7f) | 0x80);
            remaining >>= 7;
        }
        response.push(remaining as u8);
        response.extend_from_slice(payload);
        response
    }

    #[test]
    fn refresh_notice_is_bounded_typed_and_cannot_change_authorization() {
        fn refresh_frame(payload: &[u8]) -> Vec<u8> {
            let mut response = vec![0x82, 0x01];
            let mut remaining = payload.len();
            while remaining >= 0x80 {
                response.push((remaining as u8 & 0x7f) | 0x80);
                remaining >>= 7;
            }
            response.push(remaining as u8);
            response.extend_from_slice(payload);
            response
        }
        let valid = refresh_frame(b"header.payload.signature");
        let decoded = decode_negotiation_signal(&valid).unwrap();
        assert!(matches!(&decoded, NegotiationSignal::RefreshToken));
        assert_eq!(format!("{decoded:?}"), "NegotiationSignal([redacted])");
        for invalid in [
            refresh_frame(b""),
            refresh_frame(&[0xff]),
            refresh_frame(b"header payload"),
            refresh_frame(&vec![b'a'; 4097]),
            [valid.clone(), valid.clone()].concat(),
            vec![0x80, 0x01, 0x01, b'x'], // field 16, wrong wire type
            vec![0x82, 0x81, 0x00, 0x01, b'x'], // noncanonical key
            vec![0x8a, 0x01, 0x01, b'x'], // unknown field 17
        ] {
            assert!(decode_negotiation_signal(&invalid).is_err());
        }
        // Every other official SignalResponse field remains fail closed.
        for field in (1..=31).filter(|field| !matches!(*field, 2..=6 | 8 | 16)) {
            let key = field * 8 + 2;
            let mut frame = if key < 128 {
                vec![key as u8]
            } else {
                vec![(key as u8 & 0x7f) | 0x80, (key >> 7) as u8]
            };
            frame.extend_from_slice(&[1, b'x']);
            assert!(decode_negotiation_signal(&frame).is_err(), "field {field}");
        }
        assert!(matches!(
            decode_negotiation_signal(&[0x42, 0x00]),
            Ok(NegotiationSignal::Leave)
        ));
        assert!(decode_negotiation_signal(&[0x42, 0x02, 0x18, 0x01]).is_err());
    }

    #[test]
    fn negotiation_signal_is_single_bounded_redacted_and_never_media_ready() {
        let answer = encoded_signal(
            0x12,
            &SessionDescriptionView {
                kind: "answer".into(),
                sdp: "v=0\r\na=mid:0\r\n".into(),
                ..Default::default()
            }
            .encode_to_vec(),
        );
        let offer = encoded_signal(
            0x1a,
            &SessionDescriptionView {
                kind: "offer".into(),
                sdp: "v=0\r\na=mid:1\r\n".into(),
                id: 11,
                mid_to_track_id: HashMap::from([("1".into(), "TR_approved".into())]),
            }
            .encode_to_vec(),
        );
        assert!(matches!(
            decode_negotiation_signal(&answer).unwrap(),
            NegotiationSignal::PublisherAnswer(_)
        ));
        match decode_negotiation_signal(&offer).unwrap() {
            NegotiationSignal::SubscriberOffer {
                id,
                mid_to_track_id,
                ..
            } => {
                assert_eq!(id, 11);
                assert_eq!(
                    mid_to_track_id.get("1").map(String::as_str),
                    Some("TR_approved")
                );
            }
            _ => panic!("wrong signal kind"),
        }
        let trickle = encoded_signal(
            0x22,
            &TrickleView {
                candidate_init: r#"{"candidate":"candidate:1 1 udp 1 127.0.0.1 7777 typ host"}"#
                    .into(),
                target: 0,
                final_candidate: false,
            }
            .encode_to_vec(),
        );
        let event = decode_negotiation_signal(&trickle).unwrap();
        assert_eq!(format!("{event:?}"), "NegotiationSignal([redacted])");
        assert!(matches!(
            event,
            NegotiationSignal::Trickle {
                target: 0,
                final_candidate: false,
                ..
            }
        ));
        assert!(matches!(
            decode_negotiation_signal(&[0x42, 0]).unwrap(),
            NegotiationSignal::Leave
        ));
        let mut duplicate = offer.clone();
        duplicate.extend_from_slice(&answer);
        assert!(decode_negotiation_signal(&duplicate).is_err());
        assert!(decode_negotiation_signal(&[0x0a, 0]).is_err());
        assert!(decode_negotiation_signal(&vec![0x12; MAX_SIGNAL_MESSAGE + 1]).is_err());
        assert!(decode_negotiation_signal(&encoded_signal(
            0x12,
            &SessionDescriptionView {
                kind: "offer".into(),
                sdp: "v=0\r\n".into(),
                ..Default::default()
            }
            .encode_to_vec(),
        ))
        .is_err());
        assert!(decode_negotiation_signal(&encoded_signal(
            0x22,
            &TrickleView {
                candidate_init: "{}".into(),
                target: 0,
                final_candidate: false
            }
            .encode_to_vec(),
        ))
        .is_err());
        assert!(decode_negotiation_signal(&encoded_signal(
            0x22,
            &TrickleView {
                candidate_init: String::new(),
                target: 2,
                final_candidate: true
            }
            .encode_to_vec(),
        ))
        .is_err());
    }

    #[test]
    fn leave_action_requires_fresh_authorization_and_rejects_ambiguous_payloads() {
        let leave = |payload: &[u8]| decode_negotiation_signal(&encoded_signal(0x42, payload));
        assert!(matches!(leave(&[]).unwrap(), NegotiationSignal::Leave));
        assert!(matches!(
            leave(&[0x10, 0x03, 0x18, 0x00]).unwrap(),
            NegotiationSignal::Leave
        ));
        // An extra field, including empty regions, stays a terminal
        // disconnect while action is 0. The region value is not followed.
        assert!(matches!(
            leave(&[0x20, 0x00]).unwrap(),
            NegotiationSignal::Leave
        ));
        assert!(matches!(
            leave(&[0x22, 0x00]).unwrap(),
            NegotiationSignal::Leave
        ));
        assert!(matches!(
            leave(&[0x22, 0x00, 0x18, 0x00]).unwrap(),
            NegotiationSignal::Leave
        ));
        // A legacy reconnect hint, RESUME and RECONNECT are all terminal
        // refusals until a newly authorized descriptor is issued and bound.
        // Regions do not make action 1 acceptable.
        for payload in [
            &[0x08, 0x01][..],
            &[0x18, 0x01],
            &[0x18, 0x02],
            &[0x18, 0x03],
            &[0x18, 0x01, 0x18, 0x00],
            &[0x18],
            &[0x18, 0x80, 0x00],
            &[0x18, 0x80, 0x80, 0x80, 0x80, 0x80],
            &[0x22, 0x00, 0x18, 0x01],
            &[0x20, 0x80, 0x00],
            &[0x10, 0x11], // unknown disconnect reason
            &[0x08, 0x02], // invalid bool
        ] {
            assert!(
                leave(payload).is_err(),
                "accepted leave payload {payload:?}"
            );
        }
    }

    #[test]
    fn protocol_fifteen_fields_are_typed_and_do_not_open_media() {
        let refusal = decode_negotiation_signal(&[0xb2, 0x01, 0x00]).unwrap();
        assert!(matches!(refusal, NegotiationSignal::OperationRefusal));
        assert_eq!(format!("{refusal:?}"), "NegotiationSignal([redacted])");
        let reconnect = decode_negotiation_signal(&[0x9a, 0x01, 0x02, 0x08, 0x01]).unwrap();
        assert!(matches!(reconnect, NegotiationSignal::ReconnectNotice));
        assert_eq!(format!("{reconnect:?}"), "NegotiationSignal([redacted])");
        let mut long_varint = vec![0x08];
        long_varint.extend(std::iter::repeat_n(0x80, 10));
        long_varint.push(0x00);
        let overflow_key = [0x88, 0x80, 0x80, 0x80, 0x10, 0x00];
        for (key, payload) in [
            ([0x9a, 0x01], &long_varint[..]),
            ([0xb2, 0x01], &long_varint[..]),
            ([0x9a, 0x01], &overflow_key[..]),
            ([0xb2, 0x01], &overflow_key[..]),
        ] {
            let mut frame = key.to_vec();
            frame.push(payload.len() as u8);
            frame.extend_from_slice(payload);
            assert!(
                decode_negotiation_signal(&frame).is_err(),
                "accepted malformed notice {frame:?}"
            );
        }
        let wide_u64 = [0x9a, 0x01, 0x06, 0x08, 0x80, 0x80, 0x80, 0x80, 0x10];
        assert!(matches!(
            decode_negotiation_signal(&wide_u64).unwrap(),
            NegotiationSignal::ReconnectNotice
        ));
        assert!(decode_negotiation_signal(&[0xb2, 0x01, 0x01, 0x0a]).is_err());
        assert!(decode_negotiation_signal(&[0xc2, 0x01, 0x00]).is_err());
        assert!(decode_negotiation_signal(&[0xb2, 0x01, 0x02, 0x01, b'x']).is_err());
        let deferred = JoinResponseView {
            room: Some(RoomView {
                sid: String::new(),
                name: "room_a".into(),
            }),
            participant: Some(ParticipantView {
                sid: "PA_fixture".into(),
                identity: "ident".into(),
            }),
            alternative_url: String::new(),
        };
        let deferred = encoded_signal(0x0a, &deferred.encode_to_vec());
        assert!(matches!(
            classify_join(&deferred, "room_a", "ident").unwrap(),
            ClassifiedJoin::RoomSidDeferred(sid, room) if sid == "PA_fixture" && !room.is_bound()
        ));
        assert!(
            !retain_classified_join(classify_join(&deferred, "room_a", "ident").unwrap())
                .1
                .is_bound()
        );
        let bound = encoded_join("room_a", "ident", "");
        assert!(matches!(
            classify_join(&bound, "room_a", "ident").unwrap(),
            ClassifiedJoin::Bound(sid, room) if sid == "PA_fixture" && room.is_bound()
        ));
        assert!(classify_join(
            &encoded_join("room_a", "ident", "wss://other.invalid"),
            "room_a",
            "ident"
        )
        .is_err());
    }

    #[cfg(feature = "sfu-media-vp8")]
    #[test]
    fn protocol_fifteen_fixture_notices_and_malformed_room_update() {
        use aegis_webrtc::sfu_peer::SfuControlNoticeWindow;
        let fixtures: HashMap<String, String> = serde_json::from_str(include_str!(
            "../../aegis-webrtc/fixtures/livekit-1.13.9-protocol15.json"
        ))
        .unwrap();
        for name in [
            "quality_lost",
            "subscribed_quality",
            "request_response",
            "request_refusal",
            "leave_extra",
            "room_update",
        ] {
            decode_negotiation_signal(&hex::decode(&fixtures[name]).unwrap()).unwrap();
        }
        let frame = |name: &str| hex::decode(&fixtures[name]).unwrap();
        let notice = |name: &str| decode_negotiation_signal(&frame(name)).unwrap();
        let (sid, room) = retain_classified_join(
            classify_join(&frame("join_deferred"), "room_a", "ident").unwrap(),
        );
        let mut window = SfuControlNoticeWindow::default();
        window.bind_local(&sid).unwrap();
        window.bind_room(room).unwrap();
        let mut count = 0;
        for name in [
            "quality_lost",
            "subscribed_quality",
            "request_response",
            "request_refusal",
        ] {
            observe_ready_signal(&mut window, &mut count, notice(name)).unwrap();
            assert!(!window.room_bound());
        }
        for _ in 0..2 {
            observe_ready_signal(&mut window, &mut count, notice("room_update")).unwrap();
            assert!(window.room_bound());
        }
        for name in ["room_foreign", "room_rebound", "leave_extra"] {
            assert!(observe_ready_signal(&mut window, &mut count, notice(name)).is_err());
        }
        let room_update = frame("room_update");
        let duplicate = [room_update.as_slice(), room_update.as_slice()].concat();
        assert!(decode_negotiation_signal(&duplicate).is_err());
        let mut unbound = SfuControlNoticeWindow::default();
        let mut no_notices = 0;
        assert!(
            observe_ready_signal(&mut unbound, &mut no_notices, notice("room_update")).is_err()
        );
        while count < aegis_webrtc::sfu_signal_codec::MAX_READY_NOTICES {
            observe_ready_signal(&mut window, &mut count, notice("request_response")).unwrap();
        }
        assert!(observe_ready_signal(&mut window, &mut count, notice("room_update")).is_err());
        assert!(decode_negotiation_signal(&[0x5a, 0x02, 0x08, 0x00]).is_err());
        assert!(decode_negotiation_signal(&[0x5a, 0x02, 0x10, 0x00]).is_err());
    }

    async fn fixture_tls_handshake(
        bootstrap: &SfuBootstrap,
        certified: rcgen::CertifiedKey,
    ) -> bool {
        use rustls::{pki_types::PrivateKeyDer, ServerConfig};
        use tokio_rustls::TlsAcceptor;

        let server =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![certified.cert.der().clone()],
                    PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into()),
                )
                .unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let accept = TlsAcceptor::from(Arc::new(server));
        let (client, server) = tokio::join!(
            bootstrap.verify_wss_tls(client_io),
            tokio::time::timeout(TLS_DEADLINE, accept.accept(server_io))
        );
        if client.is_ok() {
            assert!(server.is_ok_and(|result| result.is_ok()));
        } else {
            let error = client.as_ref().err().unwrap();
            assert!(matches!(
                error,
                BootstrapError::RelayTls {
                    reason: RelayTlsFailure::CertificateRejected
                }
            ));
            assert!(error.to_string().starts_with("sfu_relay_tls_failed:"));
        }
        client.is_ok()
    }

    #[tokio::test]
    async fn relay_tls_refuses_tls12_and_ed25519_with_a_distinct_error_code() {
        use rustls::{pki_types::PrivateKeyDer, ServerConfig};
        use tokio_rustls::TlsAcceptor;

        for ed25519 in [false, true] {
            let (_dir, input) = fixture();
            let key = if ed25519 {
                rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap()
            } else {
                rcgen::KeyPair::generate().unwrap()
            };
            let cert = rcgen::CertificateParams::new(vec!["sfu.example.org".into()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            fs::write(&input.tls_root_der_file, cert.der().as_ref()).unwrap();
            let bootstrap = input.load().unwrap();
            let versions = if ed25519 {
                &[&rustls::version::TLS13]
            } else {
                &[&rustls::version::TLS12]
            };
            let server = ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let accept = TlsAcceptor::from(Arc::new(server));
            let (client, _) = tokio::join!(
                bootstrap.verify_wss_tls(client_io),
                tokio::time::timeout(TLS_DEADLINE, accept.accept(server_io))
            );
            assert!(matches!(
                client,
                Err(BootstrapError::RelayTls {
                    reason: RelayTlsFailure::PeerAlert
                        | RelayTlsFailure::ProtocolIncompatible
                        | RelayTlsFailure::HandshakeRejected
                })
            ));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn relay_tls_timeout_has_a_distinct_static_reason() {
        let (_dir, input) = fixture();
        let bootstrap = input.load().unwrap();
        let (client_io, _silent_peer) = tokio::io::duplex(64 * 1024);
        assert!(matches!(
            bootstrap.verify_wss_tls(client_io).await,
            Err(BootstrapError::RelayTls {
                reason: RelayTlsFailure::HandshakeTimeout
            })
        ));
    }

    #[tokio::test]
    async fn pinned_self_hosted_tls_accepts_only_exact_root_and_dns_name() {
        let (_dir, input) = fixture();
        let certified = generate_simple_self_signed(vec!["sfu.example.org".into()]).unwrap();
        fs::write(&input.tls_root_der_file, certified.cert.der().as_ref()).unwrap();
        let bootstrap = input.load().unwrap();
        assert!(fixture_tls_handshake(&bootstrap, certified).await);

        let attacker = generate_simple_self_signed(vec!["sfu.example.org".into()]).unwrap();
        assert!(!fixture_tls_handshake(&bootstrap, attacker).await);

        let wrong_name = generate_simple_self_signed(vec!["other.example.org".into()]).unwrap();
        fs::write(&input.tls_root_der_file, wrong_name.cert.der().as_ref()).unwrap();
        let wrong_name_bootstrap = input.load().unwrap();
        assert!(!fixture_tls_handshake(&wrong_name_bootstrap, wrong_name).await);
    }

    /// The relay dials its SFU with the hybrid group first. An SFU with
    /// ML-KEM (Go's crypto/tls has it by default) answers X25519MLKEM768; an
    /// SFU without it still answers X25519 in one round trip.
    #[tokio::test]
    async fn sfu_bootstrap_tls_offers_x25519mlkem768_and_keeps_x25519() {
        use crate::tls::hybrid_kx_tests::{chrome_order_provider, classic_provider};
        use rustls::{pki_types::PrivateKeyDer, HandshakeKind, NamedGroup, ServerConfig};
        use tokio_rustls::TlsAcceptor;

        let (_dir, input) = fixture();
        let certified = generate_simple_self_signed(vec!["sfu.example.org".into()]).unwrap();
        fs::write(&input.tls_root_der_file, certified.cert.der().as_ref()).unwrap();
        let bootstrap = input.load().unwrap();
        for (sfu_provider, expected) in [
            (chrome_order_provider(), NamedGroup::X25519MLKEM768),
            (classic_provider(), NamedGroup::X25519),
        ] {
            let server = ServerConfig::builder_with_provider(sfu_provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![certified.cert.der().clone()],
                    PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into()),
                )
                .unwrap();
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let accept = TlsAcceptor::from(Arc::new(server));
            let (client, server) = tokio::join!(
                bootstrap.verify_wss_tls(client_io),
                tokio::time::timeout(TLS_DEADLINE, accept.accept(server_io))
            );
            let client = client.expect("SFU TLS client");
            let server = server.unwrap().unwrap();
            for (side, group, kind) in [
                (
                    "relay",
                    client.negotiated_key_exchange_group(),
                    Some(client.handshake_kind()),
                ),
                (
                    "sfu",
                    server
                        .get_ref()
                        .1
                        .negotiated_key_exchange_group()
                        .map(|g| g.name()),
                    server.get_ref().1.handshake_kind(),
                ),
            ] {
                assert_eq!(group, Some(expected), "{side}");
                assert_eq!(kind, Some(HandshakeKind::Full), "{side}");
            }
        }
    }

    #[test]
    fn actual_private_reader_accepts_exact_files_and_redacts() {
        let (_dir, input) = fixture();
        let value = input.load().unwrap();
        assert_eq!(value.endpoint.as_str(), "wss://sfu.example.org/");
        assert_eq!(value.tls_name, "sfu.example.org");
        assert_eq!(&value.api_key[..], b"fixture_key_12345");
        assert!(value.api_secret.len() >= 32);
        assert_eq!(format!("{value:?}"), "SfuBootstrap([redacted])");
    }

    #[test]
    fn numeric_loopback_dial_keeps_exact_wss_dns_and_port() {
        let (_dir, mut input) = fixture();
        input.endpoint = "wss://sfu.example.org:18443".into();
        input.connect_addr = Some("[::1]:18443".parse().unwrap());
        let value = input.load().unwrap();
        assert_eq!(value.endpoint.host_str(), Some("sfu.example.org"));
        assert_eq!(value.tls_name, "sfu.example.org");
        assert_eq!(value.connect_addr, input.connect_addr);

        for bad in ["[::1]:18444", "192.0.2.1:18443", "[2001:db8::1]:18443"] {
            input.connect_addr = Some(bad.parse().unwrap());
            assert!(input.load().is_err(), "{bad}");
        }
        input.connect_addr = None;
        assert!(input.load().is_ok());
    }

    #[test]
    fn exact_origin_and_name_reject_ambiguous_or_untrusted_inputs() {
        let (_dir, mut input) = fixture();
        for endpoint in [
            "https://sfu.example.org",
            "ws://sfu.example.org",
            "wss://other.example.org",
            "wss://user@sfu.example.org",
            "wss://sfu.example.org/room",
            "wss://sfu.example.org?token=x",
            "wss://sfu.example.org#part",
            "wss://sfu.example.org/",
            "wss://sfu.example.org:443",
            "wss://127.0.0.1",
            "wss://sfu.example.org.evil.test",
        ] {
            input.endpoint = endpoint.into();
            assert!(input.load().is_err(), "{endpoint}");
        }
        input.endpoint = "wss://sfu.example.org".into();
        for name in [
            "*.example.org",
            "SFU.example.org",
            "sfu_example.org",
            "sfu.example.org.",
            "localhost",
            "127.0.0.1",
        ] {
            input.tls_name = name.into();
            assert!(input.load().is_err(), "{name}");
        }
    }

    #[test]
    fn actual_reader_refuses_unsafe_path_mode_symlink_and_content() {
        let (dir, mut input) = fixture();
        let secret = input.api_secret_file.clone();
        input.api_secret_file = PathBuf::from("relative/secret");
        assert!(input.load().is_err());
        input.api_secret_file = dir.path().join("../other");
        assert!(input.load().is_err());
        input.api_secret_file = input.api_key_file.clone();
        assert!(input.load().is_err());
        input.api_secret_file = secret.clone();
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(input.load().is_err());
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("api-secret-link");
        symlink(&secret, &link).unwrap();
        input.api_secret_file = link;
        assert!(input.load().is_err());
        input.api_secret_file = secret.clone();
        fs::write(&secret, b"secret-with-space 0123456789012345678901").unwrap();
        assert!(input.load().is_err());
        fs::write(&secret, vec![b's'; 257]).unwrap();
        assert!(input.load().is_err());
        fs::write(&secret, vec![b's'; 32]).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(input.load().is_err());
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let root = input.tls_root_der_file.clone();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(input.load().is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o600)).unwrap();
        let root_link = dir.path().join("tls-root-link");
        symlink(&root, &root_link).unwrap();
        input.tls_root_der_file = root_link;
        assert!(input.load().is_err());
        input.tls_root_der_file = root.clone();
        fs::write(&root, b"not a certificate").unwrap();
        assert!(input.load().is_err());
        let cert = generate_simple_self_signed(vec!["sfu.example.org".into()]).unwrap();
        fs::write(&root, cert.cert.der().as_ref()).unwrap();
        assert!(input.load().is_ok());
    }

    #[tokio::test]
    async fn broker_role_and_claim_gate_private_token_issuer() {
        use aegis_webrtc::{
            AdmissionKey, BrokerLimits, Operation, OwnedBroker, Role, Signal, Signaling,
            SignalingReply, SignalingRequest,
        };
        use tokio::time::{Duration, Instant};

        let (_dir, input) = fixture();
        let certified = generate_simple_self_signed(vec!["sfu.example.org".into()]).unwrap();
        fs::write(&input.tls_root_der_file, certified.cert.der().as_ref()).unwrap();
        let issuer = input.load().unwrap();
        let client_key = AdmissionKey::from_bytes([11; 32]).unwrap();
        let intermediary_key = AdmissionKey::from_bytes([12; 32]).unwrap();
        let wrong_key = AdmissionKey::from_bytes([13; 32]).unwrap();
        let broker = OwnedBroker::new(
            client_key.clone(),
            intermediary_key.clone(),
            BrokerLimits::default(),
        )
        .unwrap();
        let transaction = MediaTransaction::new(&broker, &issuer);
        let deadline = Instant::now() + Duration::from_secs(2);
        let SignalingReply::Submitted(session) = broker
            .exchange(
                SignalingRequest::new(
                    Role::Client,
                    client_key.clone(),
                    Operation::Submit(Signal::offer("v=0".into()).unwrap()),
                ),
                deadline,
            )
            .await
            .unwrap()
        else {
            panic!("submit refused")
        };
        let SignalingReply::Offer { claim, .. } = broker
            .exchange(
                SignalingRequest::new(
                    Role::Intermediary,
                    intermediary_key.clone(),
                    Operation::Take,
                ),
                deadline,
            )
            .await
            .unwrap()
        else {
            panic!("claim refused")
        };
        assert!(transaction
            .start(
                &wrong_key,
                session,
                claim,
                Signal::answer("v=0".into()).unwrap(),
            )
            .is_err());
        assert!(transaction
            .take(Role::Client, &client_key, session, None)
            .is_err());
        transaction
            .start(
                &intermediary_key,
                session,
                claim,
                Signal::answer("v=0".into()).unwrap(),
            )
            .unwrap();
        assert!(transaction
            .start(
                &intermediary_key,
                session,
                claim,
                Signal::answer("v=0".into()).unwrap(),
            )
            .is_err());
        assert!(transaction
            .take(Role::Client, &wrong_key, session, None)
            .is_err());
        assert!(transaction
            .take(Role::Intermediary, &intermediary_key, session, None)
            .is_err());
        let issued = transaction
            .take(Role::Client, &client_key, session, None)
            .unwrap();
        assert!(transaction
            .take(Role::Client, &client_key, session, None)
            .is_err());
        assert_eq!(format!("{issued:?}"), "IssuedMedia([redacted])");
        let (request, _) = issuer.private_upgrade_request(&issued).unwrap();
        let other_issuer = input.load().unwrap();
        assert!(other_issuer.private_upgrade_request(&issued).is_err());
        let first_line = request.split(|byte| *byte == b'\n').next().unwrap();
        assert!(first_line.starts_with(b"GET /rtc?access_token="));
        assert!(first_line.ends_with(
            concat!(
                "&sdk=js&version=",
                env!("CARGO_PKG_VERSION"),
                "&protocol=15 HTTP/1.1\r"
            )
            .as_bytes()
        ));
        assert!(first_line
            .windows(issued.token.len())
            .any(|window| window == issued.token.as_bytes()));
        assert!(!request
            .windows(b"Authorization".len())
            .any(|window| window == b"Authorization"));
        assert!(!request
            .windows(b"protocol=9".len())
            .any(|window| window == b"protocol=9"));
        let text = std::str::from_utf8(&request).unwrap();
        let mut previous = 0usize;
        for mark in [
            "Host:",
            "Connection: Upgrade",
            "Pragma: no-cache",
            "Cache-Control: no-cache",
            "User-Agent:",
            "Upgrade: websocket",
            "Origin: https://",
            "Sec-WebSocket-Version: 13",
            "Accept-Encoding: gzip, deflate, br, zstd",
            "Accept-Language: en-US,en;q=0.9",
            "Sec-WebSocket-Key:",
            "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits",
        ] {
            let found = text[previous..].find(mark).unwrap();
            previous += found;
        }
        drop(request);
        use rustls::{pki_types::PrivateKeyDer, ServerConfig};
        use tokio_rustls::TlsAcceptor;
        let server_tls =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![certified.cert.der().clone()],
                    PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into()),
                )
                .unwrap();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let accept = TlsAcceptor::from(Arc::new(server_tls));
        let mut request_line = Vec::with_capacity(8 * 1024);
        assert!(aegis_webrtc::append_chrome_signal_request_line(
            &mut request_line,
            issued.token.as_str(),
            env!("CARGO_PKG_VERSION"),
        ));
        let expected_query = std::str::from_utf8(&request_line)
            .unwrap()
            .trim_start_matches("GET /rtc?")
            .trim_end_matches(" HTTP/1.1")
            .to_owned();
        let expected_room = issued.descriptor.room_for_issuer().to_owned();
        let expected_identity = issued.descriptor.identity_for_issuer().to_owned();
        let joined = encoded_join(&expected_room, &expected_identity, "");
        assert!(verify_join(&joined, &issued.descriptor).is_ok());
        let deferred = JoinResponseView {
            room: Some(RoomView {
                sid: String::new(),
                name: expected_room.clone(),
            }),
            participant: Some(ParticipantView {
                sid: "PA_fixture".into(),
                identity: expected_identity.clone(),
            }),
            alternative_url: String::new(),
        };
        let deferred = encoded_signal(0x0a, &deferred.encode_to_vec());
        assert!(matches!(
            classify_join(&deferred, &expected_room, &expected_identity).unwrap(),
            ClassifiedJoin::RoomSidDeferred(sid, room) if sid == "PA_fixture" && !room.is_bound()
        ));
        assert!(verify_join(&deferred, &issued.descriptor).is_ok());
        assert!(verify_join(
            &encoded_join("wrong-room", &expected_identity, ""),
            &issued.descriptor
        )
        .is_err());
        assert!(verify_join(
            &encoded_join(&expected_room, "wrong-identity", ""),
            &issued.descriptor
        )
        .is_err());
        assert!(verify_join(
            &encoded_join(&expected_room, &expected_identity, "wss://attacker.invalid"),
            &issued.descriptor
        )
        .is_err());
        assert!(verify_join(&[], &issued.descriptor).is_err());
        assert!(verify_join(&[0x12, 0x00], &issued.descriptor).is_err());
        let mut extra_oneof = joined.clone();
        extra_oneof.extend([0x12, 0x00]);
        assert!(verify_join(&extra_oneof, &issued.descriptor).is_err());
        assert!(verify_join(&vec![0x0a; MAX_JOIN_MESSAGE + 1], &issued.descriptor).is_err());
        let (client_result, server_result) = tokio::time::timeout(TLS_DEADLINE, async {
            tokio::join!(
                async {
                    let tls = issuer.verify_wss_tls(client_io).await.unwrap();
                    let mut socket = issuer.upgrade_private_signal(tls, &issued).await.unwrap();
                    SfuBootstrap::read_join(&mut socket, &issued.descriptor).await.is_ok()
                },
                async {
                    let tls = accept.accept(server_io).await.unwrap();
                    let mut socket = tokio_tungstenite::accept_hdr_async_with_config(
                        tls,
                        #[expect(
                            clippy::result_large_err,
                            reason = "tungstenite's required handshake callback returns its large ErrorResponse type"
                        )]
                        move |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
                              response: tokio_tungstenite::tungstenite::handshake::server::Response| {
                            assert_eq!(request.uri().path(), "/rtc");
                            assert_eq!(request.uri().query(), Some(expected_query.as_str()));
                            assert!(request.headers().get(AUTHORIZATION).is_none());
                            assert_eq!(
                                request
                                    .headers()
                                    .get("Sec-WebSocket-Extensions")
                                    .unwrap()
                                    .as_bytes(),
                                b"permessage-deflate; client_max_window_bits"
                            );
                            Ok(response)
                        },
                        Some(WebSocketConfig {
                            max_message_size: Some(MAX_SIGNAL_MESSAGE),
                            max_frame_size: Some(MAX_SIGNAL_MESSAGE),
                            ..Default::default()
                        }),
                    )
                    .await
                    .unwrap();
                    socket.send(WsMessage::Binary(joined)).await.is_ok()
                }
            )
        })
        .await
        .unwrap();
        assert!(client_result && server_result);
        assert!(issued.descriptor.identity_for_issuer().ends_with("_client"));
        let parts: Vec<_> = issued.token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["iss"], "fixture_key_12345");
        assert_eq!(claims["sub"], issued.descriptor.identity_for_issuer());
        assert_eq!(claims["video"]["room"], issued.descriptor.room_for_issuer());
        assert_eq!(claims["video"]["roomJoin"], true);
        assert_eq!(claims["video"]["canPublish"], true);
        assert_eq!(claims["video"]["canSubscribe"], true);
        assert_eq!(claims["video"]["canPublishData"], false);
        assert_eq!(
            claims["video"]["canPublishSources"],
            serde_json::json!(["camera"])
        );
        assert_eq!(claims["video"]["canUpdateOwnMetadata"], false);
        for forbidden in [
            "roomAdmin",
            "roomCreate",
            "roomList",
            "roomRecord",
            "ingressAdmin",
        ] {
            assert!(claims["video"].get(forbidden).is_none(), "{forbidden}");
        }
        assert!(claims.get("sip").is_none());
        assert_eq!(claims["nbf"], claims["iat"]);
        assert!(claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap() <= 30);
        let mut verifier = Hmac::<Sha256>::new_from_slice(&issuer.api_secret).unwrap();
        verifier.update(format!("{}.{}", parts[0], parts[1]).as_bytes());
        verifier
            .verify_slice(&URL_SAFE_NO_PAD.decode(parts[2]).unwrap())
            .unwrap();
        let second = transaction
            .take(Role::Intermediary, &intermediary_key, session, Some(claim))
            .unwrap();
        assert!(second
            .descriptor
            .identity_for_issuer()
            .ends_with("_intermediary"));
        assert_ne!(
            issued.descriptor.identity_for_issuer(),
            second.descriptor.identity_for_issuer()
        );
        assert_eq!(
            issued.descriptor.room_for_issuer(),
            second.descriptor.room_for_issuer()
        );
        assert!(transaction
            .take(Role::Intermediary, &intermediary_key, session, Some(claim))
            .is_err());

        // A signer failure after a valid take denies delivery and leaves that
        // role's broker descriptor spent, so retries cannot mint a second JWT.
        let SignalingReply::Submitted(failed_session) = broker
            .exchange(
                SignalingRequest::new(
                    Role::Client,
                    client_key.clone(),
                    Operation::Submit(Signal::offer("v=0".into()).unwrap()),
                ),
                deadline,
            )
            .await
            .unwrap()
        else {
            panic!("second submit refused")
        };
        let SignalingReply::Offer {
            claim: failed_claim,
            ..
        } = broker
            .exchange(
                SignalingRequest::new(
                    Role::Intermediary,
                    intermediary_key.clone(),
                    Operation::Take,
                ),
                deadline,
            )
            .await
            .unwrap()
        else {
            panic!("second claim refused")
        };
        transaction
            .start(
                &intermediary_key,
                failed_session,
                failed_claim,
                Signal::answer("v=0".into()).unwrap(),
            )
            .unwrap();
        let (_bad_dir, bad_input) = fixture();
        let mut bad_issuer = bad_input.load().unwrap();
        bad_issuer.api_key = Zeroizing::new(vec![0xff]);
        let bad_transaction = MediaTransaction::new(&broker, &bad_issuer);
        assert!(matches!(
            bad_transaction.take(Role::Client, &client_key, failed_session, None),
            Err(MediaTransactionError::Issuer(BootstrapError::Configuration))
        ));
        assert!(transaction
            .take(Role::Client, &client_key, failed_session, None)
            .is_err());

        // The post-Join RESUME action must close the socket and permanently
        // consume this signal handle; it cannot trigger an implicit reconnect.
        let joined = encoded_join(
            issued.descriptor.room_for_issuer(),
            &issued.descriptor.identity_for_issuer(),
            "",
        );
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (client_socket, mut server_socket) = tokio::time::timeout(SIGNAL_DEADLINE, async {
            tokio::join!(
                async {
                    let mut socket = issuer
                        .upgrade_private_signal(client_io, &issued)
                        .await
                        .unwrap();
                    SfuBootstrap::read_join(&mut socket, &issued.descriptor)
                        .await
                        .unwrap();
                    socket
                },
                async {
                    let mut socket = tokio_tungstenite::accept_async(server_io).await.unwrap();
                    socket.send(WsMessage::Binary(joined)).await.unwrap();
                    socket
                        .send(WsMessage::Binary(encoded_signal(0x42, &[0x18, 0x01])))
                        .await
                        .unwrap();
                    socket
                }
            )
        })
        .await
        .unwrap();
        let mut signal = AuthenticatedSignal {
            socket: Some(client_socket),
            descriptor: issued.descriptor,
            local_sid: "PA_local".into(),
            room: RoomBinding::new("room_a", "RM_fixture").unwrap(),
            terminated: false,
        };
        assert!(signal
            .read_next_negotiation(tokio::time::Instant::now() + SIGNAL_DEADLINE)
            .await
            .is_err());
        assert!(signal.terminated);
        assert!(signal.socket.is_none());
        assert!(signal
            .read_next_negotiation(tokio::time::Instant::now() + SIGNAL_DEADLINE)
            .await
            .is_err());
        assert!(matches!(
            tokio::time::timeout(SIGNAL_DEADLINE, server_socket.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
            WsMessage::Close(_)
        ));

        // A peer can stop reading and make the Close write never complete.
        // The held transport must still be dropped after the close deadline.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let stalled = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let watched_io = StallWrite {
            inner: client_io,
            stalled: Arc::clone(&stalled),
            dropped: Arc::clone(&dropped),
        };
        let mut client_socket = tokio_tungstenite::WebSocketStream::from_raw_socket(
            watched_io,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            None,
        )
        .await;
        let mut server_socket = tokio_tungstenite::WebSocketStream::from_raw_socket(
            server_io,
            tokio_tungstenite::tungstenite::protocol::Role::Server,
            None,
        )
        .await;
        server_socket
            .send(WsMessage::Binary(encoded_join(
                second.descriptor.room_for_issuer(),
                &second.descriptor.identity_for_issuer(),
                "",
            )))
            .await
            .unwrap();
        SfuBootstrap::read_join(&mut client_socket, &second.descriptor)
            .await
            .unwrap();
        server_socket
            .send(WsMessage::Binary(encoded_signal(0x42, &[0x18, 0x02])))
            .await
            .unwrap();
        stalled.store(true, Ordering::SeqCst);
        let mut signal = AuthenticatedSignal {
            socket: Some(client_socket),
            descriptor: second.descriptor,
            local_sid: "PA_local".into(),
            room: RoomBinding::new("room_a", "RM_fixture").unwrap(),
            terminated: false,
        };
        let started = tokio::time::Instant::now();
        assert!(signal
            .read_next_negotiation(started + SIGNAL_DEADLINE)
            .await
            .is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(signal.terminated && signal.socket.is_none());
        assert!(dropped.load(Ordering::SeqCst));
        assert!(signal
            .read_next_negotiation(tokio::time::Instant::now() + SIGNAL_DEADLINE)
            .await
            .is_err());
    }

    #[test]
    fn expired_and_subsecond_descriptor_cannot_be_signed() {
        assert!(bounded_ttl_seconds(Duration::ZERO).is_err());
        assert!(bounded_ttl_seconds(Duration::from_millis(999)).is_err());
        assert_eq!(bounded_ttl_seconds(Duration::from_secs(1)).unwrap(), 1);
        assert_eq!(bounded_ttl_seconds(Duration::from_secs(31)).unwrap(), 30);
    }

    #[test]
    fn settings_schema_refuses_embedded_bearer_token() {
        let raw = serde_json::json!({
            "endpoint": "wss://sfu.example.org",
            "tls_name": "sfu.example.org",
            "api_key_file": "/private/owner/livekit-key",
            "api_secret_file": "/private/owner/livekit-secret",
            "room_token": "untrusted-token"
        });
        assert!(serde_json::from_value::<SfuBootstrapSettings>(raw).is_err());
    }

    #[tokio::test]
    async fn patched_dependency_trace_redacts_synthetic_bearer_and_frames() {
        fn contains_sentinel(logged: &str) -> bool {
            let logged = logged.to_ascii_lowercase();
            logged.contains("b08_test_sentinel_only")
                || logged.contains("4230385f544553545f53454e54494e454c5f4f4e4c59")
        }
        assert!(contains_sentinel("B08_TEST_SENTINEL_ONLY"));
        assert!(contains_sentinel(
            "payload: 4230385F544553545F53454E54494E454C5F4F4E4C59"
        ));
        struct Capture;
        static CAPTURE: Capture = Capture;
        static SAW_MARKER: AtomicBool = AtomicBool::new(false);
        static SAW_TRACE: AtomicBool = AtomicBool::new(false);
        impl log::Log for Capture {
            fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
                metadata.level() <= log::Level::Trace
            }
            fn log(&self, record: &log::Record<'_>) {
                if self.enabled(record.metadata()) && record.target().contains("tungstenite") {
                    SAW_TRACE.store(true, Ordering::SeqCst);
                    if contains_sentinel(&record.args().to_string()) {
                        SAW_MARKER.store(true, Ordering::SeqCst);
                    }
                }
            }
            fn flush(&self) {}
        }
        log::set_logger(&CAPTURE).unwrap();
        log::set_max_level(log::LevelFilter::Trace);
        let mut request = "wss://sfu.example.org/rtc".into_client_request().unwrap();
        let mut bearer = HeaderValue::from_static("Bearer B08_TEST_SENTINEL_ONLY");
        bearer.set_sensitive(true);
        assert!(!format!("{bearer:?}").contains("B08_TEST_SENTINEL_ONLY"));
        request.headers_mut().insert(AUTHORIZATION, bearer);
        let _ =
            tokio_tungstenite::tungstenite::handshake::client::generate_request(request).unwrap();
        let (client_io, server_io) = tokio::io::duplex(8192);
        let mut client =
            tokio_tungstenite::WebSocketStream::from_raw_socket(client_io, WsRole::Client, None)
                .await;
        let mut server =
            tokio_tungstenite::WebSocketStream::from_raw_socket(server_io, WsRole::Server, None)
                .await;
        client
            .send(WsMessage::Binary(b"B08_TEST_SENTINEL_ONLY".to_vec()))
            .await
            .unwrap();
        assert!(matches!(
            server.next().await,
            Some(Ok(WsMessage::Binary(_)))
        ));
        assert!(SAW_TRACE.load(Ordering::SeqCst));
        assert!(!SAW_MARKER.load(Ordering::SeqCst));
    }

    #[test]
    fn private_upgrade_response_requires_exact_bounded_websocket_acceptance() {
        let good = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: expected\r\n\r\n";
        assert_eq!(
            verify_upgrade_response(&good[..good.len() - 1], "expected").unwrap(),
            None
        );
        assert_eq!(
            verify_upgrade_response(good, "expected").unwrap(),
            Some((good.len(), false))
        );
        let mut combined = good.to_vec();
        combined.extend_from_slice(b"\x81\x00");
        assert_eq!(
            verify_upgrade_response(&combined, "expected").unwrap(),
            Some((good.len(), false))
        );
        let negotiated = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: expected\r\nSec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover; server_no_context_takeover\r\n\r\n";
        assert_eq!(
            verify_upgrade_response(negotiated, "expected").unwrap(),
            Some((negotiated.len(), true))
        );
        for bad in [
            "HTTP/1.0 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: expected\r\n\r\n",
            "HTTP/1.1 200 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: expected\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: expected\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive\r\nSec-WebSocket-Accept: expected\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: wrong\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: expected\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: expected\r\nContent-Length: 0\r\n\r\n",
        ] {
            assert!(verify_upgrade_response(bad.as_bytes(), "expected").is_err());
        }
    }

    #[tokio::test]
    async fn broker_take_connects_once_over_real_local_tls_websocket() {
        use aegis_webrtc::{BrokerLimits, Operation, Signaling, SignalingReply, SignalingRequest};
        use rustls::{pki_types::PrivateKeyDer, ServerConfig};
        use tokio_rustls::TlsAcceptor;

        tokio::time::timeout(Duration::from_secs(10), async {
            let (_dir, input) = fixture();
            let certified = generate_simple_self_signed(vec!["sfu.example.org".into()]).unwrap();
            fs::write(&input.tls_root_der_file, certified.cert.der().as_ref()).unwrap();
            let mut issuer = input.load().unwrap();
            let tls_config = ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().clone()],
                PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into()),
            )
            .unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            // Test-only address injection: the production private-file loader
            // requires exact endpoint/name agreement before creating the issuer.
            issuer.endpoint = Url::parse(&format!("wss://127.0.0.1:{port}")).unwrap();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let tls = TlsAcceptor::from(Arc::new(tls_config))
                    .accept(stream)
                    .await
                    .unwrap();
                let observed = Arc::new(std::sync::Mutex::new(None::<(String, String)>));
                let capture = observed.clone();
                let mut ws = tokio_tungstenite::accept_hdr_async_with_config(
                    tls,
                    #[expect(
                        clippy::result_large_err,
                        reason = "tungstenite requires this callback error response"
                    )]
                    move |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
                          response: tokio_tungstenite::tungstenite::handshake::server::Response| {
                        assert_eq!(request.uri().path(), "/rtc");
                        let query = request.uri().query().expect("chrome signal query");
                        let token = query
                            .split('&')
                            .find_map(|item| item.strip_prefix("access_token="))
                            .expect("access_token");
                        assert!(query.contains("&sdk=js&"), "{query}");
                        assert!(query.contains("&protocol=15"), "{query}");
                        assert!(!query.contains("protocol=9"), "{query}");
                        assert!(request.headers().get(AUTHORIZATION).is_none());
                        let parts: Vec<_> = token.split('.').collect();
                        assert_eq!(parts.len(), 3);
                        let body = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
                        let claims: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        let room = claims["video"]["room"].as_str().unwrap().to_owned();
                        let identity = claims["sub"].as_str().unwrap().to_owned();
                        *capture.lock().unwrap() = Some((room, identity));
                        Ok(response)
                    },
                    None,
                )
                .await
                .unwrap();
                let (room, identity) = observed.lock().unwrap().take().unwrap();
                ws.send(WsMessage::Binary(encoded_join(&room, &identity, "")))
                    .await
                    .unwrap();
                let _ = tokio::time::timeout(Duration::from_secs(1), ws.next()).await;
                // Keep the listener alive long enough to witness whether a
                // duplicate take opens a second TCP connection.
                assert!(
                    tokio::time::timeout(Duration::from_millis(250), listener.accept())
                        .await
                        .is_err()
                );
            });

            let client_key = AdmissionKey::from_bytes([11; 32]).unwrap();
            let intermediary_key = AdmissionKey::from_bytes([12; 32]).unwrap();
            let wrong_key = AdmissionKey::from_bytes([13; 32]).unwrap();
            let broker = OwnedBroker::new(
                client_key.clone(),
                intermediary_key.clone(),
                BrokerLimits::default(),
            )
            .unwrap();
            let transaction = MediaTransaction::new(&broker, &issuer);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let SignalingReply::Submitted(session) = broker
                .exchange(
                    SignalingRequest::new(
                        Role::Client,
                        client_key.clone(),
                        Operation::Submit(Signal::offer("v=0".into()).unwrap()),
                    ),
                    deadline,
                )
                .await
                .unwrap()
            else {
                panic!("submit refused")
            };
            let SignalingReply::Offer { claim, .. } = broker
                .exchange(
                    SignalingRequest::new(
                        Role::Intermediary,
                        intermediary_key.clone(),
                        Operation::Take,
                    ),
                    deadline,
                )
                .await
                .unwrap()
            else {
                panic!("claim refused")
            };
            transaction
                .start(
                    &intermediary_key,
                    session,
                    claim,
                    Signal::answer("v=0".into()).unwrap(),
                )
                .unwrap();
            assert!(transaction
                .take_and_connect(Role::Client, &wrong_key, session, None)
                .await
                .is_err());
            let connected = transaction
                .take_and_connect(Role::Client, &client_key, session, None)
                .await
                .unwrap();
            assert!(!connected.terminated);
            assert!(connected.socket.is_some());
            assert!(transaction
                .take_and_connect(Role::Client, &client_key, session, None)
                .await
                .is_err());
            drop(connected);
            server.await.unwrap();
            // The intermediary's first take is authorized but the listener is
            // now closed. A failed dial must still consume that descriptor.
            assert!(transaction
                .take_and_connect(Role::Intermediary, &intermediary_key, session, Some(claim))
                .await
                .is_err());
            assert!(matches!(
                transaction.take(Role::Intermediary, &intermediary_key, session, Some(claim)),
                Err(MediaTransactionError::Admission(
                    aegis_webrtc::Error::Session
                ))
            ));
        })
        .await
        .unwrap();
    }

    /// The SFU sees a camera track whose declared size is the picture every
    /// frame actually has. It was declared 256x256 while 960x540 frames were
    /// sent, and a 960x540 counterpart track was refused.
    #[cfg(feature = "sfu-media-vp8")]
    #[test]
    fn declared_and_accepted_track_is_the_encoded_picture() {
        let declared = add_video_track("client");
        assert_eq!((declared.width, declared.height), (960, 540));
        assert_eq!((declared.kind, declared.source), (1, 1));
        let track = |width, height| TrackInfoView {
            sid: "TR_x".into(),
            kind: 1,
            name: "client".into(),
            width,
            height,
            source: 1,
        };
        assert!(media_track_ok(&track(0, 0), "client"));
        assert!(media_track_ok(&track(960, 540), "client"));
        assert!(!media_track_ok(&track(256, 256), "client"));
        assert!(!media_track_ok(&track(960, 0), "client"));
        assert!(!media_track_ok(&track(540, 960), "client"));
    }
}
