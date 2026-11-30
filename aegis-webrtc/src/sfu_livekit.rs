//! Client-side LiveKit VP8 media consumer for a broker-TLS one-use grant.
//! No DataChannel substitution or target opening before the inner device TLS.

use crate::{
    sfu_media::{
        significant_len, AckStamp, CallShaper, CarrierExchange, FrameKind, Outgoing,
        ProvisionedSession, ReceivedFrame, Role, SlotAction, MAX_PLAIN,
    },
    sfu_peer::{
        admit_pre_ready_identity, approved_offer_track, approved_offer_video_mid,
        parse_control_notice, parse_local_track_subscribed, refused_signal_coordinate,
        CandidateAuthorizer, MediaTaskScope, PendingTrickles, SfuControlNotice,
        SfuControlNoticeWindow, SfuMediaPeer, SfuPath, SubscriberOfferWindow, UdpSocketBinder,
    },
    sfu_signal_codec::RoomBinding,
    Error, Result,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use futures::{SinkExt, StreamExt};
use prost::Message as _;
use rand::RngCore;
use std::{collections::HashMap, future::Future, pin::Pin, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::tungstenite::protocol::{
    Message as WsMessage, Role as WsRole, WebSocketConfig,
};
use zeroize::Zeroizing;

const MAX_SIGNAL_MESSAGE: usize = 256 * 1024;
const MAX_JOIN_MESSAGE: usize = 64 * 1024;
const MAX_UPGRADE_HEADER: usize = 8 * 1024;
const MAX_UPGRADE_REQUEST: usize = 8 * 1024;
const MEDIA_NEGOTIATION_DEADLINE: Duration = Duration::from_secs(20);
const SIGNAL_DEADLINE: Duration = Duration::from_secs(5);

/// A session-owned media pump. The caller must poll it alongside the inner
/// device TLS/copy and drop it before releasing any filter or Store lease.
pub type MediaPump = Pin<Box<dyn Future<Output = Result<()>> + Send>>;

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
    ControlNotice(SfuControlNotice),
    /// LiveKit may refresh its bearer after Join. This notice changes no
    /// issuer grant, room binding, deadline, or token used by this worker.
    RefreshToken,
    /// Field 22, `request_response`. The operation failed. The body is not
    /// kept. This does not end media and does not grant a track or a token.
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
const MAX_READY_KEEPALIVES: usize = 64;

/// One post-READY signaling socket message. Only a typed notice, a token
/// notice or a bounded WebSocket keepalive is accepted; every other frame or
/// SignalResponse ends the media session.
fn observe_ready_message(
    window: &mut SfuControlNoticeWindow,
    notices: &mut usize,
    keepalives: &mut usize,
    identities: (&str, &str),
    message: WsMessage,
) -> Result<()> {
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
        _ => Err(Error::Signaling),
    }
}

/// LiveKit announces both participants' JOINED to ACTIVE transition after
/// their transports connect, which is after media readiness. Such an update
/// shares the notice budget and grants nothing. Our own identity keeps the
/// sid bound at the first record; a disconnect or a rejoin ends the session.
/// The counterpart must keep its bound participant and track, and any other
/// identity in this one-use room ends the session.
fn observe_ready_update(
    window: &mut SfuControlNoticeWindow,
    count: &mut usize,
    (local_identity, counterpart_identity): (&str, &str),
    update: &ParticipantUpdateView,
) -> Result<()> {
    if *count >= crate::sfu_signal_codec::MAX_READY_NOTICES {
        return Err(Error::Signaling);
    }
    *count += 1;
    for participant in &update.participants {
        if participant.identity == local_identity {
            window.observe_local(
                &participant.sid,
                participant.state == PARTICIPANT_DISCONNECTED,
            )?;
            continue;
        }
        if participant.identity != counterpart_identity {
            return Err(Error::Signaling);
        }
        let tracks: Vec<&str> = participant.tracks.iter().map(|t| t.sid.as_str()).collect();
        window.observe_counterpart(
            &participant.sid,
            participant.state == PARTICIPANT_DISCONNECTED,
            &tracks,
        )?;
    }
    Ok(())
}

// READY still consumes the authenticated signaling socket. A token notice
// cannot renew this session's issuer grant, identity, or media deadline.
fn observe_ready_signal(
    window: &mut SfuControlNoticeWindow,
    count: &mut usize,
    signal: NegotiationSignal,
) -> Result<()> {
    if *count >= crate::sfu_signal_codec::MAX_READY_NOTICES {
        return Err(Error::Signaling);
    }
    *count += 1;
    match signal {
        NegotiationSignal::ControlNotice(notice) => window.observe(notice),
        NegotiationSignal::RefreshToken
        | NegotiationSignal::OperationRefusal
        | NegotiationSignal::ReconnectNotice => Ok(()),
        _ => Err(Error::Signaling),
    }
}

impl std::fmt::Debug for NegotiationSignal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NegotiationSignal([redacted])")
    }
}

/// Require one complete length-delimited SignalResponse oneof field. Protobuf
/// decoders otherwise permit a later field to silently replace an earlier one.
fn signal_payload(message: &[u8]) -> Result<(u8, &[u8])> {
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
                eprintln!(
                    "sfu_signal_refused role=client field={}",
                    refused_signal_coordinate(message)
                );
            }
            return Err(Error::Signaling);
        }
    };
    if message.len() > MAX_SIGNAL_MESSAGE {
        return Err(Error::Signaling);
    }
    if !matches!(
        field,
        2 | 3 | 4 | 5 | 6 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 | 16 | 19 | 22 | 23
    ) {
        eprintln!(
            "sfu_signal_refused role=client field={}",
            refused_signal_coordinate(message)
        );
        return Err(Error::Signaling);
    }
    let mut size = 0usize;
    let mut prefix = 0usize;
    for shift in [0, 7, 14] {
        let byte = *rest.get(prefix).ok_or(Error::Signaling)?;
        prefix += 1;
        size |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            let end = prefix.checked_add(size).ok_or(Error::Signaling)?;
            if (size == 0 && !matches!(field, 8 | 19 | 22)) || end != rest.len() {
                return Err(Error::Signaling);
            }
            return Ok((field, &rest[prefix..end]));
        }
    }
    Err(Error::Signaling)
}

/// LeaveRequest action must not be discarded: RESUME and RECONNECT would need
/// a fresh issuer grant plus expiry and location revalidation. Until that
/// transaction exists, only an unambiguous terminal disconnect is accepted.
fn terminal_leave(payload: &[u8]) -> Result<NegotiationSignal> {
    // Regions and any other extra field do not choose a new room. Only
    // action 0 with no reconnect hint is a terminal disconnect.
    crate::sfu_signal_codec::require_terminal_leave(payload)?;
    Ok(NegotiationSignal::Leave)
}

fn decode_negotiation_signal(message: &[u8]) -> Result<NegotiationSignal> {
    let (field, payload) = signal_payload(message)?;
    match field {
        2 | 3 => {
            let sdp = SessionDescriptionView::decode(payload).map_err(|_| Error::Signaling)?;
            let expected = if field == 2 { "answer" } else { "offer" };
            if sdp.kind != expected
                || !sdp.sdp.starts_with("v=0\r\n")
                || sdp.sdp.len() > 128 * 1024
                || sdp.sdp.bytes().any(|byte| byte == 0)
            {
                return Err(Error::Signaling);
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
            let trickle = TrickleView::decode(payload).map_err(|_| Error::Signaling)?;
            if !matches!(trickle.target, 0 | 1) || trickle.candidate_init.len() > 4096 {
                return Err(Error::Signaling);
            }
            if !trickle.final_candidate {
                let value: serde_json::Value =
                    serde_json::from_str(&trickle.candidate_init).map_err(|_| Error::Signaling)?;
                let candidate = value
                    .get("candidate")
                    .and_then(serde_json::Value::as_str)
                    .ok_or(Error::Signaling)?;
                if candidate.is_empty() || candidate.len() > 2048 {
                    return Err(Error::Signaling);
                }
            }
            Ok(NegotiationSignal::Trickle {
                candidate_init: Zeroizing::new(trickle.candidate_init),
                target: trickle.target,
                final_candidate: trickle.final_candidate,
            })
        }
        5 => {
            let update = ParticipantUpdateView::decode(payload).map_err(|_| Error::Signaling)?;
            if update.participants.len() > 8
                || update.participants.iter().any(|p| p.tracks.len() > 8)
            {
                return Err(Error::Signaling);
            }
            Ok(NegotiationSignal::ParticipantUpdate(update))
        }
        6 => {
            let event = TrackPublishedView::decode(payload).map_err(|_| Error::Signaling)?;
            if event.cid.is_empty() || event.cid.len() > 96 {
                return Err(Error::Signaling);
            }
            Ok(NegotiationSignal::TrackPublished {
                cid: event.cid,
                track: event.track.ok_or(Error::Signaling)?,
            })
        }
        8 => terminal_leave(payload),
        19 => {
            crate::sfu_signal_codec::require_ignored_protobuf(payload, 4096)?;
            Ok(NegotiationSignal::ReconnectNotice)
        }
        22 => {
            crate::sfu_signal_codec::require_ignored_protobuf(payload, 4096)?;
            Ok(NegotiationSignal::OperationRefusal)
        }
        9..=15 => Ok(NegotiationSignal::ControlNotice(parse_control_notice(
            field, payload,
        )?)),
        23 => Ok(NegotiationSignal::ControlNotice(
            parse_local_track_subscribed(payload)?,
        )),
        16 => {
            // Protobuf string wire type is validated here without creating a
            // String or retaining/logging the bearer. The existing one-use
            // descriptor and media deadline remain authoritative.
            let token = std::str::from_utf8(payload).map_err(|_| Error::Signaling)?;
            if token.is_empty()
                || token.len() > 4096
                || !token.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(Error::Signaling);
            }
            Ok(NegotiationSignal::RefreshToken)
        }
        _ => Err(Error::Signaling),
    }
}

fn join_payload(message: &[u8]) -> Result<&[u8]> {
    // SignalResponse is a oneof. Require the first and only field to be join
    // (field 1, length-delimited); do not silently ignore a leave/redirect or
    // a second oneof alternative as a partial protobuf decoder would.
    if message.len() > MAX_JOIN_MESSAGE || message.first() != Some(&0x0a) {
        return Err(Error::Signaling);
    }
    let mut size = 0usize;
    let mut index = 1;
    for shift in [0, 7, 14] {
        let byte = *message.get(index).ok_or(Error::Signaling)?;
        index += 1;
        size |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            let end = index.checked_add(size).ok_or(Error::Signaling)?;
            if size == 0 || end != message.len() {
                return Err(Error::Signaling);
            }
            return Ok(&message[index..end]);
        }
    }
    Err(Error::Signaling)
}

enum ClassifiedJoin {
    /// Room sid is present. Media admission may use the participant sid.
    Bound(String, RoomBinding),
    /// Protocol 15 may omit `room.sid` until a later room update. The
    /// participant is bound, but READY still requires the room SID update.
    RoomSidDeferred(String, RoomBinding),
}

/// Parse a JoinResponse. An empty `room.sid` is a typed deferred room, not a
/// panic and not media readiness. The wire protocol is 15.
fn classify_join(message: &[u8], room_name: &str, identity: &str) -> Result<ClassifiedJoin> {
    let join = JoinResponseView::decode(join_payload(message)?).map_err(|_| Error::Signaling)?;
    let room = join.room.ok_or(Error::Signaling)?;
    let participant = join.participant.ok_or(Error::Signaling)?;
    if !join.alternative_url.is_empty()
        || participant.sid.is_empty()
        || room.name != room_name
        || participant.identity != identity
    {
        return Err(Error::Signaling);
    }
    let binding = RoomBinding::new(&room.name, &room.sid)?;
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
fn verify_join(message: &[u8], descriptor: &ProvisionedSession) -> Result<(String, RoomBinding)> {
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
fn verify_upgrade_response(input: &[u8], expected_accept: &str) -> Result<Option<(usize, bool)>> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut response = httparse::Response::new(&mut headers);
    let end = match response.parse(input).map_err(|_| Error::Signaling)? {
        httparse::Status::Partial => return Ok(None),
        httparse::Status::Complete(end) => end,
    };
    if response.version != Some(1) || response.code != Some(101) {
        return Err(Error::Signaling);
    }
    let mut upgrade = false;
    let mut connection = false;
    let mut accept = false;
    let mut deflate = false;
    for header in response.headers.iter() {
        let value = std::str::from_utf8(header.value)
            .map_err(|_| Error::Signaling)?
            .trim();
        if header.name.eq_ignore_ascii_case("Upgrade") {
            if upgrade || !value.eq_ignore_ascii_case("websocket") {
                return Err(Error::Signaling);
            }
            upgrade = true;
        } else if header.name.eq_ignore_ascii_case("Connection") {
            if connection
                || !value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("upgrade"))
            {
                return Err(Error::Signaling);
            }
            connection = true;
        } else if header.name.eq_ignore_ascii_case("Sec-WebSocket-Accept") {
            if accept || value != expected_accept {
                return Err(Error::Signaling);
            }
            accept = true;
        } else if header.name.eq_ignore_ascii_case("Sec-WebSocket-Extensions") {
            if deflate || !crate::chrome_permessage_deflate_negotiated(value) {
                return Err(Error::Signaling);
            }
            deflate = true;
        } else if header.name.eq_ignore_ascii_case("Sec-WebSocket-Protocol")
            || header.name.eq_ignore_ascii_case("Content-Length")
            || header.name.eq_ignore_ascii_case("Transfer-Encoding")
        {
            return Err(Error::Signaling);
        }
    }
    if upgrade && connection && accept {
        Ok(Some((end, deflate)))
    } else {
        Err(Error::Signaling)
    }
}

pub struct SfuLiveKitClient<S> {
    socket: tokio_tungstenite::WebSocketStream<S>,
    peer: SfuMediaPeer,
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
    control_notices: SfuControlNoticeWindow,
    deadline: tokio::time::Instant,
}

#[cfg(feature = "sfu-media-vp8")]
fn bounded_signal_field(field: u8, message: impl prost::Message) -> Result<Vec<u8>> {
    let payload = message.encode_to_vec();
    if payload.is_empty() || payload.len() > MAX_SIGNAL_MESSAGE - 4 {
        return Err(Error::Signaling);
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
const PICTURE_WIDTH: u32 = crate::sfu_media::FRAME_WIDTH as u32;
#[cfg(feature = "sfu-media-vp8")]
const PICTURE_HEIGHT: u32 = crate::sfu_media::FRAME_HEIGHT as u32;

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
impl<S> SfuLiveKitClient<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// Consume an already name/CA-verified TLS connection. The bearer is
    /// written only from one preallocated zeroizing buffer, bypassing the
    /// dependency handshake path that traces serialized headers.
    pub async fn connect_verified(
        tls: S,
        host: &str,
        token: Zeroizing<String>,
        descriptor: ProvisionedSession,
        path: SfuPath,
    ) -> Result<Self> {
        Self::connect_verified_with_authorizer(tls, host, token, descriptor, path, None).await
    }

    /// Carry an identity already admitted from the authenticated profile
    /// session. Callers must enforce that gate before broker/TLS I/O.
    pub async fn connect_verified_with_profile(
        tls: S,
        host: &str,
        token: Zeroizing<String>,
        descriptor: ProvisionedSession,
        path: SfuPath,
        selected_id: Option<&str>,
    ) -> Result<Self> {
        Self::connect_verified_with_network_scoped_profile(
            tls,
            host,
            token,
            descriptor,
            path,
            None,
            None,
            None,
            selected_id,
        )
        .await
    }

    /// The macOS owner supplies an exact-candidate authorization callback
    /// before any verified remote SDP or trickle reaches the ICE backend.
    pub async fn connect_verified_with_authorizer(
        tls: S,
        host: &str,
        token: Zeroizing<String>,
        descriptor: ProvisionedSession,
        path: SfuPath,
        candidate_authorizer: Option<CandidateAuthorizer>,
    ) -> Result<Self> {
        Self::connect_verified_with_network(
            tls,
            host,
            token,
            descriptor,
            path,
            candidate_authorizer,
            None,
        )
        .await
    }

    /// The physical path owner supplies both an exact candidate gate and
    /// per-socket binding. A candidate gate alone cannot bind ICE UDP to the
    /// selected interface, including after an ICE restart.
    pub async fn connect_verified_with_network(
        tls: S,
        host: &str,
        token: Zeroizing<String>,
        descriptor: ProvisionedSession,
        path: SfuPath,
        candidate_authorizer: Option<CandidateAuthorizer>,
        socket_binder: Option<UdpSocketBinder>,
    ) -> Result<Self> {
        Self::connect_verified_with_network_scoped(
            tls,
            host,
            token,
            descriptor,
            path,
            candidate_authorizer,
            socket_binder,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)] // Each input binds a distinct media/session authority.
    pub async fn connect_verified_with_network_scoped(
        tls: S,
        host: &str,
        token: Zeroizing<String>,
        descriptor: ProvisionedSession,
        path: SfuPath,
        candidate_authorizer: Option<CandidateAuthorizer>,
        socket_binder: Option<UdpSocketBinder>,
        scope: Option<MediaTaskScope>,
    ) -> Result<Self> {
        Self::connect_verified_with_network_scoped_profile(
            tls,
            host,
            token,
            descriptor,
            path,
            candidate_authorizer,
            socket_binder,
            scope,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)] // Each input binds a distinct media/session authority.
    pub async fn connect_verified_with_network_scoped_profile(
        mut tls: S,
        host: &str,
        token: Zeroizing<String>,
        descriptor: ProvisionedSession,
        path: SfuPath,
        candidate_authorizer: Option<CandidateAuthorizer>,
        socket_binder: Option<UdpSocketBinder>,
        scope: Option<MediaTaskScope>,
        selected_id: Option<&str>,
    ) -> Result<Self> {
        crate::chrome_profile_binding::admit_d6_profile_selection(selected_id)?;
        path.validate()?;
        if descriptor.role() != Role::Client
            || descriptor.remaining_for_issuer().is_zero()
            || host.is_empty()
            || host.len() > 253
            || !host.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b':')
            })
            || token.is_empty()
            || token.len() > 4096
            || token.bytes().any(|b| b.is_ascii_whitespace() || b == 0)
        {
            return Err(Error::Configuration);
        }
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::Configuration)?;
        let key = STANDARD.encode(nonce);
        let expected = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
        let mut headers = Vec::new();
        crate::chrome_profile_binding::append_admitted_d6_websocket_headers(
            &mut headers,
            host,
            &key,
            selected_id,
        )?;
        let line_len = crate::chrome_signal_request_line_len(token.as_str(), "0.1.0")
            .ok_or(Error::Configuration)?;
        if line_len
            .checked_add(headers.len())
            .and_then(|len| len.checked_add(4))
            .filter(|len| *len <= MAX_UPGRADE_REQUEST)
            .is_none()
        {
            return Err(Error::Configuration);
        }
        let mut request = Zeroizing::new(Vec::with_capacity(MAX_UPGRADE_REQUEST));
        if !crate::append_chrome_signal_request_line(&mut request, token.as_str(), "0.1.0") {
            return Err(Error::Configuration);
        }
        request.extend_from_slice(&headers);
        request.extend_from_slice(b"\r\n\r\n");
        let deadline = tokio::time::Instant::now() + SIGNAL_DEADLINE;
        tokio::time::timeout_at(deadline, tls.write_all(&request))
            .await
            .map_err(|_| Error::Deadline)?
            .map_err(|_| Error::Signaling)?;
        tokio::time::timeout_at(deadline, tls.flush())
            .await
            .map_err(|_| Error::Deadline)?
            .map_err(|_| Error::Signaling)?;
        drop(request);
        let mut response = [0u8; MAX_UPGRADE_HEADER];
        let mut used = 0usize;
        let (header_end, negotiated_deflate) = loop {
            if let Some((end, deflate)) = verify_upgrade_response(&response[..used], &expected)? {
                break (end, deflate);
            }
            if used == response.len() {
                return Err(Error::Signaling);
            }
            let count = tokio::time::timeout_at(deadline, tls.read(&mut response[used..]))
                .await
                .map_err(|_| Error::Deadline)?
                .map_err(|_| Error::Signaling)?;
            if count == 0 {
                return Err(Error::Signaling);
            }
            used += count;
        };
        let socket = tokio_tungstenite::WebSocketStream::from_partially_read(
            tls,
            response[header_end..used].to_vec(),
            WsRole::Client,
            Some(WebSocketConfig {
                max_message_size: Some(MAX_SIGNAL_MESSAGE),
                max_frame_size: Some(MAX_SIGNAL_MESSAGE),
                max_write_buffer_size: MAX_SIGNAL_MESSAGE * 2,
                permessage_deflate: negotiated_deflate,
                ..Default::default()
            }),
        )
        .await;
        let mut socket = socket;
        let join = tokio::time::timeout(SIGNAL_DEADLINE, socket.next())
            .await
            .map_err(|_| Error::Deadline)?
            .ok_or(Error::Signaling)?
            .map_err(|_| Error::Signaling)?;
        let WsMessage::Binary(join) = join else {
            return Err(Error::Signaling);
        };
        let local_participant_sid = verify_join(&join, &descriptor)?;
        Self::from_authenticated(
            socket,
            descriptor,
            local_participant_sid,
            path,
            candidate_authorizer,
            socket_binder,
            scope,
            selected_id,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)] // Each input binds a distinct media/session authority.
    async fn from_authenticated(
        socket: tokio_tungstenite::WebSocketStream<S>,
        descriptor: ProvisionedSession,
        (local_participant_sid, room): (String, RoomBinding),
        path: SfuPath,
        candidate_authorizer: Option<CandidateAuthorizer>,
        socket_binder: Option<UdpSocketBinder>,
        scope: Option<MediaTaskScope>,
        selected_id: Option<&str>,
    ) -> Result<Self> {
        let remaining = descriptor.remaining_for_issuer();
        if remaining.is_zero() {
            return Err(Error::Signaling);
        }
        let local_identity = descriptor.identity_for_issuer();
        let counterpart_identity = descriptor.counterpart_identity_for_issuer();
        let local_name = match descriptor.role() {
            Role::Client => descriptor.track_names().0.to_owned(),
            Role::Intermediary => descriptor.track_names().1.to_owned(),
        };
        let remote_name = match descriptor.role() {
            Role::Client => descriptor.track_names().1.to_owned(),
            Role::Intermediary => descriptor.track_names().0.to_owned(),
        };
        let deadline = tokio::time::Instant::now() + remaining.min(MEDIA_NEGOTIATION_DEADLINE);
        let peer = SfuMediaPeer::new_with_network_scoped_for_profile(
            descriptor,
            path,
            candidate_authorizer,
            socket_binder,
            scope,
            selected_id,
        )
        .await
        .map_err(|_| Error::Signaling)?;
        let mut control_notices = SfuControlNoticeWindow::default();
        control_notices.bind_room(room)?;
        Ok(Self {
            socket,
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

    async fn send_request(&mut self, field: u8, message: impl prost::Message) -> Result<()> {
        let wire = bounded_signal_field(field, message)?;
        tokio::time::timeout_at(self.deadline, self.socket.send(WsMessage::Binary(wire)))
            .await
            .map_err(|_| Error::Signaling)?
            .map_err(|_| Error::Signaling)
    }

    async fn read_response(&mut self) -> Result<NegotiationSignal> {
        for _ in 0..32 {
            let response = match tokio::time::timeout_at(self.deadline, self.socket.next()).await {
                Ok(Some(Ok(message))) => message,
                Ok(Some(Err(_))) => {
                    eprintln!("sfu_media_signal_refused role=client kind=socket");
                    return Err(Error::Signaling);
                }
                Ok(None) => {
                    eprintln!("sfu_media_signal_refused role=client kind=closed");
                    return Err(Error::Signaling);
                }
                Err(_) => {
                    eprintln!("sfu_media_signal_refused role=client kind=deadline");
                    return Err(Error::Signaling);
                }
            };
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
                        eprintln!("sfu_media_signal_refused role=client kind={kind}");
                    }
                    return decoded;
                }
                WsMessage::Ping(payload) => {
                    tokio::time::timeout_at(
                        self.deadline,
                        self.socket.send(WsMessage::Pong(payload)),
                    )
                    .await
                    .map_err(|_| Error::Signaling)?
                    .map_err(|_| Error::Signaling)?;
                }
                WsMessage::Pong(_) => {}
                _ => {
                    eprintln!("sfu_media_signal_refused role=client kind=nonbinary");
                    return Err(Error::Signaling);
                }
            }
        }
        eprintln!("sfu_media_signal_refused role=client kind=control-budget");
        Err(Error::Signaling)
    }

    /// Apply publisher Answer, subscriber Offer, bounded ICE trickle, and the
    /// opposite broker identity's exact video track. A media path is not ready
    /// until both selected RTP ICE pairs have been checked against the private
    /// numeric SFU allowlist by `SfuMediaPeer`.
    pub(crate) async fn negotiate(&mut self) -> Result<()> {
        let mut step = "add_track";
        let result = self.negotiate_inner(&mut step).await;
        if result.is_err() {
            eprintln!("sfu_media_refused role=client step={step}");
        }
        result
    }

    async fn negotiate_inner(&mut self, step: &mut &'static str) -> Result<()> {
        self.send_request(0x22, add_video_track(&self.local_name))
            .await?;
        *step = "publisher_offer";
        let offer = self
            .peer
            .publisher_offer()
            .await
            .map_err(|_| Error::Signaling)?;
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
        // ICE gathering for the publisher offer can consume the original
        // negotiation budget. The following signal wait keeps its own bound.
        self.deadline = tokio::time::Instant::now() + MEDIA_NEGOTIATION_DEADLINE;
        let mut published = false;
        let mut publisher_answer = false;
        let mut subscriber_answer = false;
        let mut subscribed = false;
        let mut subscriber_offers = SubscriberOfferWindow::new();
        let mut pending_trickles = PendingTrickles::default();
        let mut control_notices = std::mem::take(&mut self.control_notices);
        control_notices.bind_local(&self.local_participant_sid)?;
        for _ in 0..crate::sfu_signal_codec::MAX_NEGOTIATION_SIGNALS {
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
                        return Err(Error::Signaling);
                    }
                    control_notices.bind_published(&track.sid)?;
                    published = true;
                }
                NegotiationSignal::PublisherAnswer(sdp) => {
                    *step = "publisher_answer";
                    if publisher_answer {
                        return Err(Error::Signaling);
                    }
                    self.peer
                        .apply_publisher_answer(sdp.to_string())
                        .await
                        .map_err(|_| Error::Signaling)?;
                    publisher_answer = true;
                    pending_trickles
                        .flush(&self.peer, true)
                        .await
                        .map_err(|_| Error::Signaling)?;
                }
                NegotiationSignal::SubscriberOffer {
                    sdp,
                    id,
                    mid_to_track_id,
                } => {
                    *step = "subscriber_offer";
                    subscriber_offers.begin_offer(&sdp, id)?;
                    if self.remote_sid.as_ref().is_some_and(|sid| {
                        !mid_to_track_id.is_empty()
                            && !approved_offer_video_mid(&sdp, &mid_to_track_id, sid)
                    }) {
                        return Err(Error::Signaling);
                    }
                    let answer = self
                        .peer
                        .answer_subscriber_offer(sdp.to_string())
                        .await
                        .map_err(|_| Error::Signaling)?;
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
                        .map_err(|_| Error::Signaling)?;
                    let (count, video, receiver_identity) = self.subscriber_state().await;
                    if self.remote_sid.is_none() {
                        subscriber_offers.defer_offer(sdp, mid_to_track_id, count, video)?;
                        continue;
                    }
                    let approved_track = self.remote_sid.as_ref().is_some_and(|sid| {
                        approved_offer_track(&sdp, &mid_to_track_id, sid, receiver_identity)
                    });
                    subscriber_offers.applied_offer(count, video, approved_track)?;
                }
                NegotiationSignal::ParticipantUpdate(update) => {
                    *step = "participant_update";
                    for participant in update.participants {
                        if !admit_pre_ready_identity(
                            (&self.local_identity, &self.local_participant_sid),
                            &self.counterpart_identity,
                            (
                                &participant.identity,
                                &participant.sid,
                                participant.state == PARTICIPANT_DISCONNECTED,
                            ),
                        )? {
                            continue;
                        }
                        for track in participant.tracks {
                            if !media_track_ok(&track, &self.remote_name) {
                                continue;
                            }
                            control_notices.bind_remote(&participant.sid, &track.sid)?;
                            if let Some(existing) = &self.remote_sid {
                                if existing != &track.sid {
                                    return Err(Error::Signaling);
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
                                subscriber_offers.request_subscription()?;
                                subscribed = true;
                                let (count, video, receiver_identity) =
                                    self.subscriber_state().await;
                                subscriber_offers.resolve_pending(
                                    self.remote_sid.as_deref().ok_or(Error::Signaling)?,
                                    count,
                                    video,
                                    receiver_identity,
                                )?;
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
                            .map_err(|_| Error::Signaling)?;
                    } else {
                        self.peer
                            .apply_trickle_json(&candidate_init, publisher)
                            .await
                            .map_err(|_| Error::Signaling)?;
                    }
                }
                NegotiationSignal::Leave => {
                    *step = "leave";
                    return Err(Error::Signaling);
                }
                NegotiationSignal::RefreshToken => {
                    // LiveKit's token notice cannot renew an issuer grant.
                }
                NegotiationSignal::OperationRefusal | NegotiationSignal::ReconnectNotice => {
                    // Protocol 15 may report a failed signal op or a reconnect
                    // offer. Neither opens media or replaces this grant.
                }
                NegotiationSignal::ControlNotice(notice) => {
                    *step = "control_notice";
                    control_notices.observe(notice)?;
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
            return Err(Error::Signaling);
        }
        *step = "selected_ice";
        tokio::time::timeout_at(self.deadline, self.peer.wait_connected())
            .await
            .map_err(|_| {
                eprintln!("sfu_selected_ice_refused reason=outer_deadline");
                Error::Signaling
            })?
            .map_err(|_| Error::Signaling)?;
        self.control_notices = control_notices;
        self.deadline = self.peer.media_deadline().into();
        Ok(())
    }

    async fn subscriber_state(&mut self) -> (usize, bool, Option<bool>) {
        self.peer
            .subscriber_receiver_state(
                self.remote_sid.as_deref(),
                self.remote_participant_sid.as_deref().unwrap_or_default(),
            )
            .await
    }

    pub(crate) async fn send_frame(
        &mut self,
        kind: FrameKind,
        payload: &[u8],
        ack: AckStamp,
        duration: Duration,
    ) -> Result<([u8; crate::sfu_media::WIRE], usize)> {
        if self.remote_sid.is_none() || tokio::time::Instant::now() >= self.deadline {
            return Err(Error::Signaling);
        }
        self.peer
            .send_frame(kind, payload, ack, duration)
            .await
            .map_err(|_| Error::Signaling)
    }

    pub(crate) async fn retransmit(
        &mut self,
        wire: &[u8; crate::sfu_media::WIRE],
        duration: Duration,
    ) -> Result<usize> {
        self.peer
            .retransmit(wire, duration)
            .await
            .map_err(|_| Error::Signaling)
    }

    /// Run one slot of the call-shaped video clock: send exactly the frame
    /// the shaper chose and report its encoded size back to it.
    async fn send_slot(
        &mut self,
        shaper: &mut CallShaper,
        exchange: &mut CarrierExchange,
    ) -> Result<()> {
        if self.remote_sid.is_none() || tokio::time::Instant::now() >= self.deadline {
            return Err(Error::Signaling);
        }
        let started = std::time::Instant::now();
        let slot = shaper
            .plan(exchange, started)
            .map_err(|_| Error::Signaling)?;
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
                        .map_err(|_| Error::Signaling)?;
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
                    // An inter frame cannot carry the dependency structure.
                    // The keepalive is a real keyframe and a sealed wire.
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
                            .map_err(|_| Error::Signaling)?,
                        None,
                    )
                }
            }
        };
        shaper.record(started, size, significant);
        Ok(())
    }

    /// Adapt the authenticated video tracks to the existing inner TLS byte
    /// admission. This adapter is private and remains feature gated. The
    /// caller must await the worker result after `serve_device_carrier` ends;
    /// dropping the owner aborts it and closes both WebRTC peers.
    pub async fn into_inner_tls_carrier(
        self,
    ) -> Result<(tokio::io::DuplexStream, tokio::task::JoinHandle<Result<()>>)> {
        let (device_side, pump) = self.into_inner_tls_carrier_unspawned().await?;
        Ok((device_side, tokio::spawn(pump)))
    }

    /// The NetworkExtension keeps this pump inside its WorkGate flow future;
    /// cancellation then drops media synchronously before the permit returns.
    pub async fn into_inner_tls_carrier_unspawned(
        mut self,
    ) -> Result<(tokio::io::DuplexStream, MediaPump)> {
        self.negotiate().await?;
        let (device_side, media_side) = tokio::io::duplex(64 * 1024);
        let pump: MediaPump = Box::pin(async move { self.pump_bytes(media_side).await });
        Ok((device_side, pump))
    }

    async fn pump_bytes(&mut self, media_side: tokio::io::DuplexStream) -> Result<()> {
        let (mut outbound, mut inbound) = tokio::io::split(media_side);
        let mut exchange = CarrierExchange::new();
        let mut read_buf = vec![0u8; MAX_PLAIN];
        let mut shaper = CallShaper::new(std::time::Instant::now());
        let remote_sid = self.remote_sid.clone().ok_or(Error::Signaling)?;
        let remote_participant_sid = self
            .remote_participant_sid
            .clone()
            .ok_or(Error::Signaling)?;
        let mut post_ready_notices = 0usize;
        let mut post_ready_keepalives = 0usize;
        // Packet pacing stays in this loop. `send_slot` only queues a frame;
        // the gap until the next packet is a select arm, so receive, ACK and
        // the application read are polled during it.
        self.peer.hold_rtp_for_the_pump();
        let publisher_feedback = self.peer.publisher_feedback();
        while tokio::time::Instant::now() < self.deadline {
            if exchange.is_complete() && self.peer.rtp_idle() {
                return Ok(());
            }
            let space = exchange.outbound_space();
            // Every slot sends one frame, like a camera that never stops: a
            // retransmission, a carrier frame, a keepalive or a filler.
            // The next slot waits until the previous frame's packets are out,
            // so the queue holds one frame.
            let due = self.peer.rtp_due();
            let pace_at = due.unwrap_or_else(tokio::time::Instant::now);
            let slot_at = tokio::time::Instant::from_std(shaper.next_slot());
            let pace_idle = self.peer.rtp_idle();
            tokio::select! {
                biased;
                feedback = publisher_feedback.poll() => {
                    if let Some(packets) = feedback? {
                        self.peer.observe_publisher_feedback(&packets);
                    }
                }
                received = self.peer.receive_frame(&remote_sid, &remote_participant_sid) => {
                    match received.map_err(|_| Error::Signaling)? {
                        ReceivedFrame::Fresh(frame) => {
                            exchange.observe(frame).map_err(|_| Error::Signaling)?;
                            let bytes = exchange.take_deliver();
                            if !bytes.is_empty() {
                                tokio::time::timeout_at(self.deadline, inbound.write_all(&bytes)).await
                                    .map_err(|_| Error::Signaling)?
                                    .map_err(|_| Error::Signaling)?;
                            }
                            if exchange.poll_inbound_fin() {
                                tokio::time::timeout_at(self.deadline, inbound.shutdown()).await
                                    .map_err(|_| Error::Signaling)?
                                    .map_err(|_| Error::Signaling)?;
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
                    let message = signal.ok_or(Error::Signaling)?.map_err(|_| Error::Signaling)?;
                    observe_ready_message(&mut self.control_notices, &mut post_ready_notices,
                        &mut post_ready_keepalives,
                        (&self.local_identity, &self.counterpart_identity), message)?;
                }
                read = outbound.read(&mut read_buf[..space]), if space > 0 => {
                    let count = read.map_err(|_| Error::Signaling)?;
                    if count == 0 {
                        exchange.close_outbound();
                    } else {
                        exchange.push_outbound(&read_buf[..count]);
                    }
                }
                _ = tokio::time::sleep_until(pace_at), if due.is_some() => {
                    self.peer
                        .write_due_rtp()
                        .await
                        .map_err(|_| Error::Signaling)?;
                }
                _ = tokio::time::sleep_until(slot_at), if pace_idle => {
                    self.send_slot(&mut shaper, &mut exchange).await?;
                }
            }
        }
        Err(Error::Signaling)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        frame[0] = 0x78; // wrong protobuf wire type
        assert!(decode_negotiation_signal(&frame).is_err());
    }

    #[test]
    fn quality_update_is_typed_and_does_not_grant_media() {
        let mut codec = vec![0x0a, 3];
        codec.extend_from_slice(b"vp8");
        codec.extend_from_slice(&[0x12, 4, 0x08, 2, 0x10, 1]);
        let mut payload = vec![0x0a, 9];
        payload.extend_from_slice(b"TR_remote");
        payload.push(0x1a);
        payload.push(codec.len() as u8);
        payload.extend_from_slice(&codec);
        let mut frame = vec![0x72, payload.len() as u8];
        frame.extend_from_slice(&payload);
        assert!(matches!(
            decode_negotiation_signal(&frame).unwrap(),
            NegotiationSignal::ControlNotice(crate::sfu_peer::SfuControlNotice::Quality { .. })
        ));
        let mut bad = payload.clone();
        let index = bad.len() - 3;
        bad[index] = 9; // quality outside LOW..=OFF
        let mut bad_frame = vec![0x72, bad.len() as u8];
        bad_frame.extend_from_slice(&bad);
        assert!(decode_negotiation_signal(&bad_frame).is_err());
    }

    #[test]
    fn local_track_subscribed_is_typed_and_does_not_grant_media() {
        use crate::sfu_peer::SfuControlNoticeWindow;
        let mut payload = vec![0x0a, 8];
        payload.extend_from_slice(b"TR_local");
        let mut frame = vec![0xba, 0x01, payload.len() as u8];
        frame.extend_from_slice(&payload);
        let decoded = decode_negotiation_signal(&frame).unwrap();
        assert!(matches!(
            decoded,
            NegotiationSignal::ControlNotice(
                crate::sfu_peer::SfuControlNotice::LocalSubscription { .. }
            )
        ));
        assert_eq!(format!("{decoded:?}"), "NegotiationSignal([redacted])");
        let mut window = SfuControlNoticeWindow::default();
        let mut count = 0usize;
        assert!(observe_ready_signal(&mut window, &mut count, decoded).is_err());
        window.bind_published("TR_local").unwrap();
        let mut count = 0usize;
        observe_ready_signal(
            &mut window,
            &mut count,
            decode_negotiation_signal(&frame).unwrap(),
        )
        .unwrap();
        let mut other = vec![0x0a, 8];
        other.extend_from_slice(b"TR_other");
        let mut foreign = vec![0xba, 0x01, other.len() as u8];
        foreign.extend_from_slice(&other);
        assert!(observe_ready_signal(
            &mut window,
            &mut count,
            decode_negotiation_signal(&foreign).unwrap()
        )
        .is_err());
        assert!(decode_negotiation_signal(&[0xba, 0x81, 0x00, 0x01, b'x']).is_err());
        assert!(decode_negotiation_signal(&[frame.as_slice(), frame.as_slice()].concat()).is_err());
    }

    #[test]
    fn connection_quality_notice_does_not_grant_media() {
        let payload = [0x0a, 1, b'x'];
        let mut frame = vec![0x62, payload.len() as u8];
        frame.extend_from_slice(&payload);
        assert!(matches!(
            decode_negotiation_signal(&frame).unwrap(),
            NegotiationSignal::ControlNotice(crate::sfu_peer::SfuControlNotice::Status {
                field: 12
            })
        ));
        frame.pop();
        assert!(decode_negotiation_signal(&frame).is_err());
    }

    #[test]
    fn ready_signaling_bounds_refresh_and_refuses_permission_mutants() {
        use crate::sfu_peer::SfuControlNoticeWindow;
        let mut window = SfuControlNoticeWindow::default();
        window.bind_remote("PA_remote", "TR_remote").unwrap();
        let refresh = refresh_frame(b"header.payload.signature");
        let mut count = 0;
        for _ in 0..crate::sfu_signal_codec::MAX_READY_NOTICES {
            observe_ready_signal(
                &mut window,
                &mut count,
                decode_negotiation_signal(&refresh).unwrap(),
            )
            .unwrap();
        }
        assert!(observe_ready_signal(
            &mut window,
            &mut count,
            decode_negotiation_signal(&refresh).unwrap()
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
        let mut foreign = permission.clone();
        foreign[7] = b'f';
        let mut fresh = SfuControlNoticeWindow::default();
        fresh.bind_remote("PA_remote", "TR_remote").unwrap();
        let mut count = 0;
        assert!(observe_ready_signal(
            &mut fresh,
            &mut count,
            decode_negotiation_signal(&foreign).unwrap()
        )
        .is_err());
        let last = permission.len() - 1;
        permission[last] = 0;
        assert!(decode_negotiation_signal(&permission).is_err());
    }

    const IDS: (&str, &str) = ("room_client", "room_intermediary");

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
                            name: "intermediary".into(),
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

    #[test]
    fn ready_participant_update_keeps_binding_and_grants_nothing() {
        use crate::sfu_peer::SfuControlNoticeWindow;
        let mut window = SfuControlNoticeWindow::default();
        window.bind_remote("PA_remote", "TR_remote").unwrap();
        window.bind_local("PA_local").unwrap();
        let (mut notices, mut keepalives) = (0, 0);
        // LiveKit 1.13.9 sends both JOINED to ACTIVE transitions right
        // after readiness.
        for update in [
            ready_update(&[("PA_local", "room_client", 2, &["TR_local"])]),
            ready_update(&[("PA_remote", "room_intermediary", 2, &["TR_remote"])]),
            ready_update(&[
                ("PA_local", "room_client", 2, &["TR_local"]),
                ("PA_remote", "room_intermediary", 2, &["TR_remote"]),
            ]),
        ] {
            observe_ready_message(&mut window, &mut notices, &mut keepalives, IDS, update).unwrap();
        }
        assert_eq!((notices, keepalives), (3, 0));
        for refused in [
            ready_update(&[("PA_remote", "room_intermediary", 3, &["TR_remote"])]),
            ready_update(&[("PA_rejoined", "room_intermediary", 2, &["TR_remote"])]),
            ready_update(&[("PA_remote", "room_intermediary", 2, &["TR_other"])]),
            ready_update(&[("PA_remote", "room_intermediary", 2, &[])]),
            ready_update(&[("PA_third", "room_third", 2, &[])]),
            ready_update(&[("PA_local", "room_client", 3, &["TR_local"])]),
            ready_update(&[("PA_rejoined", "room_client", 2, &["TR_local"])]),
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
        let mut notices = crate::sfu_signal_codec::MAX_READY_NOTICES;
        assert!(observe_ready_message(
            &mut window,
            &mut notices,
            &mut keepalives,
            IDS,
            ready_update(&[("PA_local", "room_client", 2, &[])])
        )
        .is_err());
    }

    #[test]
    fn ready_signaling_accepts_bounded_websocket_keepalive_only() {
        use crate::sfu_peer::SfuControlNoticeWindow;
        let mut window = SfuControlNoticeWindow::default();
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
            WsMessage::Binary(refresh_frame(b"header.payload.signature")),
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

    #[test]
    fn subscriber_offer_keeps_optional_protocol_nine_id_and_mid_mapping() {
        let offer = SessionDescriptionView {
            kind: "offer".into(),
            sdp: "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:v0\r\n".into(),
            id: 7,
            mid_to_track_id: HashMap::from([("v0".into(), "TR_approved".into())]),
        }
        .encode_to_vec();
        assert!(offer.len() < 128);
        let mut frame = vec![0x1a, offer.len() as u8];
        frame.extend_from_slice(&offer);
        let decoded = decode_negotiation_signal(&frame).unwrap();
        assert_eq!(format!("{decoded:?}"), "NegotiationSignal([redacted])");
        match decoded {
            NegotiationSignal::SubscriberOffer {
                id,
                mid_to_track_id,
                ..
            } => {
                assert_eq!(id, 7);
                assert_eq!(
                    mid_to_track_id.get("v0").map(String::as_str),
                    Some("TR_approved")
                );
            }
            _ => panic!("wrong signal kind"),
        }
    }

    fn refresh_frame(payload: &[u8]) -> Vec<u8> {
        let mut message = vec![0x82, 0x01];
        let mut size = payload.len();
        while size >= 0x80 {
            message.push((size as u8 & 0x7f) | 0x80);
            size >>= 7;
        }
        message.push(size as u8);
        message.extend_from_slice(payload);
        message
    }

    #[test]
    fn refresh_notice_is_bounded_typed_and_cannot_change_authorization() {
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
        let wide_u64 = [0xb2, 0x01, 0x06, 0x08, 0x80, 0x80, 0x80, 0x80, 0x10];
        assert!(matches!(
            decode_negotiation_signal(&wide_u64).unwrap(),
            NegotiationSignal::OperationRefusal
        ));
        assert!(decode_negotiation_signal(&[0xb2, 0x01, 0x01, 0x0a]).is_err());
        assert!(decode_negotiation_signal(&[0x9a, 0x01, 0x05]).is_err());
        // room_moved stays a refusal. A malformed field 22 stays a refusal.
        assert!(decode_negotiation_signal(&[0xc2, 0x01, 0x00]).is_err());
        assert!(decode_negotiation_signal(&[0xb2, 0x01, 0x02, 0x01, b'x']).is_err());
        assert!(matches!(
            decode_negotiation_signal(&[0x42, 0x02, 0x22, 0x00]),
            Ok(NegotiationSignal::Leave)
        ));
        assert!(matches!(
            decode_negotiation_signal(&[0x42, 0x02, 0x20, 0x00]),
            Ok(NegotiationSignal::Leave)
        ));
        assert!(decode_negotiation_signal(&[0x42, 0x04, 0x22, 0x00, 0x18, 0x01]).is_err());
        let mut huge = vec![0x0a, 0x80, 0x20];
        huge.extend(std::iter::repeat_n(b'a', 4096));
        let mut frame = vec![0xb2, 0x01, 0x83, 0x20];
        frame.extend_from_slice(&huge);
        assert!(decode_negotiation_signal(&frame).is_err());

        let deferred = join_frame("", "room_a", "PA_fixture", "ident");
        assert!(matches!(
            classify_join(&deferred, "room_a", "ident").unwrap(),
            ClassifiedJoin::RoomSidDeferred(sid, room) if sid == "PA_fixture" && !room.is_bound()
        ));
        assert!(
            !retain_classified_join(classify_join(&deferred, "room_a", "ident").unwrap())
                .1
                .is_bound()
        );
        let bound = join_frame("RM_fixture", "room_a", "PA_fixture", "ident");
        assert!(matches!(
            classify_join(&bound, "room_a", "ident").unwrap(),
            ClassifiedJoin::Bound(sid, room) if sid == "PA_fixture" && room.is_bound()
        ));
        assert_eq!(
            retain_classified_join(classify_join(&bound, "room_a", "ident").unwrap()).0,
            "PA_fixture"
        );
        assert!(classify_join(&join_frame("", "room_a", "", "ident"), "room_a", "ident").is_err());

        let mut window = crate::sfu_peer::SfuControlNoticeWindow::default();
        let mut notices = 0usize;
        observe_ready_signal(
            &mut window,
            &mut notices,
            NegotiationSignal::OperationRefusal,
        )
        .unwrap();
        observe_ready_signal(
            &mut window,
            &mut notices,
            NegotiationSignal::ReconnectNotice,
        )
        .unwrap();
        assert_eq!(notices, 2);
        assert!(observe_ready_signal(&mut window, &mut notices, NegotiationSignal::Leave).is_err());
    }

    #[test]
    fn protocol_fifteen_fixture_notices_and_malformed_room_update() {
        let fixtures: HashMap<String, String> =
            serde_json::from_str(include_str!("../fixtures/livekit-1.13.9-protocol15.json"))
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
        while count < crate::sfu_signal_codec::MAX_READY_NOTICES {
            observe_ready_signal(&mut window, &mut count, notice("request_response")).unwrap();
        }
        assert!(observe_ready_signal(&mut window, &mut count, notice("room_update")).is_err());
        // RoomUpdate.room is a message, not a varint or an absent field.
        assert!(decode_negotiation_signal(&[0x5a, 0x02, 0x08, 0x00]).is_err());
        assert!(decode_negotiation_signal(&[0x5a, 0x02, 0x10, 0x00]).is_err());
    }

    #[test]
    fn protocol_fifteen_regression_rejects_malformed_room_update() {
        assert!(decode_negotiation_signal(&[0x5a, 0x02, 0x08, 0x00]).is_err());
        assert!(decode_negotiation_signal(&[0x5a, 0x02, 0x10, 0x00]).is_err());
    }

    fn join_frame(room_sid: &str, room: &str, participant_sid: &str, identity: &str) -> Vec<u8> {
        let payload = JoinResponseView {
            room: Some(RoomView {
                sid: room_sid.into(),
                name: room.into(),
            }),
            participant: Some(ParticipantView {
                sid: participant_sid.into(),
                identity: identity.into(),
            }),
            alternative_url: String::new(),
        }
        .encode_to_vec();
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

    #[test]
    fn private_upgrade_and_signal_parser_refuse_untrusted_variants() {
        let expected = "fixture_accept";
        let valid = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: fixture_accept\r\n\r\n";
        assert_eq!(
            verify_upgrade_response(valid, expected).unwrap(),
            Some((valid.len(), false))
        );
        let extension = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: fixture_accept\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n";
        assert!(verify_upgrade_response(extension, expected).is_err());
        let negotiated = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: fixture_accept\r\nSec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; client_no_context_takeover\r\n\r\n";
        assert_eq!(
            verify_upgrade_response(negotiated, expected).unwrap(),
            Some((negotiated.len(), true))
        );
        assert!(verify_upgrade_response(valid, "wrong_accept").is_err());
        assert!(matches!(
            decode_negotiation_signal(&[0x42, 0x00]),
            Ok(NegotiationSignal::Leave)
        ));
        assert!(decode_negotiation_signal(&[0x42, 0x02, 0x18, 0x01]).is_err());
        assert!(decode_negotiation_signal(&[0x42, 0x00, 0x42, 0x00]).is_err());
    }

    #[test]
    fn permessage_deflate_roundtrips_and_rsv1_is_refused_when_off() {
        use std::io::{self, Cursor, Read, Write};
        use std::sync::{Arc, Mutex};
        use tokio_tungstenite::tungstenite::{
            error::{Error as WsError, ProtocolError},
            protocol::{Message, Role, WebSocket, WebSocketConfig},
        };

        struct Mem {
            bytes: Arc<Mutex<Vec<u8>>>,
            cursor: Cursor<Vec<u8>>,
        }
        impl Write for Mem {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.bytes.lock().expect("bytes").extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl Read for Mem {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                std::io::Read::read(&mut self.cursor, buf)
            }
        }

        let config = WebSocketConfig {
            permessage_deflate: true,
            ..WebSocketConfig::default()
        };
        let stored = Arc::new(Mutex::new(Vec::new()));
        let mut sender = WebSocket::from_raw_socket(
            Mem {
                bytes: Arc::clone(&stored),
                cursor: Cursor::new(Vec::new()),
            },
            Role::Server,
            Some(config),
        );
        let plain = b"hello livekit signal".to_vec();
        sender.send(Message::Binary(plain.clone())).expect("send");
        let wire = stored.lock().expect("bytes").clone();
        assert_eq!(wire[0], 0xC2, "FIN, RSV1, binary");

        let mut refused = WebSocket::from_raw_socket(
            Mem {
                bytes: Arc::clone(&stored),
                cursor: Cursor::new(wire.clone()),
            },
            Role::Client,
            None,
        );
        assert!(matches!(
            refused.read(),
            Err(WsError::Protocol(ProtocolError::NonZeroReservedBits))
        ));
        let kept = Arc::clone(&stored);
        let mut accepted = WebSocket::from_raw_socket(
            Mem {
                bytes: stored,
                cursor: Cursor::new(wire),
            },
            Role::Client,
            Some(config),
        );
        assert_eq!(accepted.read().expect("read"), Message::Binary(plain));

        // A repetitive payload compresses far below half its size, so the
        // inflater's first output buffer cannot hold the whole message.
        let wide = vec![b'a'; 8_000];
        kept.lock().expect("bytes").clear();
        sender
            .send(Message::Binary(wide.clone()))
            .expect("send wide");
        let wide_wire = kept.lock().expect("bytes").clone();
        let mut wide_reader = WebSocket::from_raw_socket(
            Mem {
                bytes: kept,
                cursor: Cursor::new(wide_wire),
            },
            Role::Client,
            Some(config),
        );
        assert_eq!(
            wide_reader.read().expect("read wide"),
            Message::Binary(wide)
        );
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

#[cfg(test)]
#[path = "sfu_livekit_fuzz.rs"]
mod parser_fuzz;
