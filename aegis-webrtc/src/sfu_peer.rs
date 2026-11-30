//! One-use, role-bound VP8 WebRTC media peer for a self-hosted SFU.
//!
//! LiveKit's private signaling socket and signed token are owned by the
//! server's `MediaTransaction`. This peer receives only its broker descriptor
//! and numeric ICE allowlist. It creates real RTP video tracks, never DCEP.

use crate::{
    sfu_media::{
        AckStamp, FrameKind, MediaError, ProvisionedSession, ReceiveCodec, ReceivedFrame, Role,
        SendCodec, WIRE,
    },
    sfu_vp8::Vp8GridCodec,
    Error, Result,
};
use async_trait::async_trait;
use prost::Message as _;
use rtc::crypto::RTCCryptoProvider;
use rtc::{
    interceptor::Registry,
    media_stream::MediaStreamTrack,
    peer_connection::{
        configuration::{
            interceptor_registry::register_default_interceptors,
            media_engine::{MediaEngine, MIME_TYPE_VP8},
        },
        sdp::RTCSessionDescription,
        transport::RTCIceProtocol,
    },
    rtp::{codec::vp8::Vp8Packet, packetizer::Depacketizer, Packet as RtpPacket},
    rtp_transceiver::{
        rtp_sender::{
            RTCPFeedback, RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters,
            RTCRtpEncodingParameters, RtpCodecKind, TYPE_RTCP_FB_CCM, TYPE_RTCP_FB_NACK,
        },
        RTCRtpTransceiverDirection,
    },
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, SocketAddr, UdpSocket},
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, watch};
use webrtc::{
    data_channel::DataChannel,
    media_stream::{
        track_local::{static_sample::TrackLocalStaticSample, TrackLocal, TrackLocalEvent},
        track_remote::TrackRemote,
    },
    peer_connection::{
        PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCConfigurationBuilder,
        RTCIceCandidateInit, RTCIceGatheringState, RTCPeerConnectionState, SettingEngineBuilder,
    },
    runtime::{
        AsyncInterval, AsyncTcpListener, AsyncTcpStream, AsyncUdpSocket, JoinHandle, Runtime,
        TokioRuntime,
    },
};
use zeroize::Zeroizing;

const MAX_SDP: usize = 128 * 1024;

/// Static refusal coordinate for a SignalResponse key. Inspect at most the
/// canonical one- or two-byte protobuf key, never its payload. This does not
/// make an unhandled event admissible or assert that its message is valid.
pub fn refused_signal_coordinate(message: &[u8]) -> &'static str {
    let (key, width) = match message {
        [first, ..] if first & 0x80 == 0 => (u16::from(*first), 1),
        [first, second, ..] if first & 0x80 != 0 && second & 0x80 == 0 && *second != 0 => {
            (u16::from(*first & 0x7f) | (u16::from(*second) << 7), 2)
        }
        _ => return "invalid_key",
    };
    let field = key >> 3;
    let wire = key & 7;
    if (field < 16 && width != 1) || (field >= 16 && width != 2) {
        return "invalid_key";
    }
    if wire != if field == 18 { 0 } else { 2 } {
        return "invalid_wire";
    }
    match field {
        1 => "join_replay",
        2 | 3 | 4 | 5 | 6 | 8 | 16 => "known_field_malformed",
        7 => "unallocated_field",
        9 => "mute",
        10 => "speakers_changed",
        11 => "room_update",
        12 => "connection_quality",
        13 => "stream_state_update",
        14 => "subscribed_quality_update",
        15 => "subscription_permission_update",
        17 => "track_unpublished",
        18 => "pong_legacy",
        19 => "reconnect",
        20 => "pong_response",
        21 => "subscription_response",
        22 => "request_response",
        23 => "track_subscribed",
        24 => "room_moved",
        25 => "media_sections_requirement",
        26 => "subscribed_audio_codec_update",
        27 => "publish_data_track_response",
        28 => "unpublish_data_track_response",
        29 => "data_track_subscriber_handles",
        30 => "store_data_blob_response",
        31 => "get_data_blob_response",
        _ => "unallocated_field",
    }
}

// Exact LiveKit 1.13.9 / protocol a935cd67 control notices. They convey no
// authority to open a media path. A malformed, duplicate or foreign notice is
// a terminal signal refusal, including a permission revocation.
#[derive(prost::Message)]
struct PermissionUpdateWire {
    #[prost(string, tag = "1")]
    participant_sid: String,
    #[prost(string, tag = "2")]
    track_sid: String,
    #[prost(bool, tag = "3")]
    allowed: bool,
}

pub enum SfuControlNotice {
    /// Only the exact joined room can complete or retain the room binding.
    RoomUpdate(crate::sfu_signal_codec::RoomUpdate),
    Permission {
        participant_sid: String,
        track_sid: String,
    },
    /// LiveKit quality advertisement. It does not authorize a media path.
    Quality { track_sid: String },
    /// A known LiveKit status notice. It does not authorize a media path.
    Status { field: u8 },
    /// LiveKit's notice that a subscriber attached to our published track.
    /// It names that track and grants no participant, permission, or media path.
    LocalSubscription { track_sid: String },
}

fn control_sid(sid: &str) -> bool {
    !sid.is_empty()
        && sid.len() <= 96
        && sid
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

#[derive(Clone, PartialEq, prost::Message)]
struct SubscribedQualityWire {
    #[prost(int32, tag = "1")]
    quality: i32,
    #[prost(bool, tag = "2")]
    enabled: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct SubscribedCodecWire {
    #[prost(string, tag = "1")]
    codec: String,
    #[prost(message, repeated, tag = "2")]
    qualities: Vec<SubscribedQualityWire>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct SubscribedQualityUpdateWire {
    #[prost(string, tag = "1")]
    track_sid: String,
    #[prost(message, repeated, tag = "2")]
    subscribed_qualities: Vec<SubscribedQualityWire>,
    #[prost(message, repeated, tag = "3")]
    subscribed_codecs: Vec<SubscribedCodecWire>,
}

fn codec_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn qualities_ok(qualities: &[SubscribedQualityWire]) -> bool {
    (1..=4).contains(&qualities.len())
        && qualities.iter().all(|item| (0..=3).contains(&item.quality))
        && {
            let mut seen = [false; 4];
            qualities.iter().all(|item| {
                let index = item.quality as usize;
                if seen[index] {
                    false
                } else {
                    seen[index] = true;
                    true
                }
            })
        }
}

pub fn parse_control_notice(field: u8, payload: &[u8]) -> Result<SfuControlNotice> {
    if field == 11 {
        return crate::sfu_signal_codec::parse_room_update(payload)
            .map(SfuControlNotice::RoomUpdate);
    }
    if payload.is_empty() || payload.len() > 512 {
        return Err(Error::Signaling);
    }
    match field {
        9 | 10 | 12 | 13 => {
            if !crate::sfu_signal_codec::protobuf_well_formed(payload) {
                return Err(Error::Signaling);
            }
            Ok(SfuControlNotice::Status { field })
        }
        14 => {
            let notice =
                SubscribedQualityUpdateWire::decode(payload).map_err(|_| Error::Signaling)?;
            if notice.encode_to_vec() != payload
                || !control_sid(&notice.track_sid)
                || notice.subscribed_codecs.len() > 4
                || notice.subscribed_qualities.len() > 4
                || (!notice.subscribed_qualities.is_empty()
                    && !qualities_ok(&notice.subscribed_qualities))
                || notice
                    .subscribed_codecs
                    .iter()
                    .any(|codec| !codec_name(&codec.codec) || !qualities_ok(&codec.qualities))
                || (notice.subscribed_codecs.is_empty() && notice.subscribed_qualities.is_empty())
            {
                return Err(Error::Signaling);
            }
            Ok(SfuControlNotice::Quality {
                track_sid: notice.track_sid,
            })
        }
        15 => {
            let notice = PermissionUpdateWire::decode(payload).map_err(|_| Error::Signaling)?;
            if notice.encode_to_vec() != payload
                || !notice.allowed
                || !control_sid(&notice.participant_sid)
                || !control_sid(&notice.track_sid)
            {
                return Err(Error::Signaling);
            }
            Ok(SfuControlNotice::Permission {
                participant_sid: notice.participant_sid,
                track_sid: notice.track_sid,
            })
        }
        _ => Err(Error::Signaling),
    }
}

#[derive(Clone, PartialEq, prost::Message)]
struct TrackSubscribedWire {
    #[prost(string, tag = "1")]
    track_sid: String,
}

/// Field 23 is one canonical string, the sid from our own TrackPublished.
/// Any other shape, including an empty or decorated sid, is a refusal.
pub fn parse_local_track_subscribed(payload: &[u8]) -> Result<SfuControlNotice> {
    if payload.is_empty() || payload.len() > 128 {
        return Err(Error::Signaling);
    }
    let notice = TrackSubscribedWire::decode(payload).map_err(|_| Error::Signaling)?;
    if notice.encode_to_vec() != payload || !control_sid(&notice.track_sid) {
        return Err(Error::Signaling);
    }
    Ok(SfuControlNotice::LocalSubscription {
        track_sid: notice.track_sid,
    })
}

#[derive(Default)]
pub struct SfuControlNoticeWindow {
    room: Option<crate::sfu_signal_codec::RoomBinding>,
    remote: Option<(String, String)>,
    permission: Option<(String, String)>,
    local: Option<String>,
    published: Option<String>,
}

/// Before media is ready, our own identity is not the counterpart and is
/// skipped, but only as the participant the join response named and only
/// while connected: a disconnect or a rejoin under another sid is refused.
/// The expected counterpart is admitted only while connected. A disconnect
/// ends negotiation, including when the update has no track and a remote
/// binding is already in place. Any other identity is refused.
pub fn admit_pre_ready_identity(
    (local, local_sid): (&str, &str),
    counterpart: &str,
    (identity, sid, disconnected): (&str, &str, bool),
) -> Result<bool> {
    if identity == local {
        if disconnected || !control_sid(sid) || sid != local_sid {
            return Err(Error::Signaling);
        }
        return Ok(false);
    }
    if identity == counterpart {
        if disconnected {
            return Err(Error::Signaling);
        }
        return Ok(true);
    }
    Err(Error::Signaling)
}

impl SfuControlNoticeWindow {
    pub fn bind_room(&mut self, room: crate::sfu_signal_codec::RoomBinding) -> Result<()> {
        if self.room.is_some() {
            return Err(Error::Signaling);
        }
        self.room = Some(room);
        Ok(())
    }

    /// Required in addition to all existing media/identity/ICE readiness gates.
    pub fn room_bound(&self) -> bool {
        self.room.as_ref().is_some_and(|room| room.is_bound())
    }

    fn check_bound(&self) -> Result<()> {
        if let (Some((participant, track)), Some((noticed_participant, noticed_track))) =
            (&self.remote, &self.permission)
        {
            if participant != noticed_participant || track != noticed_track {
                return Err(Error::Signaling);
            }
        }
        Ok(())
    }

    pub fn bind_remote(&mut self, participant_sid: &str, track_sid: &str) -> Result<()> {
        if !control_sid(participant_sid)
            || !control_sid(track_sid)
            || self
                .remote
                .as_ref()
                .is_some_and(|(p, t)| p != participant_sid || t != track_sid)
        {
            return Err(Error::Signaling);
        }
        self.remote = Some((participant_sid.to_owned(), track_sid.to_owned()));
        self.check_bound()
    }

    /// One post-READY ParticipantUpdate entry for the counterpart identity.
    /// LiveKit reports JOINED to ACTIVE and track metadata changes after both
    /// transports connect, so such an entry is routine and grants nothing. It
    /// must still name the bound participant and track and must not report a
    /// disconnect; a departure, a new session or an unpublished track ends
    /// the media session instead of being followed.
    pub fn observe_counterpart(
        &self,
        participant_sid: &str,
        disconnected: bool,
        track_sids: &[&str],
    ) -> Result<()> {
        match &self.remote {
            Some((participant, track))
                if !disconnected
                    && participant == participant_sid
                    && track_sids.contains(&track.as_str()) =>
            {
                Ok(())
            }
            _ => Err(Error::Signaling),
        }
    }

    /// Bind the sid from our accepted TrackPublished response, once.
    /// A later subscription notice may name only this track.
    pub fn bind_published(&mut self, track_sid: &str) -> Result<()> {
        if !control_sid(track_sid) {
            return Err(Error::Signaling);
        }
        match &self.published {
            Some(bound) if bound != track_sid => Err(Error::Signaling),
            Some(_) => Ok(()),
            None => {
                self.published = Some(track_sid.to_owned());
                Ok(())
            }
        }
    }

    /// Bind our own participant sid from the verified join response, once.
    pub fn bind_local(&mut self, participant_sid: &str) -> Result<()> {
        if !control_sid(participant_sid) {
            return Err(Error::Signaling);
        }
        match &self.local {
            Some(bound) if bound != participant_sid => Err(Error::Signaling),
            Some(_) => Ok(()),
            None => {
                self.local = Some(participant_sid.to_owned());
                Ok(())
            }
        }
    }

    /// One post-READY ParticipantUpdate entry for our own identity. It must
    /// name the sid bound from the join response and still be connected; it
    /// grants nothing. A disconnect, a different sid (rejoin) or a window
    /// that never bound the join sid ends the session.
    pub fn observe_local(&self, participant_sid: &str, disconnected: bool) -> Result<()> {
        match &self.local {
            Some(bound) if !disconnected && bound == participant_sid => Ok(()),
            _ => Err(Error::Signaling),
        }
    }

    pub fn observe(&mut self, notice: SfuControlNotice) -> Result<()> {
        match notice {
            SfuControlNotice::RoomUpdate(update) => {
                self.room
                    .as_mut()
                    .ok_or(Error::Signaling)?
                    .observe(update)?;
            }
            SfuControlNotice::Permission {
                participant_sid,
                track_sid,
            } => {
                if self
                    .permission
                    .replace((participant_sid, track_sid))
                    .is_some()
                {
                    return Err(Error::Signaling);
                }
            }
            SfuControlNotice::Quality { track_sid } => {
                if !control_sid(&track_sid) {
                    return Err(Error::Signaling);
                }
            }
            SfuControlNotice::Status { field } => {
                if !matches!(field, 9 | 10 | 12 | 13) {
                    return Err(Error::Signaling);
                }
            }
            SfuControlNotice::LocalSubscription { track_sid } => match &self.published {
                Some(bound) if bound == &track_sid => {}
                _ => return Err(Error::Signaling),
            },
        }
        self.check_bound()
    }
}

/// A SubscribeTrack write is only a request. LiveKit can first offer a
/// subscriber transport without the requested video, then offer that video
/// after subscription. Keep all offers on the same authenticated peer and
/// admit media only after an empty bootstrap offer followed by a distinct
/// approved video offer while the request is outstanding. This proves the
/// server-offered video path, not receipt timing of the request. The existing
/// signal-message and issuer deadlines apply to the entire window.
pub struct SubscriberOfferWindow {
    hashes: [[u8; 32]; 3],
    count: usize,
    last_id: u32,
    subscribe_requested: bool,
    empty_offer_seen: bool,
    video_ready: bool,
    pending: Vec<PendingSubscriberOffer>,
}

struct PendingSubscriberOffer {
    sdp: Zeroizing<String>,
    mid_to_track_id: HashMap<String, String>,
    receiver_count: usize,
    video_receiver: bool,
}

impl Default for SubscriberOfferWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl SubscriberOfferWindow {
    pub fn new() -> Self {
        Self {
            hashes: [[0; 32]; 3],
            count: 0,
            last_id: 0,
            subscribe_requested: false,
            empty_offer_seen: false,
            video_ready: false,
            pending: Vec::new(),
        }
    }

    pub fn request_subscription(&mut self) -> Result<()> {
        if self.subscribe_requested || self.video_ready {
            return Err(Error::Signaling);
        }
        self.subscribe_requested = true;
        Ok(())
    }

    pub fn begin_offer(&mut self, sdp: &str, id: u32) -> Result<()> {
        if self.video_ready || self.count == self.hashes.len() || sdp.len() > MAX_SDP {
            return Err(Error::Signaling);
        }
        // Protocol 9 can omit the optional offer ID. Once this server has
        // supplied an ID, however, an absent or stale ID is a downgrade.
        if self.count != 0 && self.last_id != 0 && id <= self.last_id {
            return Err(Error::Signaling);
        }
        let digest: [u8; 32] = Sha256::digest(sdp.as_bytes()).into();
        if self.hashes[..self.count].contains(&digest) {
            return Err(Error::Signaling);
        }
        self.hashes[self.count] = digest;
        self.count += 1;
        self.last_id = id;
        Ok(())
    }

    pub fn applied_offer(
        &mut self,
        receiver_count: usize,
        video_receiver: bool,
        approved_track: bool,
    ) -> Result<()> {
        if self.count == 0
            || receiver_count > 1
            || (receiver_count == 1 && (!video_receiver || !approved_track))
        {
            return Err(Error::Path);
        }
        if receiver_count == 0 {
            self.empty_offer_seen = true;
        } else if self.subscribe_requested && (self.empty_offer_seen || self.count == 1) {
            self.video_ready = true;
        } else {
            return Err(Error::Signaling);
        }
        Ok(())
    }

    pub fn ready(&self) -> bool {
        self.video_ready
    }

    /// SignalResponse.offer and ParticipantUpdate have no guaranteed relative
    /// order. Answer the offer on the held peer, but retain only this bounded
    /// provisional state until TrackInfo authenticates the counterpart SID.
    /// Nothing here marks media ready or authorizes a selected path.
    pub fn defer_offer(
        &mut self,
        sdp: Zeroizing<String>,
        mid_to_track_id: HashMap<String, String>,
        receiver_count: usize,
        video_receiver: bool,
    ) -> Result<()> {
        if self.pending.len() == self.hashes.len()
            || receiver_count > 1
            || (receiver_count == 1 && !video_receiver)
            || (receiver_count == 1 && self.pending.iter().any(|row| row.receiver_count == 1))
            || (receiver_count == 0 && self.pending.iter().any(|row| row.receiver_count == 1))
        {
            return Err(Error::Signaling);
        }
        self.pending.push(PendingSubscriberOffer {
            sdp,
            mid_to_track_id,
            receiver_count,
            video_receiver,
        });
        Ok(())
    }

    pub fn resolve_pending(
        &mut self,
        expected_sid: &str,
        current_receiver_count: usize,
        current_video_receiver: bool,
        current_receiver_identity: Option<bool>,
    ) -> Result<()> {
        if !self.subscribe_requested {
            return Err(Error::Signaling);
        }
        for row in std::mem::take(&mut self.pending) {
            if !row.mid_to_track_id.is_empty()
                && !approved_offer_video_mid(&row.sdp, &row.mid_to_track_id, expected_sid)
            {
                return Err(Error::Signaling);
            }
            if row.receiver_count == 1 && (current_receiver_count != 1 || !current_video_receiver) {
                return Err(Error::Path);
            }
            let approved = row.receiver_count == 1
                && approved_offer_track(
                    &row.sdp,
                    &row.mid_to_track_id,
                    expected_sid,
                    current_receiver_identity,
                );
            self.applied_offer(row.receiver_count, row.video_receiver, approved)?;
        }
        Ok(())
    }
}

/// The SignalResponse mapping must associate the single negotiated video MID
/// with the exact TrackInfo SID already authenticated for the counterpart.
/// No arbitrary substring of an SDP can name the approved track.
pub fn approved_offer_video_mid(
    sdp: &str,
    mid_to_track_id: &HashMap<String, String>,
    expected_sid: &str,
) -> bool {
    if expected_sid.is_empty() || expected_sid.len() > 96 || mid_to_track_id.len() != 1 {
        return false;
    }
    let Some((mid, sid)) = mid_to_track_id.iter().next() else {
        return false;
    };
    if mid.is_empty() || mid.len() > 32 || sid != expected_sid {
        return false;
    }
    let mut videos = sdp
        .split("\r\nm=")
        .skip(1)
        .filter(|section| section.starts_with("video "));
    let Some(video) = videos.next() else {
        return false;
    };
    if videos.next().is_some() {
        return false;
    }
    let expected_mid = format!("a=mid:{mid}");
    video
        .split("\r\n")
        .filter(|line| *line == expected_mid)
        .count()
        == 1
}

pub fn approved_offer_track(
    sdp: &str,
    mid_to_track_id: &HashMap<String, String>,
    expected_sid: &str,
    receiver_identity: Option<bool>,
) -> bool {
    if mid_to_track_id.is_empty() {
        // Protocol 9 can omit the optional MID mapping. In that form the
        // negotiated receiver itself must already carry the approved SID.
        receiver_identity == Some(true)
    } else {
        approved_offer_video_mid(sdp, mid_to_track_id, expected_sid)
            && receiver_identity != Some(false)
    }
}
const MAX_CANDIDATES: usize = 16;
const MAX_RTP_PAYLOAD: usize = 1200;
const MAX_ENCODED: usize = 1024 * 1024;

#[derive(Clone, Copy)]
enum SelectedIceRefusal {
    SenderZero,
    SenderMultiple,
    ReceiverZero,
    ReceiverMultiple,
    ReceiverNotVideo,
    TransportQuery,
    TransportAbsent,
    PairQuery,
    PairAbsent,
    LocalIpShape,
    RemoteIpShape,
    LocalBind,
    RemoteAllowlist,
    LocalProtocol,
    RemoteProtocol,
    LocalPort,
    RemotePort,
    PublisherDeadline,
    SubscriberDeadline,
    PublisherClosed,
    SubscriberClosed,
    PrecheckDeadline,
    PostcheckDeadline,
}

impl SelectedIceRefusal {
    fn fail(self, error: Error) -> Error {
        let reason = match self {
            Self::SenderZero => "sender_zero",
            Self::SenderMultiple => "sender_multiple",
            Self::ReceiverZero => "receiver_zero",
            Self::ReceiverMultiple => "receiver_multiple",
            Self::ReceiverNotVideo => "receiver_not_video",
            Self::TransportQuery => "transport_query",
            Self::TransportAbsent => "transport_absent",
            Self::PairQuery => "pair_query",
            Self::PairAbsent => "pair_absent",
            Self::LocalIpShape => "local_ip_shape",
            Self::RemoteIpShape => "remote_ip_shape",
            Self::LocalBind => "local_bind",
            Self::RemoteAllowlist => "remote_allowlist",
            Self::LocalProtocol => "local_protocol",
            Self::RemoteProtocol => "remote_protocol",
            Self::LocalPort => "local_port",
            Self::RemotePort => "remote_port",
            Self::PublisherDeadline => "publisher_deadline",
            Self::SubscriberDeadline => "subscriber_deadline",
            Self::PublisherClosed => "publisher_closed",
            Self::SubscriberClosed => "subscriber_closed",
            Self::PrecheckDeadline => "precheck_deadline",
            Self::PostcheckDeadline => "postcheck_deadline",
        };
        eprintln!("sfu_selected_ice_refused reason={reason}");
        error
    }
}

#[derive(Clone, Copy)]
enum TrickleRefusalPhase {
    Length,
    JsonShape,
    CandidatePolicy,
    RemoteDescription,
    PeerAdd,
    QueueCapacity,
}

impl TrickleRefusalPhase {
    fn report(self) {
        let phase = match self {
            Self::Length => "length",
            Self::JsonShape => "json_shape",
            Self::CandidatePolicy => "candidate_policy",
            Self::RemoteDescription => "remote_description_absent",
            Self::PeerAdd => "peer_add",
            Self::QueueCapacity => "queue_capacity",
        };
        // This enum is source-fixed. Never emit candidate, ufrag, SDP, or the
        // dependency's error string into logs or receipts.
        eprintln!("sfu_trickle_refused phase={phase}");
    }
}
/// Keyframes in a row whose pixels fail the grid CRC before the session
/// ends. A damaged frame is otherwise handled like a lost one: it yields no
/// bytes and no acknowledgement, and the sender's per-frame timer resends it
/// as a different picture. An AEAD failure still ends the session at once.
const MAX_DAMAGED_IN_A_ROW: u8 = 4;

/// Retains a caller-owned session lease until every WebRTC driver and peer
/// close task has actually dropped. The lease may be a platform WorkGate
/// permit; a task handle being aborted is not equivalent to task exit.
#[derive(Clone)]
pub struct MediaTaskScope {
    inner: Arc<MediaTaskScopeInner>,
}

struct MediaTaskScopeInner {
    _lease: Arc<dyn Send + Sync>,
    closing: watch::Sender<bool>,
}

pub struct MediaTaskOwner(MediaTaskScope);

struct ScopedTask {
    future: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    scope: Option<MediaTaskScope>,
}

impl Drop for ScopedTask {
    fn drop(&mut self) {
        // Also runs if Tokio aborts the wrapper before its first poll.
        drop(self.future.take());
        drop(self.scope.take());
    }
}

impl MediaTaskOwner {
    pub fn new(lease: Arc<dyn Send + Sync>) -> (Self, MediaTaskScope) {
        let (closing, _) = watch::channel(false);
        let scope = MediaTaskScope {
            inner: Arc::new(MediaTaskScopeInner {
                _lease: lease,
                closing,
            }),
        };
        (Self(scope.clone()), scope)
    }
}

impl Drop for MediaTaskOwner {
    fn drop(&mut self) {
        self.0.inner.closing.send_replace(true);
    }
}

impl MediaTaskScope {
    fn wrap(
        &self,
        future: Pin<Box<dyn Future<Output = ()> + Send>>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let mut task = ScopedTask {
            future: Some(future),
            scope: Some(self.clone()),
        };
        Box::pin(async move {
            let mut closing = task
                .scope
                .as_ref()
                .expect("scope held")
                .inner
                .closing
                .subscribe();
            if !*closing.borrow() {
                tokio::select! {
                    biased;
                    _ = closing.changed() => {},
                    () = task.future.as_mut().expect("future held").as_mut() => {},
                }
            }
            drop(closing);
            drop(task);
        })
    }
}

/// Explicit media listener and self-hosted SFU addresses. DNS/STUN defaults
/// and an unconstrained remote candidate are never admitted.
pub struct SfuPath {
    pub bind: SocketAddr,
    pub allowed_sfu_ips: Vec<IpAddr>,
}

/// The physical-network owner must admit every exact UDP tuple in one
/// bounded batch before the ICE backend receives an SDP or trickle. The
/// callback retains its own scoped filter leases until the media peer ends.
pub type CandidateAuthorizer = Arc<dyn Fn(&[SocketAddr]) -> Result<()> + Send + Sync>;

/// Invoked on each freshly bound ICE socket before the WebRTC reactor can
/// send or receive. The owner must bind its physical interface and verify
/// its local address and epoch; failure closes the socket before wrapping.
pub type UdpSocketBinder = Arc<dyn Fn(&UdpSocket) -> io::Result<()> + Send + Sync>;

struct BoundIceRuntime {
    binder: UdpSocketBinder,
    scope: Option<MediaTaskScope>,
}

impl std::fmt::Debug for BoundIceRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BoundIceRuntime")
    }
}

impl Runtime for BoundIceRuntime {
    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) -> Box<dyn JoinHandle> {
        let guarded = match &self.scope {
            Some(scope) => scope.wrap(future),
            None => future,
        };
        Runtime::spawn(&TokioRuntime, guarded)
    }

    fn spawn_reactor(
        &self,
        reactor_pool_size: usize,
        future: Pin<Box<dyn Future<Output = ()> + Send>>,
    ) -> Box<dyn JoinHandle> {
        let guarded = match &self.scope {
            Some(scope) => scope.wrap(future),
            None => future,
        };
        Runtime::spawn_reactor(&TokioRuntime, reactor_pool_size, guarded)
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        (self.binder)(&socket)?;
        Runtime::wrap_udp_socket(&TokioRuntime, socket)
    }

    fn wrap_tcp_listener(
        &self,
        _listener: std::net::TcpListener,
    ) -> io::Result<Arc<dyn AsyncTcpListener>> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ICE TCP refused",
        ))
    }

    fn connect_tcp<'a>(
        &'a self,
        _remote_addr: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<Arc<dyn AsyncTcpStream>>> + Send + 'a>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "ICE TCP refused",
            ))
        })
    }

    fn resolve_host<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>> {
        Box::pin(async move {
            host.parse::<SocketAddr>()
                .map(|address| vec![address])
                .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "ICE DNS refused"))
        })
    }

    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        Runtime::sleep(&TokioRuntime, duration)
    }

    fn interval(&self, period: Duration) -> Box<dyn AsyncInterval> {
        Runtime::interval(&TokioRuntime, period)
    }

    fn block_on(&self, future: Pin<Box<dyn Future<Output = ()> + '_>>) {
        Runtime::block_on(&TokioRuntime, future)
    }
}

impl SfuPath {
    pub fn validate(&self) -> Result<()> {
        if self.bind.port() != 0
            || self.bind.ip().is_unspecified()
            || self.bind.ip().is_multicast()
            || self.allowed_sfu_ips.is_empty()
            || self.allowed_sfu_ips.len() > 8
            || self
                .allowed_sfu_ips
                .iter()
                .any(|ip| ip.is_unspecified() || ip.is_multicast())
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }

    fn candidate_addresses(&self, sdp: &str) -> Result<Vec<SocketAddr>> {
        if sdp.len() > MAX_SDP || !sdp.starts_with("v=0\r\n") || sdp.bytes().any(|b| b == 0) {
            return Err(Error::Path);
        }
        let mut addresses = Vec::new();
        for line in sdp.lines().filter(|line| line.starts_with("a=candidate:")) {
            if addresses.len() == MAX_CANDIDATES {
                return Err(Error::Path);
            }
            addresses.push(self.candidate_address(line.trim_start_matches("a="))?);
        }
        // LiveKit can trickle later; every trickled candidate is checked too.
        Ok(addresses)
    }

    fn check_candidate(&self, value: &str) -> Result<()> {
        self.candidate_address(value).map(|_| ())
    }

    fn candidate_address(&self, value: &str) -> Result<SocketAddr> {
        let fields: Vec<_> = value.split_ascii_whitespace().collect();
        if fields.len() < 8
            || !fields[0].starts_with("candidate:")
            || !fields[2].eq_ignore_ascii_case("udp")
            || fields[6] != "typ"
        {
            return Err(Error::Path);
        }
        let ip: IpAddr = fields[4].parse().map_err(|_| Error::Path)?;
        let port: u16 = fields[5].parse().map_err(|_| Error::Path)?;
        if port == 0 || !self.allowed_sfu_ips.contains(&ip) {
            return Err(Error::Path);
        }
        Ok(SocketAddr::new(ip, port))
    }
}

/// Не принимает ICE-server defaults из LiveKit Join. Приоритет admission/no-leak
/// выше совпадения с публичным STUN side-effect стандартного Chrome+LiveKit.
fn media_ice_configuration() -> RTCConfigurationBuilder {
    RTCConfigurationBuilder::new().with_ice_servers(Vec::new())
}

struct MediaHandler {
    gathered: watch::Sender<bool>,
    connected: watch::Sender<bool>,
    tracks: mpsc::Sender<Arc<dyn TrackRemote>>,
}
#[async_trait]
impl PeerConnectionEventHandler for MediaHandler {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            self.gathered.send_replace(true);
        }
    }
    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        self.connected
            .send_replace(state == RTCPeerConnectionState::Connected);
    }
    async fn on_track(&self, track: Arc<dyn TrackRemote>) {
        let _ = self.tracks.try_send(track);
    }
    async fn on_data_channel(&self, channel: Arc<dyn DataChannel>) {
        let _ = tokio::time::timeout(Duration::from_secs(1), channel.close()).await;
    }
}

struct OwnedPeer(Arc<dyn PeerConnection>, Option<MediaTaskScope>);

// An aborted, not-yet-polled close future drops fields in declaration order:
// the peer (socket/keys) before its last possible gate-lease scope reference.
struct CloseOwnedPeer {
    peer: Option<Arc<dyn PeerConnection>>,
    scope: Option<MediaTaskScope>,
}

impl Drop for CloseOwnedPeer {
    fn drop(&mut self) {
        drop(self.peer.take());
        drop(self.scope.take());
    }
}

impl Drop for OwnedPeer {
    fn drop(&mut self) {
        let close = CloseOwnedPeer {
            peer: Some(self.0.clone()),
            scope: self.1.clone(),
        };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    close.peer.as_ref().expect("peer held").close(),
                )
                .await;
                drop(close);
            });
        }
    }
}

/// VP8 as offered to LiveKit: payload 96, and the feedback Chrome's SFU
/// uses to ask for a lost packet or a new keyframe. An empty list gives
/// LiveKit no NACK, PLI, or FIR.
fn publisher_vp8_codec() -> RTCRtpCodec {
    RTCRtpCodec {
        mime_type: MIME_TYPE_VP8.to_owned(),
        clock_rate: 90_000,
        channels: 0,
        sdp_fmtp_line: String::new(),
        rtcp_feedback: vec![
            RTCPFeedback {
                typ: TYPE_RTCP_FB_NACK.to_owned(),
                parameter: String::new(),
            },
            RTCPFeedback {
                typ: TYPE_RTCP_FB_NACK.to_owned(),
                parameter: "pli".to_owned(),
            },
            RTCPFeedback {
                typ: TYPE_RTCP_FB_CCM.to_owned(),
                parameter: "fir".to_owned(),
            },
        ],
    }
}

async fn make_peer(
    path: &SfuPath,
    binder: Option<UdpSocketBinder>,
    scope: Option<MediaTaskScope>,
) -> Result<(
    OwnedPeer,
    watch::Receiver<bool>,
    watch::Receiver<bool>,
    mpsc::Receiver<Arc<dyn TrackRemote>>,
)> {
    let (gathered_tx, gathered_rx) = watch::channel(false);
    let (connected_tx, connected_rx) = watch::channel(false);
    let (track_tx, track_rx) = mpsc::channel(1);
    let mut engine = MediaEngine::default();
    engine
        .register_codec(
            RTCRtpCodecParameters {
                rtp_codec: publisher_vp8_codec(),
                payload_type: 96,
            },
            RtpCodecKind::Video,
        )
        .map_err(|_| Error::Configuration)?;
    crate::chrome_rtp::register_chrome_video_extensions(&mut engine)
        .map_err(|_| Error::Configuration)?;
    // 14_000 is past the jitter buffer, so this runs after NACK has been
    // answered and is the last interceptor before inbound RTCP stops.
    let interceptors = register_default_interceptors(Registry::new(), &mut engine)
        .map_err(|_| Error::Configuration)?
        .with(
            rtc::interceptor::Slot::from(14_000),
            crate::sfu_feedback::PictureLossForwarder::default(),
        );
    let provider = Arc::new(webrtc::peer_connection::crypto::providers::RingProvider::new());
    let certificate = crate::chrome_carrier::chrome_certificate(provider.crypto())?;
    let setting = SettingEngineBuilder::new()
        .with_crypto_provider(provider)
        .with_ice_timeouts(None, None, Some(Duration::from_millis(2500)))
        .with_srtp_protection_profiles(vec![
            webrtc::peer_connection::SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
            webrtc::peer_connection::SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm,
            webrtc::peer_connection::SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm,
        ])
        .with_multicast_dns_mode(rtc::ice::mdns::MulticastDnsMode::Disabled)
        .with_include_loopback_candidate(path.bind.ip().is_loopback())
        .build();
    let pc = PeerConnectionBuilder::new()
        .with_configuration(
            media_ice_configuration()
                .with_certificates(vec![certificate])
                .build(),
        )
        .with_setting_engine(setting)
        .with_media_engine(engine)
        .with_interceptor_registry(interceptors)
        .with_handler(Arc::new(MediaHandler {
            gathered: gathered_tx,
            connected: connected_tx,
            tracks: track_tx,
        }))
        .with_runtime(match binder {
            Some(binder) => Arc::new(BoundIceRuntime {
                binder,
                scope: scope.clone(),
            }) as Arc<dyn Runtime>,
            None => Arc::new(TokioRuntime),
        })
        .with_udp_addrs(vec![path.bind.to_string()])
        .build()
        .await
        .map_err(|_| Error::Negotiation)?;
    Ok((
        OwnedPeer(Arc::new(pc), scope),
        gathered_rx,
        connected_rx,
        track_rx,
    ))
}

/// One codec state per direction; a transport reconnect requires a new broker
/// issuance. No caller can reset the AEAD sequence within this owner.
pub struct SfuMediaPeer {
    publisher: OwnedPeer,
    subscriber: OwnedPeer,
    publisher_gathered: watch::Receiver<bool>,
    subscriber_gathered: watch::Receiver<bool>,
    publisher_connected: watch::Receiver<bool>,
    subscriber_connected: watch::Receiver<bool>,
    remote_tracks: mpsc::Receiver<Arc<dyn TrackRemote>>,
    remote_track: Option<Arc<dyn TrackRemote>>,
    remote_sid: Option<String>,
    frames: Vp8FrameAssembler,
    local_track: Arc<TrackLocalStaticSample>,
    rtp: crate::sfu_rtp::Vp8RtpSender,
    /// PLI/FIR seen for this track, including the last FIR sequence.
    feedback: crate::sfu_feedback::PictureLossState,
    /// The next encoded frame must be a keyframe. An inter-frame filler
    /// cannot carry the dependency structure.
    force_keyframe: bool,
    /// Packets already packetized, waiting for their send time. The pump
    /// writes one per turn so a gap does not stall the reverse direction.
    rtp_queue: crate::sfu_rtp::PaceQueue<RtpPacket>,
    /// When set, [`Self::write_encoded`] only queues. The pump releases the
    /// packets. Direct callers leave this clear and still pace inline.
    rtp_hold: bool,
    local_name: String,
    remote_name: String,
    send: SendCodec,
    receive: ReceiveCodec,
    vp8: Vp8GridCodec,
    damaged: u8,
    path: SfuPath,
    candidate_authorizer: Option<CandidateAuthorizer>,
    deadline: Instant,
    media_deadline: Instant,
}

/// PLI/FIR pulled off the publisher track. The pump does not name the
/// WebRTC track type; it only polls this and hands the result back.
pub struct PublisherFeedback {
    track: Arc<TrackLocalStaticSample>,
}

/// RTCP the publisher track delivered to the application.
pub struct PublisherRtcp(Vec<Box<dyn rtc::rtcp::Packet>>);

impl PublisherFeedback {
    pub async fn poll(&self) -> Result<Option<PublisherRtcp>> {
        match TrackLocal::poll(self.track.as_ref()).await {
            Some(TrackLocalEvent::OnRtcpPacket(packets)) => Ok(Some(PublisherRtcp(packets))),
            Some(_) => Ok(None),
            None => Err(Error::Signaling),
        }
    }
}

impl SfuMediaPeer {
    pub async fn new(descriptor: ProvisionedSession, path: SfuPath) -> Result<Self> {
        Self::new_with_authorizer(descriptor, path, None).await
    }

    pub async fn new_with_authorizer(
        descriptor: ProvisionedSession,
        path: SfuPath,
        candidate_authorizer: Option<CandidateAuthorizer>,
    ) -> Result<Self> {
        Self::new_with_network(descriptor, path, candidate_authorizer, None).await
    }

    pub async fn new_with_network(
        descriptor: ProvisionedSession,
        path: SfuPath,
        candidate_authorizer: Option<CandidateAuthorizer>,
        socket_binder: Option<UdpSocketBinder>,
    ) -> Result<Self> {
        Self::new_with_network_scoped(descriptor, path, candidate_authorizer, socket_binder, None)
            .await
    }

    pub async fn new_with_network_scoped(
        descriptor: ProvisionedSession,
        path: SfuPath,
        candidate_authorizer: Option<CandidateAuthorizer>,
        socket_binder: Option<UdpSocketBinder>,
        scope: Option<MediaTaskScope>,
    ) -> Result<Self> {
        Self::new_with_network_scoped_for_profile(
            descriptor,
            path,
            candidate_authorizer,
            socket_binder,
            scope,
            None,
        )
        .await
    }

    /// Keep the selected media identity through the SFU peer boundary. A
    /// signed second catalog ID remains refused until its D6 capture is added.
    pub(crate) async fn new_with_network_scoped_for_profile(
        descriptor: ProvisionedSession,
        path: SfuPath,
        candidate_authorizer: Option<CandidateAuthorizer>,
        socket_binder: Option<UdpSocketBinder>,
        scope: Option<MediaTaskScope>,
        selected_id: Option<&str>,
    ) -> Result<Self> {
        crate::chrome_profile_binding::admit_d6_profile_selection(selected_id)?;
        // A scoped owner cannot fall back to the library's untracked default
        // runtime, even for a transient negotiation peer.
        if scope.is_some() && socket_binder.is_none() {
            return Err(Error::Configuration);
        }
        path.validate()?;
        let (local_name, remote_name) = match descriptor.role() {
            Role::Client => (
                descriptor.track_names().0.to_owned(),
                descriptor.track_names().1.to_owned(),
            ),
            Role::Intermediary => (
                descriptor.track_names().1.to_owned(),
                descriptor.track_names().0.to_owned(),
            ),
        };
        let remaining = descriptor.remaining_for_issuer();
        if remaining.is_zero() {
            return Err(Error::Deadline);
        }
        let deadline = Instant::now() + remaining;
        let (send, receive) = descriptor.split().map_err(|_| Error::Admission)?;
        let media_deadline = send.active_until();
        let (publisher, publisher_gathered, publisher_connected, _) =
            make_peer(&path, socket_binder.clone(), scope.clone()).await?;
        let (subscriber, subscriber_gathered, subscriber_connected, remote_tracks) =
            make_peer(&path, socket_binder, scope).await?;
        let ssrc = rand::random::<u32>();
        if ssrc == 0 {
            return Err(Error::Configuration);
        }
        let codec = publisher_vp8_codec();
        let track = Arc::new(
            TrackLocalStaticSample::new(
                Instant::now(),
                MediaStreamTrack::new(
                    "aegis-sfu-video".to_owned(),
                    local_name.clone(),
                    local_name.clone(),
                    RtpCodecKind::Video,
                    vec![RTCRtpEncodingParameters {
                        rtp_coding_parameters: RTCRtpCodingParameters {
                            ssrc: Some(ssrc),
                            ..Default::default()
                        },
                        codec,
                        ..Default::default()
                    }],
                ),
            )
            .map_err(|_| Error::Negotiation)?,
        );
        publisher
            .0
            .add_track(track.clone() as Arc<dyn TrackLocal>)
            .await
            .map_err(|_| Error::Negotiation)?;
        Ok(Self {
            publisher,
            subscriber,
            publisher_gathered,
            subscriber_gathered,
            publisher_connected,
            subscriber_connected,
            remote_tracks,
            remote_track: None,
            remote_sid: None,
            frames: Vp8FrameAssembler::default(),
            local_track: track,
            rtp: crate::sfu_rtp::Vp8RtpSender::new(ssrc, 96),
            feedback: crate::sfu_feedback::PictureLossState::new(ssrc),
            force_keyframe: false,
            rtp_queue: crate::sfu_rtp::PaceQueue::new(),
            rtp_hold: false,
            local_name,
            remote_name,
            send,
            receive,
            vp8: Vp8GridCodec::new().map_err(|_| Error::Configuration)?,
            damaged: 0,
            path,
            candidate_authorizer,
            deadline,
            media_deadline,
        })
    }

    pub fn local_track_name(&self) -> &str {
        &self.local_name
    }
    pub fn remote_track_name(&self) -> &str {
        &self.remote_name
    }

    /// The negotiated subscriber video section. webrtc 0.21 creates an
    /// `RtpReceiver` handle only when a stream's first RTP packet arrives,
    /// and neither LiveKit participant sends RTP before media readiness. The
    /// negotiated shape is therefore read from the transceiver and the
    /// applied remote SDP section carrying its MID, never from RTP timing.
    async fn subscriber_section(&self) -> SubscriberSection {
        let transceivers = self.subscriber.0.get_transceivers().await;
        let mut section = SubscriberSection {
            transceivers: transceivers.len(),
            video: false,
            msid: None,
        };
        let [transceiver] = transceivers.as_slice() else {
            return section;
        };
        let (Ok(Some(mid)), Ok(direction), Some(remote)) = (
            transceiver.mid().await,
            transceiver.current_direction().await,
            self.subscriber.0.remote_description().await,
        ) else {
            return section;
        };
        if direction != RTCRtpTransceiverDirection::Recvonly {
            return section;
        }
        let Some(media) = media_section_for_mid(&remote.sdp, &mid) else {
            return section;
        };
        section.video = media.starts_with("video ");
        section.msid = single_msid(media);
        section
    }

    /// `(transceivers, negotiated recvonly video, MSID binding)`. The binding
    /// is LiveKit's packed `<publisher participant SID>|<track SID>` stream
    /// ID plus track ID; `expected_participant_sid` is the SID of the
    /// counterpart broker identity from an authenticated ParticipantUpdate.
    pub async fn subscriber_receiver_state(
        &self,
        expected_sid: Option<&str>,
        expected_participant_sid: &str,
    ) -> (usize, bool, Option<bool>) {
        let section = self.subscriber_section().await;
        if section.transceivers != 1 {
            return (section.transceivers, false, None);
        }
        let identity =
            expected_sid
                .zip(section.msid.as_ref())
                .map(|(sid, (stream_id, track_id))| {
                    remote_track_sid_matches(track_id, stream_id, sid, expected_participant_sid)
                });
        (1, section.video, identity)
    }

    /// Validate the actually nominated RTP ICE pair. A signed SDP and an
    /// allowlisted trickle candidate alone cannot establish the path used by
    /// the kernel after ICE nomination.
    pub async fn verify_selected_paths(&self) -> Result<()> {
        let senders = self.publisher.0.get_senders().await;
        if senders.is_empty() {
            return Err(SelectedIceRefusal::SenderZero.fail(Error::Path));
        }
        if senders.len() != 1 {
            return Err(SelectedIceRefusal::SenderMultiple.fail(Error::Path));
        }
        let section = self.subscriber_section().await;
        if section.transceivers == 0 {
            return Err(SelectedIceRefusal::ReceiverZero.fail(Error::Path));
        }
        if section.transceivers != 1 {
            return Err(SelectedIceRefusal::ReceiverMultiple.fail(Error::Path));
        }
        if !section.video {
            return Err(SelectedIceRefusal::ReceiverNotVideo.fail(Error::Path));
        }
        // Receivers whose first RTP packet has arrived must be that same
        // single video stream.
        let receivers = self.subscriber.0.get_receivers().await;
        if receivers.len() > 1 {
            return Err(SelectedIceRefusal::ReceiverMultiple.fail(Error::Path));
        }
        let subscriber_transport = match receivers.first() {
            Some(receiver) => {
                if receiver.track().kind().await != RtpCodecKind::Video {
                    return Err(SelectedIceRefusal::ReceiverNotVideo.fail(Error::Path));
                }
                receiver
                    .transport()
                    .await
                    .map_err(|_| SelectedIceRefusal::TransportQuery.fail(Error::Path))?
            }
            // webrtc 0.21 is bundle-only: every sender, receiver and SCTP
            // transport handle of one peer connection views the same single
            // DTLS/ICE transport. Before the first RTP packet there is no
            // receiver handle; LiveKit's bundled data channel section reaches
            // that same transport. A media-only subscriber without RTP has
            // no handle and stays refused.
            None => self.subscriber.0.sctp().await.map(|sctp| sctp.transport()),
        };
        for transport in [
            senders[0]
                .transport()
                .await
                .map_err(|_| SelectedIceRefusal::TransportQuery.fail(Error::Path))?,
            subscriber_transport,
        ] {
            let dtls =
                transport.ok_or_else(|| SelectedIceRefusal::TransportAbsent.fail(Error::Path))?;
            let pair = dtls
                .ice_transport()
                .get_selected_candidate_pair()
                .await
                .map_err(|_| SelectedIceRefusal::PairQuery.fail(Error::Path))?
                .ok_or_else(|| SelectedIceRefusal::PairAbsent.fail(Error::Path))?;
            let local = pair.local();
            let remote = pair.remote();
            let local_ip: IpAddr = local
                .address
                .parse()
                .map_err(|_| SelectedIceRefusal::LocalIpShape.fail(Error::Path))?;
            let remote_ip: IpAddr = remote
                .address
                .parse()
                .map_err(|_| SelectedIceRefusal::RemoteIpShape.fail(Error::Path))?;
            if local_ip != self.path.bind.ip() {
                return Err(SelectedIceRefusal::LocalBind.fail(Error::Path));
            }
            if !self.path.allowed_sfu_ips.contains(&remote_ip) {
                return Err(SelectedIceRefusal::RemoteAllowlist.fail(Error::Path));
            }
            if local.protocol != RTCIceProtocol::Udp {
                return Err(SelectedIceRefusal::LocalProtocol.fail(Error::Path));
            }
            if remote.protocol != RTCIceProtocol::Udp {
                return Err(SelectedIceRefusal::RemoteProtocol.fail(Error::Path));
            }
            if local.port == 0 {
                return Err(SelectedIceRefusal::LocalPort.fail(Error::Path));
            }
            if remote.port == 0 {
                return Err(SelectedIceRefusal::RemotePort.fail(Error::Path));
            }
        }
        Ok(())
    }

    pub async fn wait_connected(&mut self) -> Result<()> {
        for (rx, deadline, closed) in [
            (
                &mut self.publisher_connected,
                SelectedIceRefusal::PublisherDeadline,
                SelectedIceRefusal::PublisherClosed,
            ),
            (
                &mut self.subscriber_connected,
                SelectedIceRefusal::SubscriberDeadline,
                SelectedIceRefusal::SubscriberClosed,
            ),
        ] {
            while !*rx.borrow_and_update() {
                tokio::time::timeout_at(self.deadline.into(), rx.changed())
                    .await
                    .map_err(|_| deadline.fail(Error::Deadline))?
                    .map_err(|_| closed.fail(Error::Negotiation))?;
            }
        }
        if Instant::now() >= self.deadline {
            return Err(SelectedIceRefusal::PrecheckDeadline.fail(Error::Deadline));
        }
        self.verify_selected_paths().await?;
        if Instant::now() >= self.deadline {
            return Err(SelectedIceRefusal::PostcheckDeadline.fail(Error::Deadline));
        }
        // SDP/ICE must finish within the short broker grant, but the already
        // authenticated media stream is governed by its own finite lifetime.
        self.deadline = self.media_deadline;
        Ok(())
    }

    pub fn media_deadline(&self) -> Instant {
        self.media_deadline
    }

    async fn wait_gathered(rx: &mut watch::Receiver<bool>, deadline: Instant) -> Result<()> {
        while !*rx.borrow_and_update() {
            tokio::time::timeout_at(deadline.into(), rx.changed())
                .await
                .map_err(|_| Error::Deadline)?
                .map_err(|_| Error::Negotiation)?;
        }
        Ok(())
    }

    pub async fn publisher_offer(&mut self) -> Result<String> {
        let mut step = "create_offer";
        let result = self.publisher_offer_inner(&mut step).await;
        if result.is_err() {
            // Fixed token only; never log SDP, ICE, peer identities, or the
            // underlying dependency error text.
            eprintln!("sfu_peer_refused phase=publisher_offer step={step}");
        }
        result
    }

    async fn publisher_offer_inner(&mut self, step: &mut &'static str) -> Result<String> {
        let offer = self
            .publisher
            .0
            .create_offer(None)
            .await
            .map_err(|_| Error::Negotiation)?;
        *step = "set_local_description";
        self.publisher
            .0
            .set_local_description(offer)
            .await
            .map_err(|_| Error::Negotiation)?;
        *step = "wait_gathered";
        Self::wait_gathered(&mut self.publisher_gathered, self.deadline).await?;
        *step = "local_description";
        let local = self
            .publisher
            .0
            .local_description()
            .await
            .ok_or(Error::Negotiation)?;
        *step = "sdp_bounds";
        let sdp = crate::chrome_rtp::align_publisher_offer(&local.sdp);
        if sdp.len() > MAX_SDP {
            return Err(Error::Path);
        }
        Ok(sdp)
    }

    pub async fn apply_publisher_answer(&self, sdp: String) -> Result<()> {
        self.authorize_remote_sdp(&sdp)?;
        let answer = RTCSessionDescription::answer(sdp).map_err(|_| Error::Negotiation)?;
        self.publisher
            .0
            .set_remote_description(answer)
            .await
            .map_err(|_| Error::Negotiation)
    }

    pub async fn answer_subscriber_offer(&mut self, sdp: String) -> Result<String> {
        self.authorize_remote_sdp(&sdp)?;
        let offer = RTCSessionDescription::offer(sdp).map_err(|_| Error::Negotiation)?;
        self.subscriber
            .0
            .set_remote_description(offer)
            .await
            .map_err(|_| Error::Negotiation)?;
        let answer = self
            .subscriber
            .0
            .create_answer(None)
            .await
            .map_err(|_| Error::Negotiation)?;
        self.subscriber
            .0
            .set_local_description(answer)
            .await
            .map_err(|_| Error::Negotiation)?;
        Self::wait_gathered(&mut self.subscriber_gathered, self.deadline).await?;
        let local = self
            .subscriber
            .0
            .local_description()
            .await
            .ok_or(Error::Negotiation)?;
        if local.sdp.len() > MAX_SDP {
            return Err(Error::Path);
        }
        Ok(local.sdp)
    }

    fn checked_trickle_json(&self, encoded: &str) -> Result<RTCIceCandidateInit> {
        if encoded.len() > 4096 {
            TrickleRefusalPhase::Length.report();
            return Err(Error::Path);
        }
        let candidate: RTCIceCandidateInit = serde_json::from_str(encoded).map_err(|_| {
            TrickleRefusalPhase::JsonShape.report();
            Error::Path
        })?;
        self.path
            .check_candidate(&candidate.candidate)
            .inspect_err(|_| {
                TrickleRefusalPhase::CandidatePolicy.report();
            })?;
        if let Some(authorize) = &self.candidate_authorizer {
            let socket = self.path.candidate_address(&candidate.candidate)?;
            authorize(&[socket])?;
        }
        Ok(candidate)
    }

    fn authorize_remote_sdp(&self, sdp: &str) -> Result<()> {
        let sockets = self.path.candidate_addresses(sdp)?;
        if let Some(authorize) = &self.candidate_authorizer {
            authorize(&sockets)?;
        }
        Ok(())
    }

    pub async fn apply_trickle_json(&self, encoded: &str, publisher: bool) -> Result<()> {
        let candidate = self.checked_trickle_json(encoded)?;
        let pc = if publisher {
            &self.publisher.0
        } else {
            &self.subscriber.0
        };
        let added = pc.add_ice_candidate(candidate).await;
        if added.is_err() {
            if pc.remote_description().await.is_none() {
                TrickleRefusalPhase::RemoteDescription.report();
            } else {
                TrickleRefusalPhase::PeerAdd.report();
            }
        }
        added.map_err(|_| Error::Negotiation)
    }

    /// Seal and send one carrier frame. Returns the wire, which the caller
    /// must keep for retransmission, and the encoded VP8 size. `duration` is
    /// the RTP time to the next frame (see [`crate::sfu_media::Slot`]).
    pub async fn send_frame(
        &mut self,
        kind: FrameKind,
        payload: &[u8],
        ack: AckStamp,
        duration: Duration,
    ) -> Result<([u8; WIRE], usize)> {
        if Instant::now() >= self.deadline || !*self.publisher_connected.borrow() {
            return Err(Error::Deadline);
        }
        self.send.set_ack(ack);
        let sealed = self.send.seal_next(kind, payload).map_err(map_media)?;
        let size = self.retransmit(&sealed, duration).await?;
        Ok((sealed, size))
    }

    /// Retransmit the same AEAD wire. A fresh VP8 keyframe, painted with a
    /// fresh whitening seed, is allowed; a fresh AEAD nonce or sequence for
    /// retransmission is not.
    pub async fn retransmit(&mut self, sealed: &[u8; WIRE], duration: Duration) -> Result<usize> {
        if Instant::now() >= self.deadline || !*self.publisher_connected.borrow() {
            return Err(Error::Deadline);
        }
        self.verify_selected_paths().await?;
        let encoded = self.vp8.encode_wire(sealed).map_err(map_media)?;
        self.write_encoded(encoded, duration).await
    }

    /// Send one camera filler: a VP8 inter frame that carries no wire, so the
    /// video never stops while the byte stream is idle.
    pub async fn send_filler(&mut self, target: usize, duration: Duration) -> Result<usize> {
        if Instant::now() >= self.deadline || !*self.publisher_connected.borrow() {
            return Err(Error::Deadline);
        }
        self.verify_selected_paths().await?;
        if self.picture_refresh_pending() {
            return Err(Error::Channel);
        }
        let encoded = self.vp8.encode_filler(target).map_err(map_media)?;
        self.write_encoded(encoded, duration).await
    }

    /// Queue RTP for the pump. [`Self::write_encoded`] then returns without
    /// sleeping; [`Self::write_due_rtp`] sends one packet when it is due.
    pub(crate) fn hold_rtp_for_the_pump(&mut self) {
        self.rtp_hold = true;
    }

    pub(crate) fn rtp_due(&self) -> Option<tokio::time::Instant> {
        self.rtp_queue.next_due()
    }

    pub(crate) fn rtp_idle(&self) -> bool {
        self.rtp_queue.is_empty()
    }

    /// Send the earliest queued packet once its send time has arrived.
    pub(crate) async fn write_due_rtp(&mut self) -> Result<()> {
        if Instant::now() >= self.deadline {
            return Err(Error::Deadline);
        }
        let Some(packet) = self.rtp_queue.pop_due() else {
            return Ok(());
        };
        tokio::time::timeout_at(
            self.deadline.into(),
            TrackLocal::write_rtp(self.local_track.as_ref(), packet),
        )
        .await
        .map_err(|_| Error::Deadline)?
        .map_err(|_| Error::Channel)?;
        Ok(())
    }

    /// PLI and FIR ask for the dependency structure on the next keyframe.
    /// A keepalive does not; Chrome repeats the structure only on request.
    pub fn request_structure(&mut self) {
        self.rtp.request_structure();
        self.force_keyframe = true;
    }

    /// The publisher track's RTCP, polled without borrowing this peer. The
    /// media pump selects on it beside the other arms.
    pub fn publisher_feedback(&self) -> PublisherFeedback {
        PublisherFeedback {
            track: Arc::clone(&self.local_track),
        }
    }

    /// Inbound PLI/FIR for this track. A new request arms the structure and
    /// forces the next frame to be a keyframe.
    pub fn observe_publisher_feedback(&mut self, packets: &PublisherRtcp) {
        if self.feedback.observe(&packets.0) {
            self.request_structure();
        }
    }

    pub fn picture_refresh_pending(&self) -> bool {
        self.force_keyframe || self.rtp.structure_requested()
    }

    fn enqueue_encoded(&mut self, encoded: &[u8], duration: Duration) -> Result<()> {
        let paced = self
            .rtp
            .packetize(encoded, duration)
            .map_err(|_| Error::Channel)?;
        let structure = paced.structure;
        let keyframe = Vp8GridCodec::is_keyframe(encoded);
        let offsets = paced.offsets;
        let queued = self.rtp_queue.push_scheduled(&offsets, paced.packets);
        if queued.is_err() {
            if structure {
                self.rtp.request_structure();
            }
            return Err(Error::Channel);
        }
        if keyframe {
            self.force_keyframe = false;
        }
        Ok(())
    }

    async fn release_held_rtp(&mut self) -> Result<()> {
        while self.rtp_queue.next_due().is_some() {
            let due = self.rtp_queue.next_due().expect("due packet");
            if let Some(wait) = due.checked_duration_since(tokio::time::Instant::now()) {
                if !wait.is_zero() {
                    tokio::time::timeout_at(self.deadline.into(), tokio::time::sleep(wait))
                        .await
                        .map_err(|_| Error::Deadline)?;
                }
            }
            self.write_due_rtp().await?;
        }
        Ok(())
    }

    async fn write_encoded(&mut self, encoded: Vec<u8>, duration: Duration) -> Result<usize> {
        let size = encoded.len();
        if encoded.is_empty() || size > MAX_ENCODED {
            return Err(Error::Channel);
        }
        // Even VP8 packets, then the Chrome pace (2.5×) inside this frame's
        // slot. The library packetizer filled the MTU and wrote the burst.
        // The pump holds the queue and writes one packet per turn of its
        // loop. A direct caller still waits out the same schedule here.
        self.enqueue_encoded(&encoded, duration)?;
        if !self.rtp_hold {
            self.release_held_rtp().await?;
        }
        Ok(size)
    }

    /// The remote SID must come from a verified LiveKit TrackPublished event
    /// for the opposite broker-bound CID. A self-declared track name is never
    /// sufficient to grant plaintext.
    pub async fn receive_frame(
        &mut self,
        expected_remote_sid: &str,
        expected_remote_participant_sid: &str,
    ) -> Result<ReceivedFrame> {
        if !control_sid(expected_remote_sid) || !control_sid(expected_remote_participant_sid) {
            return Err(Error::Admission);
        }
        self.verify_selected_paths().await?;
        if let Some(sid) = &self.remote_sid {
            if sid != expected_remote_sid {
                return Err(Error::Admission);
            }
        } else {
            let track = tokio::time::timeout_at(self.deadline.into(), self.remote_tracks.recv())
                .await
                .map_err(|_| Error::Deadline)?
                .ok_or(Error::Channel)?;
            // LiveKit 1.13.9 names the stream after the publisher's
            // participant SID, packed as "PA...|TR..." for protocols that
            // support it, and the track after its TrackInfo SID. Bind both to
            // the counterpart participant and track from the authenticated
            // ParticipantUpdate.
            let stream_id = track.stream_id().await;
            let track_id = track.track_id().await;
            if !remote_track_sid_matches(
                &track_id,
                &stream_id,
                expected_remote_sid,
                expected_remote_participant_sid,
            ) {
                return Err(Error::Admission);
            }
            self.remote_sid = Some(expected_remote_sid.to_owned());
            self.remote_track = Some(track);
        }
        let track = self.remote_track.as_ref().ok_or(Error::Channel)?;
        while Instant::now() < self.deadline && *self.subscriber_connected.borrow() {
            match tokio::time::timeout_at(self.deadline.into(), track.poll())
                .await
                .map_err(|_| Error::Deadline)?
            {
                Some(webrtc::media_stream::track_remote::TrackRemoteEvent::OnRtpPacket(packet)) => {
                    if packet.payload.len() > MAX_RTP_PAYLOAD {
                        return Err(Error::Channel);
                    }
                    if let Some(frame) = self.frames.push(packet) {
                        // An inter frame is a camera filler: it never carries
                        // a wire and is neither decoded nor acknowledged.
                        if !Vp8GridCodec::is_keyframe(&frame) {
                            continue;
                        }
                        match self.vp8.decode_wire(&frame) {
                            Ok(wire) => {
                                self.damaged = 0;
                                return self.receive.open(&wire).map_err(map_media);
                            }
                            Err(_) => {
                                self.damaged += 1;
                                if self.damaged >= MAX_DAMAGED_IN_A_ROW {
                                    return Err(Error::Channel);
                                }
                            }
                        }
                    }
                }
                Some(webrtc::media_stream::track_remote::TrackRemoteEvent::OnError)
                | Some(webrtc::media_stream::track_remote::TrackRemoteEvent::OnEnded)
                | None => return Err(Error::Channel),
                _ => {}
            }
        }
        Err(Error::Deadline)
    }
}

/// A signal can carry a numeric allowlisted ICE candidate before the matching
/// remote SDP. The underlying RTC peer refuses that ordering. Validate at the
/// untrusted boundary, retain at most 16 secret-bearing candidates, then apply
/// only after that target's remote description is installed.
#[derive(Default)]
pub struct PendingTrickles {
    entries: Vec<(Zeroizing<String>, bool)>,
}

impl PendingTrickles {
    pub fn queue(
        &mut self,
        peer: &SfuMediaPeer,
        candidate_init: Zeroizing<String>,
        publisher: bool,
    ) -> Result<()> {
        peer.checked_trickle_json(&candidate_init)?;
        if self.entries.len() >= 16 {
            TrickleRefusalPhase::QueueCapacity.report();
            return Err(Error::Path);
        }
        self.entries.push((candidate_init, publisher));
        Ok(())
    }

    pub async fn flush(&mut self, peer: &SfuMediaPeer, publisher: bool) -> Result<()> {
        let mut other_target = Vec::new();
        for (candidate, target) in std::mem::take(&mut self.entries) {
            if target == publisher {
                peer.apply_trickle_json(&candidate, target).await?;
            } else {
                other_target.push((candidate, target));
            }
        }
        self.entries = other_target;
        Ok(())
    }
}

/// A complete VP8 frame spans at most this many RTP packets; the pending
/// set holds at most two such frames.
const MAX_FRAME_PACKETS: usize = 256;
const MAX_PENDING_PACKETS: usize = 2 * MAX_FRAME_PACKETS;

/// Reassembles VP8 frames as soon as their RTP marker packet completes them
/// (RFC 7741: the first packet of a frame has S=1 and PID=0, the marker bit
/// is set on its last packet). The rtc `SampleBuilder` additionally waits for
/// the next frame's first packet before releasing a complete frame, which
/// would stall a windowed sender behind its own unsent successor.
/// Released frames are still only VP8 input to the authenticated decoder.
#[derive(Default)]
struct Vp8FrameAssembler {
    pending: HashMap<u16, RtpPacket>,
    last_released: Option<u32>,
}

/// RTP timestamp `a` precedes `b` in wrapping 32-bit order.
fn rtp_before(a: u32, b: u32) -> bool {
    a != b && b.wrapping_sub(a) < 0x8000_0000
}

impl Vp8FrameAssembler {
    fn push(&mut self, packet: RtpPacket) -> Option<Vec<u8>> {
        // The RTP owner also refuses this. The assembler must not keep a
        // payload the media path would never admit: pending holds hundreds
        // of packets.
        if packet.payload.len() > MAX_RTP_PAYLOAD {
            return None;
        }
        let timestamp = packet.header.timestamp;
        if packet.payload.is_empty()
            || self
                .last_released
                .is_some_and(|last| last == timestamp || rtp_before(timestamp, last))
        {
            // Late copy of a released or superseded frame.
            return None;
        }
        if self.pending.len() >= MAX_PENDING_PACKETS {
            self.pending.clear();
        }
        let sequence = packet.header.sequence_number;
        self.pending.insert(sequence, packet);
        let tail = self.pending.iter().find_map(|(sequence, packet)| {
            (packet.header.timestamp == timestamp && packet.header.marker).then_some(*sequence)
        })?;
        // Walk back from the marker packet over consecutive sequence numbers
        // of this timestamp to the frame's first packet.
        let mut head = tail;
        let mut count = 1;
        loop {
            let packet = self.pending.get(&head)?;
            if packet.header.timestamp != timestamp {
                return None;
            }
            // S bit with partition ID 0 starts the frame.
            if packet.payload[0] & 0x17 == 0x10 {
                break;
            }
            if count == MAX_FRAME_PACKETS {
                return None;
            }
            head = head.wrapping_sub(1);
            count += 1;
        }
        let mut frame = Vec::new();
        let mut depacketizer = Vp8Packet::default();
        let mut sequence = head;
        let mut valid = true;
        for _ in 0..count {
            let packet = self.pending.get(&sequence)?;
            match depacketizer.depacketize(&packet.payload) {
                Ok(part) if frame.len() + part.len() <= MAX_ENCODED => {
                    frame.extend_from_slice(&part)
                }
                _ => valid = false,
            }
            sequence = sequence.wrapping_add(1);
        }
        // This frame is consumed whether or not it was well formed, and any
        // older incomplete frame is superseded by it.
        self.pending
            .retain(|_, packet| rtp_before(timestamp, packet.header.timestamp));
        self.last_released = Some(timestamp);
        (valid && !frame.is_empty()).then_some(frame)
    }
}

/// LiveKit 1.13.9 (`MediaTrackReceiver`) names a subscribed stream after the
/// publisher's participant SID, packed as `<participant SID>|<track SID>`
/// when the subscriber protocol supports it, and the track after its SID.
/// The participant identity string never appears in the MSID.
fn remote_track_sid_matches(
    track_id: &str,
    stream_id: &str,
    expected_sid: &str,
    expected_participant_sid: &str,
) -> bool {
    if track_id != expected_sid {
        return false;
    }
    match stream_id.split_once('|') {
        Some((participant, sid)) => participant == expected_participant_sid && sid == expected_sid,
        None => stream_id == expected_participant_sid,
    }
}

/// Negotiated subscriber shape; see [`SfuMediaPeer::subscriber_section`].
struct SubscriberSection {
    transceivers: usize,
    /// One transceiver negotiated `recvonly` for a `video` section.
    video: bool,
    /// That section's single `a=msid:<stream ID> <track ID>`.
    msid: Option<(String, String)>,
}

/// The single media section (after `m=`) that carries exactly one
/// `a=mid:<mid>` line. Ambiguous or absent MIDs yield nothing.
fn media_section_for_mid<'a>(sdp: &'a str, mid: &str) -> Option<&'a str> {
    if mid.is_empty() || mid.len() > 32 {
        return None;
    }
    let expected = format!("a=mid:{mid}");
    let mut found = None;
    for section in sdp.split("\r\nm=").skip(1) {
        match section
            .split("\r\n")
            .filter(|line| *line == expected)
            .count()
        {
            0 => {}
            1 if found.is_none() => found = Some(section),
            _ => return None,
        }
    }
    found
}

/// Exactly one well-formed `a=msid:<stream ID> <track ID>` attribute.
fn single_msid(section: &str) -> Option<(String, String)> {
    let mut values = section
        .split("\r\n")
        .filter_map(|line| line.strip_prefix("a=msid:"));
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let (stream_id, track_id) = value.split_once(' ')?;
    if stream_id.is_empty()
        || stream_id.len() > 2 * 96 + 1
        || track_id.is_empty()
        || track_id.len() > 96
        || track_id.contains(' ')
    {
        return None;
    }
    Some((stream_id.to_owned(), track_id.to_owned()))
}

fn map_media(_: MediaError) -> Error {
    Error::Channel
}

#[cfg(test)]
mod tests {
    #[test]
    fn t33_sfu_configuration_never_inherits_public_stun_turn_defaults() {
        let config = super::media_ice_configuration().build();
        assert!(config.ice_servers().is_empty());
        let path = super::SfuPath {
            bind: "127.0.0.1:0".parse().unwrap(),
            allowed_sfu_ips: vec!["127.0.0.1".parse().unwrap()],
        };
        assert!(path
            .candidate_address("candidate:1 1 udp 1 stun.example.invalid 12345 typ srflx")
            .is_err());
        assert!(path
            .candidate_address("candidate:1 1 udp 1 203.0.113.9 12345 typ relay")
            .is_err());
    }

    #[test]
    fn pre_ready_third_identity_is_refused_and_own_identity_is_skipped() {
        use super::admit_pre_ready_identity;
        let local = ("room_client", "PA_local");
        let counterpart = "room_intermediary";
        assert!(
            !admit_pre_ready_identity(local, counterpart, ("room_client", "PA_local", false))
                .unwrap()
        );
        assert!(admit_pre_ready_identity(
            local,
            counterpart,
            ("room_intermediary", "PA_remote", false)
        )
        .unwrap());
        assert!(
            admit_pre_ready_identity(local, counterpart, ("room_third", "PA_third", false))
                .is_err()
        );
        // Our own identity is skipped only as the joined, connected sid.
        assert!(
            admit_pre_ready_identity(local, counterpart, ("room_client", "PA_local", true))
                .is_err()
        );
        assert!(admit_pre_ready_identity(
            local,
            counterpart,
            ("room_client", "PA_rejoined", false)
        )
        .is_err());
    }

    /// A DISCONNECTED update for either expected identity ends negotiation.
    /// Empty tracks used to leave a prior remote binding in place and let the
    /// caller continue; the refusal has to happen before that walk, both when
    /// no remote track has been bound and after `bind_remote`.
    #[test]
    fn pre_ready_disconnect_ends_before_and_after_remote_bind() {
        use super::{admit_pre_ready_identity, SfuControlNoticeWindow};
        let local = ("room_client", "PA_local");
        let counterpart = "room_intermediary";
        let mut window = SfuControlNoticeWindow::default();
        assert!(
            admit_pre_ready_identity(local, counterpart, ("room_intermediary", "PA_remote", true))
                .is_err(),
            "disconnect before a remote track is bound must end negotiation"
        );
        assert!(
            admit_pre_ready_identity(local, counterpart, ("room_client", "PA_local", true))
                .is_err(),
            "our own disconnect before READY must end negotiation"
        );
        window.bind_remote("PA_remote", "TR_remote").unwrap();
        assert!(
            admit_pre_ready_identity(local, counterpart, ("room_intermediary", "PA_remote", true))
                .is_err(),
            "disconnect after the remote track is bound must end negotiation"
        );
        // The refusal is the end of negotiation. It is not a new binding, and
        // the post-READY observer still rejects the same departure.
        window
            .observe_counterpart("PA_remote", false, &["TR_remote"])
            .unwrap();
        assert!(window
            .observe_counterpart("PA_remote", true, &["TR_remote"])
            .is_err());
    }

    #[test]
    fn ready_own_identity_disconnect_or_rejoin_ends_the_session() {
        use super::SfuControlNoticeWindow;
        let mut window = SfuControlNoticeWindow::default();
        window.bind_local("PA_local").unwrap();
        window.observe_local("PA_local", false).unwrap();
        window.observe_local("PA_local", false).unwrap();
        assert!(window.observe_local("PA_local", true).is_err());
        assert!(window.observe_local("PA_rejoined", false).is_err());
        assert!(window.bind_local("PA_rejoined").is_err());
    }

    /// The local sid comes from the verified join response. Before, the
    /// first post-READY record bound whatever sid it carried, so a rejoin
    /// that happened before that record was accepted as our own participant.
    #[test]
    fn ready_own_identity_must_be_the_joined_participant() {
        use super::SfuControlNoticeWindow;
        let mut window = SfuControlNoticeWindow::default();
        assert!(window.observe_local("PA_local", false).is_err());
        window.bind_local("PA_joined").unwrap();
        assert!(window.observe_local("PA_rejoined", false).is_err());
        window.observe_local("PA_joined", false).unwrap();
    }

    #[test]
    fn local_track_subscribed_names_only_the_published_track() {
        use super::{parse_local_track_subscribed, SfuControlNotice, SfuControlNoticeWindow};
        use prost::Message as _;
        let payload = super::TrackSubscribedWire {
            track_sid: "TR_local".into(),
        }
        .encode_to_vec();
        let mut window = SfuControlNoticeWindow::default();
        assert!(window
            .observe(parse_local_track_subscribed(&payload).unwrap())
            .is_err());
        window.bind_published("TR_local").unwrap();
        assert!(window.bind_published("TR_other").is_err());
        window
            .observe(parse_local_track_subscribed(&payload).unwrap())
            .unwrap();
        window
            .observe(parse_local_track_subscribed(&payload).unwrap())
            .unwrap();
        let foreign = parse_local_track_subscribed(
            &super::TrackSubscribedWire {
                track_sid: "TR_other".into(),
            }
            .encode_to_vec(),
        )
        .unwrap();
        assert!(window.observe(foreign).is_err());
        // The notice did not occupy the one-use permission slot.
        let permission = super::PermissionUpdateWire {
            participant_sid: "PA_remote".into(),
            track_sid: "TR_remote".into(),
            allowed: true,
        }
        .encode_to_vec();
        window
            .observe(super::parse_control_notice(15, &permission).unwrap())
            .unwrap();
        assert!(matches!(
            parse_local_track_subscribed(&payload).unwrap(),
            SfuControlNotice::LocalSubscription { .. }
        ));
        let mut extra = payload.clone();
        extra.extend_from_slice(&[0x10, 0x01]);
        assert!(parse_local_track_subscribed(&extra).is_err());
        assert!(parse_local_track_subscribed(&[0x0a, 0x00]).is_err());
        assert!(parse_local_track_subscribed(&[0x0a, 0x03, b'T', b'R', b'-']).is_err());
        assert!(parse_local_track_subscribed(b"x").is_err());
    }

    #[test]
    fn official_control_notices_bind_roles_without_granting_media() {
        use super::{parse_control_notice, PermissionUpdateWire, SfuControlNoticeWindow};
        use prost::Message as _;
        let permission = PermissionUpdateWire {
            participant_sid: "PA_remote".into(),
            track_sid: "TR_remote".into(),
            allowed: true,
        }
        .encode_to_vec();
        let mut pending = SfuControlNoticeWindow::default();
        pending
            .observe(parse_control_notice(15, &permission).unwrap())
            .unwrap();
        pending.bind_remote("PA_remote", "TR_remote").unwrap();

        let mut after = SfuControlNoticeWindow::default();
        after.bind_remote("PA_remote", "TR_remote").unwrap();
        after
            .observe(parse_control_notice(15, &permission).unwrap())
            .unwrap();
        assert!(after
            .observe(parse_control_notice(15, &permission).unwrap())
            .is_err());
    }

    #[test]
    fn control_notices_refuse_revocation_foreign_ids_errors_and_extra_wire() {
        use super::{parse_control_notice, PermissionUpdateWire, SfuControlNoticeWindow};
        use prost::Message as _;
        let denied = PermissionUpdateWire {
            participant_sid: "PA_remote".into(),
            track_sid: "TR_remote".into(),
            allowed: false,
        }
        .encode_to_vec();
        assert!(parse_control_notice(15, &denied).is_err());
        assert!(parse_control_notice(21, &[0x12, 0x01, b'x']).is_err());
        assert!(parse_control_notice(23, &[0x0a, 0x01, b'x']).is_err());
        let good = PermissionUpdateWire {
            participant_sid: "PA_foreign".into(),
            track_sid: "TR_remote".into(),
            allowed: true,
        }
        .encode_to_vec();
        let mut bound = SfuControlNoticeWindow::default();
        bound.bind_remote("PA_remote", "TR_remote").unwrap();
        assert!(bound
            .observe(parse_control_notice(15, &good).unwrap())
            .is_err());
        let mut pending = SfuControlNoticeWindow::default();
        pending
            .observe(parse_control_notice(15, &good).unwrap())
            .unwrap();
        assert!(pending.bind_remote("PA_remote", "TR_remote").is_err());
        let mut extra = good.clone();
        extra.extend_from_slice(&[0x20, 0x01]);
        assert!(parse_control_notice(15, &extra).is_err());
        assert!(parse_control_notice(25, &good).is_err());
        assert!(parse_control_notice(15, &[0xff; 513]).is_err());
    }

    #[test]
    fn ready_counterpart_update_keeps_binding_and_grants_nothing() {
        use super::SfuControlNoticeWindow;
        let unbound = SfuControlNoticeWindow::default();
        assert!(unbound
            .observe_counterpart("PA_remote", false, &["TR_remote"])
            .is_err());
        let mut window = SfuControlNoticeWindow::default();
        window.bind_remote("PA_remote", "TR_remote").unwrap();
        window
            .observe_counterpart("PA_remote", false, &["TR_remote"])
            .unwrap();
        window
            .observe_counterpart("PA_remote", false, &["TR_other", "TR_remote"])
            .unwrap();
        for (participant, disconnected, tracks) in [
            ("PA_remote", true, &["TR_remote"][..]),
            ("PA_rejoined", false, &["TR_remote"][..]),
            ("PA_remote", false, &["TR_other"][..]),
            ("PA_remote", false, &[][..]),
        ] {
            assert!(window
                .observe_counterpart(participant, disconnected, tracks)
                .is_err());
        }
        // Observation never rebinds the remote.
        assert!(window.bind_remote("PA_rejoined", "TR_remote").is_err());
    }

    #[test]
    fn refused_signal_coordinates_are_static_and_payload_blind() {
        use super::refused_signal_coordinate;
        // SignalResponse fields in the exact LiveKit 1.13.9 protocol module.
        assert_eq!(refused_signal_coordinate(&[0x4a, 0x01, 0xff]), "mute");
        assert_eq!(
            refused_signal_coordinate(&[0xaa, 0x01, 0x01, 0xff]),
            "subscription_response"
        );
        assert_eq!(
            refused_signal_coordinate(&[0xc2, 0x01, 0x01, 0xff]),
            "room_moved"
        );
        assert_eq!(
            refused_signal_coordinate(&[0x90, 0x01, 0x01]),
            "pong_legacy"
        );
        assert_eq!(
            refused_signal_coordinate(&[0xa8, 0x01, 0x01]),
            "invalid_wire"
        );
        assert_eq!(
            refused_signal_coordinate(&[0xaa, 0x00, 0x00]),
            "invalid_key"
        );
        assert_eq!(
            refused_signal_coordinate(&[0xff, 0xff, 0xff]),
            "invalid_key"
        );
    }

    #[test]
    fn mapped_video_before_track_update_stays_closed_until_exact_sid() {
        use super::{SubscriberOfferWindow, Zeroizing};
        use std::collections::HashMap;
        let sdp = "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:v0\r\n";
        let mapping = HashMap::from([("v0".to_owned(), "TR_approved".to_owned())]);
        let mut window = SubscriberOfferWindow::new();
        window.begin_offer(sdp, 0).unwrap();
        window
            .defer_offer(Zeroizing::new(sdp.to_owned()), mapping, 1, true)
            .unwrap();
        assert!(!window.ready());
        window.request_subscription().unwrap();
        assert!(!window.ready());
        assert!(window.resolve_pending("TR_wrong", 1, true, None).is_err());

        let mut valid = SubscriberOfferWindow::new();
        valid.begin_offer(sdp, 0).unwrap();
        valid
            .defer_offer(
                Zeroizing::new(sdp.to_owned()),
                HashMap::from([("v0".to_owned(), "TR_approved".to_owned())]),
                1,
                true,
            )
            .unwrap();
        valid.request_subscription().unwrap();
        assert!(!valid.ready());
        valid.resolve_pending("TR_approved", 1, true, None).unwrap();
        assert!(valid.ready());
    }

    #[test]
    fn early_empty_then_video_offer_resolves_after_track_update() {
        use super::{SubscriberOfferWindow, Zeroizing};
        use std::collections::HashMap;
        let empty = "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:v0\r\n";
        let video = "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:v1\r\n";
        let mut window = SubscriberOfferWindow::new();
        window.begin_offer(empty, 0).unwrap();
        window
            .defer_offer(
                Zeroizing::new(empty.to_owned()),
                HashMap::from([("v0".to_owned(), "TR_approved".to_owned())]),
                0,
                false,
            )
            .unwrap();
        window.begin_offer(video, 0).unwrap();
        window
            .defer_offer(
                Zeroizing::new(video.to_owned()),
                HashMap::from([("v1".to_owned(), "TR_approved".to_owned())]),
                1,
                true,
            )
            .unwrap();
        window.request_subscription().unwrap();
        assert!(!window.ready());
        window
            .resolve_pending("TR_approved", 1, true, None)
            .unwrap();
        assert!(window.ready());

        let mut repeat = SubscriberOfferWindow::new();
        repeat.begin_offer(video, 0).unwrap();
        repeat
            .defer_offer(Zeroizing::new(video.to_owned()), HashMap::new(), 1, true)
            .unwrap();
        assert!(repeat
            .defer_offer(Zeroizing::new(empty.to_owned()), HashMap::new(), 0, false)
            .is_err());
        repeat.request_subscription().unwrap();
        assert!(repeat
            .resolve_pending("TR_approved", 1, true, None)
            .is_err());
        assert!(!repeat.ready());
    }

    #[test]
    fn subscriber_offer_window_requires_distinct_approved_video_after_subscription() {
        use super::SubscriberOfferWindow;
        let mut window = SubscriberOfferWindow::new();
        window.begin_offer("v=0\r\na=mid:bootstrap\r\n", 0).unwrap();
        window.applied_offer(0, false, false).unwrap();
        assert!(!window.ready());
        window.request_subscription().unwrap();
        assert!(!window.ready());
        assert!(window.begin_offer("v=0\r\na=mid:bootstrap\r\n", 0).is_err());
        window.begin_offer("v=0\r\na=mid:video\r\n", 1).unwrap();
        window.applied_offer(1, true, true).unwrap();
        assert!(window.ready());
        assert!(window.begin_offer("v=0\r\na=mid:other\r\n", 2).is_err());
        assert!(window.request_subscription().is_err());
    }

    #[test]
    fn subscriber_offer_window_refuses_unapproved_or_unbounded_offers() {
        use super::SubscriberOfferWindow;
        let mut wrong_kind = SubscriberOfferWindow::new();
        wrong_kind
            .begin_offer("v=0\r\na=mid:bootstrap\r\n", 0)
            .unwrap();
        wrong_kind.applied_offer(0, false, false).unwrap();
        wrong_kind.request_subscription().unwrap();
        wrong_kind.begin_offer("v=0\r\na=mid:audio\r\n", 1).unwrap();
        assert!(wrong_kind.applied_offer(1, false, true).is_err());

        let mut multiple = SubscriberOfferWindow::new();
        multiple
            .begin_offer("v=0\r\na=mid:bootstrap\r\n", 0)
            .unwrap();
        multiple.applied_offer(0, false, false).unwrap();
        multiple.request_subscription().unwrap();
        multiple.begin_offer("v=0\r\na=mid:one\r\n", 1).unwrap();
        assert!(multiple.applied_offer(2, true, true).is_err());

        let mut no_video = SubscriberOfferWindow::new();
        no_video.request_subscription().unwrap();
        for number in 0..3 {
            no_video
                .begin_offer(&format!("v=0\r\na=mid:{number}\r\n"), number + 1)
                .unwrap();
            no_video.applied_offer(0, false, false).unwrap();
        }
        assert!(!no_video.ready());
        assert!(no_video.begin_offer("v=0\r\na=mid:four\r\n", 4).is_err());

        let mut wrong_track = SubscriberOfferWindow::new();
        wrong_track
            .begin_offer("v=0\r\na=mid:bootstrap\r\n", 0)
            .unwrap();
        wrong_track.applied_offer(0, false, false).unwrap();
        wrong_track.request_subscription().unwrap();
        wrong_track
            .begin_offer("v=0\r\na=mid:video\r\n", 1)
            .unwrap();
        assert!(wrong_track.applied_offer(1, true, false).is_err());

        let mut unsolicited_video = SubscriberOfferWindow::new();
        unsolicited_video
            .begin_offer("v=0\r\na=mid:video\r\n", 1)
            .unwrap();
        assert!(unsolicited_video.applied_offer(1, true, true).is_err());

        let mut stale_id = SubscriberOfferWindow::new();
        stale_id.begin_offer("v=0\r\na=mid:first\r\n", 4).unwrap();
        stale_id.applied_offer(0, false, false).unwrap();
        assert!(stale_id.begin_offer("v=0\r\na=mid:second\r\n", 4).is_err());
        assert!(stale_id.begin_offer("v=0\r\na=mid:second\r\n", 0).is_err());

        let mut protocol_nine = SubscriberOfferWindow::new();
        protocol_nine
            .begin_offer("v=0\r\na=mid:bootstrap\r\n", 0)
            .unwrap();
        protocol_nine.applied_offer(0, false, false).unwrap();
        protocol_nine.request_subscription().unwrap();
        protocol_nine
            .begin_offer("v=0\r\na=mid:video\r\n", 0)
            .unwrap();
        protocol_nine.applied_offer(1, true, true).unwrap();
        assert!(protocol_nine.ready());
    }

    #[test]
    fn subscriber_video_mid_requires_exact_approved_track_and_video_section() {
        use super::{approved_offer_track, approved_offer_video_mid};
        use std::collections::HashMap;
        let sdp = "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:v0\r\n";
        let mut mapping = HashMap::from([("v0".to_owned(), "TR_approved".to_owned())]);
        assert!(approved_offer_video_mid(sdp, &mapping, "TR_approved"));
        assert!(approved_offer_track(sdp, &mapping, "TR_approved", None));
        assert!(!approved_offer_track(
            sdp,
            &mapping,
            "TR_approved",
            Some(false)
        ));
        assert!(approved_offer_track(
            sdp,
            &HashMap::new(),
            "TR_approved",
            Some(true)
        ));
        assert!(!approved_offer_track(
            sdp,
            &HashMap::new(),
            "TR_approved",
            None
        ));
        assert!(!approved_offer_video_mid(sdp, &mapping, "TR_other"));
        assert!(!approved_offer_video_mid(
            "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:other\r\n",
            &mapping,
            "TR_approved"
        ));
        assert!(!approved_offer_video_mid(
            "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:v0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:v1\r\n",
            &mapping, "TR_approved"));
        assert!(!approved_offer_video_mid(
            "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=mid:v0\r\n",
            &mapping,
            "TR_approved"
        ));
        mapping.insert("v1".into(), "TR_other".into());
        assert!(!approved_offer_video_mid(sdp, &mapping, "TR_approved"));
    }

    #[tokio::test]
    async fn scoped_reactor_retains_lease_until_future_is_dropped() {
        use super::*;
        use std::sync::atomic::{AtomicBool, Ordering};
        let lease = Arc::new(());
        let weak = Arc::downgrade(&lease);
        let (owner, scope) = MediaTaskOwner::new(lease.clone());
        drop(lease);
        let dropped = Arc::new(AtomicBool::new(false));
        struct OnDrop(Arc<AtomicBool>);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let marker = OnDrop(dropped.clone());
        let (started, ready) = tokio::sync::oneshot::channel();
        let runtime = BoundIceRuntime {
            binder: Arc::new(|_| Ok(())),
            scope: Some(scope.clone()),
        };
        let handle = Runtime::spawn(
            &runtime,
            Box::pin(async move {
                let _marker = marker;
                let _ = started.send(());
                std::future::pending::<()>().await;
            }),
        );
        ready.await.unwrap();
        assert!(weak.upgrade().is_some());
        drop(owner);
        tokio::time::timeout(Duration::from_secs(1), async {
            while !handle.is_finished() || !dropped.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        assert!(dropped.load(Ordering::SeqCst));
        drop(runtime);
        drop(scope);
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test]
    async fn closing_scope_refuses_later_reactor_work() {
        use super::*;
        use std::sync::atomic::{AtomicBool, Ordering};
        let (owner, scope) = MediaTaskOwner::new(Arc::new(()));
        drop(owner);
        let executed = Arc::new(AtomicBool::new(false));
        let flag = executed.clone();
        scope
            .wrap(Box::pin(async move {
                flag.store(true, Ordering::SeqCst);
            }))
            .await;
        assert!(!executed.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn queued_reactor_drops_secret_before_last_lease_on_initial_close() {
        use super::*;
        use std::sync::atomic::{AtomicBool, Ordering};
        let lease = Arc::new(());
        let weak = Arc::downgrade(&lease);
        let (owner, scope) = MediaTaskOwner::new(lease);
        let secret_dropped = Arc::new(AtomicBool::new(false));
        struct Secret(Arc<AtomicBool>);
        impl Drop for Secret {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let secret = Secret(secret_dropped.clone());
        let runtime = BoundIceRuntime {
            binder: Arc::new(|_| Ok(())),
            scope: Some(scope.clone()),
        };
        let handle = Runtime::spawn(
            &runtime,
            Box::pin(async move {
                let _secret = secret;
                panic!("closing scope polled queued reactor");
            }),
        );
        // A current-thread executor cannot poll the newly queued task until
        // this test yields. Cancellation therefore precedes its first poll.
        drop(owner);
        drop(scope);
        drop(runtime);
        assert!(weak.upgrade().is_some());
        tokio::time::timeout(Duration::from_secs(1), async {
            while !handle.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(secret_dropped.load(Ordering::SeqCst));
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn abort_before_first_poll_drops_secret_before_scope_lease() {
        use super::*;
        use std::sync::atomic::{AtomicBool, Ordering};
        let lease = Arc::new(());
        let weak = Arc::downgrade(&lease);
        let (owner, scope) = MediaTaskOwner::new(lease);
        let dropped = Arc::new(AtomicBool::new(false));
        struct Secret(Arc<AtomicBool>);
        impl Drop for Secret {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let secret = Secret(dropped.clone());
        let runtime = BoundIceRuntime {
            binder: Arc::new(|_| Ok(())),
            scope: Some(scope.clone()),
        };
        let handle = Runtime::spawn(
            &runtime,
            Box::pin(async move {
                let _secret = secret;
                std::future::pending::<()>().await;
            }),
        );
        handle.abort();
        drop(owner);
        drop(scope);
        drop(runtime);
        tokio::time::timeout(Duration::from_secs(1), async {
            while !handle.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(dropped.load(Ordering::SeqCst));
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blocked_future_destructor_keeps_lease_until_exit() {
        use super::*;
        let lease = Arc::new(());
        let weak = Arc::downgrade(&lease);
        let (owner, scope) = MediaTaskOwner::new(lease);
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let barrier = Arc::new(std::sync::Barrier::new(2));
        struct SlowDrop {
            entered: Option<tokio::sync::oneshot::Sender<()>>,
            barrier: Arc<std::sync::Barrier>,
        }
        impl Drop for SlowDrop {
            fn drop(&mut self) {
                if let Some(entered) = self.entered.take() {
                    let _ = entered.send(());
                }
                self.barrier.wait();
            }
        }
        let slow = SlowDrop {
            entered: Some(entered_tx),
            barrier: barrier.clone(),
        };
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(scope.wrap(Box::pin(async move {
            let _slow = slow;
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        })));
        started_rx.await.unwrap();
        drop(owner);
        drop(scope);
        tokio::time::timeout(Duration::from_secs(1), entered_rx)
            .await
            .unwrap()
            .unwrap();
        let retained_during_drop = weak.upgrade().is_some();
        barrier.wait();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert!(retained_during_drop);
        assert!(weak.upgrade().is_none());
    }
    use super::*;
    use bytes::Bytes;
    use rtc::media::Sample;
    const FRAME_PERIOD: Duration = crate::sfu_media::VIDEO_FRAME_INTERVAL;

    #[test]
    fn remote_sdp_authorization_batch_contains_only_exact_verified_udp_tuples() {
        let path = SfuPath {
            bind: "127.0.0.1:0".parse().unwrap(),
            allowed_sfu_ips: vec!["192.0.2.20".parse().unwrap()],
        };
        let accepted = "v=0\r\na=candidate:1 1 udp 1234 192.0.2.20 45000 typ host\r\na=candidate:2 1 udp 1234 192.0.2.20 45001 typ host\r\n";
        assert_eq!(
            path.candidate_addresses(accepted).unwrap(),
            vec![
                "192.0.2.20:45000".parse::<SocketAddr>().unwrap(),
                "192.0.2.20:45001".parse::<SocketAddr>().unwrap()
            ]
        );
        let foreign = accepted.replace("192.0.2.20 45001", "192.0.2.21 45001");
        assert!(path.candidate_addresses(&foreign).is_err());
        let tcp = accepted.replace("udp 1234", "tcp 1234");
        assert!(path.candidate_addresses(&tcp).is_err());
    }

    #[test]
    fn livekit_camel_case_trickle_shapes_keep_numeric_udp_policy() {
        let path = SfuPath {
            bind: "127.0.0.1:0".parse().unwrap(),
            allowed_sfu_ips: vec!["127.0.0.1".parse().unwrap()],
        };
        let accepted = r#"{"candidate":"candidate:1 1 udp 1234 127.0.0.1 5555 typ host","sdpMid":"0","sdpMLineIndex":0,"usernameFragment":"private"}"#;
        let parsed: RTCIceCandidateInit = serde_json::from_str(accepted).unwrap();
        assert_eq!(parsed.sdp_mid.as_deref(), Some("0"));
        assert_eq!(parsed.sdp_mline_index, Some(0));
        assert!(path.check_candidate(&parsed.candidate).is_ok());
        // A repeated candidate receives the same path check. Runtime RTC
        // state still decides whether it can be added after remote SDP.
        assert!(path.check_candidate(&parsed.candidate).is_ok());
        for rejected in [
            "candidate:1 1 udp 1234 10.0.0.1 5555 typ host",
            "candidate:1 1 tcp 1234 127.0.0.1 5555 typ host",
            "candidate:1 1 udp 1234 host.local 5555 typ host",
        ] {
            assert!(path.check_candidate(rejected).is_err());
        }
        let negative_index = r#"{"candidate":"candidate:1 1 udp 1234 127.0.0.1 5555 typ host","sdpMid":"0","sdpMLineIndex":-1}"#;
        assert!(serde_json::from_str::<RTCIceCandidateInit>(negative_index).is_err());
    }

    #[tokio::test]
    async fn real_peer_rejects_allowlisted_trickle_before_remote_description() {
        let issuer = crate::sfu_media::MediaIssuer::new(1).unwrap();
        issuer
            .reserve(
                [17; 16],
                [18; 16],
                "early_trickle_room".into(),
                "client_track".into(),
                "server_track".into(),
                Instant::now() + Duration::from_secs(20),
            )
            .unwrap();
        let descriptor = issuer.take(Role::Client, [17; 16], None).unwrap();
        let path = SfuPath {
            bind: "127.0.0.1:0".parse().unwrap(),
            allowed_sfu_ips: vec!["127.0.0.1".parse().unwrap()],
        };
        let peer = SfuMediaPeer::new(descriptor, path).await.unwrap();
        let candidate =
            r#"{"candidate":"candidate:1 1 udp 1234 127.0.0.1 5555 typ host","sdpMid":"0"}"#;
        assert!(matches!(
            peer.apply_trickle_json(candidate, true).await,
            Err(Error::Negotiation)
        ));
        let mut pending = PendingTrickles::default();
        pending
            .queue(&peer, Zeroizing::new(candidate.to_owned()), true)
            .unwrap();
        assert_eq!(pending.entries.len(), 1);
        for rejected in [
            r#"{"candidate":"candidate:1 1 udp 1234 10.0.0.1 5555 typ host"}"#,
            r#"{"candidate":"candidate:1 1 tcp 1234 127.0.0.1 5555 typ host"}"#,
            r#"{"candidate":"candidate:1 1 udp 1234 host.local 5555 typ host"}"#,
        ] {
            assert!(matches!(
                pending.queue(&peer, Zeroizing::new(rejected.to_owned()), true),
                Err(Error::Path)
            ));
            assert_eq!(pending.entries.len(), 1);
        }
        for _ in 1..16 {
            pending
                .queue(&peer, Zeroizing::new(candidate.to_owned()), true)
                .unwrap();
        }
        assert!(matches!(
            pending.queue(&peer, Zeroizing::new(candidate.to_owned()), true),
            Err(Error::Path)
        ));
        assert_eq!(pending.entries.len(), 16);
    }

    #[tokio::test]
    async fn owned_loopback_publishers_gather_real_offers() {
        // Exercise the actual WebRTC publisher and ICE gathering path without
        // LiveKit or a target. The two one-use roles mirror the local media
        // fixture and must each produce an SDP admitted by the other role's
        // numeric ICE policy.
        let issuer = crate::sfu_media::MediaIssuer::new(1).unwrap();
        issuer
            .reserve(
                [7; 16],
                [8; 16],
                "room_1".into(),
                "client_track".into(),
                "server_track".into(),
                Instant::now() + Duration::from_secs(20),
            )
            .unwrap();
        let path = || SfuPath {
            bind: "127.0.0.1:0".parse().unwrap(),
            allowed_sfu_ips: vec!["127.0.0.1".parse().unwrap()],
        };
        let client = issuer.take(Role::Client, [7; 16], None).unwrap();
        let intermediary = issuer
            .take(Role::Intermediary, [7; 16], Some([8; 16]))
            .unwrap();
        let (mut client, mut intermediary) = tokio::try_join!(
            SfuMediaPeer::new(client, path()),
            SfuMediaPeer::new(intermediary, path())
        )
        .unwrap();
        let (client_offer, intermediary_offer) =
            tokio::time::timeout(Duration::from_secs(8), async {
                tokio::try_join!(client.publisher_offer(), intermediary.publisher_offer())
            })
            .await
            .expect("loopback ICE gathering deadline")
            .expect("both owned publishers create offers");
        for offer in [&client_offer, &intermediary_offer] {
            assert!(offer.starts_with("v=0\r\n"));
            assert!(offer.contains("m=video "));
            assert!(offer.contains("a=candidate:"));
            path().candidate_addresses(offer).unwrap();
        }
    }

    #[test]
    fn numeric_sfu_candidate_and_explicit_path_only() {
        let path = SfuPath {
            bind: "127.0.0.1:0".parse().unwrap(),
            allowed_sfu_ips: vec!["127.0.0.1".parse().unwrap()],
        };
        assert!(path.validate().is_ok());
        assert!(path
            .check_candidate("candidate:1 1 udp 1234 127.0.0.1 5555 typ host")
            .is_ok());
        assert!(path
            .check_candidate("candidate:1 1 udp 1234 10.0.0.1 5555 typ host")
            .is_err());
        assert!(path
            .check_candidate("candidate:1 1 tcp 1234 127.0.0.1 5555 typ host")
            .is_err());
        assert!(path
            .check_candidate("candidate:1 1 udp 1234 example.com 5555 typ host")
            .is_err());
        assert!(path
            .candidate_addresses("v=0\r\na=candidate:1 1 udp 1234 10.0.0.1 5555 typ host\r\n")
            .is_err());
    }

    #[test]
    fn owned_ice_runtime_refuses_socket_before_reactor_and_never_uses_tcp_or_dns() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let runtime = BoundIceRuntime {
            binder: Arc::new(move |socket| {
                observed.fetch_add(1, Ordering::SeqCst);
                assert!(socket.local_addr()?.ip().is_loopback());
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "epoch changed",
                ))
            }),
            scope: None,
        };
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(runtime.wrap_udp_socket(socket).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let reactor = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        reactor.block_on(async {
            assert!(runtime
                .connect_tcp("127.0.0.1:443".parse().unwrap())
                .await
                .is_err());
            assert!(runtime.resolve_host("sfu.example:443").await.is_err());
            assert_eq!(
                runtime.resolve_host("127.0.0.1:443").await.unwrap(),
                vec!["127.0.0.1:443".parse::<SocketAddr>().unwrap()]
            );
        });
    }

    /// Test-only stand-in for LiveKit's two server-side transports: the
    /// answerer of our publisher offer and the offerer of our subscriber
    /// transport. The subscriber offer mirrors LiveKit 1.13.9: a data
    /// channel section plus one video section whose MSID packs the publisher
    /// participant SID and track SID.
    struct LoopbackSfu {
        publisher_side: OwnedPeer,
        subscriber_side: OwnedPeer,
        subscriber_gathered: watch::Receiver<bool>,
        publisher_gathered: watch::Receiver<bool>,
        forwarded: Arc<TrackLocalStaticSample>,
    }

    fn loopback_path() -> SfuPath {
        SfuPath {
            bind: "127.0.0.1:0".parse().unwrap(),
            allowed_sfu_ips: vec!["127.0.0.1".parse().unwrap()],
        }
    }

    /// The client role under test and its intermediary counterpart.
    fn loopback_descriptors(
        seed: u8,
    ) -> (
        crate::sfu_media::ProvisionedSession,
        crate::sfu_media::ProvisionedSession,
    ) {
        let issuer = crate::sfu_media::MediaIssuer::new(1).unwrap();
        issuer
            .reserve(
                [seed; 16],
                [seed.wrapping_add(1); 16],
                "loopback_room".into(),
                "client".into(),
                "intermediary".into(),
                Instant::now() + Duration::from_secs(30),
            )
            .unwrap();
        let client = issuer.take(Role::Client, [seed; 16], None).unwrap();
        let intermediary = issuer
            .take(
                Role::Intermediary,
                [seed; 16],
                Some([seed.wrapping_add(1); 16]),
            )
            .unwrap();
        (client, intermediary)
    }

    fn loopback_peer_descriptor(seed: u8) -> crate::sfu_media::ProvisionedSession {
        loopback_descriptors(seed).0
    }

    #[tokio::test]
    async fn selected_second_profile_refuses_before_sfu_peer_creation() {
        let result = SfuMediaPeer::new_with_network_scoped_for_profile(
            loopback_peer_descriptor(59),
            loopback_path(),
            None,
            None,
            None,
            Some("chrome-158.0.8127.18-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
        )
        .await;
        assert!(matches!(result, Err(crate::Error::Configuration)));
    }

    impl LoopbackSfu {
        async fn new(stream_id: &str, track_id: &str, data_channel: bool) -> Self {
            let (publisher_side, publisher_gathered, _, _) =
                make_peer(&loopback_path(), None, None).await.unwrap();
            let (subscriber_side, subscriber_gathered, _, _) =
                make_peer(&loopback_path(), None, None).await.unwrap();
            if data_channel {
                subscriber_side
                    .0
                    .create_data_channel("_reliable", None)
                    .await
                    .unwrap();
            }
            let forwarded = Arc::new(
                TrackLocalStaticSample::new(
                    Instant::now(),
                    MediaStreamTrack::new(
                        stream_id.to_owned(),
                        track_id.to_owned(),
                        track_id.to_owned(),
                        RtpCodecKind::Video,
                        vec![RTCRtpEncodingParameters {
                            rtp_coding_parameters: RTCRtpCodingParameters {
                                ssrc: Some(0x5f0_0001),
                                ..Default::default()
                            },
                            codec: publisher_vp8_codec(),
                            ..Default::default()
                        }],
                    ),
                )
                .unwrap(),
            );
            subscriber_side
                .0
                .add_track(forwarded.clone() as Arc<dyn TrackLocal>)
                .await
                .unwrap();
            Self {
                publisher_side,
                subscriber_side,
                subscriber_gathered,
                publisher_gathered,
                forwarded,
            }
        }

        async fn subscriber_offer(&mut self) -> String {
            let offer = self.subscriber_side.0.create_offer(None).await.unwrap();
            self.subscriber_side
                .0
                .set_local_description(offer)
                .await
                .unwrap();
            SfuMediaPeer::wait_gathered(
                &mut self.subscriber_gathered,
                Instant::now() + Duration::from_secs(8),
            )
            .await
            .unwrap();
            self.subscriber_side
                .0
                .local_description()
                .await
                .unwrap()
                .sdp
        }

        /// Complete both negotiations with the owned peer, as LiveKit would.
        async fn negotiate(&mut self, peer: &mut SfuMediaPeer) {
            let offer = peer.publisher_offer().await.unwrap();
            self.publisher_side
                .0
                .set_remote_description(RTCSessionDescription::offer(offer).unwrap())
                .await
                .unwrap();
            let answer = self.publisher_side.0.create_answer(None).await.unwrap();
            self.publisher_side
                .0
                .set_local_description(answer)
                .await
                .unwrap();
            SfuMediaPeer::wait_gathered(
                &mut self.publisher_gathered,
                Instant::now() + Duration::from_secs(8),
            )
            .await
            .unwrap();
            let answer = self.publisher_side.0.local_description().await.unwrap();
            peer.apply_publisher_answer(answer.sdp).await.unwrap();
            let offer = self.subscriber_offer().await;
            let answer = peer.answer_subscriber_offer(offer).await.unwrap();
            self.subscriber_side
                .0
                .set_remote_description(RTCSessionDescription::answer(answer).unwrap())
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn livekit_subscriber_offer_is_negotiated_before_first_rtp() {
        // webrtc 0.21 creates an RTP receiver handle only for the first RTP
        // packet. The approved video section must be visible from the
        // negotiated transceiver and SDP before any media has been sent.
        let mut peer = SfuMediaPeer::new(loopback_peer_descriptor(31), loopback_path())
            .await
            .unwrap();
        let mut sfu = LoopbackSfu::new("PA_remote|TR_remote", "TR_remote", true).await;
        let offer = sfu.subscriber_offer().await;
        assert!(offer.contains("a=msid:PA_remote|TR_remote TR_remote"));
        peer.answer_subscriber_offer(offer).await.unwrap();
        assert!(peer.subscriber.0.get_receivers().await.is_empty());
        assert_eq!(
            peer.subscriber_receiver_state(Some("TR_remote"), "PA_remote")
                .await,
            (1, true, Some(true))
        );
        // LiveKit packs the publisher participant SID, never its identity.
        assert_eq!(
            peer.subscriber_receiver_state(Some("TR_remote"), "loopback_room_intermediary")
                .await,
            (1, true, Some(false))
        );
        assert_eq!(
            peer.subscriber_receiver_state(Some("TR_other"), "PA_remote")
                .await,
            (1, true, Some(false))
        );
    }

    #[tokio::test]
    async fn selected_paths_are_verified_before_and_after_first_rtp() {
        let mut peer = SfuMediaPeer::new(loopback_peer_descriptor(41), loopback_path())
            .await
            .unwrap();
        let mut sfu = LoopbackSfu::new("PA_remote|TR_remote", "TR_remote", true).await;
        tokio::time::timeout(Duration::from_secs(10), sfu.negotiate(&mut peer))
            .await
            .expect("loopback negotiation deadline");
        // Neither side has sent RTP. Readiness must still check both
        // nominated pairs instead of waiting for media that is only sent
        // after readiness.
        assert!(peer.subscriber.0.get_receivers().await.is_empty());
        tokio::time::timeout(Duration::from_secs(10), peer.wait_connected())
            .await
            .expect("selected ICE deadline")
            .expect("both selected pairs verified before first RTP");
        peer.send_frame(FrameKind::KeepAlive, &[], AckStamp::NONE, FRAME_PERIOD)
            .await
            .unwrap();
        // Once the forwarded stream opens its receiver, the receiver route
        // is checked against the same allowlist.
        for _ in 0..50 {
            sfu.forwarded
                .sample_writer(0x5f0_0001, 96)
                .write_sample(&Sample {
                    data: Bytes::from_static(&[0x10, 0x02, 0x00, 0x9d, 0x01, 0x2a]),
                    duration: FRAME_PERIOD,
                    ..Sample::new(Instant::now())
                })
                .await
                .unwrap();
            if !peer.subscriber.0.get_receivers().await.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let opened = peer.subscriber.0.get_receivers().await;
        assert_eq!(opened.len(), 1);
        // The receiver later bound by `receive_frame` carries the same MSID.
        assert_eq!(opened[0].track().track_id().await, "TR_remote");
        assert_eq!(opened[0].track().stream_id().await, "PA_remote|TR_remote");
        peer.verify_selected_paths().await.unwrap();
        assert_eq!(
            peer.subscriber_receiver_state(Some("TR_remote"), "PA_remote")
                .await,
            (1, true, Some(true))
        );
    }

    #[tokio::test]
    async fn single_forwarded_frame_is_delivered_without_a_following_frame() {
        // A frame that is complete at its RTP marker packet must be delivered
        // then, not held until some later frame arrives. The send window keeps
        // several frames in flight, so the successor is not a retransmission.
        //
        // Each issuer draws a random master key, so the sealed wire and the
        // size of its VP8 keyframe vary per run; some keyframes fit one RTP
        // packet and would not exercise reassembly. Pick a descriptor pair
        // whose first Data frame spans several packets.
        let (client, encoded) = (0..64)
            .find_map(|_| {
                let (client, intermediary) = loopback_descriptors(61);
                let (mut send, _) = intermediary.split().unwrap();
                let wire = send.seal_next(FrameKind::Data, b"one frame").unwrap();
                let encoded = Vp8GridCodec::new().unwrap().encode_wire(&wire).unwrap();
                (encoded.len() > MAX_RTP_PAYLOAD).then_some((client, encoded))
            })
            .expect("a first frame that spans several RTP packets");
        let mut peer = SfuMediaPeer::new(client, loopback_path()).await.unwrap();
        let mut sfu = LoopbackSfu::new("PA_remote|TR_remote", "TR_remote", true).await;
        tokio::time::timeout(Duration::from_secs(10), sfu.negotiate(&mut peer))
            .await
            .expect("loopback negotiation deadline");
        tokio::time::timeout(Duration::from_secs(10), peer.wait_connected())
            .await
            .expect("selected ICE deadline")
            .unwrap();
        sfu.forwarded
            .sample_writer(0x5f0_0001, 96)
            .write_sample(&Sample {
                data: Bytes::from(encoded),
                duration: FRAME_PERIOD,
                ..Sample::new(Instant::now())
            })
            .await
            .unwrap();
        let received = tokio::time::timeout(
            Duration::from_secs(3),
            peer.receive_frame("TR_remote", "PA_remote"),
        )
        .await
        .expect("a complete frame is released at its marker packet")
        .unwrap();
        let ReceivedFrame::Fresh(frame) = received else {
            panic!("fresh frame expected");
        };
        assert_eq!(frame.kind(), FrameKind::Data);
        assert_eq!(frame.payload(), b"one frame");
    }

    /// The video never stops: inter-frame fillers pass between sealed
    /// keyframes and are skipped unread. A keyframe whose pixels fail the
    /// grid CRC is a lost frame, not plaintext and not an acknowledgement,
    /// and a run of them still ends the session.
    #[tokio::test]
    async fn fillers_are_skipped_and_damaged_keyframes_are_bounded_losses() {
        let (client, intermediary) = loopback_descriptors(71);
        let (mut send, _) = intermediary.split().unwrap();
        let mut codec = Vp8GridCodec::new().unwrap();
        let damaged = codec.blank_keyframe().unwrap();
        let filler = codec.encode_filler(1_500).unwrap();
        let wire = send.seal_next(FrameKind::Data, b"after a filler").unwrap();
        let sealed = codec.encode_wire(&wire).unwrap();
        let mut peer = SfuMediaPeer::new(client, loopback_path()).await.unwrap();
        let mut sfu = LoopbackSfu::new("PA_remote|TR_remote", "TR_remote", true).await;
        tokio::time::timeout(Duration::from_secs(10), sfu.negotiate(&mut peer))
            .await
            .expect("loopback negotiation deadline");
        tokio::time::timeout(Duration::from_secs(10), peer.wait_connected())
            .await
            .expect("selected ICE deadline")
            .unwrap();
        for frame in [&damaged, &filler, &filler, &sealed] {
            sfu.forwarded
                .sample_writer(0x5f0_0001, 96)
                .write_sample(&Sample {
                    data: Bytes::from(frame.clone()),
                    duration: FRAME_PERIOD,
                    ..Sample::new(Instant::now())
                })
                .await
                .unwrap();
        }
        let received = tokio::time::timeout(
            Duration::from_secs(3),
            peer.receive_frame("TR_remote", "PA_remote"),
        )
        .await
        .expect("the sealed frame after the fillers")
        .unwrap();
        let ReceivedFrame::Fresh(frame) = received else {
            panic!("fresh frame expected");
        };
        assert_eq!(frame.payload(), b"after a filler");
        for _ in 0..MAX_DAMAGED_IN_A_ROW {
            sfu.forwarded
                .sample_writer(0x5f0_0001, 96)
                .write_sample(&Sample {
                    data: Bytes::from(damaged.clone()),
                    duration: FRAME_PERIOD,
                    ..Sample::new(Instant::now())
                })
                .await
                .unwrap();
        }
        let refused = tokio::time::timeout(
            Duration::from_secs(3),
            peer.receive_frame("TR_remote", "PA_remote"),
        )
        .await
        .expect("a run of damaged keyframes ends the session");
        assert!(matches!(refused, Err(Error::Channel)));
    }

    /// A keyframe whose grid passes the CRC but whose wire fails the AEAD
    /// ends the session at the first frame: the damaged-keyframe allowance
    /// covers only grids that fail the CRC.
    #[tokio::test]
    async fn a_crc_valid_forged_keyframe_ends_the_session_at_once() {
        let (client, intermediary) = loopback_descriptors(72);
        let (mut send, _) = intermediary.split().unwrap();
        let mut codec = Vp8GridCodec::new().unwrap();
        let mut forged = send.seal_next(FrameKind::Data, b"forged").unwrap();
        forged[25] ^= 0x01;
        let forged = codec.encode_wire(&forged).unwrap();
        let mut peer = SfuMediaPeer::new(client, loopback_path()).await.unwrap();
        let mut sfu = LoopbackSfu::new("PA_remote|TR_remote", "TR_remote", true).await;
        tokio::time::timeout(Duration::from_secs(10), sfu.negotiate(&mut peer))
            .await
            .expect("loopback negotiation deadline");
        tokio::time::timeout(Duration::from_secs(10), peer.wait_connected())
            .await
            .expect("selected ICE deadline")
            .unwrap();
        sfu.forwarded
            .sample_writer(0x5f0_0001, 96)
            .write_sample(&Sample {
                data: Bytes::from(forged),
                duration: FRAME_PERIOD,
                ..Sample::new(Instant::now())
            })
            .await
            .unwrap();
        let refused = tokio::time::timeout(
            Duration::from_secs(3),
            peer.receive_frame("TR_remote", "PA_remote"),
        )
        .await
        .expect("one forged keyframe ends the session");
        assert!(matches!(refused, Err(Error::Channel)));
        assert_eq!(peer.damaged, 0, "an AEAD failure is not a lost frame");
    }

    #[tokio::test]
    async fn media_only_subscriber_without_rtp_fails_closed() {
        // Before the first RTP packet the subscriber transport is reachable
        // only through LiveKit's bundled data channel. Without it, readiness
        // is refused rather than assumed.
        let mut peer = SfuMediaPeer::new(loopback_peer_descriptor(51), loopback_path())
            .await
            .unwrap();
        let mut sfu = LoopbackSfu::new("PA_remote|TR_remote", "TR_remote", false).await;
        tokio::time::timeout(Duration::from_secs(10), sfu.negotiate(&mut peer))
            .await
            .expect("loopback negotiation deadline");
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(10), peer.wait_connected())
                .await
                .expect("selected ICE deadline"),
            Err(Error::Path)
        ));
    }

    fn rtp(sequence: u16, timestamp: u32, marker: bool, payload: &[u8]) -> RtpPacket {
        let mut packet = RtpPacket::default();
        packet.header.sequence_number = sequence;
        packet.header.timestamp = timestamp;
        packet.header.marker = marker;
        packet.payload = Bytes::copy_from_slice(payload);
        packet
    }

    #[test]
    fn vp8_frames_release_at_marker_in_any_arrival_order() {
        let head = [0x10, 1, 2, 3];
        let middle = [0x00, 4, 5, 6];
        let tail = [0x00, 7, 8, 9];
        let frame = vec![1, 2, 3, 4, 5, 6, 7, 8, 9];
        // In order: the marker packet completes the frame by itself.
        let mut frames = Vp8FrameAssembler::default();
        assert!(frames.push(rtp(10, 900, false, &head)).is_none());
        assert!(frames.push(rtp(11, 900, false, &middle)).is_none());
        assert_eq!(frames.push(rtp(12, 900, true, &tail)), Some(frame.clone()));
        // A late copy of a released frame is not delivered again.
        assert!(frames.push(rtp(12, 900, true, &tail)).is_none());
        assert!(frames.push(rtp(9, 0, true, &head)).is_none());
        // Reordered, across the 16-bit sequence wrap.
        let mut frames = Vp8FrameAssembler::default();
        assert!(frames.push(rtp(0, 1800, true, &tail)).is_none());
        assert!(frames.push(rtp(65535, 1800, false, &middle)).is_none());
        assert_eq!(
            frames.push(rtp(65534, 1800, false, &head)),
            Some(frame.clone())
        );
        // A gap keeps the frame pending; a later complete frame supersedes it.
        let mut frames = Vp8FrameAssembler::default();
        assert!(frames.push(rtp(20, 900, false, &head)).is_none());
        assert!(frames.push(rtp(22, 900, true, &tail)).is_none());
        assert!(frames.push(rtp(23, 1800, false, &head)).is_none());
        assert_eq!(
            frames.push(rtp(24, 1800, true, &tail)),
            Some(vec![1, 2, 3, 7, 8, 9])
        );
        assert!(frames.pending.is_empty());
        assert!(frames.push(rtp(21, 900, false, &middle)).is_none());
    }

    #[test]
    fn vp8_assembler_refuses_partial_foreign_or_unbounded_frames() {
        // A start bit on a later partition (PID 1) is not a frame start.
        let mut frames = Vp8FrameAssembler::default();
        assert!(frames.push(rtp(1, 900, true, &[0x11, 1, 2, 3])).is_none());
        // Packets of another timestamp never join a frame.
        let mut frames = Vp8FrameAssembler::default();
        assert!(frames.push(rtp(1, 900, false, &[0x10, 1, 2, 3])).is_none());
        assert!(frames.push(rtp(2, 1800, true, &[0x00, 4, 5, 6])).is_none());
        // A malformed payload consumes its frame without delivering it.
        let mut frames = Vp8FrameAssembler::default();
        assert!(frames.push(rtp(1, 900, false, &[0x10, 1, 2, 3])).is_none());
        assert!(frames.push(rtp(2, 900, true, &[0x00])).is_none());
        assert!(frames.pending.is_empty());
        assert!(frames.push(rtp(3, 900, true, &[0x10, 1, 2, 3])).is_none());
        // Pending packets stay bounded without a marker.
        let mut frames = Vp8FrameAssembler::default();
        for sequence in 0..(MAX_PENDING_PACKETS as u16 + 8) {
            frames.push(rtp(sequence, 900, false, &[0x00, 1, 2, 3]));
            assert!(frames.pending.len() <= MAX_PENDING_PACKETS);
        }
        // A frame longer than the bound is never assembled.
        let mut frames = Vp8FrameAssembler::default();
        frames.push(rtp(0, 900, false, &[0x10, 1, 2, 3]));
        for sequence in 1..MAX_FRAME_PACKETS as u16 {
            frames.push(rtp(sequence, 900, false, &[0x00, 1, 2, 3]));
        }
        assert!(frames
            .push(rtp(MAX_FRAME_PACKETS as u16, 900, true, &[0x00, 1, 2, 3]))
            .is_none());
    }

    #[test]
    fn vp8_assembler_does_not_store_an_oversized_rtp_payload() {
        let mut frames = Vp8FrameAssembler::default();
        let payload = vec![0x10u8; MAX_RTP_PAYLOAD + 1];
        assert!(frames.push(rtp(1, 900, true, &payload)).is_none());
        assert!(
            frames.pending.is_empty(),
            "an oversized payload must not enter the pending set"
        );
    }

    #[test]
    fn livekit_stream_sid_requires_exact_counterpart_participant_sid() {
        // LiveKit 1.13.9 packs "<participant SID>|<track SID>" (or only the
        // participant SID for older protocols) and uses the track SID as the
        // MSID track ID.
        assert!(remote_track_sid_matches(
            "TR_42",
            "PA_a|TR_42",
            "TR_42",
            "PA_a"
        ));
        assert!(remote_track_sid_matches("TR_42", "PA_a", "TR_42", "PA_a"));
        for (track_id, stream_id) in [
            ("TR_42", "PA_b|TR_42"),
            ("TR_42", "PA_a|TR_43"),
            ("TR_42", "PA_a|TR_42|extra"),
            ("TR_42", "PA_b"),
            ("TR_42", "unpacked"),
            ("webrtc-track", "PA_a|TR_42"),
            ("TR_43", "PA_a|TR_42"),
            ("TR_42", "|TR_42"),
            ("TR_42", ""),
        ] {
            assert!(
                !remote_track_sid_matches(track_id, stream_id, "TR_42", "PA_a"),
                "{track_id} {stream_id}"
            );
        }
        // A broker identity string is not what LiveKit places in the MSID.
        assert!(!remote_track_sid_matches(
            "TR_42",
            "PA_a|TR_42",
            "TR_42",
            "room_intermediary"
        ));
    }

    #[test]
    fn subscriber_section_parsers_require_one_exact_mid_and_msid() {
        let sdp = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\n\
                   m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=mid:0\r\n\
                   m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:1\r\n\
                   a=msid:PA_a|TR_42 TR_42\r\na=sendonly\r\n";
        let video = media_section_for_mid(sdp, "1").unwrap();
        assert!(video.starts_with("video "));
        assert_eq!(
            single_msid(video),
            Some(("PA_a|TR_42".to_owned(), "TR_42".to_owned()))
        );
        assert!(media_section_for_mid(sdp, "0")
            .unwrap()
            .starts_with("application "));
        assert!(media_section_for_mid(sdp, "2").is_none());
        assert!(media_section_for_mid(sdp, "").is_none());
        // a=mid:1 must not match a=mid:10, and duplicates are ambiguous.
        let prefix = sdp.replace("a=mid:1\r\n", "a=mid:10\r\n");
        assert!(media_section_for_mid(&prefix, "1").is_none());
        let duplicate = format!("{sdp}m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:1\r\n");
        assert!(media_section_for_mid(&duplicate, "1").is_none());
        for section in [
            "video 9\r\na=mid:1\r\n",
            "video 9\r\na=msid:PA_a|TR_42\r\n",
            "video 9\r\na=msid: TR_42\r\n",
            "video 9\r\na=msid:PA_a|TR_42 TR_42 extra\r\n",
            "video 9\r\na=msid:PA_a|TR_42 TR_42\r\na=msid:PA_a|TR_42 TR_42\r\n",
        ] {
            assert!(single_msid(section).is_none(), "{section:?}");
        }
    }

    #[tokio::test]
    async fn publisher_offer_advertises_nack_pli_and_fir() {
        let (peer, _, _, _) = make_peer(&loopback_path(), None, None).await.unwrap();
        let track = Arc::new(
            TrackLocalStaticSample::new(
                Instant::now(),
                MediaStreamTrack::new(
                    "video".to_owned(),
                    "track".to_owned(),
                    "track".to_owned(),
                    RtpCodecKind::Video,
                    vec![RTCRtpEncodingParameters {
                        rtp_coding_parameters: RTCRtpCodingParameters {
                            ssrc: Some(1),
                            ..Default::default()
                        },
                        codec: publisher_vp8_codec(),
                        ..Default::default()
                    }],
                ),
            )
            .unwrap(),
        );
        peer.0
            .add_track(track as Arc<dyn TrackLocal>)
            .await
            .unwrap();
        let offer = peer.0.create_offer(None).await.unwrap();
        for line in [
            "a=rtcp-fb:96 nack\r\n",
            "a=rtcp-fb:96 nack pli\r\n",
            "a=rtcp-fb:96 ccm fir\r\n",
        ] {
            assert!(
                offer.sdp.contains(line),
                "{line} missing from {}",
                offer.sdp
            );
        }
    }
}

#[cfg(test)]
#[path = "sfu_peer_fuzz.rs"]
mod parser_fuzz;
