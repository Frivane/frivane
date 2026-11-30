//! Inert SFU video-media frame seam. Product `sfu_media` still refuses setup.
//!
//! Only an owned broker may eventually construct a `ProvisionedSession`.
//! There is no session authority, LiveKit adapter, or runtime dispatch here.
//! The caller must copy the returned sealed bytes for retransmission; sealing
//! a new frame always consumes a fresh sequence and never reuses an AEAD nonce.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

/// Largest plaintext one video frame may carry. [`CallShaper`] usually lets a
/// frame carry less, so that the picture stays the size of a 540p call frame.
pub const MAX_PLAIN: usize = 3000;
const HEADER: usize = 20;
const TAG: usize = 16;
/// One authenticated frame, header included. A 960×540 call picture holds it.
pub const WIRE: usize = HEADER + MAX_PLAIN + TAG;
/// Reliable frames in flight. The receive reorder buffer uses the same cap.
pub const SEND_WINDOW: usize = 8;
const MAX_RETRIES: u8 = 3;
/// qHD, a normal video-call picture. Every 4×4 cell is one VP8 luma block.
pub const FRAME_WIDTH: usize = 960;
pub const FRAME_HEIGHT: usize = 540;
/// One 8-bit luma plane of a frame.
pub const LUMA_BYTES: usize = FRAME_WIDTH * FRAME_HEIGHT;
const CELL: usize = 4;
const CELLS_X: usize = FRAME_WIDTH / CELL;
const CELLS_Y: usize = FRAME_HEIGHT / CELL;
/// Magic, whitening seed and CRC ahead of the wire, so that the zero tail of
/// a short frame is one flat area at the bottom of the picture.
const GRID_PREFIX: usize = 2 + 2 + 4;
const PIXEL_PACKET: usize = GRID_PREFIX + WIRE;
/// Cell levels. Measured at the encoder's coarsest quantiser (see
/// `sfu_vp8`), a whole-cell mean stays at least 27 levels from the threshold;
/// wider levels cost more bytes without a wider worst-case margin.
pub(crate) const LEVEL_LO: u8 = 64;
pub(crate) const LEVEL_HI: u8 = 192;
const ACK_CUM: u8 = 0x01;
const _: () = assert!(PIXEL_PACKET * 8 <= CELLS_X * CELLS_Y);
const DOMAIN: &[u8] = b"aegis-sfu-video-media-v1";
/// 15 frames per second: the pace of a real video call, not a byte tunnel.
pub const VIDEO_FRAME_INTERVAL: Duration = Duration::from_nanos(1_000_000_000 / 15);
pub const RETRANSMIT_AFTER: Duration = Duration::from_millis(300);

/// Cumulative acknowledgement of reliable sequences, plus a 32-bit selective mask.
/// Bit `i` of `selective` means sequence `cumulative + 1 + i` when a cumulative
/// value is present, otherwise sequence `i`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AckStamp {
    pub cumulative: Option<u32>,
    pub selective: u32,
}

impl AckStamp {
    pub const NONE: Self = Self {
        cumulative: None,
        selective: 0,
    };

    fn covers(self, seq: u32) -> bool {
        match self.cumulative {
            Some(cumulative) if seq <= cumulative => true,
            Some(cumulative) => {
                let delta = seq.wrapping_sub(cumulative).wrapping_sub(1);
                delta < 32 && self.selective & (1u32 << delta) != 0
            }
            None => seq < 32 && self.selective & (1u32 << seq) != 0,
        }
    }
}
/// A grant is valid for at most 30 seconds. Consumed media has a separate
/// bounded lifetime; this never extends the grant or permits a second take.
pub const MAX_MEDIA_LIFETIME: Duration = Duration::from_secs(300);

/// Deliberately unavailable from config or an untrusted media participant.
/// A future owned-broker provisioner must mint this for both authenticated
/// roles over their existing protected signaling channel.
pub struct ProvisionedSession {
    role: Role,
    session_id: [u8; 16],
    room: String,
    client_track: String,
    intermediary_track: String,
    media_key: Zeroizing<[u8; 32]>,
    expires: Instant,
}

/// A single broker-TLS response for one admitted role. Its JWT and media key
/// are secret; callers must never persist or log the serialized response.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedMediaGrant {
    role: Role,
    session_id: [u8; 16],
    room: String,
    client_track: String,
    intermediary_track: String,
    media_key: [u8; 32],
    ttl_ms: u64,
    token: String,
}

impl std::fmt::Debug for ProtectedMediaGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProtectedMediaGrant([redacted])")
    }
}

impl Drop for ProtectedMediaGrant {
    fn drop(&mut self) {
        self.media_key.zeroize();
        self.token.zeroize();
    }
}

impl ProtectedMediaGrant {
    /// Consume the TLS response once. The short TTL is sampled at receipt;
    /// the signed SFU token also carries its original server-side expiry.
    pub fn into_client(self) -> Result<(ProvisionedSession, Zeroizing<String>), MediaError> {
        let mut grant = self;
        if grant.role != Role::Client
            || !(1..=30_000).contains(&grant.ttl_ms)
            || grant.token.len() > 4096
            || !grant.token.is_ascii()
            || grant
                .token
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b == 0)
        {
            return Err(MediaError::Descriptor);
        }
        let descriptor = ProvisionedSession::from_owned_broker(
            grant.role,
            grant.session_id,
            std::mem::take(&mut grant.room),
            std::mem::take(&mut grant.client_track),
            std::mem::take(&mut grant.intermediary_track),
            Zeroizing::new(grant.media_key),
            Instant::now() + Duration::from_millis(grant.ttl_ms),
        )?;
        let token = Zeroizing::new(std::mem::take(&mut grant.token));
        Ok((descriptor, token))
    }
}

impl std::fmt::Debug for ProvisionedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProvisionedSession([redacted])")
    }
}

impl ProvisionedSession {
    /// Only a server-owned issuer may construct this from a descriptor that
    /// the broker has already consumed for the authenticated client role.
    pub fn into_protected_client_grant(
        self,
        mut token: Zeroizing<String>,
    ) -> Result<ProtectedMediaGrant, MediaError> {
        let ttl_ms = self
            .expires
            .saturating_duration_since(Instant::now())
            .as_millis();
        if self.role != Role::Client
            || !(1..=30_000).contains(&ttl_ms)
            || token.is_empty()
            || token.len() > 4096
            || !token.is_ascii()
            || token.bytes().any(|b| b.is_ascii_whitespace() || b == 0)
        {
            return Err(MediaError::Descriptor);
        }
        Ok(ProtectedMediaGrant {
            role: self.role,
            session_id: self.session_id,
            room: self.room,
            client_track: self.client_track,
            intermediary_track: self.intermediary_track,
            media_key: *self.media_key,
            ttl_ms: ttl_ms as u64,
            token: std::mem::take(&mut *token),
        })
    }
    // Kept crate-private until authenticated broker custody and LiveKit token
    // minting exist. RuntimeSettings::SfuMedia still returns UnsupportedSfu.
    #[allow(dead_code)]
    fn from_owned_broker(
        role: Role,
        session_id: [u8; 16],
        room: String,
        client_track: String,
        intermediary_track: String,
        media_key: Zeroizing<[u8; 32]>,
        expires: Instant,
    ) -> Result<Self, MediaError> {
        let now = Instant::now();
        if session_id == [0; 16]
            || *media_key == [0; 32]
            || !name_ok(&room)
            || !name_ok(&client_track)
            || !name_ok(&intermediary_track)
            || client_track == intermediary_track
            || expires <= now
            || expires > now + Duration::from_secs(30)
        {
            return Err(MediaError::Descriptor);
        }
        Ok(Self {
            role,
            session_id,
            room,
            client_track,
            intermediary_track,
            media_key,
            expires,
        })
    }

    /// Non-secret signing claims for the broker-owned, one-use descriptor.
    /// This does not expose the media key or create a public wire grant.
    pub fn room_for_issuer(&self) -> &str {
        &self.room
    }

    pub fn identity_for_issuer(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut identity = String::from("aegis_");
        for byte in self.session_id {
            identity.push(HEX[(byte >> 4) as usize] as char);
            identity.push(HEX[(byte & 15) as usize] as char);
        }
        identity.push_str(match self.role {
            Role::Client => "_client",
            Role::Intermediary => "_intermediary",
        });
        identity
    }

    pub fn remaining_for_issuer(&self) -> Duration {
        self.expires.saturating_duration_since(Instant::now())
    }

    /// Names are fixed by the owned broker, never supplied by an SFU peer.
    pub fn track_names(&self) -> (&str, &str) {
        (&self.client_track, &self.intermediary_track)
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn counterpart_identity_for_issuer(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut identity = String::from("aegis_");
        for byte in self.session_id {
            identity.push(HEX[(byte >> 4) as usize] as char);
            identity.push(HEX[(byte & 15) as usize] as char);
        }
        identity.push_str(match self.role {
            Role::Client => "_intermediary",
            Role::Intermediary => "_client",
        });
        identity
    }

    fn binding(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(DOMAIN);
        hash.update(self.session_id);
        for name in [&self.room, &self.client_track, &self.intermediary_track] {
            hash.update((name.len() as u16).to_be_bytes());
            hash.update(name.as_bytes());
        }
        hash.finalize().into()
    }

    fn key(&self, direction: Direction) -> Result<Zeroizing<[u8; 32]>, MediaError> {
        if Instant::now() >= self.expires {
            return Err(MediaError::Expired);
        }
        let binding = self.binding();
        let hk = Hkdf::<Sha256>::new(Some(&binding), &self.media_key[..]);
        let mut out = Zeroizing::new([0u8; 32]);
        hk.expand(direction.label(), &mut out[..])
            .map_err(|_| MediaError::Descriptor)?;
        Ok(out)
    }

    /// Consumes the broker-owned descriptor so a role cannot reset its TX
    /// sequence by constructing another sender from the same capability.
    pub fn split(self) -> Result<(SendCodec, ReceiveCodec), MediaError> {
        if Instant::now() >= self.expires {
            return Err(MediaError::Expired);
        }
        let active_until = Instant::now() + MAX_MEDIA_LIFETIME;
        let (outbound, inbound) = match self.role {
            Role::Client => (
                Direction::ClientToIntermediary,
                Direction::IntermediaryToClient,
            ),
            Role::Intermediary => (
                Direction::IntermediaryToClient,
                Direction::ClientToIntermediary,
            ),
        };
        Ok((
            SendCodec {
                codec: MediaFrameCodec::new(&self, outbound, active_until)?,
                next_send: 0,
                next_reliable: 0,
                ack: AckStamp::NONE,
            },
            ReceiveCodec {
                codec: MediaFrameCodec::new(&self, inbound, active_until)?,
                window: ReceiveWindow::default(),
            },
        ))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Role {
    Client,
    Intermediary,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    ClientToIntermediary,
    IntermediaryToClient,
}
impl Direction {
    fn label(self) -> &'static [u8] {
        match self {
            Self::ClientToIntermediary => b"client-to-intermediary",
            Self::IntermediaryToClient => b"intermediary-to-client",
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameKind {
    Data = 1,
    Ack = 2,
    Fin = 3,
    FinAck = 4,
    CloseReady = 5,
    CloseAck = 6,
    KeepAlive = 7,
}
impl FrameKind {
    fn parse(raw: u8) -> Result<Self, MediaError> {
        match raw {
            1 => Ok(Self::Data),
            2 => Ok(Self::Ack),
            3 => Ok(Self::Fin),
            4 => Ok(Self::FinAck),
            5 => Ok(Self::CloseReady),
            6 => Ok(Self::CloseAck),
            7 => Ok(Self::KeepAlive),
            _ => Err(MediaError::Frame),
        }
    }
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum MediaError {
    #[error("SFU descriptor rejected")]
    Descriptor,
    #[error("SFU descriptor expired")]
    Expired,
    #[error("SFU media frame rejected")]
    Frame,
    #[error("SFU media frame authentication failed")]
    Authentication,
    #[error("SFU media sequence exhausted")]
    Sequence,
    #[error("SFU issuance capacity exhausted")]
    Capacity,
    #[error("SFU issuance already consumed")]
    AlreadyIssued,
}

fn name_ok(s: &str) -> bool {
    (1..=96).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

struct MediaSlot {
    claim: [u8; 16],
    room: String,
    client_track: String,
    intermediary_track: String,
    expires: Instant,
    issue: u64,
    client_taken: bool,
    intermediary_taken: bool,
    cancelled: bool,
}
struct IssueState {
    next_issue: u64,
    slots: HashMap<[u8; 16], MediaSlot>,
}

/// Broker-owned, bounded issuance state. A slot is a tombstone until expiry:
/// it cannot be reserved again after either role takes its descriptor.
/// Across a broker restart a fresh CSPRNG master changes all derived keys.
pub(crate) struct MediaIssuer {
    master: Zeroizing<[u8; 32]>,
    max_slots: usize,
    state: Mutex<IssueState>,
}
impl MediaIssuer {
    pub(crate) fn new(max_slots: usize) -> Result<Self, MediaError> {
        if !(1..=64).contains(&max_slots) {
            return Err(MediaError::Descriptor);
        }
        let mut master = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng
            .try_fill_bytes(&mut master[..])
            .map_err(|_| MediaError::Descriptor)?;
        if *master == [0; 32] {
            return Err(MediaError::Descriptor);
        }
        Ok(Self {
            master,
            max_slots,
            state: Mutex::new(IssueState {
                next_issue: 0,
                slots: HashMap::new(),
            }),
        })
    }

    pub(crate) fn reserve(
        &self,
        session: [u8; 16],
        claim: [u8; 16],
        room: String,
        client_track: String,
        intermediary_track: String,
        expires: Instant,
    ) -> Result<(), MediaError> {
        let now = Instant::now();
        if session == [0; 16]
            || claim == [0; 16]
            || !name_ok(&room)
            || !name_ok(&client_track)
            || !name_ok(&intermediary_track)
            || client_track == intermediary_track
            || expires <= now
            || expires > now + Duration::from_secs(30)
        {
            return Err(MediaError::Descriptor);
        }
        let mut state = self.state.lock().map_err(|_| MediaError::Descriptor)?;
        state.slots.retain(|_, slot| slot.expires > now);
        if state.slots.contains_key(&session) {
            return Err(MediaError::AlreadyIssued);
        }
        if state.slots.len() >= self.max_slots {
            return Err(MediaError::Capacity);
        }
        let issue = state.next_issue;
        state.next_issue = state
            .next_issue
            .checked_add(1)
            .ok_or(MediaError::Sequence)?;
        state.slots.insert(
            session,
            MediaSlot {
                claim,
                room,
                client_track,
                intermediary_track,
                expires,
                issue,
                client_taken: false,
                intermediary_taken: false,
                cancelled: false,
            },
        );
        Ok(())
    }

    pub(crate) fn take(
        &self,
        role: Role,
        session: [u8; 16],
        claim: Option<[u8; 16]>,
    ) -> Result<ProvisionedSession, MediaError> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| MediaError::Descriptor)?;
        state.slots.retain(|_, slot| slot.expires > now);
        let slot = state
            .slots
            .get_mut(&session)
            .ok_or(MediaError::Descriptor)?;
        if slot.cancelled {
            return Err(MediaError::Descriptor);
        }
        let taken = match role {
            Role::Client if claim.is_none() => &mut slot.client_taken,
            Role::Intermediary if claim == Some(slot.claim) => &mut slot.intermediary_taken,
            _ => return Err(MediaError::Descriptor),
        };
        if *taken {
            return Err(MediaError::AlreadyIssued);
        }
        let hk = Hkdf::<Sha256>::new(Some(&session), &self.master[..]);
        let mut info = [0u8; 32];
        info[..24].copy_from_slice(b"aegis-sfu-issue-key-v1!!");
        info[24..].copy_from_slice(&slot.issue.to_be_bytes());
        let mut key = Zeroizing::new([0u8; 32]);
        hk.expand(&info, &mut key[..])
            .map_err(|_| MediaError::Descriptor)?;
        let descriptor = ProvisionedSession::from_owned_broker(
            role,
            session,
            slot.room.clone(),
            slot.client_track.clone(),
            slot.intermediary_track.clone(),
            key,
            slot.expires,
        )?;
        *taken = true;
        Ok(descriptor)
    }

    pub(crate) fn cancel(&self, session: [u8; 16]) -> Result<(), MediaError> {
        if let Some(slot) = self
            .state
            .lock()
            .map_err(|_| MediaError::Descriptor)?
            .slots
            .get_mut(&session)
        {
            slot.cancelled = true;
        }
        Ok(())
    }
}

struct MediaFrameCodec {
    key: Zeroizing<[u8; 32]>,
    binding: [u8; 32],
    expires: Instant,
}
impl MediaFrameCodec {
    fn new(
        session: &ProvisionedSession,
        direction: Direction,
        active_until: Instant,
    ) -> Result<Self, MediaError> {
        Ok(Self {
            key: session.key(direction)?,
            binding: session.binding(),
            expires: active_until,
        })
    }

    fn nonce(sequence: u32) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[8..].copy_from_slice(&sequence.to_be_bytes());
        nonce
    }

    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new_from_slice(&self.key[..]).expect("fixed 32-byte media key")
    }

    fn seal(
        &self,
        nonce: u32,
        reliable: u32,
        kind: FrameKind,
        plain: &[u8],
        ack: AckStamp,
    ) -> Result<[u8; WIRE], MediaError> {
        if Instant::now() >= self.expires {
            return Err(MediaError::Expired);
        }
        if plain.len() > MAX_PLAIN {
            return Err(MediaError::Frame);
        }
        let mut wire = [0u8; WIRE];
        wire[0] = kind as u8;
        wire[1..5].copy_from_slice(&nonce.to_be_bytes());
        let cipher_len = u16::try_from(plain.len() + TAG).map_err(|_| MediaError::Frame)?;
        wire[5..7].copy_from_slice(&cipher_len.to_be_bytes());
        wire[7..11].copy_from_slice(&reliable.to_be_bytes());
        if let Some(cumulative) = ack.cumulative {
            wire[11..15].copy_from_slice(&cumulative.to_be_bytes());
            wire[19] = ACK_CUM;
        }
        wire[15..19].copy_from_slice(&ack.selective.to_be_bytes());
        let mut aad = [0u8; 32 + HEADER];
        aad[..32].copy_from_slice(&self.binding);
        aad[32..].copy_from_slice(&wire[..HEADER]);
        let encrypted = self
            .cipher()
            .encrypt(
                Nonce::from_slice(&Self::nonce(nonce)),
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .map_err(|_| MediaError::Authentication)?;
        wire[HEADER..HEADER + encrypted.len()].copy_from_slice(&encrypted);
        Ok(wire)
    }

    fn open(&self, wire: &[u8; WIRE]) -> Result<OpenedFrame, MediaError> {
        if Instant::now() >= self.expires {
            return Err(MediaError::Expired);
        }
        let kind = FrameKind::parse(wire[0])?;
        let sequence = u32::from_be_bytes(wire[1..5].try_into().map_err(|_| MediaError::Frame)?);
        let cipher_len = usize::from(u16::from_be_bytes(
            wire[5..7].try_into().map_err(|_| MediaError::Frame)?,
        ));
        let reliable = u32::from_be_bytes(wire[7..11].try_into().map_err(|_| MediaError::Frame)?);
        if wire[19] & !ACK_CUM != 0
            || !(TAG..=WIRE - HEADER).contains(&cipher_len)
            || wire[HEADER + cipher_len..].iter().any(|b| *b != 0)
        {
            return Err(MediaError::Frame);
        }
        let ack = AckStamp {
            cumulative: (wire[19] & ACK_CUM != 0)
                .then(|| u32::from_be_bytes(wire[11..15].try_into().expect("4 bytes"))),
            selective: u32::from_be_bytes(wire[15..19].try_into().expect("4 bytes")),
        };
        let mut aad = [0u8; 32 + HEADER];
        aad[..32].copy_from_slice(&self.binding);
        aad[32..].copy_from_slice(&wire[..HEADER]);
        let payload = self
            .cipher()
            .decrypt(
                Nonce::from_slice(&Self::nonce(sequence)),
                Payload {
                    msg: &wire[HEADER..HEADER + cipher_len],
                    aad: &aad,
                },
            )
            .map_err(|_| MediaError::Authentication)?;
        Ok(OpenedFrame {
            kind,
            sequence,
            reliable,
            ack,
            payload,
        })
    }
}

/// A single-use sender capability. Retransmit the returned sealed frame;
/// sealing again always consumes a different sequence and nonce.
pub struct SendCodec {
    codec: MediaFrameCodec,
    next_send: u32,
    next_reliable: u32,
    ack: AckStamp,
}
impl SendCodec {
    #[cfg(any(test, feature = "sfu-media-vp8"))]
    pub(crate) fn active_until(&self) -> Instant {
        self.codec.expires
    }

    /// Piggyback the sequences this role has already authenticated.
    pub fn set_ack(&mut self, ack: AckStamp) {
        self.ack = ack;
    }

    pub fn seal_next(&mut self, kind: FrameKind, plain: &[u8]) -> Result<[u8; WIRE], MediaError> {
        let nonce = self.next_send;
        self.next_send = self.next_send.checked_add(1).ok_or(MediaError::Sequence)?;
        let reliable = if matches!(kind, FrameKind::Data | FrameKind::Fin) {
            let seq = self.next_reliable;
            self.next_reliable = self
                .next_reliable
                .checked_add(1)
                .ok_or(MediaError::Sequence)?;
            seq
        } else {
            0
        };
        self.codec.seal(nonce, reliable, kind, plain, self.ack)
    }
}

/// AEAD verification and replay classification are inseparable for callers.
pub struct ReceiveCodec {
    codec: MediaFrameCodec,
    window: ReceiveWindow,
}
impl ReceiveCodec {
    pub fn open(&mut self, wire: &[u8; WIRE]) -> Result<ReceivedFrame, MediaError> {
        let frame = self.codec.open(wire)?;
        Ok(match self.window.record(&frame) {
            Reception::Fresh => ReceivedFrame::Fresh(frame),
            Reception::Duplicate => ReceivedFrame::Duplicate {
                kind: frame.kind,
                sequence: frame.sequence,
            },
            Reception::Stale => ReceivedFrame::Stale,
        })
    }
}

pub enum ReceivedFrame {
    Fresh(OpenedFrame),
    Duplicate { kind: FrameKind, sequence: u32 },
    Stale,
}

pub struct OpenedFrame {
    kind: FrameKind,
    sequence: u32,
    reliable: u32,
    ack: AckStamp,
    payload: Vec<u8>,
}
impl OpenedFrame {
    pub fn kind(&self) -> FrameKind {
        self.kind
    }

    /// AEAD nonce. Reliable delivery uses [`Self::reliable_seq`] instead.
    pub fn sequence(&self) -> u32 {
        self.sequence
    }

    pub fn reliable_seq(&self) -> u32 {
        self.reliable
    }

    pub fn ack(&self) -> AckStamp {
        self.ack
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

/// A 64-entry anti-replay window. Authenticated duplicates may be ACKed,
/// but only `Fresh` frames may be delivered to the application.
#[derive(Default)]
struct ReceiveWindow {
    highest: Option<u32>,
    seen: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Reception {
    Fresh,
    Duplicate,
    Stale,
}
impl ReceiveWindow {
    fn record(&mut self, frame: &OpenedFrame) -> Reception {
        let sequence = frame.sequence;
        let Some(highest) = self.highest else {
            self.highest = Some(sequence);
            self.seen = 1;
            return Reception::Fresh;
        };
        if sequence > highest {
            let shift = sequence - highest;
            self.seen = if shift >= 64 {
                1
            } else {
                (self.seen << shift) | 1
            };
            self.highest = Some(sequence);
            return Reception::Fresh;
        }
        let back = highest - sequence;
        if back >= 64 {
            return Reception::Stale;
        }
        let bit = 1u64 << back;
        if self.seen & bit != 0 {
            Reception::Duplicate
        } else {
            self.seen |= bit;
            Reception::Fresh
        }
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Bytes of a sealed wire that carry information: the header and the
/// ciphertext. The rest is zero and paints as one flat area.
pub fn significant_len(wire: &[u8; WIRE]) -> usize {
    let cipher = usize::from(u16::from_be_bytes([wire[5], wire[6]]));
    (HEADER + cipher).min(WIRE)
}

/// Decorrelates retransmissions only. A retransmission of the same AEAD
/// wire is painted with a fresh seed, so a cell that the codec happened to
/// damage in one picture is not damaged in the same way in the next one.
/// This is not a confidentiality layer; the AEAD below is the trust boundary.
struct Whitening(u32);
impl Whitening {
    fn new(seed: u16) -> Self {
        Self(0x9e37_79b9 ^ (u32::from(seed) << 16 | u32::from(seed)) | 1)
    }

    fn next(&mut self) -> u8 {
        // xorshift32
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        (self.0 >> 24) as u8
    }
}

/// Luma samples of one packet byte on one pixel row: eight cells of `CELL`.
const EXPANDED_BYTE: usize = 8 * CELL;
/// Packet bytes on one cell row.
const ROW_PACKET_BYTES: usize = CELLS_X / 8;
// The row table paints whole cell rows: a cell row is whole packet bytes, and
// the cells tile the frame exactly.
const _: () = assert!(
    CELLS_X.is_multiple_of(8) && CELLS_X * CELL == FRAME_WIDTH && CELLS_Y * CELL == FRAME_HEIGHT
);

/// One pixel row of the eight cells of every packet byte: a zero bit is
/// [`LEVEL_LO`], a one bit [`LEVEL_HI`], most significant bit leftmost.
fn cell_row_table() -> &'static [[u8; EXPANDED_BYTE]; 256] {
    static TABLE: std::sync::LazyLock<[[u8; EXPANDED_BYTE]; 256]> =
        std::sync::LazyLock::new(|| {
            let mut table = [[LEVEL_LO; EXPANDED_BYTE]; 256];
            for (value, row) in table.iter_mut().enumerate() {
                for bit in 0..8 {
                    if (value >> (7 - bit)) & 1 == 1 {
                        row[bit * CELL..(bit + 1) * CELL].fill(LEVEL_HI);
                    }
                }
            }
            table
        });
    &TABLE
}

/// The 960×540 luma picture for one video frame, before codec loss. Each
/// bit is one 4×4 cell, which is one VP8 luma block. A short frame leaves
/// the bottom of the picture flat, so its VP8 frame is small.
/// An outer CRC only filters damaged pixels; AEAD above is the trust boundary.
pub struct PixelGrid;
impl PixelGrid {
    /// Paint `wire` into `luma`, a full plane with stride `FRAME_WIDTH`.
    pub fn paint(wire: &[u8; WIRE], seed: u16, luma: &mut [u8]) -> Result<(), MediaError> {
        if luma.len() != LUMA_BYTES {
            return Err(MediaError::Frame);
        }
        let used = GRID_PREFIX + significant_len(wire);
        let mut packet = [0u8; PIXEL_PACKET];
        packet[..2].copy_from_slice(b"A9");
        packet[2..4].copy_from_slice(&seed.to_be_bytes());
        packet[4..8].copy_from_slice(&crc32(wire).to_be_bytes());
        let mut whitening = Whitening::new(seed);
        for (dst, src) in packet[GRID_PREFIX..used].iter_mut().zip(wire) {
            *dst = src ^ whitening.next();
        }
        // One pixel row of a cell row is built from the byte table, and the
        // cell's other pixel rows copy it. Cells past `used` stay LEVEL_LO.
        let table = cell_row_table();
        let mut painted = 0;
        for bytes in packet[..used].chunks(ROW_PACKET_BYTES) {
            let band = &mut luma[painted..painted + CELL * FRAME_WIDTH];
            let (first, rest) = band.split_at_mut(FRAME_WIDTH);
            for (cells, byte) in first.chunks_exact_mut(EXPANDED_BYTE).zip(bytes) {
                cells.copy_from_slice(&table[usize::from(*byte)]);
            }
            first[bytes.len() * EXPANDED_BYTE..].fill(LEVEL_LO);
            for row in rest.chunks_exact_mut(FRAME_WIDTH) {
                row.copy_from_slice(first);
            }
            painted += CELL * FRAME_WIDTH;
        }
        luma[painted..].fill(LEVEL_LO);
        Ok(())
    }

    /// Recover the wire from a decoded luma plane with row `stride`. Each
    /// cell is decided by the mean of all its 16 samples: a 4×4 block mean
    /// depends only on that block's DC term, the term the codec keeps best.
    pub fn read(luma: &[u8], stride: usize) -> Result<[u8; WIRE], MediaError> {
        if stride < FRAME_WIDTH || luma.len() < stride * (FRAME_HEIGHT - 1) + FRAME_WIDTH {
            return Err(MediaError::Frame);
        }
        let mut packet = [0u8; PIXEL_PACKET];
        let threshold = (u32::from(LEVEL_LO) + u32::from(LEVEL_HI)) / 2 * (CELL * CELL) as u32;
        for index in 0..PIXEL_PACKET * 8 {
            let y0 = (index / CELLS_X) * CELL;
            let x0 = (index % CELLS_X) * CELL;
            let mut total = 0u32;
            for y in y0..y0 + CELL {
                total += luma[y * stride + x0..y * stride + x0 + CELL]
                    .iter()
                    .map(|b| u32::from(*b))
                    .sum::<u32>();
            }
            packet[index / 8] |= u8::from(total > threshold) << (7 - index % 8);
        }
        if &packet[..2] != b"A9" {
            return Err(MediaError::Frame);
        }
        let seed = u16::from_be_bytes([packet[2], packet[3]]);
        let expected = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
        let mut wire = [0u8; WIRE];
        wire.copy_from_slice(&packet[GRID_PREFIX..]);
        let mut whitening = Whitening::new(seed);
        for byte in &mut wire[..HEADER] {
            *byte ^= whitening.next();
        }
        let used = significant_len(&wire);
        if used < HEADER + TAG {
            return Err(MediaError::Frame);
        }
        for byte in &mut wire[HEADER..used] {
            *byte ^= whitening.next();
        }
        if crc32(&wire) != expected {
            return Err(MediaError::Frame);
        }
        Ok(wire)
    }
}

/// What the paced sender should seal next. Ack and keepalive do not occupy
/// the reliable window; a lost one is refreshed by the next frame's stamp.
#[derive(Debug)]
pub enum Outgoing {
    Data(Vec<u8>),
    Fin,
    Ack,
    FinAck,
}

struct PendingSend {
    wire: [u8; WIRE],
    reliable: u32,
    retries: u8,
    /// Last (re)transmission. Each frame has its own retransmission timer.
    sent_at: Instant,
}

struct HeldReliable {
    kind: FrameKind,
    payload: Vec<u8>,
}

/// Sliding window over the reliable byte stream hidden in video frames.
/// Data or FIN frames span at most [`SEND_WINDOW`] reliable sequences from
/// the oldest unacknowledged one, and at most that many out-of-order frames
/// are buffered. Service frames never become application bytes.
pub struct CarrierExchange {
    staged: Vec<u8>,
    outbound_eof: bool,
    fin_queued: bool,
    fin_reliable: Option<u32>,
    fin_acked: bool,
    reserved: usize,
    /// Reliable sequences handed out so far; the next one is this value.
    next_send_seq: u32,
    pending: Vec<PendingSend>,
    next_reliable: u32,
    buffered: std::collections::BTreeMap<u32, HeldReliable>,
    deliver: Vec<u8>,
    inbound_fin: bool,
    fin_reported: bool,
    need_ack: bool,
    need_fin_ack: bool,
    /// Fresh reliable frames received since this side last sent a stamp.
    ack_owed: u8,
    /// The peer retransmitted, so it is waiting for this stamp.
    ack_urgent: bool,
    /// A stand-alone acknowledgement already waited one video slot.
    ack_deferred: bool,
}

impl Default for CarrierExchange {
    fn default() -> Self {
        Self::new()
    }
}

impl CarrierExchange {
    pub fn new() -> Self {
        Self {
            staged: Vec::new(),
            outbound_eof: false,
            fin_queued: false,
            fin_reliable: None,
            fin_acked: false,
            reserved: 0,
            next_send_seq: 0,
            pending: Vec::new(),
            next_reliable: 0,
            buffered: std::collections::BTreeMap::new(),
            deliver: Vec::new(),
            inbound_fin: false,
            fin_reported: false,
            need_ack: false,
            need_fin_ack: false,
            ack_owed: 0,
            ack_urgent: false,
            ack_deferred: false,
        }
    }

    pub fn outbound_space(&self) -> usize {
        if self.outbound_eof || self.fin_queued {
            0
        } else {
            MAX_PLAIN.saturating_sub(self.staged.len())
        }
    }

    pub fn push_outbound(&mut self, bytes: &[u8]) {
        let space = self.outbound_space();
        let n = bytes.len().min(space);
        self.staged.extend_from_slice(&bytes[..n]);
    }

    pub fn close_outbound(&mut self) {
        self.outbound_eof = true;
    }

    /// The window is a sequence span, not a count of unacknowledged frames.
    /// A selective acknowledgement retires frames past a hole, but the peer
    /// still holds them until the hole fills, so the oldest unacknowledged
    /// sequence bounds what may be sent. The peer's reorder buffer has the
    /// same span and refuses anything past it.
    fn window_space(&self) -> bool {
        let base = self.pending.first().map_or_else(
            || self.next_send_seq.wrapping_sub(self.reserved as u32),
            |oldest| oldest.reliable,
        );
        self.next_send_seq.wrapping_sub(base) < SEND_WINDOW as u32
    }

    fn data_ready(&self, allowance: usize) -> bool {
        allowance > 0 && !self.fin_queued && self.window_space() && !self.staged.is_empty()
    }

    fn fin_ready(&self) -> bool {
        !self.fin_queued && self.outbound_eof && self.staged.is_empty() && self.window_space()
    }

    /// The carrier frame for this video slot, if any. A data frame carries
    /// at most `allowance` staged bytes; the slot itself is the coalescing
    /// interval, so a short write waits at most one frame. A stand-alone
    /// acknowledgement waits one slot for a second frame to cover, unless the
    /// peer is already retransmitting; any data, FIN or keepalive frame
    /// carries the same stamp sooner.
    pub fn next_outgoing(&mut self, allowance: usize) -> Option<Outgoing> {
        if self.data_ready(allowance) {
            let n = self.staged.len().min(allowance).min(MAX_PLAIN);
            let data: Vec<u8> = self.staged.drain(..n).collect();
            self.reserved += 1;
            self.next_send_seq = self.next_send_seq.wrapping_add(1);
            self.stamp_sent();
            return Some(Outgoing::Data(data));
        }
        if self.fin_ready() {
            self.fin_queued = true;
            self.reserved += 1;
            self.next_send_seq = self.next_send_seq.wrapping_add(1);
            self.stamp_sent();
            return Some(Outgoing::Fin);
        }
        if self.need_fin_ack {
            self.stamp_sent();
            return Some(Outgoing::FinAck);
        }
        if self.need_ack {
            if self.ack_urgent || self.ack_owed >= 2 || self.ack_deferred {
                self.stamp_sent();
                return Some(Outgoing::Ack);
            }
            self.ack_deferred = true;
        }
        None
    }

    /// Record a sealed data or FIN frame, sent at `now`, in reservation order.
    pub fn bind_wire(&mut self, wire: [u8; WIRE], now: Instant) -> Result<(), MediaError> {
        let kind = FrameKind::parse(wire[0])?;
        if !matches!(kind, FrameKind::Data | FrameKind::Fin) {
            return Ok(());
        }
        if self.reserved == 0 || self.pending.len() >= SEND_WINDOW {
            return Err(MediaError::Capacity);
        }
        let reliable = u32::from_be_bytes(wire[7..11].try_into().map_err(|_| MediaError::Frame)?);
        if reliable != self.next_send_seq.wrapping_sub(self.reserved as u32) {
            return Err(MediaError::Sequence);
        }
        self.reserved -= 1;
        if kind == FrameKind::Fin {
            self.fin_reliable = Some(reliable);
        }
        self.pending.push(PendingSend {
            wire,
            reliable,
            retries: 0,
            sent_at: now,
        });
        Ok(())
    }

    pub fn ack_stamp(&self) -> AckStamp {
        let contiguous = self.next_reliable.checked_sub(1);
        if let Some(cumulative) = contiguous {
            let mut selective = 0u32;
            for seq in self.buffered.keys() {
                if *seq > cumulative {
                    let delta = seq - cumulative - 1;
                    if delta < 32 {
                        selective |= 1u32 << delta;
                    }
                }
            }
            AckStamp {
                cumulative: Some(cumulative),
                selective,
            }
        } else {
            let mut selective = 0u32;
            for seq in self.buffered.keys() {
                if *seq < 32 {
                    selective |= 1u32 << seq;
                }
            }
            AckStamp {
                cumulative: None,
                selective,
            }
        }
    }

    /// A keepalive carries the same stamp, so it retires the need for a
    /// dedicated acknowledgement frame.
    pub fn stamp_sent(&mut self) {
        self.need_ack = false;
        self.need_fin_ack = false;
        self.ack_owed = 0;
        self.ack_urgent = false;
        self.ack_deferred = false;
    }

    pub fn observe(&mut self, frame: OpenedFrame) -> Result<(), MediaError> {
        self.apply_stamp(frame.ack());
        match frame.kind() {
            FrameKind::Data | FrameKind::Fin => self.push_reliable(frame),
            FrameKind::Ack | FrameKind::FinAck | FrameKind::KeepAlive => {
                if frame.kind() == FrameKind::KeepAlive && !frame.payload().is_empty() {
                    return Err(MediaError::Frame);
                }
                Ok(())
            }
            FrameKind::CloseReady | FrameKind::CloseAck => Err(MediaError::Frame),
        }
    }

    pub fn note_duplicate(&mut self, kind: FrameKind) {
        self.need_ack = true;
        self.ack_urgent = true;
        if kind == FrameKind::Fin {
            self.need_fin_ack = true;
        }
    }

    pub fn take_deliver(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.deliver)
    }

    pub fn poll_inbound_fin(&mut self) -> bool {
        if self.inbound_fin && !self.fin_reported {
            self.fin_reported = true;
            true
        } else {
            false
        }
    }

    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    pub fn buffered_len(&self) -> usize {
        self.buffered.len()
    }

    /// Whether some unacknowledged frame has waited [`RETRANSMIT_AFTER`]
    /// since its own last transmission.
    pub fn retransmit_due(&self, now: Instant) -> bool {
        self.pending
            .iter()
            .any(|item| now >= item.sent_at + RETRANSMIT_AFTER)
    }

    /// Significant wire bytes of the frame [`Self::retransmit`] would resend
    /// now, so the shaper can check that it fits before it is resent.
    pub fn due_retransmit_len(&self, now: Instant) -> Option<usize> {
        self.pending
            .iter()
            .find(|item| now >= item.sent_at + RETRANSMIT_AFTER)
            .map(|item| significant_len(&item.wire))
    }

    /// When the earliest retransmission timer expires, if anything is unacknowledged.
    pub fn next_retransmit_at(&self) -> Option<Instant> {
        self.pending
            .iter()
            .map(|item| item.sent_at + RETRANSMIT_AFTER)
            .min()
    }

    /// The oldest frame whose own timer expired, as the same AEAD wire. The
    /// caller sends it in a paced video slot, so a retransmission is one of
    /// the 15 frames of that second, never an extra frame. A frame that is
    /// still unacknowledged after [`MAX_RETRIES`] retransmissions ends the session.
    pub fn retransmit(&mut self, now: Instant) -> Result<Option<[u8; WIRE]>, MediaError> {
        let Some(item) = self
            .pending
            .iter_mut()
            .find(|item| now >= item.sent_at + RETRANSMIT_AFTER)
        else {
            return Ok(None);
        };
        if item.retries >= MAX_RETRIES {
            return Err(MediaError::Frame);
        }
        item.retries += 1;
        item.sent_at = now;
        Ok(Some(item.wire))
    }

    /// Both directions finished and acknowledged. The peer's FIN must also
    /// have been acknowledged by a frame this side sent, otherwise the side
    /// that receives the last FIN would leave and its peer could never finish.
    pub fn is_complete(&self) -> bool {
        self.outbound_eof
            && self.fin_queued
            && self.fin_acked
            && self.inbound_fin
            && !self.need_fin_ack
            && self.pending.is_empty()
            && self.reserved == 0
            && self.staged.is_empty()
    }

    fn apply_stamp(&mut self, stamp: AckStamp) {
        self.pending.retain(|item| !stamp.covers(item.reliable));
        if self.fin_reliable.is_some_and(|seq| stamp.covers(seq)) {
            self.fin_acked = true;
        }
    }

    fn push_reliable(&mut self, frame: OpenedFrame) -> Result<(), MediaError> {
        if self.inbound_fin {
            return Err(MediaError::Frame);
        }
        let seq = frame.reliable_seq();
        if seq < self.next_reliable || self.buffered.contains_key(&seq) {
            self.need_ack = true;
            self.ack_urgent = true;
            if frame.kind() == FrameKind::Fin {
                self.need_fin_ack = true;
            }
            return Ok(());
        }
        if seq > self.next_reliable {
            if self.buffered.len() >= SEND_WINDOW || seq >= self.next_reliable + SEND_WINDOW as u32
            {
                return Err(MediaError::Capacity);
            }
            self.buffered.insert(
                seq,
                HeldReliable {
                    kind: frame.kind(),
                    payload: frame.payload().to_vec(),
                },
            );
            self.need_ack = true;
            self.ack_owed = self.ack_owed.saturating_add(1);
            return Ok(());
        }
        self.release(frame.kind(), frame.payload())?;
        self.drain()?;
        self.need_ack = true;
        self.ack_owed = self.ack_owed.saturating_add(1);
        Ok(())
    }

    fn release(&mut self, kind: FrameKind, payload: &[u8]) -> Result<(), MediaError> {
        match kind {
            FrameKind::Data => {
                if self.deliver.len().saturating_add(payload.len()) > SEND_WINDOW * MAX_PLAIN {
                    return Err(MediaError::Capacity);
                }
                self.deliver.extend_from_slice(payload);
            }
            FrameKind::Fin => {
                if !payload.is_empty() {
                    return Err(MediaError::Frame);
                }
                self.inbound_fin = true;
                self.need_fin_ack = true;
            }
            _ => return Err(MediaError::Frame),
        }
        self.next_reliable = self
            .next_reliable
            .checked_add(1)
            .ok_or(MediaError::Sequence)?;
        Ok(())
    }

    fn drain(&mut self) -> Result<(), MediaError> {
        while let Some(held) = self.buffered.remove(&self.next_reliable) {
            self.release(held.kind, &held.payload)?;
        }
        Ok(())
    }
}

/// Upper bound on one second of outgoing video, in encoded VP8 frame bytes,
/// over every sliding one-second window. RTP headers and VP8 descriptors add
/// about 1.3 % on top, so the stream stays under 1.5 Mbit/s.
pub const CAP_BITS_PER_SECOND: usize = 1_400_000;
const CAP_BYTES: usize = CAP_BITS_PER_SECOND / 8;
/// Left free in every window for the small frames that follow a large one.
const SMALL_RESERVE: usize = 3_200;
/// Data-frame sizes while bytes flow: a 540p call near 1.2 Mbit/s.
const ACTIVE_SIZE: SizeLaw = SizeLaw {
    mean: 10_600.0,
    sd: 1_500.0,
    min: 6_000.0,
    max: 13_000.0,
};
/// Camera frames while nothing flows: a still picture near 180 kbit/s.
const IDLE_SIZE: SizeLaw = SizeLaw {
    mean: 1_500.0,
    sd: 450.0,
    min: 600.0,
    max: 3_000.0,
};
/// Frame sizes of a real encoder are correlated from one frame to the next.
const SIZE_MEMORY: f64 = 0.6;
/// Capture-clock jitter around the nominal 15 fps schedule (triangular).
const SLOT_JITTER_US: f64 = 4_000.0;
/// While idle an authenticated keyframe follows the last one after a
/// random interval in this range, as a real sender answers keyframe requests.
const KEEPALIVE_MIN_MS: u64 = 2_000;
const KEEPALIVE_MAX_MS: u64 = 6_000;
/// Prior cost of a keyframe at the encoder's coarsest quantiser: a flat
/// picture, plus about this much per significant wire byte. The per-byte
/// cost is then learned from the frames actually sent.
const COST_BASE: f64 = 1_450.0;
const COST_PER_BYTE: f64 = 3.95;
const COST_MARGIN: f64 = 1.03;
const _: () = assert!(CAP_BITS_PER_SECOND < 1_500_000 && CAP_BYTES > 15 * SMALL_RESERVE);

#[derive(Clone, Copy)]
struct SizeLaw {
    mean: f64,
    sd: f64,
    min: f64,
    max: f64,
}

/// What one video slot sends.
#[derive(Debug)]
pub enum SlotAction {
    /// Resend this sealed wire unchanged: same AEAD nonce and sequence.
    Retransmit(Box<[u8; WIRE]>),
    /// Seal and send this carrier frame. Data and FIN are then bound with
    /// [`CarrierExchange::bind_wire`].
    Send(Outgoing),
    /// An authenticated empty frame. It carries the current stamp and is the
    /// keyframe a viewer needs to start, so it is also the first frame sent.
    KeepAlive,
    /// A camera frame of about this many encoded bytes with no sealed wire.
    /// It is never decoded, acknowledged or delivered by the peer.
    Filler(usize),
}

#[derive(Debug)]
pub struct Slot {
    /// RTP time from this frame to the next one, from the capture clock.
    pub duration: Duration,
    pub action: SlotAction,
}

/// The video clock of one sending role. Every slot, about 15 per second
/// with bounded capture jitter, sends exactly one frame: a retransmission,
/// a carrier frame, a keepalive or a filler. Data-frame sizes follow a
/// bounded, correlated random law around a normal 540p call frame, and no
/// sliding second may exceed [`CAP_BITS_PER_SECOND`] of encoded video, so
/// throughput is what that budget leaves after the grid's coding cost.
pub struct CallShaper {
    rng: rand::rngs::StdRng,
    nominal: Instant,
    slot: Instant,
    keyed: bool,
    keepalive_at: Instant,
    recent: std::collections::VecDeque<(Instant, usize)>,
    per_byte: f64,
    active: f64,
    idle: f64,
}

impl CallShaper {
    pub fn new(now: Instant) -> Self {
        Self::with_rng(now, rand::SeedableRng::from_entropy())
    }

    fn with_rng(now: Instant, rng: rand::rngs::StdRng) -> Self {
        Self {
            rng,
            nominal: now,
            slot: now,
            keyed: false,
            keepalive_at: now,
            recent: std::collections::VecDeque::new(),
            per_byte: COST_PER_BYTE,
            active: ACTIVE_SIZE.mean,
            idle: IDLE_SIZE.mean,
        }
    }

    /// When the next frame is due.
    pub fn next_slot(&self) -> Instant {
        self.slot
    }

    /// Choose this slot's frame. The caller sends exactly that frame and
    /// then reports its encoded size with [`Self::record`].
    pub fn plan(
        &mut self,
        exchange: &mut CarrierExchange,
        now: Instant,
    ) -> Result<Slot, MediaError> {
        let duration = self.advance(now);
        let used = self.window_used(now);
        let budget = CAP_BYTES.saturating_sub(used + SMALL_RESERVE);
        if let Some(len) = exchange.due_retransmit_len(now) {
            if self.estimate(len) <= budget as f64 {
                if let Some(wire) = exchange.retransmit(now)? {
                    return Ok(Slot {
                        duration,
                        action: SlotAction::Retransmit(Box::new(wire)),
                    });
                }
            }
        }
        let allowance = self.data_allowance(budget);
        if let Some(outgoing) = exchange.next_outgoing(allowance) {
            return Ok(Slot {
                duration,
                action: SlotAction::Send(outgoing),
            });
        }
        if !self.keyed || now >= self.keepalive_at {
            return Ok(Slot {
                duration,
                action: SlotAction::KeepAlive,
            });
        }
        // A filler also stays inside what the window has left.
        let room = CAP_BYTES.saturating_sub(used) as f64;
        let filler = Self::draw(&mut self.rng, &mut self.idle, IDLE_SIZE)
            .min(room)
            .max(IDLE_SIZE.min);
        Ok(Slot {
            duration,
            action: SlotAction::Filler(filler as usize),
        })
    }

    /// Report the frame sent in this slot. `significant` is the sealed
    /// wire's [`significant_len`] for a carrier frame, `None` for a filler.
    pub fn record(&mut self, now: Instant, encoded: usize, significant: Option<usize>) {
        self.prune(now);
        if self.recent.len() >= 64 {
            self.recent.pop_front();
        }
        self.recent.push_back((now, encoded));
        if let Some(len) = significant {
            self.keyed = true;
            self.keepalive_at = now
                + Duration::from_millis(rand::Rng::gen_range(
                    &mut self.rng,
                    KEEPALIVE_MIN_MS..=KEEPALIVE_MAX_MS,
                ));
            if len >= 1024 {
                let observed = (encoded as f64 - COST_BASE) / len as f64;
                self.per_byte = (0.8 * self.per_byte + 0.2 * observed).clamp(2.0, 12.0);
            }
        }
    }

    fn advance(&mut self, now: Instant) -> Duration {
        let this = self.slot;
        let mut nominal = self.nominal + VIDEO_FRAME_INTERVAL;
        if nominal <= now {
            // The sender fell a whole frame behind; a camera drops it.
            nominal = now + VIDEO_FRAME_INTERVAL;
        }
        let jitter = (rand::Rng::gen::<f64>(&mut self.rng) + rand::Rng::gen::<f64>(&mut self.rng)
            - 1.0)
            * SLOT_JITTER_US;
        let offset = Duration::from_micros(jitter.abs() as u64);
        self.nominal = nominal;
        self.slot = if jitter < 0.0 {
            nominal.checked_sub(offset).unwrap_or(nominal)
        } else {
            nominal + offset
        };
        self.slot
            .saturating_duration_since(this)
            .clamp(Duration::from_millis(1), Duration::from_secs(1))
    }

    fn prune(&mut self, now: Instant) {
        while self
            .recent
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) >= Duration::from_secs(1))
        {
            self.recent.pop_front();
        }
    }

    /// Encoded bytes already sent in the one-second window ending now.
    fn window_used(&mut self, now: Instant) -> usize {
        self.prune(now);
        self.recent.iter().map(|(_, size)| size).sum()
    }

    fn estimate(&self, significant: usize) -> f64 {
        COST_BASE + self.per_byte * COST_MARGIN * significant as f64
    }

    fn data_allowance(&mut self, budget: usize) -> usize {
        let target = Self::draw(&mut self.rng, &mut self.active, ACTIVE_SIZE).min(budget as f64);
        let significant = (target - COST_BASE) / (self.per_byte * COST_MARGIN);
        let plain = significant - (HEADER + TAG) as f64;
        if plain < 1.0 {
            0
        } else {
            (plain as usize).min(MAX_PLAIN)
        }
    }

    /// One step of a bounded AR(1) size process.
    fn draw(rng: &mut rand::rngs::StdRng, state: &mut f64, law: SizeLaw) -> f64 {
        let u1: f64 = 1.0 - rand::Rng::gen::<f64>(rng);
        let u2: f64 = rand::Rng::gen::<f64>(rng);
        let normal = (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos();
        let next = law.mean
            + SIZE_MEMORY * (*state - law.mean)
            + law.sd * (1.0 - SIZE_MEMORY * SIZE_MEMORY).sqrt() * normal;
        *state = next.clamp(law.min, law.max);
        *state
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(role: Role, key: [u8; 32]) -> ProvisionedSession {
        ProvisionedSession::from_owned_broker(
            role,
            [7; 16],
            "aegis_fixture".into(),
            "client_track".into(),
            "server_track".into(),
            Zeroizing::new(key),
            Instant::now() + Duration::from_secs(20),
        )
        .unwrap()
    }

    /// The D6 per-cell paint (4b46279a), kept verbatim as the reference for
    /// the row-table paint: same packet, whitening and cell order.
    fn reference_paint(wire: &[u8; WIRE], seed: u16, luma: &mut [u8]) {
        assert_eq!(luma.len(), LUMA_BYTES);
        let used = GRID_PREFIX + significant_len(wire);
        let mut packet = [0u8; PIXEL_PACKET];
        packet[..2].copy_from_slice(b"A9");
        packet[2..4].copy_from_slice(&seed.to_be_bytes());
        packet[4..8].copy_from_slice(&crc32(wire).to_be_bytes());
        let mut whitening = Whitening::new(seed);
        for (dst, src) in packet[GRID_PREFIX..used].iter_mut().zip(wire) {
            *dst = src ^ whitening.next();
        }
        luma.fill(LEVEL_LO);
        for (index, byte) in packet[..used].iter().enumerate() {
            for shift in 0..8 {
                if (byte >> (7 - shift)) & 1 == 1 {
                    let bit = index * 8 + shift;
                    let y0 = (bit / CELLS_X) * CELL;
                    let x0 = (bit % CELLS_X) * CELL;
                    for y in y0..y0 + CELL {
                        luma[y * FRAME_WIDTH + x0..y * FRAME_WIDTH + x0 + CELL].fill(LEVEL_HI);
                    }
                }
            }
        }
    }

    /// The row-table paint is byte-identical to the per-cell paint for every
    /// significant length (a partial last cell row, a whole one, the full
    /// wire, a corrupt length field), random content and random seeds, into
    /// a dirty buffer. The picture, and so the VP8 input, is unchanged.
    #[test]
    fn pixel_grid_row_table_matches_the_per_cell_paint() {
        use rand::{Rng, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(0xD6_0003);
        let row = ROW_PACKET_BYTES;
        let mut ciphers: Vec<usize> = vec![0, 1, TAG, WIRE - HEADER, u16::MAX as usize];
        for edge in [row, 2 * row, 50 * row, PIXEL_PACKET - GRID_PREFIX] {
            for delta in [-1isize, 0, 1] {
                let used = edge as isize + delta - (HEADER + GRID_PREFIX) as isize;
                if used >= 0 {
                    ciphers.push(used as usize);
                }
            }
        }
        ciphers.extend((0..200).map(|_| rng.gen_range(0..=WIRE - HEADER)));
        let mut fast = vec![0u8; LUMA_BYTES];
        let mut slow = vec![0u8; LUMA_BYTES];
        for cipher in ciphers {
            let mut wire = [0u8; WIRE];
            rng.fill(&mut wire[..]);
            wire[5..7].copy_from_slice(&(cipher.min(u16::MAX as usize) as u16).to_be_bytes());
            let seed: u16 = rng.gen();
            rng.fill(&mut fast[..]);
            PixelGrid::paint(&wire, seed, &mut fast).unwrap();
            reference_paint(&wire, seed, &mut slow);
            assert!(fast == slow, "picture differs, cipher length {cipher}");
        }
        assert!(PixelGrid::paint(&[0u8; WIRE], 0, &mut fast[1..]).is_err());
    }

    #[test]
    fn pixel_roundtrip_and_integrated_replay() {
        let (mut client, _) = session(Role::Client, [3; 32]).split().unwrap();
        let (_, mut server) = session(Role::Intermediary, [3; 32]).split().unwrap();
        let wire = client.seal_next(FrameKind::Data, &[9; MAX_PLAIN]).unwrap();
        let mut luma = vec![0u8; LUMA_BYTES];
        PixelGrid::paint(&wire, 0x5a5a, &mut luma).unwrap();
        let decoded = PixelGrid::read(&luma, FRAME_WIDTH).unwrap();
        let ReceivedFrame::Fresh(opened) = server.open(&decoded).unwrap() else {
            panic!("first authenticated frame must be fresh");
        };
        assert_eq!(opened.kind(), FrameKind::Data);
        assert_eq!(opened.sequence(), 0);
        assert_eq!(opened.payload(), [9; MAX_PLAIN]);
        assert!(matches!(
            server.open(&decoded).unwrap(),
            ReceivedFrame::Duplicate {
                kind: FrameKind::Data,
                sequence: 0
            }
        ));
        assert_eq!(
            client.seal_next(FrameKind::Ack, b"ack").unwrap()[1..5],
            1u32.to_be_bytes()
        );
    }

    #[test]
    fn consumed_grant_has_distinct_bounded_media_lifetime_and_silence_frame() {
        let grant = session(Role::Client, [3; 32]);
        assert!(grant.remaining_for_issuer() <= Duration::from_secs(20));
        let (mut sender, _) = grant.split().unwrap();
        let (_, mut receiver) = session(Role::Intermediary, [3; 32]).split().unwrap();
        let remaining = sender
            .active_until()
            .saturating_duration_since(Instant::now());
        assert!(remaining > Duration::from_secs(30));
        assert!(remaining <= MAX_MEDIA_LIFETIME);
        let wire = sender.seal_next(FrameKind::KeepAlive, &[]).unwrap();
        let ReceivedFrame::Fresh(opened) = receiver.open(&wire).unwrap() else {
            panic!("authenticated silence frame must be fresh");
        };
        assert_eq!(opened.kind(), FrameKind::KeepAlive);
        assert!(opened.payload().is_empty());
        assert!(matches!(
            receiver.open(&wire).unwrap(),
            ReceivedFrame::Duplicate {
                kind: FrameKind::KeepAlive,
                sequence: 0
            }
        ));
        let mut expired = session(Role::Client, [3; 32]);
        expired.expires = Instant::now() - Duration::from_millis(1);
        assert!(matches!(expired.split(), Err(MediaError::Expired)));
    }

    #[test]
    fn protected_client_grant_is_role_bounded_redacted_and_tamper_closed() {
        let grant = session(Role::Client, [3; 32])
            .into_protected_client_grant(Zeroizing::new("header.payload.signature".into()))
            .unwrap();
        assert!(!format!("{grant:?}").contains("payload"));
        let encoded = serde_json::to_vec(&grant).unwrap();
        let parsed: ProtectedMediaGrant = serde_json::from_slice(&encoded).unwrap();
        let (descriptor, token) = parsed.into_client().unwrap();
        assert_eq!(descriptor.role(), Role::Client);
        assert_eq!(&*token, "header.payload.signature");
        assert!(matches!(
            session(Role::Intermediary, [3; 32])
                .into_protected_client_grant(Zeroizing::new("header.payload.signature".into())),
            Err(MediaError::Descriptor)
        ));
        let mut wrong_ttl = session(Role::Client, [3; 32])
            .into_protected_client_grant(Zeroizing::new("header.payload.signature".into()))
            .unwrap();
        wrong_ttl.ttl_ms = 30_001;
        assert!(matches!(
            wrong_ttl.into_client(),
            Err(MediaError::Descriptor)
        ));
        let mut wrong_key = session(Role::Client, [3; 32])
            .into_protected_client_grant(Zeroizing::new("header.payload.signature".into()))
            .unwrap();
        wrong_key.media_key = [0; 32];
        assert!(matches!(
            wrong_key.into_client(),
            Err(MediaError::Descriptor)
        ));
    }

    #[test]
    fn wrong_key_direction_and_visual_damage_refuse() {
        let (mut client, mut client_rx) = session(Role::Client, [3; 32]).split().unwrap();
        let wire = client.seal_next(FrameKind::Data, b"secret").unwrap();
        let (_, mut bad_server) = session(Role::Intermediary, [4; 32]).split().unwrap();
        assert!(matches!(
            bad_server.open(&wire),
            Err(MediaError::Authentication)
        ));
        assert!(matches!(
            client_rx.open(&wire),
            Err(MediaError::Authentication)
        ));
        let mut luma = vec![0u8; LUMA_BYTES];
        PixelGrid::paint(&wire, 7, &mut luma).unwrap();
        // One damaged sample cannot move a 16-sample cell mean across.
        luma[0] = 255;
        assert!(PixelGrid::read(&luma, FRAME_WIDTH).is_ok());
        // A whole damaged cell flips a bit of the magic, then of the CRC.
        for y in 0..4 {
            luma[y * FRAME_WIDTH..y * FRAME_WIDTH + 4].fill(255);
        }
        assert!(matches!(
            PixelGrid::read(&luma, FRAME_WIDTH),
            Err(MediaError::Frame)
        ));
        PixelGrid::paint(&wire, 7, &mut luma).unwrap();
        let cell = (GRID_PREFIX + HEADER) * 8;
        let (y0, x0) = (cell / CELLS_X * CELL, cell % CELLS_X * CELL);
        let flipped = if luma[y0 * FRAME_WIDTH + x0] == LEVEL_HI {
            LEVEL_LO
        } else {
            LEVEL_HI
        };
        for y in y0..y0 + 4 {
            luma[y * FRAME_WIDTH + x0..y * FRAME_WIDTH + x0 + 4].fill(flipped);
        }
        assert!(matches!(
            PixelGrid::read(&luma, FRAME_WIDTH),
            Err(MediaError::Frame)
        ));
    }

    #[test]
    fn descriptor_sequence_and_stale_bounds_refuse() {
        assert!(matches!(
            ProvisionedSession::from_owned_broker(
                Role::Client,
                [0; 16],
                "room".into(),
                "a".into(),
                "b".into(),
                Zeroizing::new([3; 32]),
                Instant::now() + Duration::from_secs(5)
            ),
            Err(MediaError::Descriptor)
        ));
        let (mut sender, _) = session(Role::Client, [3; 32]).split().unwrap();
        let (_, mut receiver) = session(Role::Intermediary, [3; 32]).split().unwrap();
        let first = sender.seal_next(FrameKind::Data, b"first").unwrap();
        sender.next_send = 100;
        let distant = sender.seal_next(FrameKind::Data, b"distant").unwrap();
        assert!(matches!(
            receiver.open(&first).unwrap(),
            ReceivedFrame::Fresh(_)
        ));
        assert!(matches!(
            receiver.open(&distant).unwrap(),
            ReceivedFrame::Fresh(_)
        ));
        assert!(matches!(
            receiver.open(&first).unwrap(),
            ReceivedFrame::Stale
        ));
        sender.next_send = u32::MAX;
        assert_eq!(
            sender.seal_next(FrameKind::Data, b"x"),
            Err(MediaError::Sequence)
        );
    }

    #[test]
    fn descriptor_expiry_blocks_sender_and_receiver() {
        let (mut sender, _) = session(Role::Client, [3; 32]).split().unwrap();
        let (_, mut receiver) = session(Role::Intermediary, [3; 32]).split().unwrap();
        let wire = sender.seal_next(FrameKind::Data, b"x").unwrap();
        sender.codec.expires = Instant::now() - Duration::from_secs(1);
        receiver.codec.expires = Instant::now() - Duration::from_secs(1);
        assert_eq!(
            sender.seal_next(FrameKind::Data, b"x"),
            Err(MediaError::Expired)
        );
        assert!(matches!(receiver.open(&wire), Err(MediaError::Expired)));
    }

    #[test]
    fn issuer_rejects_duplicate_take_claim_and_cancelled_reissue() {
        let issuer = MediaIssuer::new(2).unwrap();
        let reserve = || {
            issuer.reserve(
                [8; 16],
                [9; 16],
                "room_1".into(),
                "client_1".into(),
                "server_1".into(),
                Instant::now() + Duration::from_secs(20),
            )
        };
        reserve().unwrap();
        assert_eq!(reserve(), Err(MediaError::AlreadyIssued));
        assert!(matches!(
            issuer.take(Role::Intermediary, [8; 16], Some([10; 16])),
            Err(MediaError::Descriptor)
        ));
        let client = issuer.take(Role::Client, [8; 16], None).unwrap();
        let server = issuer
            .take(Role::Intermediary, [8; 16], Some([9; 16]))
            .unwrap();
        assert!(matches!(
            issuer.take(Role::Client, [8; 16], None),
            Err(MediaError::AlreadyIssued)
        ));
        assert!(matches!(
            issuer.take(Role::Intermediary, [8; 16], Some([9; 16])),
            Err(MediaError::AlreadyIssued)
        ));
        let (mut tx, _) = client.split().unwrap();
        let (_, mut rx) = server.split().unwrap();
        let wire = tx.seal_next(FrameKind::Data, b"owned").unwrap();
        assert!(matches!(rx.open(&wire), Ok(ReceivedFrame::Fresh(_))));
        issuer.cancel([8; 16]).unwrap();
        assert!(matches!(
            issuer.take(Role::Client, [8; 16], None),
            Err(MediaError::Descriptor)
        ));
        assert_eq!(reserve(), Err(MediaError::AlreadyIssued));
    }

    #[test]
    fn issuer_reconnect_uses_new_key_even_if_session_id_reused_after_expiry() {
        let issuer = MediaIssuer::new(1).unwrap();
        let reserve = || {
            issuer.reserve(
                [8; 16],
                [9; 16],
                "room_1".into(),
                "client_1".into(),
                "server_1".into(),
                Instant::now() + Duration::from_secs(20),
            )
        };
        reserve().unwrap();
        let (mut first_tx, _) = issuer
            .take(Role::Client, [8; 16], None)
            .unwrap()
            .split()
            .unwrap();
        let first = first_tx.seal_next(FrameKind::Data, b"same").unwrap();
        issuer
            .state
            .lock()
            .unwrap()
            .slots
            .get_mut(&[8; 16])
            .unwrap()
            .expires = Instant::now() - Duration::from_secs(1);
        reserve().unwrap();
        let (mut second_tx, _) = issuer
            .take(Role::Client, [8; 16], None)
            .unwrap()
            .split()
            .unwrap();
        let second = second_tx.seal_next(FrameKind::Data, b"same").unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn issuer_cancel_blocks_unissued_roles_and_preserves_tombstones() {
        let issuer = MediaIssuer::new(2).unwrap();
        let expires = Instant::now() + Duration::from_secs(20);
        issuer
            .reserve(
                [8; 16],
                [9; 16],
                "room_1".into(),
                "client_1".into(),
                "server_1".into(),
                expires,
            )
            .unwrap();
        issuer.cancel([8; 16]).unwrap();
        assert!(matches!(
            issuer.take(Role::Client, [8; 16], None),
            Err(MediaError::Descriptor)
        ));
        assert!(matches!(
            issuer.take(Role::Intermediary, [8; 16], Some([9; 16])),
            Err(MediaError::Descriptor)
        ));
        assert_eq!(
            issuer.reserve(
                [8; 16],
                [9; 16],
                "room_1".into(),
                "client_1".into(),
                "server_1".into(),
                expires,
            ),
            Err(MediaError::AlreadyIssued)
        );

        issuer
            .reserve(
                [10; 16],
                [11; 16],
                "room_2".into(),
                "client_2".into(),
                "server_2".into(),
                expires,
            )
            .unwrap();
        let _client = issuer.take(Role::Client, [10; 16], None).unwrap();
        issuer.cancel([10; 16]).unwrap();
        assert!(matches!(
            issuer.take(Role::Intermediary, [10; 16], Some([11; 16])),
            Err(MediaError::Descriptor)
        ));
        // If take wins the mutex before cancel, its descriptor remains valid
        // until expiry; cancellation cannot retract an already issued key.
    }

    #[test]
    fn new_broker_master_changes_reissued_session_ciphertext() {
        let first = MediaIssuer::new(1).unwrap();
        let second = MediaIssuer::new(1).unwrap();
        for issuer in [&first, &second] {
            issuer
                .reserve(
                    [8; 16],
                    [9; 16],
                    "room_1".into(),
                    "client".into(),
                    "intermediary".into(),
                    Instant::now() + Duration::from_secs(20),
                )
                .unwrap();
        }
        let (mut first_tx, _) = first
            .take(Role::Client, [8; 16], None)
            .unwrap()
            .split()
            .unwrap();
        let (mut second_tx, _) = second
            .take(Role::Client, [8; 16], None)
            .unwrap()
            .split()
            .unwrap();
        assert_ne!(
            first_tx.seal_next(FrameKind::Data, b"same").unwrap(),
            second_tx.seal_next(FrameKind::Data, b"same").unwrap(),
        );
    }

    fn pair() -> (SendCodec, ReceiveCodec, SendCodec, ReceiveCodec) {
        let (client_tx, client_rx) = session(Role::Client, [9; 32]).split().unwrap();
        let (server_tx, server_rx) = session(Role::Intermediary, [9; 32]).split().unwrap();
        (client_tx, server_rx, server_tx, client_rx)
    }

    fn seal(tx: &mut SendCodec, exchange: &mut CarrierExchange, outgoing: Outgoing) -> [u8; WIRE] {
        tx.set_ack(exchange.ack_stamp());
        let wire = match outgoing {
            Outgoing::Data(bytes) => tx.seal_next(FrameKind::Data, &bytes).unwrap(),
            Outgoing::Fin => tx.seal_next(FrameKind::Fin, &[]).unwrap(),
            Outgoing::Ack => tx.seal_next(FrameKind::Ack, &[]).unwrap(),
            Outgoing::FinAck => tx.seal_next(FrameKind::FinAck, &[]).unwrap(),
        };
        exchange.bind_wire(wire, Instant::now()).unwrap();
        wire
    }

    fn accept(rx: &mut ReceiveCodec, exchange: &mut CarrierExchange, wire: &[u8; WIRE]) {
        match rx.open(wire).unwrap() {
            ReceivedFrame::Fresh(frame) => exchange.observe(frame).unwrap(),
            ReceivedFrame::Duplicate { kind, .. } => exchange.note_duplicate(kind),
            ReceivedFrame::Stale => {}
        }
    }

    #[test]
    fn window_reorders_a_loss_and_keeps_a_bounded_buffer() {
        let (mut client_tx, mut server_rx, mut server_tx, mut client_rx) = pair();
        let mut client = CarrierExchange::new();
        let mut server = CarrierExchange::new();
        let payload: Vec<u8> = (0..MAX_PLAIN * 3 + 7).map(|n| (n % 251) as u8).collect();
        let mut wires = Vec::new();
        let mut offset = 0;
        while offset < payload.len() {
            let space = client.outbound_space();
            if space == 0 {
                let outgoing = client.next_outgoing(MAX_PLAIN).unwrap();
                wires.push(seal(&mut client_tx, &mut client, outgoing));
                continue;
            }
            let n = space.min(payload.len() - offset);
            client.push_outbound(&payload[offset..offset + n]);
            offset += n;
        }
        client.close_outbound();
        while let Some(outgoing) = client.next_outgoing(MAX_PLAIN) {
            wires.push(seal(&mut client_tx, &mut client, outgoing));
        }
        assert_eq!(wires.len(), 5); // 4 data frames (one short) + FIN
        assert!(client.pending.len() <= SEND_WINDOW);

        // Reorder, and drop the second data frame. Bytes stop at the gap.
        accept(&mut server_rx, &mut server, &wires[2]);
        assert!(server.take_deliver().is_empty());
        accept(&mut server_rx, &mut server, &wires[0]);
        assert_eq!(server.take_deliver(), payload[..MAX_PLAIN]);
        accept(&mut server_rx, &mut server, &wires[3]);
        accept(&mut server_rx, &mut server, &wires[4]);
        assert!(!server.poll_inbound_fin());
        assert!(server.buffered_len() <= SEND_WINDOW);
        assert!(server.buffered_len() >= 1);

        // The stamp retires every received sequence. The oldest remaining
        // frame is the one that was lost, and resending that same wire fills it.
        server_tx.set_ack(server.ack_stamp());
        let ack = server_tx.seal_next(FrameKind::Ack, &[]).unwrap();
        accept(&mut client_rx, &mut client, &ack);
        assert!(client.take_deliver().is_empty());
        let later = Instant::now() + RETRANSMIT_AFTER;
        let recovered = client.retransmit(later).unwrap().unwrap();
        assert_eq!(recovered, wires[1]);
        accept(&mut server_rx, &mut server, &recovered);
        assert_eq!(server.take_deliver(), payload[MAX_PLAIN..]);
        assert!(server.poll_inbound_fin());
        assert_eq!(server.buffered_len(), 0);
        // A second copy is a duplicate, not a second delivery.
        accept(&mut server_rx, &mut server, &recovered);
        assert!(server.take_deliver().is_empty());
    }

    #[test]
    fn reorder_buffer_rejects_a_frame_past_the_window() {
        let (mut tx, mut rx, _, _) = pair();
        let mut server = CarrierExchange::new();
        tx.next_reliable = SEND_WINDOW as u32;
        let wire = tx.seal_next(FrameKind::Data, b"past-window").unwrap();
        let ReceivedFrame::Fresh(frame) = rx.open(&wire).unwrap() else {
            panic!("authenticated frame");
        };
        assert!(matches!(server.observe(frame), Err(MediaError::Capacity)));
        assert_eq!(server.buffered_len(), 0);
        assert!(server.take_deliver().is_empty());
    }

    #[test]
    fn service_frames_deliver_no_bytes_and_fin_completes_after_the_gap() {
        let (mut client_tx, mut server_rx, mut server_tx, mut client_rx) = pair();
        let mut client = CarrierExchange::new();
        let mut server = CarrierExchange::new();
        client.push_outbound(b"payload");
        client.close_outbound();
        let data_out = client.next_outgoing(MAX_PLAIN).unwrap();
        let data = seal(&mut client_tx, &mut client, data_out);
        let fin_out = client.next_outgoing(MAX_PLAIN).unwrap();
        let fin = seal(&mut client_tx, &mut client, fin_out);
        client_tx.set_ack(AckStamp::NONE);
        let keepalive = client_tx.seal_next(FrameKind::KeepAlive, &[]).unwrap();
        accept(&mut server_rx, &mut server, &keepalive);
        assert!(server.take_deliver().is_empty());
        assert!(!server.poll_inbound_fin());
        accept(&mut server_rx, &mut server, &data);
        assert_eq!(server.take_deliver(), b"payload");
        accept(&mut server_rx, &mut server, &fin);
        assert!(server.poll_inbound_fin());
        assert!(server.take_deliver().is_empty());

        server.close_outbound();
        let server_fin_out = server.next_outgoing(MAX_PLAIN).unwrap();
        let server_fin = seal(&mut server_tx, &mut server, server_fin_out);
        accept(&mut client_rx, &mut client, &server_fin);
        assert!(client.poll_inbound_fin());
        assert!(client.take_deliver().is_empty());
        // The server FIN carries the cumulative stamp, so the client's FIN is
        // covered without a separate stop-and-wait acknowledgement. The client
        // still owes the server an acknowledgement of that FIN; leaving now
        // would leave the server retransmitting into a closed session.
        assert!(!client.is_complete());
        assert!(!server.is_complete());
        let fin_ack_out = client.next_outgoing(MAX_PLAIN).unwrap();
        assert!(matches!(fin_ack_out, Outgoing::FinAck));
        let fin_ack = seal(&mut client_tx, &mut client, fin_ack_out);
        assert!(client.is_complete());
        accept(&mut server_rx, &mut server, &fin_ack);
        assert!(server.is_complete());
    }

    /// One lost frame while the window is full. Selective acknowledgements
    /// retire the frames after the hole, but the receiver still buffers them,
    /// so the sender must not run past the oldest unacknowledged sequence.
    /// Before, it counted only unacknowledged frames, sent sequence 8 while
    /// 0 was missing, and the receiver ended the session (`Capacity`).
    #[test]
    fn a_hole_at_the_window_base_holds_the_sender_until_it_is_filled() {
        let (mut client_tx, mut server_rx, mut server_tx, mut client_rx) = pair();
        let mut client = CarrierExchange::new();
        let mut server = CarrierExchange::new();
        let payload: Vec<u8> = (0..MAX_PLAIN * (SEND_WINDOW + 4))
            .map(|n| (n % 241) as u8)
            .collect();
        let mut offset = 0;
        let mut wires = Vec::new();
        let fill = |client: &mut CarrierExchange, offset: &mut usize| {
            while *offset < payload.len() && client.outbound_space() > 0 {
                let n = client.outbound_space().min(payload.len() - *offset);
                client.push_outbound(&payload[*offset..*offset + n]);
                *offset += n;
            }
        };
        // A full window, sequences 0..8. Sequence 0 is lost.
        loop {
            fill(&mut client, &mut offset);
            let Some(outgoing) = client.next_outgoing(MAX_PLAIN) else {
                break;
            };
            wires.push(seal(&mut client_tx, &mut client, outgoing));
        }
        assert_eq!(wires.len(), SEND_WINDOW);
        for wire in &wires[1..] {
            accept(&mut server_rx, &mut server, wire);
        }
        assert!(server.take_deliver().is_empty());
        assert_eq!(server.buffered_len(), SEND_WINDOW - 1);
        server_tx.set_ack(server.ack_stamp());
        let ack = server_tx.seal_next(FrameKind::Ack, &[]).unwrap();
        accept(&mut client_rx, &mut client, &ack);
        // Seven frames are selectively acknowledged; only 0 is unacknowledged.
        assert!(client.has_pending());
        fill(&mut client, &mut offset);
        assert!(
            client.next_outgoing(MAX_PLAIN).is_none(),
            "a frame past the receiver's reorder span was released"
        );
        // Whatever the sender does now, the receiver never refuses a frame.
        let refill = client
            .retransmit(Instant::now() + RETRANSMIT_AFTER)
            .unwrap()
            .unwrap();
        assert_eq!(refill, wires[0]);
        accept(&mut server_rx, &mut server, &refill);
        assert_eq!(server.take_deliver(), payload[..MAX_PLAIN * SEND_WINDOW]);
        server_tx.set_ack(server.ack_stamp());
        let ack = server_tx.seal_next(FrameKind::Ack, &[]).unwrap();
        accept(&mut client_rx, &mut client, &ack);
        assert!(!client.has_pending());
        let mut delivered = payload[..MAX_PLAIN * SEND_WINDOW].to_vec();
        loop {
            fill(&mut client, &mut offset);
            if offset == payload.len() {
                client.close_outbound();
            }
            let Some(outgoing) = client.next_outgoing(MAX_PLAIN) else {
                break;
            };
            let wire = seal(&mut client_tx, &mut client, outgoing);
            accept(&mut server_rx, &mut server, &wire);
            delivered.extend(server.take_deliver());
            server_tx.set_ack(server.ack_stamp());
            let ack = server_tx.seal_next(FrameKind::Ack, &[]).unwrap();
            accept(&mut client_rx, &mut client, &ack);
        }
        assert_eq!(delivered, payload);
        assert!(server.poll_inbound_fin());
    }

    #[test]
    fn whitening_repaints_a_retransmission_and_leaves_the_tail_flat() {
        let (mut client, _) = session(Role::Client, [3; 32]).split().unwrap();
        let (_, mut server) = session(Role::Intermediary, [3; 32]).split().unwrap();
        let wire = client.seal_next(FrameKind::Data, &[0xa5; 200]).unwrap();
        assert_eq!(significant_len(&wire), HEADER + 200 + TAG);
        let mut first = vec![0u8; LUMA_BYTES];
        let mut second = vec![0u8; LUMA_BYTES];
        PixelGrid::paint(&wire, 1, &mut first).unwrap();
        PixelGrid::paint(&wire, 2, &mut second).unwrap();
        assert_ne!(
            first, second,
            "a retransmission must be a different picture"
        );
        assert_eq!(PixelGrid::read(&first, FRAME_WIDTH).unwrap(), wire);
        assert_eq!(PixelGrid::read(&second, FRAME_WIDTH).unwrap(), wire);
        // Everything past the significant bytes is one flat area.
        let used_rows = ((GRID_PREFIX + significant_len(&wire)) * 8).div_ceil(CELLS_X) * CELL;
        assert!(first[used_rows * FRAME_WIDTH..]
            .iter()
            .all(|&y| y == LEVEL_LO));
        // A decoder with a padded stride reads the same wire.
        let stride = FRAME_WIDTH + 32;
        let mut padded = vec![0u8; stride * FRAME_HEIGHT];
        for row in 0..FRAME_HEIGHT {
            padded[row * stride..row * stride + FRAME_WIDTH]
                .copy_from_slice(&first[row * FRAME_WIDTH..(row + 1) * FRAME_WIDTH]);
        }
        let read = PixelGrid::read(&padded, stride).unwrap();
        assert!(matches!(
            server.open(&read).unwrap(),
            ReceivedFrame::Fresh(_)
        ));
        assert!(PixelGrid::read(&padded[..stride * 10], stride).is_err());
    }

    /// The grid CRC only filters codec damage. Anyone can paint a grid whose
    /// CRC holds, so a forged wire is read back and then refused by the AEAD;
    /// it is never a lost frame and never yields bytes.
    #[test]
    fn a_crc_valid_forged_grid_still_meets_the_aead() {
        let (mut client, _) = session(Role::Client, [3; 32]).split().unwrap();
        let (_, mut server) = session(Role::Intermediary, [3; 32]).split().unwrap();
        let mut wire = client.seal_next(FrameKind::Data, b"one frame").unwrap();
        wire[HEADER] ^= 0x01;
        let mut luma = vec![0u8; LUMA_BYTES];
        PixelGrid::paint(&wire, 0x1234, &mut luma).unwrap();
        let read = PixelGrid::read(&luma, FRAME_WIDTH).expect("a painted forgery passes the CRC");
        assert_eq!(read, wire);
        assert!(matches!(
            server.open(&read),
            Err(MediaError::Authentication)
        ));
    }

    #[test]
    fn standalone_ack_waits_one_slot_unless_the_peer_retransmits() {
        let (mut client_tx, mut server_rx, _, _) = pair();
        let mut client = CarrierExchange::new();
        let mut server = CarrierExchange::new();
        let mut wires = Vec::new();
        for chunk in [&b"one"[..], b"two", b"three"] {
            client.push_outbound(chunk);
            let out = client.next_outgoing(MAX_PLAIN).unwrap();
            wires.push(seal(&mut client_tx, &mut client, out));
        }
        accept(&mut server_rx, &mut server, &wires[0]);
        // One frame owed: the first slot sends no stand-alone ack...
        assert!(server.next_outgoing(MAX_PLAIN).is_none());
        // ...the next slot does.
        assert!(matches!(
            server.next_outgoing(MAX_PLAIN),
            Some(Outgoing::Ack)
        ));
        // Two frames owed: acknowledge in the first slot.
        accept(&mut server_rx, &mut server, &wires[1]);
        accept(&mut server_rx, &mut server, &wires[2]);
        assert!(matches!(
            server.next_outgoing(MAX_PLAIN),
            Some(Outgoing::Ack)
        ));
        // A retransmitted duplicate means the peer is waiting: no delay.
        accept(&mut server_rx, &mut server, &wires[2]);
        assert!(matches!(
            server.next_outgoing(MAX_PLAIN),
            Some(Outgoing::Ack)
        ));
        assert!(server.next_outgoing(MAX_PLAIN).is_none());
        // A data frame carries the stamp, so no ack follows it.
        accept(&mut server_rx, &mut server, &{
            client.push_outbound(b"four");
            let out = client.next_outgoing(MAX_PLAIN).unwrap();
            seal(&mut client_tx, &mut client, out)
        });
        server.push_outbound(b"reply");
        assert!(matches!(
            server.next_outgoing(MAX_PLAIN),
            Some(Outgoing::Data(_))
        ));
        assert!(server.next_outgoing(0).is_none());
        assert_eq!(server.take_deliver(), b"onetwothreefour");
    }

    /// The measured cost of the grid at the coarsest VP8 quantiser (see
    /// `sfu_vp8`), with ±4 % noise; fillers land within ±15 % of target.
    fn mock_encoded(
        rng: &mut rand::rngs::StdRng,
        significant: Option<usize>,
        filler: usize,
    ) -> usize {
        use rand::Rng;
        match significant {
            Some(len) => ((1_420.0 + 3.92 * len as f64) * rng.gen_range(0.96..1.04)) as usize,
            None => (filler as f64 * rng.gen_range(0.85..1.15)) as usize,
        }
    }

    struct SimSide {
        tx: SendCodec,
        rx: ReceiveCodec,
        ex: CarrierExchange,
        shaper: CallShaper,
        /// (time, kind, encoded bytes)
        log: Vec<(Instant, &'static str, usize)>,
    }

    impl SimSide {
        fn new(role: Role, now: Instant, seed: u64) -> Self {
            let (tx, rx) = session(role, [9; 32]).split().unwrap();
            Self {
                tx,
                rx,
                ex: CarrierExchange::new(),
                shaper: CallShaper::with_rng(now, rand::SeedableRng::seed_from_u64(seed)),
                log: Vec::new(),
            }
        }

        fn slot(&mut self, now: Instant, rng: &mut rand::rngs::StdRng) -> Option<[u8; WIRE]> {
            let slot = self.shaper.plan(&mut self.ex, now).unwrap();
            assert!(slot.duration >= Duration::from_millis(50));
            assert!(slot.duration <= Duration::from_millis(84));
            let (kind, wire, filler) = match slot.action {
                SlotAction::Retransmit(wire) => ("retransmit", Some(*wire), 0),
                SlotAction::Send(out) => {
                    self.tx.set_ack(self.ex.ack_stamp());
                    let (kind, wire) = match out {
                        Outgoing::Data(bytes) => {
                            ("data", self.tx.seal_next(FrameKind::Data, &bytes).unwrap())
                        }
                        Outgoing::Fin => ("fin", self.tx.seal_next(FrameKind::Fin, &[]).unwrap()),
                        Outgoing::Ack => ("ack", self.tx.seal_next(FrameKind::Ack, &[]).unwrap()),
                        Outgoing::FinAck => {
                            ("finack", self.tx.seal_next(FrameKind::FinAck, &[]).unwrap())
                        }
                    };
                    self.ex.bind_wire(wire, now).unwrap();
                    (kind, Some(wire), 0)
                }
                SlotAction::KeepAlive => {
                    self.tx.set_ack(self.ex.ack_stamp());
                    let wire = self.tx.seal_next(FrameKind::KeepAlive, &[]).unwrap();
                    self.ex.stamp_sent();
                    ("keepalive", Some(wire), 0)
                }
                SlotAction::Filler(target) => {
                    assert!((600..=3_000).contains(&target));
                    ("filler", None, target)
                }
            };
            let significant = wire.as_ref().map(significant_len);
            let size = mock_encoded(rng, significant, filler);
            self.shaper.record(now, size, significant);
            self.log.push((now, kind, size));
            wire
        }

        fn accept(&mut self, wire: &[u8; WIRE]) {
            accept(&mut self.rx, &mut self.ex, wire);
        }
    }

    /// Two video clocks joined by a 60 ms path. `payload` bytes go from
    /// the client to the server, which echoes them; then both close.
    fn simulate(payload: usize, idle: Duration, seed: u64) -> (SimSide, SimSide, Duration) {
        use rand::SeedableRng;
        let start = Instant::now();
        let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
        let mut sides = [
            SimSide::new(Role::Client, start, seed + 1),
            SimSide::new(Role::Intermediary, start, seed + 2),
        ];
        let data: Vec<u8> = (0..payload).map(|n| (n % 253) as u8).collect();
        let (mut written, mut echoed) = (0usize, Vec::new());
        let mut echo = std::collections::VecDeque::new();
        let mut server_fin = false;
        let mut path: Vec<(Instant, usize, [u8; WIRE])> = Vec::new();
        let mut now = start;
        let finish = loop {
            assert!(
                now < start + idle + Duration::from_secs(120),
                "simulation did not finish"
            );
            let next = [sides[0].shaper.next_slot(), sides[1].shaper.next_slot()]
                .into_iter()
                .chain(path.iter().map(|(at, _, _)| *at))
                .min()
                .unwrap();
            now = next.max(now);
            path.sort_by_key(|(at, _, _)| *at);
            while path.first().is_some_and(|(at, _, _)| *at <= now) {
                let (_, to, wire) = path.remove(0);
                sides[to].accept(&wire);
            }
            echoed.extend(sides[0].ex.take_deliver());
            echo.extend(sides[1].ex.take_deliver());
            server_fin |= sides[1].ex.poll_inbound_fin();
            let _ = sides[0].ex.poll_inbound_fin();
            if now >= start + idle {
                while written < payload && sides[0].ex.outbound_space() > 0 {
                    let n = sides[0].ex.outbound_space().min(payload - written);
                    sides[0].ex.push_outbound(&data[written..written + n]);
                    written += n;
                }
                if payload > 0 && echoed.len() == payload {
                    sides[0].ex.close_outbound();
                }
            }
            while !echo.is_empty() && sides[1].ex.outbound_space() > 0 {
                let n = sides[1].ex.outbound_space().min(echo.len());
                let chunk: Vec<u8> = echo.drain(..n).collect();
                sides[1].ex.push_outbound(&chunk);
            }
            if server_fin && echo.is_empty() {
                sides[1].ex.close_outbound();
            }
            for (index, side) in sides.iter_mut().enumerate() {
                if side.shaper.next_slot() <= now {
                    if let Some(wire) = side.slot(now, &mut rng) {
                        path.push((now + Duration::from_millis(60), 1 - index, wire));
                    }
                }
            }
            if payload == 0 && now >= start + idle {
                break now - start;
            }
            if payload > 0 && sides[0].ex.is_complete() && sides[1].ex.is_complete() {
                assert_eq!(echoed, data);
                break now - start - idle;
            }
        };
        let [client, server] = sides;
        (client, server, finish)
    }

    fn window_peak(log: &[(Instant, &'static str, usize)]) -> usize {
        log.iter()
            .map(|(end, _, _)| {
                log.iter()
                    .filter(|(at, _, _)| {
                        at <= end && end.duration_since(*at) < Duration::from_secs(1)
                    })
                    .map(|(_, _, size)| size)
                    .sum::<usize>()
            })
            .max()
            .unwrap()
    }

    /// Before the shaper, every data frame was a full 4 KB grid sent back to
    /// back: about 2.6 Mbit/s of near-identical 20-23 KB keyframes.
    #[test]
    fn bulk_echo_stays_inside_a_540p_call_envelope() {
        let (client, server, took) = simulate(400_000, Duration::ZERO, 11);
        for side in [&client, &server] {
            assert!(
                window_peak(&side.log) <= CAP_BYTES,
                "a one-second window exceeded the cap"
            );
            let busy: Vec<_> = side
                .log
                .iter()
                .filter(|(_, kind, _)| *kind == "data")
                .collect();
            let sizes: Vec<f64> = busy.iter().map(|(_, _, size)| *size as f64).collect();
            let mean = sizes.iter().sum::<f64>() / sizes.len() as f64;
            let sd =
                (sizes.iter().map(|s| (s - mean).powi(2)).sum::<f64>() / sizes.len() as f64).sqrt();
            assert!(
                (7_000.0..=11_700.0).contains(&mean),
                "mean data frame {mean}"
            );
            assert!(
                sd / mean > 0.05,
                "data frames too uniform: cv {}",
                sd / mean
            );
            let mut counts = std::collections::HashMap::new();
            for (_, _, size) in &busy {
                *counts.entry(*size).or_insert(0usize) += 1;
            }
            assert!(counts.values().all(|&n| n * 20 < busy.len()));
            let seconds = took.as_secs_f64();
            let bits: usize = side.log.iter().map(|(_, _, size)| size * 8).sum();
            let mbit = bits as f64 / seconds / 1e6;
            assert!((0.8..=1.45).contains(&mbit), "mean {mbit} Mbit/s");
            let frames = side.log.len() as f64 / seconds;
            assert!((14.0..=15.5).contains(&frames), "{frames} frames/s");
        }
        // Each direction moves the payload at what the cap leaves.
        let rate = 400_000.0 / took.as_secs_f64();
        assert!((24_000.0..=40_000.0).contains(&rate), "{rate} B/s each way");
    }

    #[test]
    fn idle_video_keeps_fifteen_jittered_frames_a_second() {
        let (client, server, _) = simulate(0, Duration::from_secs(20), 23);
        for side in [&client, &server] {
            let log = &side.log;
            assert_eq!(log[0].1, "keepalive", "the first frame is a keyframe");
            let per_second = log.len() as f64 / 20.0;
            assert!((14.8..=15.2).contains(&per_second), "{per_second} frames/s");
            let gaps: Vec<f64> = log
                .windows(2)
                .map(|w| w[1].0.duration_since(w[0].0).as_secs_f64() * 1e3)
                .collect();
            assert!(gaps.iter().all(|gap| (58.6..=74.7).contains(gap)));
            let distinct: std::collections::HashSet<u64> =
                gaps.iter().map(|gap| (gap * 10.0) as u64).collect();
            assert!(distinct.len() > 20, "frame timing is not exactly periodic");
            let keepalives: Vec<Instant> = log
                .iter()
                .filter(|(_, kind, _)| *kind == "keepalive")
                .map(|(at, _, _)| *at)
                .collect();
            assert!((3..=11).contains(&keepalives.len()));
            for pair in keepalives.windows(2) {
                let gap = pair[1].duration_since(pair[0]);
                assert!(gap >= Duration::from_secs(2) && gap <= Duration::from_millis(6_080));
            }
            let fillers: Vec<usize> = log
                .iter()
                .filter(|(_, kind, _)| *kind == "filler")
                .map(|(_, _, size)| *size)
                .collect();
            assert!(fillers.len() > 280);
            let mean = fillers.iter().sum::<usize>() as f64 / fillers.len() as f64;
            assert!(
                (1_100.0..=1_900.0).contains(&mean),
                "idle frame mean {mean}"
            );
            assert!(log
                .iter()
                .all(|(_, kind, _)| matches!(*kind, "filler" | "keepalive")));
        }
    }

    #[test]
    fn retransmission_waits_for_window_budget_but_is_never_lost() {
        let start = Instant::now();
        let mut shaper = CallShaper::with_rng(start, rand::SeedableRng::seed_from_u64(5));
        let (mut tx, _, _, _) = pair();
        let mut exchange = CarrierExchange::new();
        exchange.push_outbound(&[7u8; MAX_PLAIN]);
        let Outgoing::Data(bytes) = exchange.next_outgoing(MAX_PLAIN).unwrap() else {
            panic!("data frame");
        };
        let wire = tx.seal_next(FrameKind::Data, &bytes).unwrap();
        exchange.bind_wire(wire, start).unwrap();
        // A keyframe went out, then the second used almost all of the cap.
        shaper.record(start, 1_400, Some(40));
        shaper.record(start, CAP_BYTES - SMALL_RESERVE - 2_000, None);
        let later = start + RETRANSMIT_AFTER;
        let slot = shaper.plan(&mut exchange, later).unwrap();
        let SlotAction::Filler(filler) = slot.action else {
            panic!("no room for the retransmission yet");
        };
        assert!(filler <= SMALL_RESERVE + 2_000);
        shaper.record(later, filler, None);
        assert!(exchange.retransmit_due(later));
        let after = start + Duration::from_millis(1_001);
        let slot = shaper.plan(&mut exchange, after).unwrap();
        let SlotAction::Retransmit(again) = slot.action else {
            panic!("the retransmission goes out once the window has room");
        };
        assert_eq!(*again, wire);
    }

    /// Each frame has its own timer. A frame sent just now is not resent
    /// because an older one expired; that older one is resent once per
    /// expiry, and the fourth expiry ends the session.
    #[test]
    fn retransmission_follows_each_frame_timer() {
        let (mut client_tx, _, _, _) = pair();
        let mut client = CarrierExchange::new();
        client.push_outbound(&[1u8; MAX_PLAIN]);
        let first_out = client.next_outgoing(MAX_PLAIN).unwrap();
        client_tx.set_ack(client.ack_stamp());
        let Outgoing::Data(bytes) = first_out else {
            panic!("data frame");
        };
        let start = Instant::now();
        let first = client_tx.seal_next(FrameKind::Data, &bytes).unwrap();
        client.bind_wire(first, start).unwrap();
        client.push_outbound(&[2u8; MAX_PLAIN]);
        let Outgoing::Data(bytes) = client.next_outgoing(MAX_PLAIN).unwrap() else {
            panic!("data frame");
        };
        let second_at = start + RETRANSMIT_AFTER - Duration::from_millis(10);
        let second = client_tx.seal_next(FrameKind::Data, &bytes).unwrap();
        client.bind_wire(second, second_at).unwrap();

        assert!(!client.retransmit_due(start + Duration::from_millis(299)));
        assert_eq!(client.next_retransmit_at(), Some(start + RETRANSMIT_AFTER));
        let at = start + RETRANSMIT_AFTER;
        assert!(client.retransmit_due(at));
        assert_eq!(client.retransmit(at).unwrap(), Some(first));
        // The second frame's own timer has 290 ms left; nothing else is due.
        assert!(!client.retransmit_due(at));
        assert_eq!(client.retransmit(at).unwrap(), None);
        assert_eq!(
            client.next_retransmit_at(),
            Some(second_at + RETRANSMIT_AFTER)
        );
        let mut now = at;
        for _ in 0..2 {
            now += RETRANSMIT_AFTER;
            while client.retransmit(now).unwrap().is_some() {}
        }
        now += RETRANSMIT_AFTER;
        assert!(matches!(client.retransmit(now), Err(MediaError::Frame)));
    }

    /// Client frame builder for the SFU carrier: the luma paint of a full
    /// wire, against the D6 per-cell reference, and the grid read. VP8
    /// encoding is a separate step and is not included.
    #[test]
    #[ignore = "loopback carrier throughput bench"]
    fn sfu_pixel_bench() {
        let mut wire = [0xA5u8; WIRE];
        wire[5..7].copy_from_slice(&((WIRE - HEADER) as u16).to_be_bytes());
        let mut luma = vec![0u8; LUMA_BYTES];
        const FRAMES: usize = 200;
        let bytes = FRAMES * WIRE;
        let report = |kind: &str, elapsed: Duration| {
            let us = elapsed.as_micros().max(1);
            println!(
                "carrier=sfu-pixel kind={kind} bytes={bytes} elapsed_us={us} bytes_per_sec={} frames={FRAMES}",
                (bytes as u128) * 1_000_000 / us
            );
        };
        reference_paint(&wire, 1, &mut luma);
        let started = Instant::now();
        for seed in 0..FRAMES as u16 {
            reference_paint(&wire, seed, &mut luma);
        }
        report("paint-reference", started.elapsed());
        PixelGrid::paint(&wire, 1, &mut luma).unwrap();
        let started = Instant::now();
        for seed in 0..FRAMES as u16 {
            PixelGrid::paint(&wire, seed, &mut luma).unwrap();
        }
        report("paint", started.elapsed());
        let started = Instant::now();
        for _ in 0..FRAMES {
            assert_eq!(PixelGrid::read(&luma, FRAME_WIDTH).unwrap(), wire);
        }
        report("read", started.elapsed());
    }
}

#[cfg(test)]
#[path = "sfu_media_fuzz.rs"]
mod parser_fuzz;
