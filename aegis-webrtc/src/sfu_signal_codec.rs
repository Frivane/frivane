//! Bounded protobuf walks for LiveKit SignalResponse fields that protocol 15
//! may add. This module binds room identity but does not open media or change the
//! request line: callers send `protocol=15`.

use crate::{Error, Result};

/// Two ICE transports (up to 128 candidate/final events) plus publication,
/// subscription and protocol-15 notices; the absolute negotiation deadline
/// still bounds this work, and each message retains its byte limit.
pub const MAX_NEGOTIATION_SIGNALS: usize = 256;
/// At most 300 s of media: room/quality/status updates for both participants
/// can arrive every 2 s (~300 notices), with headroom for bursts and responses.
/// This is a session-total cap, not a renewable grant or an unbounded stream.
pub const MAX_READY_NOTICES: usize = 2048;

/// Room identity from an authenticated Join. A deferred SID is not readiness:
/// only a later RoomUpdate for this exact name can complete the binding.
pub struct RoomBinding {
    name: String,
    sid: Option<String>,
}

pub struct RoomUpdate {
    sid: String,
    name: String,
}

impl RoomBinding {
    pub fn new(name: &str, sid: &str) -> Result<Self> {
        if name.is_empty() || name.len() > 256 || (!sid.is_empty() && !room_sid(sid)) {
            return Err(Error::Signaling);
        }
        Ok(Self {
            name: name.to_owned(),
            sid: (!sid.is_empty()).then(|| sid.to_owned()),
        })
    }

    pub fn is_bound(&self) -> bool {
        self.sid.is_some()
    }

    pub fn observe(&mut self, update: RoomUpdate) -> Result<()> {
        if update.name != self.name {
            return Err(Error::Signaling);
        }
        // Protocol 15 may omit the asynchronously assigned SID. An update for
        // our exact room name is harmless, but cannot bind or erase authority.
        if update.sid.is_empty() {
            return Ok(());
        }
        if self.sid.as_ref().is_some_and(|sid| sid != &update.sid) {
            return Err(Error::Signaling);
        }
        self.sid = Some(update.sid);
        Ok(())
    }
}

fn room_sid(sid: &str) -> bool {
    !sid.is_empty()
        && sid.len() <= 96
        && sid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// LiveKit 1.13.9 / protocol a935cd67: RoomUpdate.room = 1;
/// Room.sid = 1, Room.name = 2. Metadata is ignored, never room authority.
/// Critical duplicates, wrong wire types and truncated fields fail. A missing
/// or empty proto3 SID is deferred; only a nonempty SID can complete binding.
pub fn parse_room_update(payload: &[u8]) -> Result<RoomUpdate> {
    if payload.len() > 64 * 1024 {
        return Err(Error::Signaling);
    }
    let mut index = 0;
    let mut room = None;
    while index < payload.len() {
        let (field, wire) = protobuf_key(payload, &mut index)?;
        if field == 1 {
            if wire != 2 || room.is_some() {
                return Err(Error::Signaling);
            }
            room = Some(protobuf_bytes(payload, &mut index)?);
        } else {
            skip_protobuf_field(payload, &mut index, wire)?;
        }
    }
    let room = room.ok_or(Error::Signaling)?;
    let mut index = 0;
    let mut sid = None;
    let mut name = None;
    while index < room.len() {
        let (field, wire) = protobuf_key(room, &mut index)?;
        match field {
            1 | 2 => {
                let slot = if field == 1 { &mut sid } else { &mut name };
                if wire != 2 || slot.is_some() {
                    return Err(Error::Signaling);
                }
                *slot = Some(
                    std::str::from_utf8(protobuf_bytes(room, &mut index)?)
                        .map_err(|_| Error::Signaling)?,
                );
            }
            _ => skip_protobuf_field(room, &mut index, wire)?,
        }
    }
    let sid = sid.unwrap_or_default();
    let name = name.ok_or(Error::Signaling)?;
    if (!sid.is_empty() && !room_sid(sid)) || name.is_empty() || name.len() > 256 {
        return Err(Error::Signaling);
    }
    Ok(RoomUpdate {
        sid: sid.to_owned(),
        name: name.to_owned(),
    })
}

fn protobuf_bytes<'a>(payload: &'a [u8], index: &mut usize) -> Result<&'a [u8]> {
    let len = protobuf_u32(payload, index)? as usize;
    let end = index
        .checked_add(len)
        .filter(|end| *end <= payload.len())
        .ok_or(Error::Signaling)?;
    let bytes = &payload[*index..end];
    *index = end;
    Ok(bytes)
}

fn skip_protobuf_field(payload: &[u8], index: &mut usize, wire: u32) -> Result<()> {
    match wire {
        0 if skip_protobuf_uint64(payload, index) => Ok(()),
        1 => skip_protobuf_fixed(payload, index, 8),
        2 => skip_protobuf_bytes(payload, index),
        5 => skip_protobuf_fixed(payload, index, 4),
        _ => Err(Error::Signaling),
    }
}

/// LeaveRequest is a terminal disconnect only while its action stays
/// DISCONNECT (0) and `can_reconnect` is false. Extra fields, including
/// regions, are skipped when the protobuf is well formed. Their values are
/// not stored and do not start a resume, a reconnect, or a region move.
/// A non-zero action, a reconnect hint, a duplicate known field, or a
/// truncated body is a refusal.
pub fn require_terminal_leave(payload: &[u8]) -> Result<()> {
    let mut index = 0usize;
    let mut seen = 0u8;
    let mut can_reconnect = false;
    let mut action = 0u32;
    while index < payload.len() {
        let (field, wire) = protobuf_key(payload, &mut index)?;
        match (field, wire) {
            (1..=3, 0) => {
                let bit = match field {
                    1 => 1u8,
                    2 => 2,
                    _ => 4,
                };
                if seen & bit != 0 {
                    return Err(Error::Signaling);
                }
                seen |= bit;
                let value = protobuf_u32(payload, &mut index)?;
                match field {
                    1 if value <= 1 => can_reconnect = value == 1,
                    2 if value <= 16 => {}
                    3 if value <= 2 => action = value,
                    _ => return Err(Error::Signaling),
                }
            }
            (1..=3, _) => return Err(Error::Signaling),
            (_, 0) => skip_protobuf_varint(payload, &mut index)?,
            (_, 1) => skip_protobuf_fixed(payload, &mut index, 8)?,
            (_, 2) => skip_protobuf_bytes(payload, &mut index)?,
            (_, 5) => skip_protobuf_fixed(payload, &mut index, 4)?,
            _ => return Err(Error::Signaling),
        }
    }
    if can_reconnect || action != 0 {
        return Err(Error::Signaling);
    }
    Ok(())
}

/// A protocol-15 notice whose body must not affect media. Empty is a valid
/// protobuf message. Anything larger than `max` or not well formed is refused.
/// The bytes are not retained.
pub fn require_ignored_protobuf(payload: &[u8], max: usize) -> Result<()> {
    if payload.len() > max || !protobuf_well_formed(payload) {
        return Err(Error::Signaling);
    }
    Ok(())
}

/// A notice body. Keys use the checked u32 reader. A wire-type-0 value is a
/// uint64: at most ten bytes, and the tenth byte is at most 1. A key that
/// does not fit in u32, or a longer varint, is not well formed.
pub(crate) fn protobuf_well_formed(payload: &[u8]) -> bool {
    let mut index = 0;
    while index < payload.len() {
        let Ok(key) = protobuf_u32(payload, &mut index) else {
            return false;
        };
        if key >> 3 == 0 {
            return false;
        }
        match key & 7 {
            0 => {
                if !skip_protobuf_uint64(payload, &mut index) {
                    return false;
                }
            }
            1 => {
                index = match index.checked_add(8) {
                    Some(next) if next <= payload.len() => next,
                    _ => return false,
                }
            }
            5 => {
                index = match index.checked_add(4) {
                    Some(next) if next <= payload.len() => next,
                    _ => return false,
                }
            }
            2 => {
                let mut size = 0usize;
                let mut size_shift = 0;
                loop {
                    let Some(byte) = payload.get(index) else {
                        return false;
                    };
                    index += 1;
                    size |= usize::from(byte & 0x7f) << size_shift;
                    if byte & 0x80 == 0 {
                        break;
                    }
                    size_shift += 7;
                    if size_shift > 21 {
                        return false;
                    }
                }
                index = match index.checked_add(size) {
                    Some(next) if next <= payload.len() => next,
                    _ => return false,
                };
            }
            _ => return false,
        }
    }
    index == payload.len()
}

fn protobuf_key(payload: &[u8], index: &mut usize) -> Result<(u32, u32)> {
    let key = protobuf_u32(payload, index)?;
    let field = key >> 3;
    if field == 0 {
        return Err(Error::Signaling);
    }
    Ok((field, key & 7))
}

fn protobuf_u32(payload: &[u8], index: &mut usize) -> Result<u32> {
    let mut value = 0u32;
    for shift in [0, 7, 14, 21, 28] {
        let byte = *payload.get(*index).ok_or(Error::Signaling)?;
        *index += 1;
        if shift == 28 && byte > 0x0f {
            return Err(Error::Signaling);
        }
        value |= u32::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            if shift != 0 && byte == 0 {
                return Err(Error::Signaling);
            }
            return Ok(value);
        }
    }
    Err(Error::Signaling)
}

/// Skip a protobuf uint64. Ten bytes is the maximum, and only the low bit of
/// the tenth byte is significant; a continuation there needs an eleventh byte.
fn skip_protobuf_uint64(payload: &[u8], index: &mut usize) -> bool {
    for position in 0..10 {
        let Some(byte) = payload.get(*index).copied() else {
            return false;
        };
        *index += 1;
        if byte & 0x80 == 0 {
            return position < 9 || byte <= 1;
        }
    }
    false
}

fn skip_protobuf_varint(payload: &[u8], index: &mut usize) -> Result<()> {
    let _ = protobuf_u32(payload, index)?;
    Ok(())
}

fn skip_protobuf_fixed(payload: &[u8], index: &mut usize, width: usize) -> Result<()> {
    let end = index.checked_add(width).ok_or(Error::Signaling)?;
    if end > payload.len() {
        return Err(Error::Signaling);
    }
    *index = end;
    Ok(())
}

fn skip_protobuf_bytes(payload: &[u8], index: &mut usize) -> Result<()> {
    let len = protobuf_u32(payload, index)?;
    let end = index
        .checked_add(usize::try_from(len).map_err(|_| Error::Signaling)?)
        .ok_or(Error::Signaling)?;
    if end > payload.len() {
        return Err(Error::Signaling);
    }
    *index = end;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn room_fixture(name: &str) -> Vec<u8> {
        let fixtures: std::collections::HashMap<String, String> =
            serde_json::from_str(include_str!("../fixtures/livekit-1.13.9-protocol15.json"))
                .unwrap();
        // All room fixture frames have a one-byte key and one-byte size.
        hex::decode(&fixtures[name]).unwrap()[2..].to_vec()
    }

    #[test]
    fn deferred_room_binds_once_and_rejects_foreign_or_rebound_updates() {
        for initial_sid in ["", "RM_fixture"] {
            let mut room = RoomBinding::new("room_a", initial_sid).unwrap();
            assert_eq!(room.is_bound(), !initial_sid.is_empty());
            assert!(room
                .observe(parse_room_update(&room_fixture("room_foreign")).unwrap())
                .is_err());
            assert_eq!(room.is_bound(), !initial_sid.is_empty());
            room.observe(parse_room_update(&room_fixture("room_update")).unwrap())
                .unwrap();
            assert!(room.is_bound());
            // Repeated same-room metadata updates are routine, not rebinds.
            room.observe(parse_room_update(&room_fixture("room_update")).unwrap())
                .unwrap();
            assert!(room
                .observe(parse_room_update(&room_fixture("room_rebound")).unwrap())
                .is_err());
        }
        assert!(RoomBinding::new("", "RM_fixture").is_err());
        assert!(RoomBinding::new("room_a", "RM bad").is_err());
    }

    #[test]
    fn empty_room_sid_is_deferred_and_never_erases_an_existing_binding() {
        // Proto3 omits a default SID, or may encode it as an empty string.
        for payload in [
            &[0x0a, 0x08, 0x12, 0x06, b'r', b'o', b'o', b'm', b'_', b'a'][..],
            &[
                0x0a, 0x0a, 0x0a, 0x00, 0x12, 0x06, b'r', b'o', b'o', b'm', b'_', b'a',
            ],
        ] {
            let mut deferred = RoomBinding::new("room_a", "").unwrap();
            deferred
                .observe(parse_room_update(payload).unwrap())
                .unwrap();
            assert!(!deferred.is_bound());
            let mut bound = RoomBinding::new("room_a", "RM_fixture").unwrap();
            bound.observe(parse_room_update(payload).unwrap()).unwrap();
            assert!(bound.is_bound());
            assert_eq!(bound.sid.as_deref(), Some("RM_fixture"));
            let mut foreign = RoomBinding::new("room_b", "RM_fixture").unwrap();
            assert!(foreign
                .observe(parse_room_update(payload).unwrap())
                .is_err());
        }
    }

    #[test]
    fn room_update_rejects_ambiguous_malformed_and_oversize_bodies() {
        let good = room_fixture("room_update");
        for end in 0..good.len() {
            assert!(parse_room_update(&good[..end]).is_err());
        }
        let mut duplicate_room = good.clone();
        duplicate_room.extend_from_slice(&good);
        assert!(parse_room_update(&duplicate_room).is_err());
        for byte in [b' ', 0xff] {
            let mut invalid_sid = good.clone();
            invalid_sid[4] = byte;
            assert!(parse_room_update(&invalid_sid).is_err());
        }
        for extra in [
            &[0x0a, 0x00][..],
            &[0x12, 0x00],
            &[0x08, 0x00],
            &[0x10, 0x00],
        ] {
            let mut duplicate = good.clone();
            duplicate[1] += extra.len() as u8;
            duplicate.extend_from_slice(extra);
            assert!(parse_room_update(&duplicate).is_err());
        }
        for bad in [
            &[0x08, 0x00][..],
            &[0x0a, 0x00],
            &[0x10, 0x00],
            &[0x0a, 0x02, 0x0a, 0x00],
        ] {
            assert!(parse_room_update(bad).is_err());
        }
        assert!(parse_room_update(&vec![0x08; 64 * 1024 + 1]).is_err());
        // Unknown room metadata remains forward-compatible, but must be whole.
        let mut metadata = good;
        metadata[1] += 3;
        metadata.extend_from_slice(&[0x3a, 0x01, b'x']);
        assert!(parse_room_update(&metadata).is_ok());
        metadata.pop();
        assert!(parse_room_update(&metadata).is_err());
    }

    #[test]
    fn terminal_leave_skips_extra_fields_and_refuses_a_resume() {
        assert!(require_terminal_leave(&[]).is_ok());
        assert!(require_terminal_leave(&[0x10, 0x03, 0x18, 0x00]).is_ok());
        // Field 4 varint and an empty length-delimited regions message.
        assert!(require_terminal_leave(&[0x20, 0x00]).is_ok());
        assert!(require_terminal_leave(&[0x22, 0x00]).is_ok());
        assert!(require_terminal_leave(&[0x22, 0x00, 0x18, 0x00]).is_ok());
        for payload in [
            &[0x08, 0x01][..],
            &[0x18, 0x01],
            &[0x18, 0x02],
            &[0x22, 0x00, 0x18, 0x01],
            &[0x18, 0x03],
            &[0x18, 0x01, 0x18, 0x00],
            &[0x18],
            &[0x18, 0x80, 0x00],
            &[0x20, 0x80, 0x00],
            &[0x10, 0x11],
            &[0x08, 0x02],
            &[0x0a],
        ] {
            assert!(
                require_terminal_leave(payload).is_err(),
                "accepted leave payload {payload:?}"
            );
        }
    }

    #[test]
    fn ignored_protobuf_is_typed_and_bounded() {
        assert!(require_ignored_protobuf(&[], 4096).is_ok());
        assert!(require_ignored_protobuf(&[0x08, 0x01], 4096).is_ok());
        assert!(require_ignored_protobuf(&[0x0a], 4096).is_err());
        assert!(require_ignored_protobuf(&[0x08], 4096).is_err());
        let mut at_limit = vec![0x0a, 0xfd, 0x1f];
        at_limit.extend(std::iter::repeat_n(b'a', 4093));
        assert_eq!(at_limit.len(), 4096);
        assert!(require_ignored_protobuf(&at_limit, 4096).is_ok());
        at_limit.push(b'a');
        at_limit[1] = 0xfe;
        assert!(require_ignored_protobuf(&at_limit, 4096).is_err());
        let mut garbage = [0u8; 64];
        for (index, byte) in garbage.iter_mut().enumerate() {
            *byte = index as u8;
        }
        let _ = require_terminal_leave(&garbage);
        let _ = require_ignored_protobuf(&garbage, 4096);
    }

    #[test]
    fn ignored_protobuf_rejects_an_overflowing_key_and_an_overlong_varint() {
        let mut long_varint = vec![0x08];
        long_varint.extend(std::iter::repeat_n(0x80, 10));
        long_varint.push(0x00);
        assert!(require_ignored_protobuf(&long_varint, 4096).is_err());
        assert!(require_ignored_protobuf(&[0x88, 0x80, 0x80, 0x80, 0x10, 0x00], 4096).is_err());
        // 2^32 fits in a uint64 and is not a u32. It stays a skipped value.
        assert!(require_ignored_protobuf(&[0x08, 0x80, 0x80, 0x80, 0x80, 0x10], 4096).is_ok());
        let mut ten_bytes = vec![0x08];
        ten_bytes.extend(std::iter::repeat_n(0x80, 9));
        ten_bytes.push(0x01);
        assert!(require_ignored_protobuf(&ten_bytes, 4096).is_ok());
        ten_bytes.pop();
        ten_bytes.push(0x02);
        assert!(require_ignored_protobuf(&ten_bytes, 4096).is_err());
    }
}
