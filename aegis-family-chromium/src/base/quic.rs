//! Chrome 157 transport parameters, written over the bytes quinn already encoded.
//!
//! quinn 0.11.18 always emits `active_connection_id_limit` 5 when connection
//! IDs are in use and adds `grease_quic_bit` plus draft `min_ack_delay`.
//! It has no field for
//! `version_information` (0x11) or Google's connection-options tag (0x3128,
//! `ORIGNOIP`). Those are the differences a live Chrome 157 Initial showed
//! on 2026-11-08. The enrolled client rewrites only the bytes it hands to
//! BoringSSL. The parameters removed here are ones Chrome does not send.
//! A rustls QUIC client never reaches this code.
//!
//! The datagram limit is Chrome's 65536. Stock quinn-proto 0.11.18 stored the
//! advertised value in a `u16` (`datagram_receive_buffer_size.min(u16::MAX)`),
//! so it could not say 65536. Vendored quinn-proto encodes
//! `min(buffer, 65536)`. The default receive buffer is 1_250_000, so the
//! connection parameter and this rewrite both say 65536. This rewrite still
//! writes 65536 when it reshapes the hello.
//!
//! `grease_quic_bit` (transport parameter `0x2ab2`) is stripped here and is
//! also turned off on the enrolled `EndpointConfig`. The flag, not this
//! rewrite, decides whether a later Initial, Handshake, or 1-RTT datagram
//! with the fixed bit clear is dropped. Outgoing packets still clear that
//! bit only when the peer sent `0x2ab2`.

use std::collections::BTreeSet;

use crate::chrome::ChromeProfile;

const ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
const VERSION_INFORMATION: u64 = 0x11;
const MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;
const GREASE_QUIC_BIT: u64 = 0x2ab2;
const GOOGLE_CONNECTION_OPTIONS: u64 = 0x3128;
/// Google's provisional `initial_rtt`. Quinn 0.11 does not emit it. Chrome's
/// fingerprint is the parameter's presence; the value is a per-connection
/// RTT. This rewrite does not invent one, and it does not strip one a
/// future stack already wrote.
const GOOGLE_INITIAL_RTT: u64 = 0x3127;
#[cfg(test)]
const NOT_SENT_BY_QUINN: &[u64] = &[GOOGLE_INITIAL_RTT];
const MIN_ACK_DELAY: u64 = 0xff04_de1b;

/// Chrome's `max_datagram_frame_size`, also what vendored quinn-proto encodes
/// when the receive buffer is at least this large.
#[cfg(test)]
const CHROME_MAX_DATAGRAM: u64 = 65_536;
const QUIC_VERSION_1: u32 = 0x0000_0001;

/// Reshape one client transport-parameter block into the Chrome 157 set.
///
/// The profile flow-control values, `initial_source_connection_id`, and
/// quinn's single grease parameter are kept. An empty source connection ID
/// stays empty: the endpoint generator, not this rewrite, chooses its length.
/// Parameter order is shuffled,
/// and `version_information` carries version 1 plus one grease version at a
/// random index. An invalid block is refused before BoringSSL can send a
/// ClientHello with unshaped Quinn parameters.
#[cfg(test)]
pub(crate) fn chrome_client_parameters(encoded: &[u8]) -> Result<Vec<u8>, &'static str> {
    chrome_client_parameters_for_profile(encoded, tests::chrome_stable(), true)
}

/// `keep_stack_flow_control` is true exactly when `profile` is the catalog's
/// stable entry: its flow-control values are then the ones quinn already
/// wrote. The catalog lives above this crate, so the caller decides.
pub fn chrome_client_parameters_for_profile(
    encoded: &[u8],
    profile: &ChromeProfile,
    keep_stack_flow_control: bool,
) -> Result<Vec<u8>, &'static str> {
    let mut params = parse(encoded).ok_or("invalid client QUIC transport parameters")?;
    if params.is_empty() {
        return Err("empty client QUIC transport parameters");
    }
    let recipe = &profile.quic.transport;
    if !recipe.has_complete_recipe() {
        return Err("unmeasured client QUIC transport recipe");
    }
    let source_cid_len = usize::from(recipe.source_connection_id_length.expect("complete recipe"));
    if params
        .iter()
        .find(|(id, _)| *id == 0x0f)
        .map(|(_, value)| value.len())
        != Some(source_cid_len)
    {
        return Err("client QUIC source CID contradicts selected recipe");
    }
    for (id, retain) in [
        (
            ACTIVE_CONNECTION_ID_LIMIT,
            recipe.retain_active_connection_id_limit,
        ),
        (MIN_ACK_DELAY, recipe.retain_min_ack_delay),
        (GREASE_QUIC_BIT, recipe.grease_quic_bit),
    ] {
        if retain == Some(true) && !params.iter().any(|(present, _)| *present == id) {
            return Err("client QUIC parameter required by selected recipe is absent");
        }
    }
    // The active Chrome 157 values are already present in quinn's block.
    // A future measured profile can override those values without inheriting
    // 157's flow-control fingerprint. The version-specific extras below remain
    // gated by the catalog selector until a second transport recipe is measured.
    let is_stable = keep_stack_flow_control;
    for (id, value) in [
        (0x01, profile.quic.transport.max_idle_timeout_ms),
        (0x04, profile.quic.transport.initial_max_data),
        (0x05, profile.quic.transport.initial_max_stream_data),
        (0x06, profile.quic.transport.initial_max_stream_data),
        (0x07, profile.quic.transport.initial_max_stream_data),
        (0x08, profile.quic.transport.initial_max_streams_bidi),
        (0x09, profile.quic.transport.initial_max_streams_uni),
        (0x0b, profile.quic.transport.max_ack_delay_ms),
    ] {
        if is_stable {
            continue;
        }
        match value {
            Some(value) => {
                let (_, existing) = params
                    .iter_mut()
                    .find(|(param_id, _)| *param_id == id)
                    .ok_or("client QUIC flow-control parameter absent")?;
                *existing = varint_bytes(value);
            }
            None if id == 0x0b => params.retain(|(param_id, _)| *param_id != id),
            None => return Err("unmeasured client QUIC flow-control recipe"),
        }
    }
    params.retain(|(id, _)| match *id {
        ACTIVE_CONNECTION_ID_LIMIT => recipe.retain_active_connection_id_limit == Some(true),
        GREASE_QUIC_BIT => recipe.grease_quic_bit == Some(true),
        MIN_ACK_DELAY => recipe.retain_min_ack_delay == Some(true),
        GOOGLE_INITIAL_RTT => recipe.retain_google_initial_rtt == Some(true),
        _ => true,
    });
    params.retain(|(id, _)| {
        !matches!(
            *id,
            MAX_DATAGRAM_FRAME_SIZE | VERSION_INFORMATION | GOOGLE_CONNECTION_OPTIONS
        )
    });
    let datagram = recipe.max_datagram_frame_size.expect("complete recipe");
    if datagram != 0 {
        params.push((MAX_DATAGRAM_FRAME_SIZE, varint_bytes(datagram)));
    }
    if recipe.version_information == Some(true) {
        params.push((
            VERSION_INFORMATION,
            version_information(recipe.version_information_grease == Some(true)),
        ));
    }
    let options = recipe
        .google_connection_options
        .as_ref()
        .expect("complete recipe");
    if !options.is_empty() {
        params.push((GOOGLE_CONNECTION_OPTIONS, options.as_bytes().to_vec()));
    }
    shuffle(&mut params);
    Ok(encode(&params))
}

fn version_information(greased: bool) -> Vec<u8> {
    let mut available = vec![QUIC_VERSION_1];
    if greased {
        available.push(grease_version());
        shuffle(&mut available);
    }
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    for version in available {
        out.extend_from_slice(&version.to_be_bytes());
    }
    out
}

/// Chrome's greased QUIC version: `0x?a?a?a?a`.
fn grease_version() -> u32 {
    let mut raw = [0u8; 4];
    let value = if fill_random(&mut raw) {
        u32::from_be_bytes(raw)
    } else {
        0
    };
    (value & 0xf0f0_f0f0) | 0x0a0a_0a0a
}

/// Parse a QUIC transport-parameter block; duplicate or truncated entries are refused.
pub fn parse(input: &[u8]) -> Option<Vec<(u64, Vec<u8>)>> {
    let mut offset = 0usize;
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    while offset < input.len() {
        let (id, next) = take_varint(input, offset)?;
        let (len, value_at) = take_varint(input, next)?;
        let end = value_at.checked_add(usize::try_from(len).ok()?)?;
        if !seen.insert(id) {
            return None;
        }
        out.push((id, input.get(value_at..end)?.to_vec()));
        offset = end;
    }
    Some(out)
}

/// Encode QUIC transport parameters in the given order.
pub fn encode(params: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (id, value) in params {
        put_varint(&mut out, *id);
        put_varint(&mut out, value.len() as u64);
        out.extend_from_slice(value);
    }
    out
}

fn varint_bytes(value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    put_varint(&mut out, value);
    out
}

fn put_varint(out: &mut Vec<u8>, value: u64) {
    if value < 1 << 6 {
        out.push(value as u8);
    } else if value < 1 << 14 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < 1 << 30 {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

fn take_varint(input: &[u8], offset: usize) -> Option<(u64, usize)> {
    let first = *input.get(offset)?;
    let len = 1usize << (first >> 6);
    let bytes = input.get(offset..offset + len)?;
    let mut raw = 0u64;
    for byte in bytes {
        raw = (raw << 8) | u64::from(*byte);
    }
    let value = raw & ((1u64 << (8 * len - 2)) - 1);
    Some((value, offset + len))
}

fn fill_random(buf: &mut [u8]) -> bool {
    // SAFETY: `buf` is a writable buffer of the length passed to RAND_bytes.
    unsafe { aws_lc_sys::RAND_bytes(buf.as_mut_ptr(), buf.len()) == 1 }
}

fn shuffle<T>(items: &mut [T]) {
    if items.len() < 2 {
        return;
    }
    let mut seed = [0u8; 8];
    if !fill_random(&mut seed) {
        return;
    }
    let mut state = u64::from_le_bytes(seed);
    for index in (1..items.len()).rev() {
        state = state.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(1);
        let choose = (state >> 33) as usize % (index + 1);
        items.swap(index, choose);
    }
}

/// Test input shared with the QUIC session tests of `aegis-quic-boring`.
#[cfg(any(test, feature = "test-support"))]
pub mod fixtures {
    use super::*;

    fn push(out: &mut Vec<(u64, Vec<u8>)>, id: u64, value: u64) {
        out.push((id, varint_bytes(value)));
    }

    /// A quinn block that still carries the old 65535 datagram clamp.
    /// The rewrite lifts that value to 65536. Vendored quinn now stores 65536
    /// itself; see `vendored_quinn_advertises_chrome_datagram_limit`.
    pub fn quinn_enrolled_block() -> Vec<u8> {
        let mut params = Vec::new();
        push(&mut params, 0x01, 30_000);
        push(&mut params, 0x03, 1_472);
        push(&mut params, 0x04, 15_728_640);
        push(&mut params, 0x05, 6_291_456);
        push(&mut params, 0x06, 6_291_456);
        push(&mut params, 0x07, 6_291_456);
        push(&mut params, 0x08, 100);
        push(&mut params, 0x09, 103);
        push(&mut params, ACTIVE_CONNECTION_ID_LIMIT, 5);
        params.push((0x0f, Vec::new()));
        push(&mut params, MAX_DATAGRAM_FRAME_SIZE, 65_535);
        params.push((GREASE_QUIC_BIT, Vec::new()));
        push(&mut params, MIN_ACK_DELAY, 1_000);
        params.push((31 * 4 + 27, vec![0xaa, 0xbb]));
        encode(&params)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::OnceLock;

    use super::fixtures::quinn_enrolled_block;
    use super::*;
    use crate::chrome::PROFILE_TEXT;
    use quinn_proto::transport_parameters::TransportParameters;
    use quinn_proto::Side;

    /// The catalog's stable entry: the same checked-in bytes, parsed here
    /// because the catalog crate depends on this one.
    pub(crate) fn chrome_stable() -> &'static ChromeProfile {
        static PROFILE: OnceLock<ChromeProfile> = OnceLock::new();
        PROFILE
            .get_or_init(|| ChromeProfile::parse(PROFILE_TEXT).expect("checked-in Chrome profile"))
    }

    fn parsed(bytes: &[u8]) -> Vec<(u64, Vec<u8>)> {
        parse(bytes).expect("shaped block")
    }

    #[test]
    fn synthetic_selected_profile_changes_transport_bytes() {
        let mut alternate = chrome_stable().clone();
        alternate.quic.transport.initial_max_data = Some(8_388_608);
        let stable = parsed(
            &chrome_client_parameters_for_profile(&quinn_enrolled_block(), chrome_stable(), true)
                .expect("stable transport parameters"),
        );
        let selected = parsed(
            &chrome_client_parameters_for_profile(&quinn_enrolled_block(), &alternate, false)
                .expect("synthetic selected transport parameters"),
        );
        let data = |params: &[(u64, Vec<u8>)]| {
            params.iter().find(|(id, _)| *id == 0x04).unwrap().1.clone()
        };
        assert_eq!(data(&stable), varint_bytes(15_728_640));
        assert_eq!(data(&selected), varint_bytes(8_388_608));
    }

    #[test]
    fn profile_without_measured_transport_recipe_refuses_before_hello() {
        let mut missing = chrome_stable().clone();
        missing.quic.transport.apply = false;
        assert!(
            chrome_client_parameters_for_profile(&quinn_enrolled_block(), &missing, false).is_err(),
            "a profile without a measured transport recipe shaped Chrome 157 bytes"
        );
    }

    #[test]
    fn synthetic_future_recipe_changes_extras_without_inheriting_157() {
        let mut alternate = chrome_stable().clone();
        alternate.quic.transport.max_datagram_frame_size = Some(1200);
        alternate.quic.transport.version_information = Some(false);
        alternate.quic.transport.version_information_grease = Some(false);
        alternate.quic.transport.google_connection_options = Some(String::new());
        alternate.quic.transport.grease_quic_bit = Some(true);
        alternate.quic.transport.retain_active_connection_id_limit = Some(true);
        alternate.quic.transport.retain_min_ack_delay = Some(true);
        alternate.quic.transport.retain_google_initial_rtt = Some(false);
        let mut source = parsed(&quinn_enrolled_block());
        source.push((GOOGLE_INITIAL_RTT, varint_bytes(2669)));
        let shaped = parsed(
            &chrome_client_parameters_for_profile(&encode(&source), &alternate, false)
                .expect("explicit synthetic recipe"),
        );
        assert_eq!(
            shaped
                .iter()
                .find(|(id, _)| *id == MAX_DATAGRAM_FRAME_SIZE)
                .map(|(_, v)| v.as_slice()),
            Some(varint_bytes(1200).as_slice())
        );
        for present in [GREASE_QUIC_BIT, ACTIVE_CONNECTION_ID_LIMIT, MIN_ACK_DELAY] {
            assert!(shaped.iter().any(|(id, _)| *id == present));
        }
        for absent in [
            VERSION_INFORMATION,
            GOOGLE_CONNECTION_OPTIONS,
            GOOGLE_INITIAL_RTT,
        ] {
            assert!(!shaped.iter().any(|(id, _)| *id == absent));
        }
    }

    #[test]
    fn chrome_shape_drops_quinn_extras_and_adds_the_chrome_157_parameters() {
        let shaped = chrome_client_parameters(&quinn_enrolled_block()).expect("valid parameters");
        let params = parsed(&shaped);
        let ids: BTreeSet<u64> = params.iter().map(|(id, _)| *id).collect();
        for absent in [ACTIVE_CONNECTION_ID_LIMIT, GREASE_QUIC_BIT, MIN_ACK_DELAY] {
            assert!(!ids.contains(&absent), "{absent:#x} still present");
        }
        assert!(ids.contains(&0x0f));
        let raw_ids: BTreeSet<u64> = parsed(&quinn_enrolled_block())
            .iter()
            .map(|(id, _)| *id)
            .collect();
        for absent in NOT_SENT_BY_QUINN {
            assert!(
                !raw_ids.contains(absent) && !ids.contains(absent),
                "{absent:#x} is Chrome's fingerprint by presence; Quinn does not send it and this rewrite does not invent it"
            );
        }
        let mut carried = parsed(&quinn_enrolled_block());
        carried.push((GOOGLE_INITIAL_RTT, varint_bytes(2_669)));
        let kept = parsed(&chrome_client_parameters(&encode(&carried)).expect("valid parameters"));
        assert!(
            kept.iter().any(|(id, _)| *id == GOOGLE_INITIAL_RTT),
            "a stack that already wrote 0x3127 is not filtered"
        );
        assert!(ids.contains(&(31 * 4 + 27)), "quinn's grease parameter");
        assert_eq!(
            params
                .iter()
                .find(|(id, _)| *id == 0x0f)
                .map(|(_, v)| v.as_slice()),
            Some(&[][..])
        );
        let nonmatching_source = encode(
            &parse(&quinn_enrolled_block())
                .expect("source block")
                .into_iter()
                .map(|(id, value)| {
                    if id == 0x0f {
                        (id, vec![0x11; 8])
                    } else {
                        (id, value)
                    }
                })
                .collect::<Vec<_>>(),
        );
        assert!(chrome_client_parameters(&nonmatching_source).is_err());
        assert_eq!(
            params
                .iter()
                .find(|(id, _)| *id == MAX_DATAGRAM_FRAME_SIZE)
                .map(|(_, v)| v.as_slice()),
            Some(varint_bytes(CHROME_MAX_DATAGRAM).as_slice())
        );
        assert_eq!(
            params
                .iter()
                .find(|(id, _)| *id == GOOGLE_CONNECTION_OPTIONS)
                .map(|(_, v)| v.as_slice()),
            Some(&b"ORIGNOIP"[..])
        );
        let version = params
            .iter()
            .find(|(id, _)| *id == VERSION_INFORMATION)
            .map(|(_, value)| value.as_slice())
            .expect("version_information");
        assert_eq!(&version[..4], &QUIC_VERSION_1.to_be_bytes());
        assert_eq!(version.len(), 12);
        let mut saw_v1 = false;
        let mut saw_grease = false;
        for chunk in version[4..].chunks(4) {
            let label = u32::from_be_bytes(chunk.try_into().unwrap());
            if label == QUIC_VERSION_1 {
                saw_v1 = true;
            } else {
                assert_eq!(label & 0x0f0f_0f0f, 0x0a0a_0a0a, "{label:08x}");
                saw_grease = true;
            }
        }
        assert!(saw_v1 && saw_grease);
        for id in [0x01_u64, 0x04, 0x08, 0x09] {
            assert!(ids.contains(&id), "{id:#x}");
        }
    }

    #[test]
    fn parameter_order_is_not_fixed() {
        let mut orders = BTreeSet::new();
        for _ in 0..24 {
            let ids: Vec<u64> = parsed(
                &chrome_client_parameters(&quinn_enrolled_block()).expect("valid parameters"),
            )
            .into_iter()
            .map(|(id, _)| id)
            .collect();
            orders.insert(ids);
        }
        assert!(orders.len() > 1, "transport parameter order never changed");
    }

    #[test]
    fn aegis_quinn_server_accepts_the_chrome_shaped_parameters() {
        let shaped = chrome_client_parameters(&quinn_enrolled_block()).expect("valid parameters");
        TransportParameters::read(Side::Server, &mut shaped.as_slice())
            .expect("server reads the Chrome-shaped client parameters");
    }

    #[test]
    fn a_truncated_block_must_not_be_sent_unchanged() {
        let broken = [0x04, 0x08];
        assert!(chrome_client_parameters(&broken).is_err());
    }

    #[test]
    fn duplicate_or_empty_block_is_refused_before_client_hello() {
        let duplicate = [0x04, 0x01, 0x01, 0x04, 0x01, 0x02];
        assert!(chrome_client_parameters(&duplicate).is_err());
        assert!(chrome_client_parameters(&[]).is_err());
    }
}

#[cfg(test)]
#[path = "quic_m0_tests.rs"]
mod m0_golden;
