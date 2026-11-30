//! RTP header extensions from the Chrome 157 publisher offer.
//!
//! The linux-builder capture (2026-11-08, Chrome for Testing 157.0.8103.38 against
//! LiveKit 1.13.9) offered these video `a=extmap` lines, in this order, and
//! skipped id 12. LiveKit's answer kept the offered ids. On the wire the VP8
//! packets (payload type 96) carried one-byte `0xBEDE` extensions:
//! transport-cc (id 4, 2 bytes) then the dependency descriptor (id 13).
//! This carrier publishes one VP8 stream, so simulcast mid and rid stay in
//! the offer and off the header.
//!
//! The descriptor follows one of Chrome's three simulcast streams in that
//! capture (SSRC `a9719ae5`, 285 frames). The 23-byte structure rides only
//! on the first packet of a keyframe that opens the stream or answers PLI or
//! FIR; the rest of that keyframe is the 3-byte template-0 form. Every other
//! frame takes the next entry of Chrome's L1T3 cycle
//! ([`CHROME_L1T3_CYCLE`]): templates 5, 3, 5, 2, 5, 4, 5, 0 with custom
//! frame diffs, 5 or 6 bytes on every packet of the frame. Frame numbers
//! step by 3, because Chrome numbers its three streams from one counter.
//! LiveKit 1.13.9 forwarded the earlier template-0-only form; this form is
//! measured on the linux-builder stand, not assumed.

use bytes::Bytes;
use rtc::peer_connection::configuration::media_engine::MediaEngine;
use rtc::rtp::Header;
use rtc::rtp_transceiver::rtp_sender::{RTCRtpHeaderExtensionCapability, RtpCodecKind};

/// Video extmap lines, id then URI, as Chrome 157 wrote them.
pub(crate) const CHROME_VIDEO_EXTMAP: &[(u8, &str)] = &[
    (1, "urn:ietf:params:rtp-hdrext:toffset"),
    (
        2,
        "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time",
    ),
    (3, "urn:3gpp:video-orientation"),
    (
        4,
        "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01",
    ),
    (
        5,
        "http://www.webrtc.org/experiments/rtp-hdrext/playout-delay",
    ),
    (
        6,
        "http://www.webrtc.org/experiments/rtp-hdrext/video-content-type",
    ),
    (
        7,
        "http://www.webrtc.org/experiments/rtp-hdrext/video-timing",
    ),
    (
        8,
        "http://www.webrtc.org/experiments/rtp-hdrext/color-space",
    ),
    (9, "urn:ietf:params:rtp-hdrext:sdes:mid"),
    (10, "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id"),
    (11, "urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id"),
    (
        13,
        "https://aomediacodec.github.io/av1-rtp-spec/#dependency-descriptor-rtp-header-extension",
    ),
    (
        14,
        "http://www.webrtc.org/experiments/rtp-hdrext/video-layers-allocation00",
    ),
];

pub(crate) const EXT_TRANSPORT_CC: u8 = 4;
pub(crate) const EXT_DEPENDENCY_DESCRIPTOR: u8 = 13;

/// Captured Chrome steady-delta template: temporal layer T2, absent from the
/// first two decode targets and discardable on the third.
#[cfg(test)]
const CHROME_DELTA_TEMPLATE: u8 = 5;

/// Frame-number step of one stream. Chrome 157 numbered its three simulcast
/// streams from one counter, so each stream advances by three.
pub(crate) const CHROME_FRAME_NUMBER_STEP: u16 = 3;

/// One frame of Chrome's L1T3 cycle: the template id and the custom frame
/// diffs Chrome wrote, in frame numbers of the shared simulcast counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CycleFrame {
    pub(crate) template: u8,
    pub(crate) fdiffs: &'static [u16],
}

/// The frames that follow a keyframe, in Chrome's order. After the last entry
/// the cycle repeats; a new keyframe starts it again. Each diff is a multiple
/// of [`CHROME_FRAME_NUMBER_STEP`]: one stream frame back is 3, two are 6.
pub(crate) const CHROME_L1T3_CYCLE: [CycleFrame; 8] = [
    cycle(5, &[3]),
    cycle(3, &[6]),
    cycle(5, &[3]),
    cycle(2, &[12]),
    cycle(5, &[9, 3]),
    cycle(4, &[12, 6]),
    cycle(5, &[3]),
    cycle(0, &[12]),
];

const fn cycle(template: u8, fdiffs: &'static [u16]) -> CycleFrame {
    CycleFrame { template, fdiffs }
}

/// How the descriptor on one packet is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DescriptorForm {
    /// First packet of a refresh keyframe: the 23-byte structure, template 0.
    Structure,
    /// Later packets of that keyframe: 3-byte template 0, no extension.
    KeyframeTail,
    /// Every packet of any other frame: the cycle entry with custom diffs.
    Cycle(CycleFrame),
}

/// Serialized extension blocks, including profile, length and padding.
/// transport-cc (1 + 2) and a 3-byte descriptor (1 + 3) pad to 8.
pub(crate) const KEYFRAME_TAIL_EXTENSION_BLOCK_BYTES: usize = 12;
/// transport-cc (1 + 2) and a 5- or 6-byte descriptor (1 + 6 at most) pad to 12.
pub(crate) const CYCLE_EXTENSION_BLOCK_BYTES: usize = 16;
pub(crate) const STRUCTURE_EXTENSION_BLOCK_BYTES: usize = 36;

/// Chrome 157 keyframe dependency descriptor, captured against LiveKit 1.13.9.
/// Mandatory bytes 0..3 are replaced for the current packet. The template
/// structure is attached on a refresh keyframe, not on every packet. Its
/// resolution matches the published track, 960×540. Template 5 in this
/// structure is the steady delta LiveKit does not forward. The captured
/// Chrome structure was 320×180; only those two fields differ.
pub(crate) const CHROME_KEYFRAME_DEPENDENCY_DESCRIPTOR: [u8; 23] = [
    0xc0, 0x00, 0x01, 0x80, 0x02, 0x04, 0x4e, 0xaa, 0xaf, 0x28, 0x60, 0x41, 0x4d, 0x34, 0x53, 0x8a,
    0x09, 0x40, 0x40, 0xef, 0xc0, 0x86, 0xc0,
];

/// Register every Chrome video URI so an answer that keeps Chrome's ids is
/// negotiated. Ids in the offer come from [`align_publisher_offer`], not from
/// registration order.
pub(crate) fn register_chrome_video_extensions(engine: &mut MediaEngine) -> Result<(), ()> {
    for (_, uri) in CHROME_VIDEO_EXTMAP {
        engine
            .register_header_extension(
                RTCRtpHeaderExtensionCapability {
                    uri: (*uri).to_owned(),
                },
                RtpCodecKind::Video,
                None,
            )
            .map_err(|_| ())?;
    }
    Ok(())
}

/// Replace the video section's `a=extmap` lines with Chrome's list and make
/// sure `a=extmap-allow-mixed` sits in the session, before the first `m=`.
/// Other sections, including an application extmap, are left as they are.
/// Running it twice yields the same SDP.
pub(crate) fn align_publisher_offer(sdp: &str) -> String {
    let nl = if sdp.contains("\r\n") { "\r\n" } else { "\n" };
    let mut lines: Vec<&str> = sdp
        .split('\n')
        .map(|line| line.trim_end_matches('\r'))
        .collect();
    let ended_with_nl = sdp.ends_with('\n');
    if ended_with_nl && lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }

    let mut out: Vec<String> = Vec::with_capacity(lines.len() + CHROME_VIDEO_EXTMAP.len());
    let mut seen_media = false;
    let mut session_mixed = false;
    let mut in_video = false;
    let mut video_extmap_written = false;

    for line in lines {
        if line.starts_with("m=") {
            if in_video && !video_extmap_written {
                push_video_extmap(&mut out);
            }
            if !seen_media && !session_mixed {
                out.push("a=extmap-allow-mixed".to_owned());
            }
            seen_media = true;
            in_video = line.starts_with("m=video ");
            video_extmap_written = false;
            out.push(line.to_owned());
            continue;
        }
        if !seen_media && line == "a=extmap-allow-mixed" {
            session_mixed = true;
            out.push(line.to_owned());
            continue;
        }
        if seen_media && line == "a=extmap-allow-mixed" {
            continue;
        }
        if in_video && line.starts_with("a=extmap:") {
            if !video_extmap_written {
                push_video_extmap(&mut out);
                video_extmap_written = true;
            }
            continue;
        }
        out.push(line.to_owned());
    }
    if in_video && !video_extmap_written {
        push_video_extmap(&mut out);
    }

    let mut text = out.join(nl);
    if ended_with_nl {
        text.push_str(nl);
    }
    text
}

fn push_video_extmap(out: &mut Vec<String>) {
    for (id, uri) in CHROME_VIDEO_EXTMAP {
        out.push(format!("a=extmap:{id} {uri}"));
    }
}

/// Attach transport-cc and the dependency descriptor in `form`.
/// [`DescriptorForm::Structure`] selects the two-byte header profile; the
/// other forms fit the one-byte profile Chrome uses for them.
pub(crate) fn attach_publisher_extensions(
    header: &mut Header,
    transport_sequence: u16,
    frame_number: u16,
    start: bool,
    end: bool,
    form: DescriptorForm,
) -> Result<(), ()> {
    let tcc = Bytes::copy_from_slice(&transport_sequence.to_be_bytes());
    let descriptor = match form {
        DescriptorForm::Structure => {
            let mut descriptor = CHROME_KEYFRAME_DEPENDENCY_DESCRIPTOR;
            descriptor[..3].copy_from_slice(&dd_header(start, end, 0, frame_number));
            // The first value chooses the extension profile. A 2-byte
            // transport-cc would lock the one-byte form, which cannot carry
            // the 23-byte structure. Select the two-byte form, then write
            // Chrome's order: transport-cc, then the dependency descriptor.
            header.extension = true;
            header.extension_profile = rtc::rtp::header::EXTENSION_PROFILE_TWO_BYTE;
            descriptor.to_vec()
        }
        DescriptorForm::KeyframeTail => dd_header(start, end, 0, frame_number).to_vec(),
        DescriptorForm::Cycle(frame) => cycle_descriptor(start, end, frame, frame_number)?,
    };
    header
        .set_extension(EXT_TRANSPORT_CC, tcc)
        .map_err(|_| ())?;
    header
        .set_extension(EXT_DEPENDENCY_DESCRIPTOR, Bytes::from(descriptor))
        .map_err(|_| ())?;
    Ok(())
}

pub(crate) fn dd_header(start: bool, end: bool, template: u8, frame_number: u16) -> [u8; 3] {
    let mut first = template & 0x3f;
    if start {
        first |= 0x80;
    }
    if end {
        first |= 0x40;
    }
    [first, (frame_number >> 8) as u8, frame_number as u8]
}

/// Вставка MID/RID в явно заданном порядке. Временный Header получает те же
/// production DD/TCC bytes; целевой Header — новый пакет из packetizer.
pub(crate) fn attach_stream_extensions(
    header: &mut Header,
    transport_sequence: u16,
    frame_number: u16,
    boundary: (bool, bool),
    form: DescriptorForm,
    identity: &crate::sfu_rtp::RtpStreamIdentity,
) -> Result<(), ()> {
    let mut measured = Header::default();
    attach_publisher_extensions(
        &mut measured,
        transport_sequence,
        frame_number,
        boundary.0,
        boundary.1,
        form,
    )?;
    header.extension = true;
    header.extension_profile = measured.extension_profile;
    for id in identity.extension_order {
        let value = match id {
            EXT_TRANSPORT_CC | EXT_DEPENDENCY_DESCRIPTOR => measured.get_extension(id).ok_or(())?,
            9 => Bytes::copy_from_slice(identity.mid.as_bytes()),
            10 => Bytes::copy_from_slice(identity.rid.as_bytes()),
            _ => return Err(()),
        };
        header.set_extension(id, value).map_err(|_| ())?;
    }
    Ok(())
}

/// Mandatory fields, then the extended flags with only `custom_fdiffs_flag`
/// set, then `frame_fdiffs()` (AV1 RTP spec, dependency descriptor): each
/// diff as a 2-bit nibble count and that many nibbles of `fdiff - 1`, ended
/// by a zero count and zero padding.
fn cycle_descriptor(
    start: bool,
    end: bool,
    frame: CycleFrame,
    frame_number: u16,
) -> Result<Vec<u8>, ()> {
    custom_descriptor(start, end, frame.template, frame.fdiffs, frame_number)
}

pub(crate) fn custom_descriptor(
    start: bool,
    end: bool,
    template: u8,
    fdiffs: &[u16],
    frame_number: u16,
) -> Result<Vec<u8>, ()> {
    if template > 63 || fdiffs.is_empty() || fdiffs.len() > 2 {
        return Err(());
    }
    let mut bits = BitWriter::default();
    // structure, active decode targets, custom DTIs, custom fdiffs, custom chains
    bits.put(0b00010, 5);
    for fdiff in fdiffs {
        let value = u32::from(fdiff.checked_sub(1).ok_or(())?);
        let nibbles = match value {
            0..=0xf => 1,
            0x10..=0xff => 2,
            0x100..=0xfff => 3,
            _ => return Err(()),
        };
        bits.put(nibbles, 2);
        bits.put(value, 4 * nibbles);
    }
    bits.put(0, 2);
    let mut out = dd_header(start, end, template, frame_number).to_vec();
    out.extend_from_slice(&bits.finish());
    Ok(out)
}

#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    used: u32,
}

impl BitWriter {
    fn put(&mut self, value: u32, width: u32) {
        for shift in (0..width).rev() {
            if self.used.is_multiple_of(8) {
                self.bytes.push(0);
            }
            if (value >> shift) & 1 == 1 {
                let last = self.bytes.len() - 1;
                self.bytes[last] |= 0x80 >> (self.used % 8);
            }
            self.used += 1;
        }
    }

    fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
v=0\r\n\
o=- 1 2 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
a=group:BUNDLE 0 1\r\n\
m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n\
a=mid:0\r\n\
a=extmap:7 urn:ietf:params:rtp-hdrext:sdes:mid\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 96\r\n\
a=rtpmap:96 VP8/90000\r\n\
a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid\r\n\
a=extmap:2 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01\r\n\
a=setup:actpass\r\n\
a=mid:1\r\n";

    #[test]
    fn publisher_offer_extmap_matches_chrome_157() {
        let aligned = align_publisher_offer(SAMPLE);
        assert_eq!(aligned, align_publisher_offer(&aligned));
        assert!(aligned.contains(
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=mid:0\r\na=extmap:7 urn:ietf:params:rtp-hdrext:sdes:mid\r\n"
        ));
        let video = aligned.split("m=video").nth(1).expect("video");
        let ext: Vec<&str> = video
            .split("\r\n")
            .filter(|line| line.starts_with("a=extmap:"))
            .collect();
        let expect: Vec<String> = CHROME_VIDEO_EXTMAP
            .iter()
            .map(|(id, uri)| format!("a=extmap:{id} {uri}"))
            .collect();
        assert_eq!(ext, expect.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(!aligned.contains("a=extmap:12 "));
        assert!(aligned.contains("a=rtpmap:96 VP8/90000\r\n"));
        assert!(aligned.contains("a=setup:actpass\r\n"));
        assert!(aligned.contains("a=mid:1\r\n"));
        let mixed = aligned.find("a=extmap-allow-mixed").expect("mixed");
        let media = aligned.find("m=").expect("m=");
        assert!(mixed < media, "extmap-allow-mixed belongs to the session");
        assert_eq!(aligned.matches("a=extmap-allow-mixed").count(), 1);
    }

    #[test]
    fn dependency_structure_resolution_matches_the_track() {
        let (width, height) = structure_resolution(&CHROME_KEYFRAME_DEPENDENCY_DESCRIPTOR);
        assert_eq!(width, crate::sfu_media::FRAME_WIDTH);
        assert_eq!(height, crate::sfu_media::FRAME_HEIGHT);
        assert_eq!((width, height), (960, 540));
    }

    fn structure_resolution(bytes: &[u8; 23]) -> (usize, usize) {
        let mut bits = [0u8; 23 * 8];
        for (index, byte) in bytes.iter().enumerate() {
            for shift in 0..8 {
                bits[index * 8 + shift] = (byte >> (7 - shift)) & 1;
            }
        }
        let mut pos = 24 + 5;
        let read = |pos: &mut usize, n: usize| {
            let mut value = 0usize;
            for _ in 0..n {
                value = (value << 1) | usize::from(bits[*pos]);
                *pos += 1;
            }
            value
        };
        let nonsym = |pos: &mut usize, num_values: usize| {
            if num_values <= 1 {
                return 0;
            }
            let width = usize::BITS - 1 - num_values.leading_zeros();
            let mut value = 0usize;
            for offset in 0..width {
                value = (value << 1) | usize::from(bits[*pos + offset as usize]);
            }
            if value < (1usize << (width + 1)) - num_values {
                *pos += width as usize;
                return value;
            }
            value = 0;
            for offset in 0..width + 1 {
                value = (value << 1) | usize::from(bits[*pos + offset as usize]);
            }
            *pos += width as usize + 1;
            value - ((1usize << (width + 1)) - num_values)
        };
        let _structure_id = read(&mut pos, 6);
        let targets = read(&mut pos, 5) + 1;
        let mut templates = 1usize;
        loop {
            if read(&mut pos, 2) == 3 {
                break;
            }
            templates += 1;
        }
        for _ in 0..templates * targets {
            read(&mut pos, 2);
        }
        for _ in 0..templates {
            while read(&mut pos, 1) == 1 {
                read(&mut pos, 4);
            }
        }
        assert_eq!(nonsym(&mut pos, targets + 1), 0);
        assert_eq!(read(&mut pos, 1), 1);
        (read(&mut pos, 16) + 1, read(&mut pos, 16) + 1)
    }

    /// Template 5 is T2: not present on DT0 or DT1, discardable on DT2, and
    /// it depends on the previous frame. LiveKit 1.13.9 does not forward that
    /// body. Template 0 is a switch on every decode target.
    #[test]
    fn template_five_is_discardable_and_not_a_switch() {
        let (dtis, fdiffs) = structure_templates(&CHROME_KEYFRAME_DEPENDENCY_DESCRIPTOR);
        assert_eq!(dtis.len(), 7, "{dtis:?}");
        assert_eq!(dtis[0], "SSS");
        assert!(fdiffs[0].is_empty(), "{:?}", fdiffs[0]);
        assert_eq!(
            dtis[CHROME_DELTA_TEMPLATE as usize], "--D",
            "template 5 body is not forwarded"
        );
        assert_eq!(fdiffs[CHROME_DELTA_TEMPLATE as usize], vec![1]);
        assert_eq!(dtis[6], "--D");
        assert_eq!(fdiffs[6], vec![3, 1]);
    }

    fn structure_templates(bytes: &[u8; 23]) -> (Vec<String>, Vec<Vec<u8>>) {
        let mut bits = [0u8; 23 * 8];
        for (index, byte) in bytes.iter().enumerate() {
            for shift in 0..8 {
                bits[index * 8 + shift] = (byte >> (7 - shift)) & 1;
            }
        }
        let mut pos = 24 + 5;
        let read = |pos: &mut usize, n: usize| {
            let mut value = 0usize;
            for _ in 0..n {
                value = (value << 1) | usize::from(bits[*pos]);
                *pos += 1;
            }
            value
        };
        let _structure_id = read(&mut pos, 6);
        let targets = read(&mut pos, 5) + 1;
        let mut templates = 1usize;
        loop {
            if read(&mut pos, 2) == 3 {
                break;
            }
            templates += 1;
        }
        let name = |value| match value {
            0 => '-',
            1 => 'D',
            2 => 'S',
            _ => 'R',
        };
        let mut dtis = Vec::with_capacity(templates);
        for _ in 0..templates {
            let mut row = String::new();
            for _ in 0..targets {
                row.push(name(read(&mut pos, 2)));
            }
            dtis.push(row);
        }
        let mut fdiffs = Vec::with_capacity(templates);
        for _ in 0..templates {
            let mut diffs = Vec::new();
            while read(&mut pos, 1) == 1 {
                diffs.push((read(&mut pos, 4) + 1) as u8);
            }
            fdiffs.push(diffs);
        }
        (dtis, fdiffs)
    }
}
