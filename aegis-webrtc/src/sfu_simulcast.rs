//! Каркас simulcast. Candidate layout не является measured admission.
//! Без принятого reference callback (и следовательно encoder/dial) не вызывается.

use crate::{Error, Result};
use serde::Deserialize;
use std::collections::{HashSet, VecDeque};

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CandidateLayer {
    pub rid: String,
    pub width: u16,
    pub height: u16,
    pub bitrate_kbps: u32,
    pub dependency_structure: [u8; 23],
}

/// Все wire values поступают из caller fixture; ни один такой документ сам
/// по себе не попадает в ACCEPTED_REFERENCES и не включает network caller.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CandidateLayout {
    pub capture_sha256: String,
    pub mid: String,
    pub fps: u16,
    pub payload_type: u8,
    pub rtx_payload_type: Option<u8>,
    pub extension_order: [u8; 4],
    pub rtx_extension_order: Vec<u8>,
    pub layers: [CandidateLayer; 3],
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 16
        && value
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'_' | b'-'))
}

impl CandidateLayout {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() > 16384 {
            return Err(Error::Configuration);
        }
        let value: Self = serde_json::from_slice(raw).map_err(|_| Error::Configuration)?;
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<()> {
        let mut order = self.extension_order;
        order.sort_unstable();
        let rtx_ids: HashSet<_> = self.rtx_extension_order.iter().copied().collect();
        if self.capture_sha256.len() != 64
            || !self
                .capture_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || !token(&self.mid)
            || !(1..=60).contains(&self.fps)
            || !(96..=127).contains(&self.payload_type)
            || order != [4, 9, 10, 13]
            || rtx_ids.len() != self.rtx_extension_order.len()
            || rtx_ids.iter().any(|id| ![4, 9, 11, 13].contains(id))
            || (self.rtx_payload_type.is_some() && !rtx_ids.contains(&4))
            || self
                .rtx_payload_type
                .is_some_and(|pt| !(96..=127).contains(&pt) || pt == self.payload_type)
            || (self.rtx_payload_type.is_none() && !rtx_ids.is_empty())
        {
            return Err(Error::Configuration);
        }
        let mut rids = HashSet::new();
        let mut previous = (0, 0);
        let mut pixels = 0usize;
        for layer in &self.layers {
            if !token(&layer.rid)
                || !rids.insert(&layer.rid)
                || !(16..=1920).contains(&layer.width)
                || !(16..=1080).contains(&layer.height)
                || layer.width % 2 != 0
                || layer.height % 2 != 0
                || layer.width <= previous.0
                || layer.height <= previous.1
                || !(1..=20000).contains(&layer.bitrate_kbps)
            {
                return Err(Error::Configuration);
            }
            previous = (layer.width, layer.height);
            pixels += usize::from(layer.width) * usize::from(layer.height);
        }
        if pixels * 3 / 2 > 8 * 1024 * 1024 {
            return Err(Error::Configuration);
        }
        Ok(())
    }

    pub fn validate_ssrcs(&self, primary: [u32; 3], rtx: [Option<u32>; 3]) -> Result<()> {
        self.validate()?;
        let mut seen = HashSet::new();
        for value in primary {
            if value == 0 || !seen.insert(value) {
                return Err(Error::Configuration);
            }
        }
        for value in rtx {
            if self.rtx_payload_type.is_some() != value.is_some() {
                return Err(Error::Configuration);
            }
            if let Some(value) = value {
                if value == 0 || !seen.insert(value) {
                    return Err(Error::Configuration);
                }
            }
        }
        Ok(())
    }

    /// Только план SDP. Он не переписывает SDP уже созданного single-track
    /// PeerConnection и не выдаёт несозданные send encodings за negotiated.
    pub fn offer_fragment(&self, primary: [u32; 3], rtx: [Option<u32>; 3]) -> Result<String> {
        self.validate_ssrcs(primary, rtx)?;
        let mut out = format!(
            "a=mid:{}\r\na=rtpmap:{} VP8/90000\r\n",
            self.mid, self.payload_type
        );
        if let Some(pt) = self.rtx_payload_type {
            out.push_str(&format!(
                "a=rtpmap:{pt} rtx/90000\r\na=fmtp:{pt} apt={}\r\n",
                self.payload_type
            ));
        }
        for layer in &self.layers {
            out.push_str(&format!("a=rid:{} send\r\n", layer.rid));
        }
        out.push_str(&format!(
            "a=simulcast:send {}\r\n",
            self.layers
                .iter()
                .map(|v| v.rid.as_str())
                .collect::<Vec<_>>()
                .join(";")
        ));
        Ok(out)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayerStamp {
    pub frame_number: u16,
    pub timestamp: u32,
    pub(crate) serial: u64,
}

impl LayerStamp {
    pub fn serial(&self) -> u64 {
        self.serial
    }
}

/// Shared DD/TCC/video clock. Seeds caller-owned; захваченные random counters
/// никогда не копируются в default/production state.
#[derive(Clone, Debug)]
pub struct SharedClock {
    frame: u16,
    transport: u16,
    timestamp: u32,
    remainder: u32,
    fps: u16,
    serial: u64,
}

impl SharedClock {
    pub fn new(frame: u16, transport: u16, timestamp: u32, fps: u16) -> Result<Self> {
        if !(1..=60).contains(&fps) {
            return Err(Error::Configuration);
        }
        Ok(Self {
            frame,
            transport,
            timestamp,
            remainder: 0,
            fps,
            serial: u64::from(frame),
        })
    }
    /// Реальный capture timestamp и один фактически закодированный слой.
    /// Не выдумывает три кадра для каждого тика 30-fps камеры.
    pub fn next_frame(&mut self, timestamp: u32) -> Result<LayerStamp> {
        let next = self.serial.checked_add(1).ok_or(Error::Channel)?;
        let stamp = LayerStamp {
            frame_number: self.frame,
            timestamp,
            serial: self.serial,
        };
        self.serial = next;
        self.frame = self.frame.wrapping_add(1);
        Ok(stamp)
    }

    /// Только equal-rate diagnostic convenience; не normative camera clock.
    pub fn next_picture(&mut self) -> Result<[LayerStamp; 3]> {
        let mut next = self.clone();
        let stamps = [
            next.next_frame(self.timestamp)?,
            next.next_frame(self.timestamp)?,
            next.next_frame(self.timestamp)?,
        ];
        next.advance_timestamp();
        *self = next;
        Ok(stamps)
    }

    fn advance_timestamp(&mut self) {
        self.remainder += 90000;
        self.timestamp = self
            .timestamp
            .wrapping_add(self.remainder / u32::from(self.fps));
        self.remainder %= u32::from(self.fps);
    }
    pub fn next_transport(&mut self) -> u16 {
        let value = self.transport;
        self.transport = self.transport.wrapping_add(1);
        value
    }
}

/// Фактические ссылки encoder buffer plan, НЕ nominal fdiffs шаблона DD.
/// Позиции5/8 намеренно отличаются от template5/template0 (M2 ревью t33).
pub const L1T3_REFERENCES: [(u8, u8, &[usize]); 8] = [
    (5, 2, &[1]),
    (3, 1, &[2]),
    (5, 2, &[1]),
    (2, 0, &[4]),
    (5, 2, &[3, 1]),
    (4, 1, &[4, 2]),
    (5, 2, &[1]),
    (0, 0, &[4]),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameDependency {
    pub template: u8,
    pub temporal: u8,
    pub fdiffs: Vec<u16>,
    pub custom: bool,
}

#[derive(Clone, Default)]
pub struct L1T3Dependencies {
    history: VecDeque<u64>,
    position: usize,
}

impl L1T3Dependencies {
    pub fn next(&mut self, serial: u64, keyframe: bool) -> Result<FrameDependency> {
        if self.history.back().is_some_and(|old| *old >= serial) {
            return Err(Error::Channel);
        }
        let result = if keyframe {
            self.history.clear();
            self.position = 0;
            FrameDependency {
                template: 0,
                temporal: 0,
                fdiffs: Vec::new(),
                custom: false,
            }
        } else {
            let (template, temporal, references) = L1T3_REFERENCES[self.position];
            let mut fdiffs = Vec::new();
            for distance in references {
                let index = self
                    .history
                    .len()
                    .checked_sub(*distance)
                    .ok_or(Error::Channel)?;
                let difference = serial
                    .checked_sub(self.history[index])
                    .ok_or(Error::Channel)?;
                if !(1..=4096).contains(&difference) {
                    return Err(Error::Channel);
                }
                fdiffs.push(difference as u16);
            }
            let nominal: &[u16] = match template {
                0 => &[],
                2 => &[4],
                3 => &[2],
                4 => &[4, 2],
                5 => &[1],
                _ => return Err(Error::Configuration),
            };
            self.position = (self.position + 1) % L1T3_REFERENCES.len();
            FrameDependency {
                template,
                temporal,
                custom: fdiffs != nominal,
                fdiffs,
            }
        };
        self.history.push_back(serial);
        if self.history.len() > 4 {
            self.history.pop_front();
        }
        Ok(result)
    }
}

#[cfg(feature = "sfu-media-vp8")]
#[path = "sfu_simulcast_media.rs"]
mod media;
#[cfg(feature = "sfu-media-vp8")]
pub use media::{CandidateBatch, CandidateEncoders, CandidatePacketizer, CandidateRtxCache};

#[path = "sfu_t33_reference.rs"]
pub mod reference;

#[path = "sfu_simulcast_rtcp.rs"]
pub mod rtcp;

#[cfg(test)]
#[path = "sfu_simulcast_t33_tests.rs"]
mod t33_tests;

pub fn with_admitted_reference<T>(
    profile_id: Option<&str>,
    reference_sha256: Option<&str>,
    _construct: impl FnOnce() -> T,
) -> Result<T> {
    crate::admit_d6_profile_selection(profile_id)?;
    let _reference = reference_sha256.ok_or(Error::Configuration)?;
    // Старый ref-only intent недостаточен для пары digest/scope. Structural
    // acceptance никогда не является natural/network admission capability.
    Err(Error::Configuration)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn synthetic_layout() -> CandidateLayout {
        CandidateLayout {
            capture_sha256: "1".repeat(64),
            mid: "fixture".to_owned(),
            fps: 59,
            payload_type: 110,
            rtx_payload_type: Some(111),
            extension_order: [4, 9, 10, 13],
            rtx_extension_order: vec![4, 9, 11],
            layers: std::array::from_fn(|index| CandidateLayer {
                rid: format!("fixture{index}"),
                width: 64 << index,
                height: 32 << index,
                bitrate_kbps: 100,
                dependency_structure: [0x22; 23],
            }),
        }
    }

    #[test]
    fn shared_clock_wraps_once_per_spatial_group_without_fractional_drift() {
        let mut clock = SharedClock::new(u16::MAX - 1, u16::MAX, 0, 59).unwrap();
        let first = clock.next_picture().unwrap();
        assert_eq!(first.map(|v| v.frame_number), [65534, 65535, 0]);
        assert_eq!(first.map(|v| v.timestamp), [0; 3]);
        assert_eq!(clock.next_transport(), 65535);
        assert_eq!(clock.next_transport(), 0);
        for _ in 1..59 {
            clock.next_picture().unwrap();
        }
        assert_eq!(
            clock.next_picture().unwrap().map(|v| v.timestamp),
            [90000; 3]
        );
    }

    #[test]
    fn rid_offer_keeps_ssrcs_private_and_validates_allocation() {
        let layout = synthetic_layout();
        let text = layout
            .offer_fragment([11, 22, 33], [Some(44), Some(55), Some(66)])
            .unwrap();
        assert!(text.contains("a=simulcast:send fixture0;fixture1;fixture2\r\n"));
        assert!(!text.contains("a=ssrc")); // RID/RRID связывают private sender SSRC.
        assert!(text.contains("a=fmtp:111 apt=110\r\n"));
        assert!(layout
            .offer_fragment([11, 11, 33], [Some(44), Some(55), Some(66)])
            .is_err());
        let mut bad = layout.clone();
        bad.layers[1].rid = bad.layers[0].rid.clone();
        assert!(bad.validate().is_err());
        bad = layout;
        bad.mid = "injected\r\n".to_owned();
        assert!(bad.validate().is_err());
        assert!(CandidateLayout::parse(
            br#"{"capture_sha256":"duplicate","capture_sha256":"duplicate"}"#
        )
        .is_err());
    }

    #[test]
    fn absent_unmeasured_or_wrong_profile_never_reaches_constructor() {
        let mut called = false;
        let sha = "a".repeat(64);
        for reference in [
            None,
            Some(""),
            Some("synthetic-not-measured"),
            Some(sha.as_str()),
        ] {
            assert!(with_admitted_reference(None, reference, || called = true).is_err());
        }
        assert!(with_admitted_reference(
            Some("chrome-158-unqualified"),
            Some(&"a".repeat(64)),
            || called = true
        )
        .is_err());
        assert!(!called);
    }

    #[test]
    fn runtime_intent_refuses_before_any_private_reader() {
        use crate::runtime_settings::{PolicySettings, RuntimeSettings};
        let runtime = RuntimeSettings {
            bind: "127.0.0.1:0".parse().unwrap(),
            connect_timeout_ms: 1000,
            stall_timeout_ms: 1000,
            max_lifetime_ms: 300000,
            ice: PolicySettings::SfuSimulcast {
                reference_sha256: "a".repeat(64),
            },
        };
        let mut reads = 0;
        assert!(runtime
            .load_with(|_, _| {
                reads += 1;
                Err(std::io::Error::other("synthetic reader must not run"))
            })
            .is_err());
        assert_eq!(reads, 0);
    }
}
