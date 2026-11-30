//! Startup offload policy for the lab AF_PACKET bridge.
//!
//! `recv` and `send` on a raw packet socket exchange one Ethernet image. The
//! bridge does not negotiate `PACKET_VNET_HDR`. With offload left at device
//! defaults that image is not the frame on the wire:
//!
//! - GRO, hardware GRO, list GRO and LRO coalesce segments into one oversized
//!   skb. The strategy engine would treat that superframe as a single packet:
//!   one TCP header, a length above the path MTU, and a checksum that matches
//!   no segment. GSO, TSO and the other `tx-*-segmentation` features are the
//!   same glue in the transmit direction, which is also how a peer veth
//!   delivers one skb. `PACKET_VNET_HDR` could carry `gso_type` and `gso_size`,
//!   but only a segmenter could turn that back into wire frames. This engine
//!   is not one.
//! - Transmit checksum offload leaves `CHECKSUM_PARTIAL` bytes on veth and
//!   virtio: the checksum field is a pseudo-header residue. A pass-through
//!   copies it. A strategy that recomputes a checksum starts from that residue,
//!   and a deliberate bad checksum can be repaired by the device on the way
//!   out. Receive checksum offload does not write a reliable value back into
//!   those partial frames before `AF_PACKET` copies them.
//! - VLAN and S-tag hardware offload strip the tag into skb metadata. Plain
//!   `recv` does not return it, so a tagged frame is forwarded untagged
//!   instead of failing closed. Putting the tag back would require reading
//!   `tpacket_auxdata` and re-inserting it. This bridge does not re-insert
//!   tags. With VLAN offload off, the tag stays in the Ethernet header and
//!   EtherType 0x8100 is refused by the wire decoder. The runtime guard reads
//!   `PACKET_AUXDATA` only to refuse a frame whose tag was stripped anyway.
//!
//! `assess` therefore refuses a port when any feature outside a short
//! allowlist is active. The allowlist names features that cannot change the
//! bytes `recv` returns or `send` puts on the wire (see [`ALLOWED`]). Every
//! other active feature is refused: the segmentation, checksum and VLAN
//! features above, the other kernel features that rewrite, append to,
//! decrypt or steer frames, and any name this policy has never classified.
//! A fixed-on feature gets no exception: if it is not on the allowlist the
//! port cannot be used. A truncated, duplicate or unnamed-but-active table is
//! refused too, including an active bit after the last name in the final
//! 32-bit block, and a block count that does not match the names. An unread offload bit is not evidence that the bit is off.
//! `never_changed` does not excuse an active bit.
//!
//! This is a startup check. [`super::guard`] repeats it while the bridge runs.

use std::collections::BTreeSet;
use std::fmt;

pub const ETH_GSTRING_LEN: usize = 32;
const MAX_FEATURES: usize = 512;

/// One Linux `ethtool_get_features_block`.
///
/// Word order is the UAPI order: available, requested, active, never_changed.
/// Only `active` describes frames the device is producing now.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeatureBlock {
    pub available: u32,
    pub requested: u32,
    pub active: u32,
    pub never_changed: u32,
}

const _: () = assert!(std::mem::size_of::<FeatureBlock>() == 16);

#[derive(Debug, PartialEq, Eq)]
pub enum OffloadError {
    Unreadable(&'static str),
    Enabled(Vec<String>),
}

impl fmt::Display for OffloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(reason) => write!(f, "ethtool offload state unreadable: {reason}"),
            Self::Enabled(names) => write!(
                f,
                "interface offload must be disabled before the bridge forwards frames: {}",
                names.join(", ")
            ),
        }
    }
}

impl std::error::Error for OffloadError {}

const REQUIRED: &[&str] = &[
    "rx-gro",
    "rx-lro",
    "tx-generic-segmentation",
    "tx-tcp-segmentation",
    "rx-checksum",
    "tx-checksum-ipv4",
    "tx-checksum-ip-generic",
    "rx-vlan-hw-parse",
    "tx-vlan-hw-insert",
];

/// Features that may stay active, with the reason each one leaves the
/// Ethernet image alone. Everything else that is active refuses the port.
pub const ALLOWED: &[(&str, &str)] = &[
    (
        "tx-scatter-gather",
        "the device may transmit from paged buffers; the bytes sent are the same",
    ),
    (
        "tx-scatter-gather-fraglist",
        "the device accepts skb fragment lists on transmit; a packet-socket send is one skb and the bytes are the same",
    ),
    ("highdma", "DMA addressing capability only"),
    ("tx-lockless", "driver transmit locking only"),
    ("netns-local", "the device cannot leave its network namespace"),
    (
        "vlan-challenged",
        "the device cannot carry VLAN frames; it never adds or strips a tag",
    ),
    ("loopback", "marks the loopback device; no frame rewrite"),
    (
        "tx-gso-robust",
        "qualifies GSO skbs from untrusted sources; every feature that could build one is refused and a packet-socket send never is one",
    ),
    (
        "rx-vlan-filter",
        "drops frames for unconfigured VLAN IDs; it never rewrites, and tagged frames are refused by the decoder",
    ),
    (
        "rx-vlan-stag-filter",
        "drops frames for unconfigured S-VLAN IDs; it never rewrites",
    ),
    (
        "rx-hashing",
        "stores a flow hash in skb metadata; frame bytes are unchanged",
    ),
    (
        "tx-nocache-copy",
        "how socket payload is copied into an skb; frame bytes are unchanged",
    ),
    (
        "tls-hw-tx-offload",
        "encrypts only records of kernel TLS sockets; bridged frames carry no TLS offload context and outgoing frames are not captured",
    ),
    (
        "hsr-fwd-offload",
        "acts only while the port is an HSR slave; a port with a master is refused and the runtime guard stops on a new master",
    ),
];

fn allowed(name: &str) -> bool {
    ALLOWED.iter().any(|(allowed, _)| *allowed == name)
}

pub fn feature_blocks(bytes: &[u8]) -> Result<Vec<FeatureBlock>, OffloadError> {
    if !bytes.len().is_multiple_of(16) {
        return Err(OffloadError::Unreadable("feature block length"));
    }
    if bytes.len() / 16 > MAX_FEATURES.div_ceil(32) {
        return Err(OffloadError::Unreadable("feature block count"));
    }
    Ok(bytes
        .chunks_exact(16)
        .map(|chunk| FeatureBlock {
            available: u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
            requested: u32::from_ne_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            active: u32::from_ne_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]),
            never_changed: u32::from_ne_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]),
        })
        .collect())
}

fn feature_name(slot: &[u8]) -> Result<String, OffloadError> {
    let end = slot
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(OffloadError::Unreadable(
            "feature name is not NUL-terminated",
        ))?;
    if slot[end + 1..].iter().any(|byte| *byte != 0) {
        return Err(OffloadError::Unreadable("feature name padding"));
    }
    let bytes = &slot[..end];
    if bytes.is_empty() {
        return Ok(String::new());
    }
    std::str::from_utf8(bytes)
        .map(|name| name.to_string())
        .map_err(|_| OffloadError::Unreadable("feature name is not UTF-8"))
}

/// Refuse a port whose feature table shows any active feature outside
/// [`ALLOWED`], fixed or not, or any active bit without a name. A table
/// that is not a complete `ETH_SS_FEATURES` response is refused as
/// unreadable.
pub fn assess(names: &[u8], blocks: &[FeatureBlock]) -> Result<(), OffloadError> {
    if !names.len().is_multiple_of(ETH_GSTRING_LEN) {
        return Err(OffloadError::Unreadable("feature name table is truncated"));
    }
    let count = names.len() / ETH_GSTRING_LEN;
    if count == 0 {
        return Err(OffloadError::Unreadable("no features"));
    }
    if count > MAX_FEATURES {
        return Err(OffloadError::Unreadable("too many features"));
    }
    if blocks.len() != count.div_ceil(32) {
        return Err(OffloadError::Unreadable("feature block count"));
    }
    // The last block may hold bits past the last name. Such a bit has no
    // name to classify, so an active one refuses the port like an unnamed
    // slot does. With exactly 32 x n names there is no such bit.
    let used = count % 32;
    if used != 0 && blocks[blocks.len() - 1].active & (u32::MAX << used) != 0 {
        return Err(OffloadError::Unreadable(
            "active feature bit beyond the name table",
        ));
    }
    let mut parsed = Vec::with_capacity(count);
    for (index, slot) in names.chunks_exact(ETH_GSTRING_LEN).enumerate() {
        let bit = 1u32 << ((index % 32) as u32);
        let active = (blocks[index / 32].active & bit) != 0;
        parsed.push((feature_name(slot)?, active));
    }
    let mut seen = BTreeSet::new();
    let mut enabled = Vec::new();
    for (name, active) in &parsed {
        if name.is_empty() {
            if *active {
                return Err(OffloadError::Unreadable("unnamed feature is active"));
            }
            continue;
        }
        if !seen.insert(name.clone()) {
            return Err(OffloadError::Unreadable("duplicate feature name"));
        }
        if *active && !allowed(name) {
            enabled.push(name.clone());
        }
    }
    for name in REQUIRED {
        if !seen.contains(*name) {
            return Err(OffloadError::Unreadable("required feature name absent"));
        }
    }
    if enabled.is_empty() {
        Ok(())
    } else {
        enabled.sort();
        Err(OffloadError::Enabled(enabled))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Features whose active bit must refuse the port. VLAN and S-tag parse
    /// and insert are included because they remove the tag from the Ethernet
    /// image; PACKET_AUXDATA would be required to put it back.
    const FORBIDDEN: &[&str] = &[
        "rx-gro",
        "rx-gro-hw",
        "rx-gro-list",
        "rx-udp-gro-forwarding",
        "rx-lro",
        "tx-generic-segmentation",
        "tx-gso-partial",
        "tx-gso-list",
        "tx-tcp-segmentation",
        "tx-tcp-ecn-segmentation",
        "tx-tcp-mangleid-segmentation",
        "tx-tcp6-segmentation",
        "tx-udp-segmentation",
        "tx-fcoe-segmentation",
        "tx-gre-segmentation",
        "tx-gre-csum-segmentation",
        "tx-ipxip4-segmentation",
        "tx-ipxip6-segmentation",
        "tx-udp_tnl-segmentation",
        "tx-udp_tnl-csum-segmentation",
        "tx-sctp-segmentation",
        "tx-esp-segmentation",
        "tx-tunnel-remcsum-segmentation",
        "rx-checksum",
        "tx-checksum-ipv4",
        "tx-checksum-ip-generic",
        "tx-checksum-ipv6",
        "tx-checksum-fcoe-crc",
        "tx-checksum-sctp",
        "esp-tx-csum-hw-offload",
        "rx-vlan-hw-parse",
        "tx-vlan-hw-insert",
        "rx-vlan-stag-hw-parse",
        "tx-vlan-stag-hw-insert",
    ];

    const REQUIRED_NAMES: &[&str] = &[
        "rx-gro",
        "rx-lro",
        "tx-generic-segmentation",
        "tx-tcp-segmentation",
        "rx-checksum",
        "tx-checksum-ipv4",
        "tx-checksum-ip-generic",
        "rx-vlan-hw-parse",
        "tx-vlan-hw-insert",
    ];

    fn pack(rows: &[(&str, bool)]) -> (Vec<u8>, Vec<FeatureBlock>) {
        let mut names = Vec::with_capacity(rows.len() * ETH_GSTRING_LEN);
        let mut active = vec![0u32; rows.len().div_ceil(32)];
        for (index, (name, on)) in rows.iter().enumerate() {
            assert!(name.len() < ETH_GSTRING_LEN, "{name}");
            let mut slot = [0u8; ETH_GSTRING_LEN];
            slot[..name.len()].copy_from_slice(name.as_bytes());
            names.extend(slot);
            if *on {
                active[index / 32] |= 1u32 << ((index % 32) as u32);
            }
        }
        let blocks = active
            .into_iter()
            .map(|word| FeatureBlock {
                available: word,
                requested: word,
                active: word,
                never_changed: 0,
            })
            .collect();
        (names, blocks)
    }

    fn quiet() -> Vec<(&'static str, bool)> {
        let mut rows: Vec<_> = FORBIDDEN
            .iter()
            .copied()
            .map(|name| (name, false))
            .collect();
        rows.push(("", false));
        rows.push(("", false));
        rows
    }

    fn assess_rows(rows: &[(&str, bool)]) -> Result<(), OffloadError> {
        let (names, blocks) = pack(rows);
        assess(&names, &blocks)
    }

    fn with_only(name: &str) -> Result<(), OffloadError> {
        let mut rows = quiet();
        let mut found = false;
        for row in &mut rows {
            if row.0 == name {
                row.1 = true;
                found = true;
            }
        }
        assert!(found, "{name} is not in the forbidden set");
        assess_rows(&rows)
    }

    #[test]
    fn required_names_are_inside_the_forbidden_set() {
        for name in REQUIRED_NAMES {
            assert!(FORBIDDEN.contains(name), "{name}");
        }
    }

    #[test]
    fn feature_blocks_reject_a_short_or_oversized_buffer() {
        assert_eq!(
            feature_blocks(&[0u8; 8]),
            Err(OffloadError::Unreadable("feature block length"))
        );
        assert_eq!(
            feature_blocks(&vec![0u8; 17 * 16]),
            Err(OffloadError::Unreadable("feature block count"))
        );
        let (names, blocks) = pack(&quiet());
        let mut raw = Vec::new();
        for block in &blocks {
            raw.extend(block.available.to_ne_bytes());
            raw.extend(block.requested.to_ne_bytes());
            raw.extend(block.active.to_ne_bytes());
            raw.extend(block.never_changed.to_ne_bytes());
        }
        assert_eq!(feature_blocks(&raw).unwrap(), blocks);
        assert!(assess(&names, &feature_blocks(&raw).unwrap()).is_ok());
    }

    #[test]
    fn inactive_offload_including_unnamed_holes_is_accepted() {
        assert!(assess_rows(&quiet()).is_ok());
    }

    #[test]
    fn unrelated_active_features_are_accepted() {
        let mut rows = quiet();
        for name in [
            "highdma",
            "tx-scatter-gather",
            "tx-scatter-gather-fraglist",
            "vlan-challenged",
            "tx-lockless",
            "netns-local",
            "loopback",
            "tx-gso-robust",
            "rx-vlan-filter",
            "rx-vlan-stag-filter",
            "rx-hashing",
            "tls-hw-tx-offload",
            "hsr-fwd-offload",
        ] {
            rows.push((name, true));
        }
        assert!(assess_rows(&rows).is_ok());
    }

    #[test]
    fn requested_and_available_bits_are_not_offload() {
        let mut rows = quiet();
        for row in &mut rows {
            if row.0 == "rx-gro" {
                row.1 = false;
            }
        }
        let (names, mut blocks) = pack(&rows);
        assert_eq!(&names[..6], b"rx-gro");
        blocks[0].available = 1;
        blocks[0].requested = 1;
        blocks[0].active = 0;
        assert!(assess(&names, &blocks).is_ok());
    }

    #[test]
    fn active_word_refuses_that_feature() {
        let (names, mut blocks) = pack(&quiet());
        assert_eq!(&names[..6], b"rx-gro");
        let mut raw = Vec::new();
        blocks[0].active = 1;
        for block in &blocks {
            raw.extend(block.available.to_ne_bytes());
            raw.extend(block.requested.to_ne_bytes());
            raw.extend(block.active.to_ne_bytes());
            raw.extend(block.never_changed.to_ne_bytes());
        }
        let parsed = feature_blocks(&raw).unwrap();
        assert_eq!(
            assess(&names, &parsed).unwrap_err(),
            OffloadError::Enabled(vec!["rx-gro".to_string()])
        );
    }

    #[test]
    fn active_gro_is_named_in_the_refusal() {
        assert_eq!(
            with_only("rx-gro").unwrap_err().to_string(),
            "interface offload must be disabled before the bridge forwards frames: rx-gro"
        );
    }

    #[test]
    fn each_forbidden_feature_alone_is_refused() {
        for name in FORBIDDEN {
            assert_eq!(
                with_only(name).unwrap_err(),
                OffloadError::Enabled(vec![(*name).to_string()]),
                "{name}"
            );
        }
    }

    #[test]
    fn forbidden_set_is_refused_together_and_unrelated_features_are_not() {
        let mut rows = quiet();
        for row in &mut rows {
            if FORBIDDEN.contains(&row.0) {
                row.1 = true;
            }
        }
        for name in ["highdma", "tx-gso-robust", "loopback", "tx-scatter-gather"] {
            rows.push((name, true));
        }
        match assess_rows(&rows) {
            Err(OffloadError::Enabled(got)) => {
                let mut expect: Vec<_> = FORBIDDEN.iter().map(|name| (*name).to_string()).collect();
                expect.sort();
                assert_eq!(got, expect);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn vlan_offload_is_refused_so_the_tag_stays_in_the_frame() {
        for name in [
            "rx-vlan-hw-parse",
            "tx-vlan-hw-insert",
            "rx-vlan-stag-hw-parse",
            "tx-vlan-stag-hw-insert",
        ] {
            assert_eq!(
                with_only(name).unwrap_err(),
                OffloadError::Enabled(vec![name.to_string()]),
                "{name}"
            );
        }
    }

    #[test]
    fn second_feature_word_is_honored() {
        let pads: Vec<String> = (0..32).map(|index| format!("pad-{index:02}")).collect();
        let mut rows: Vec<(&str, bool)> = pads.iter().map(|name| (name.as_str(), false)).collect();
        let mut rest = quiet();
        for row in &mut rest {
            if row.0 == "rx-gro" {
                row.1 = true;
            }
        }
        rows.extend(rest);
        assert_eq!(rows[32].0, "rx-gro");
        assert_eq!(
            assess_rows(&rows).unwrap_err(),
            OffloadError::Enabled(vec!["rx-gro".to_string()])
        );
    }

    #[test]
    fn fixed_active_feature_is_still_refused() {
        let (names, mut blocks) = pack(&quiet());
        blocks[0].active = 1;
        blocks[0].never_changed = 1;
        assert_eq!(
            assess(&names, &blocks).unwrap_err(),
            OffloadError::Enabled(vec!["rx-gro".to_string()])
        );
    }

    #[test]
    fn captured_loopback_table_is_refused() {
        // Read-only SIOCETHTOOL ETH_SS_FEATURES of `lo` on the Linux test
        // host, 2026-11-14. Empty slots are the kernel's unused feature bits.
        const NAMES: [&str; 64] = [
            "tx-scatter-gather",
            "tx-checksum-ipv4",
            "",
            "tx-checksum-ip-generic",
            "tx-checksum-ipv6",
            "highdma",
            "tx-scatter-gather-fraglist",
            "tx-vlan-hw-insert",
            "rx-vlan-hw-parse",
            "rx-vlan-filter",
            "vlan-challenged",
            "tx-generic-segmentation",
            "tx-lockless",
            "netns-local",
            "rx-gro",
            "rx-lro",
            "tx-tcp-segmentation",
            "tx-gso-robust",
            "tx-tcp-ecn-segmentation",
            "tx-tcp-mangleid-segmentation",
            "tx-tcp6-segmentation",
            "tx-fcoe-segmentation",
            "tx-gre-segmentation",
            "tx-gre-csum-segmentation",
            "tx-ipxip4-segmentation",
            "tx-ipxip6-segmentation",
            "tx-udp_tnl-segmentation",
            "tx-udp_tnl-csum-segmentation",
            "tx-gso-partial",
            "tx-tunnel-remcsum-segmentation",
            "tx-sctp-segmentation",
            "tx-esp-segmentation",
            "",
            "tx-udp-segmentation",
            "tx-gso-list",
            "tx-checksum-fcoe-crc",
            "tx-checksum-sctp",
            "fcoe-mtu",
            "rx-ntuple-filter",
            "rx-hashing",
            "rx-checksum",
            "tx-nocache-copy",
            "loopback",
            "rx-fcs",
            "rx-all",
            "tx-vlan-stag-hw-insert",
            "rx-vlan-stag-hw-parse",
            "rx-vlan-stag-filter",
            "l2-fwd-offload",
            "hw-tc-offload",
            "esp-hw-offload",
            "esp-tx-csum-hw-offload",
            "rx-udp_tunnel-port-offload",
            "tls-hw-tx-offload",
            "tls-hw-rx-offload",
            "rx-gro-hw",
            "tls-hw-record",
            "rx-gro-list",
            "macsec-hw-offload",
            "rx-udp-gro-forwarding",
            "hsr-tag-ins-offload",
            "hsr-tag-rm-offload",
            "hsr-fwd-offload",
            "hsr-dup-offload",
        ];
        const ACTIVE: &[&str] = &[
            "tx-scatter-gather",
            "tx-checksum-ip-generic",
            "highdma",
            "tx-scatter-gather-fraglist",
            "vlan-challenged",
            "tx-generic-segmentation",
            "tx-lockless",
            "netns-local",
            "rx-gro",
            "tx-tcp-segmentation",
            "tx-tcp-ecn-segmentation",
            "tx-tcp-mangleid-segmentation",
            "tx-tcp6-segmentation",
            "tx-sctp-segmentation",
            "tx-udp-segmentation",
            "tx-gso-list",
            "tx-checksum-sctp",
            "rx-checksum",
            "loopback",
        ];
        let rows: Vec<(&str, bool)> = NAMES
            .iter()
            .map(|name| (*name, ACTIVE.contains(name)))
            .collect();
        assert_eq!(
            assess_rows(&rows).unwrap_err(),
            OffloadError::Enabled(vec![
                "rx-checksum".to_string(),
                "rx-gro".to_string(),
                "tx-checksum-ip-generic".to_string(),
                "tx-checksum-sctp".to_string(),
                "tx-generic-segmentation".to_string(),
                "tx-gso-list".to_string(),
                "tx-sctp-segmentation".to_string(),
                "tx-tcp-ecn-segmentation".to_string(),
                "tx-tcp-mangleid-segmentation".to_string(),
                "tx-tcp-segmentation".to_string(),
                "tx-tcp6-segmentation".to_string(),
                "tx-udp-segmentation".to_string(),
            ])
        );
    }

    #[test]
    fn missing_duplicate_unnamed_and_truncated_tables_are_unreadable() {
        let dropped: Vec<_> = quiet()
            .into_iter()
            .filter(|(name, _)| *name != "rx-lro")
            .collect();
        assert_eq!(
            assess_rows(&dropped).unwrap_err(),
            OffloadError::Unreadable("required feature name absent")
        );
        let mut duplicated = quiet();
        duplicated.push(("rx-gro", false));
        assert_eq!(
            assess_rows(&duplicated).unwrap_err(),
            OffloadError::Unreadable("duplicate feature name")
        );
        let mut unnamed = quiet();
        unnamed.push(("", true));
        assert_eq!(
            assess_rows(&unnamed).unwrap_err(),
            OffloadError::Unreadable("unnamed feature is active")
        );
        let (mut names, blocks) = pack(&quiet());
        names.pop();
        assert_eq!(
            assess(&names, &blocks).unwrap_err(),
            OffloadError::Unreadable("feature name table is truncated")
        );
        assert_eq!(
            assess(&[], &[]).unwrap_err(),
            OffloadError::Unreadable("no features")
        );
        let wide = vec![0u8; 513 * ETH_GSTRING_LEN];
        let wide_blocks = vec![
            FeatureBlock {
                available: 0,
                requested: 0,
                active: 0,
                never_changed: 0,
            };
            513_usize.div_ceil(32)
        ];
        assert_eq!(
            assess(&wide, &wide_blocks).unwrap_err(),
            OffloadError::Unreadable("too many features")
        );
        let (names, mut blocks) = pack(&quiet());
        blocks.pop();
        assert_eq!(
            assess(&names, &blocks).unwrap_err(),
            OffloadError::Unreadable("feature block count")
        );
        let (mut names, blocks) = pack(&quiet());
        names[..ETH_GSTRING_LEN].fill(b'A');
        assert_eq!(
            assess(&names, &blocks).unwrap_err(),
            OffloadError::Unreadable("feature name is not NUL-terminated")
        );
        let (mut names, blocks) = pack(&quiet());
        names[0] = 0xff;
        assert_eq!(
            assess(&names, &blocks).unwrap_err(),
            OffloadError::Unreadable("feature name is not UTF-8")
        );
        let (mut names, blocks) = pack(&quiet());
        names[31] = 1;
        assert_eq!(
            assess(&names, &blocks).unwrap_err(),
            OffloadError::Unreadable("feature name padding")
        );
    }

    #[test]
    fn unknown_active_feature_is_refused() {
        // A name this policy has never classified, as a newer kernel or
        // driver may report. Not recognising it is not evidence that it
        // leaves the frame alone.
        let mut rows = quiet();
        rows.push(("rx-future-coalesce", true));
        assert_eq!(
            assess_rows(&rows).unwrap_err(),
            OffloadError::Enabled(vec!["rx-future-coalesce".to_string()])
        );
    }

    #[test]
    fn fixed_unclassified_active_feature_is_refused() {
        // `available` clear and `never_changed` set: ethtool shows it as
        // "on [fixed]". It cannot be turned off, so the port is unusable.
        let mut rows = quiet();
        rows.push(("rx-fcs", true));
        let index = rows.len() - 1;
        let (names, mut blocks) = pack(&rows);
        blocks[index / 32].available &= !(1 << (index % 32));
        blocks[index / 32].requested &= !(1 << (index % 32));
        blocks[index / 32].never_changed |= 1 << (index % 32);
        assert_eq!(
            assess(&names, &blocks).unwrap_err(),
            OffloadError::Enabled(vec!["rx-fcs".to_string()])
        );
    }

    #[test]
    fn kernel_features_outside_the_old_deny_list_are_refused() {
        // Real `netdev_features_strings` names that can change the image
        // AF_PACKET reads or sends: appended FCS, errored frames, hardware tc
        // rewrite, in-place ESP/TLS/MACsec decryption, HSR tag insert/strip,
        // L2 forwarding to a hardware queue, flow steering, FCoE jumbo MTU and
        // tunnel-port parsing.
        for name in [
            "rx-fcs",
            "rx-all",
            "hw-tc-offload",
            "esp-hw-offload",
            "tls-hw-rx-offload",
            "tls-hw-record",
            "macsec-hw-offload",
            "hsr-tag-ins-offload",
            "hsr-tag-rm-offload",
            "hsr-dup-offload",
            "l2-fwd-offload",
            "rx-ntuple-filter",
            "fcoe-mtu",
            "rx-udp_tunnel-port-offload",
        ] {
            let mut rows = quiet();
            rows.push((name, true));
            assert_eq!(
                assess_rows(&rows).unwrap_err(),
                OffloadError::Enabled(vec![name.to_string()]),
                "{name}"
            );
        }
    }

    #[test]
    fn active_bit_beyond_the_named_count_is_refused() {
        // ETHTOOL_GFEATURES returns whole 32-bit blocks. A bit past the last
        // ETH_SS_FEATURES name has no name and cannot be classified.
        let rows = quiet();
        assert_ne!(rows.len() % 32, 0);
        for bit in [rows.len(), 63] {
            let (names, mut blocks) = pack(&rows);
            blocks[bit / 32].active |= 1 << (bit % 32);
            assert_eq!(
                assess(&names, &blocks).unwrap_err(),
                OffloadError::Unreadable("active feature bit beyond the name table"),
                "{bit}"
            );
        }
        // A whole block beyond the names, quiet or active, is a count mismatch.
        for active in [0, 1] {
            let (names, mut blocks) = pack(&rows);
            blocks.push(FeatureBlock {
                available: active,
                requested: active,
                active,
                never_changed: 0,
            });
            assert_eq!(
                assess(&names, &blocks).unwrap_err(),
                OffloadError::Unreadable("feature block count")
            );
        }
    }

    #[test]
    fn block_boundaries_have_no_off_by_one() {
        let pads: Vec<String> = (0..64).map(|index| format!("pad-{index:02}")).collect();
        for count in [32usize, 33, 63, 64, 65] {
            let mut rows: Vec<(&str, bool)> =
                REQUIRED_NAMES.iter().map(|name| (*name, false)).collect();
            rows.extend(
                pads.iter()
                    .take(count - REQUIRED_NAMES.len())
                    .map(|name| (name.as_str(), false)),
            );
            assert_eq!(rows.len(), count);
            let (names, blocks) = pack(&rows);
            assert_eq!(blocks.len(), count.div_ceil(32), "{count}");
            assert!(assess(&names, &blocks).is_ok(), "{count}");
            // The last named bit is classified by its name.
            let (names, mut last) = pack(&rows);
            last[(count - 1) / 32].active |= 1 << ((count - 1) % 32);
            assert_eq!(
                assess(&names, &last).unwrap_err(),
                OffloadError::Enabled(vec![rows[count - 1].0.to_string()]),
                "{count}"
            );
            if count % 32 != 0 {
                // The first bit after the names is unnamed.
                let (names, mut tail) = pack(&rows);
                tail[count / 32].active |= 1 << (count % 32);
                assert_eq!(
                    assess(&names, &tail).unwrap_err(),
                    OffloadError::Unreadable("active feature bit beyond the name table"),
                    "{count}"
                );
            } else {
                // Exactly 32 x n names: one more block is a count mismatch.
                let (names, mut extra) = pack(&rows);
                extra.push(FeatureBlock {
                    available: 1,
                    requested: 1,
                    active: 1,
                    never_changed: 0,
                });
                assert_eq!(
                    assess(&names, &extra).unwrap_err(),
                    OffloadError::Unreadable("feature block count"),
                    "{count}"
                );
            }
        }
    }

    #[test]
    fn allowlist_is_disjoint_from_the_refused_set_and_each_entry_is_accepted() {
        for (name, reason) in ALLOWED {
            assert!(!FORBIDDEN.contains(name), "{name}");
            assert!(!reason.is_empty(), "{name}");
            let mut rows = quiet();
            rows.push((name, true));
            assert!(assess_rows(&rows).is_ok(), "{name}");
        }
        let mut names: Vec<_> = ALLOWED.iter().map(|(name, _)| *name).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), ALLOWED.len());
    }

    #[test]
    fn unknown_and_known_refusals_are_reported_together_and_sorted() {
        let mut rows = quiet();
        for row in &mut rows {
            if row.0 == "rx-gro" {
                row.1 = true;
            }
        }
        rows.push(("zz-new-offload", true));
        rows.push(("esp-hw-offload", true));
        rows.push(("highdma", true));
        assert_eq!(
            assess_rows(&rows).unwrap_err(),
            OffloadError::Enabled(vec![
                "esp-hw-offload".to_string(),
                "rx-gro".to_string(),
                "zz-new-offload".to_string(),
            ])
        );
    }

    #[test]
    fn inactive_unknown_feature_is_accepted() {
        let mut rows = quiet();
        rows.push(("rx-future-coalesce", false));
        assert!(assess_rows(&rows).is_ok());
    }
}
