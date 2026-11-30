//! Runtime guard for the lab AF_PACKET bridge.
//!
//! [`super::offload::assess`] checks one feature table at startup. That table
//! can change while the bridge runs: `ethtool -K` on a port, a link that goes
//! down or loses carrier, a rename, a driver reload, or a new device that
//! takes the port's name. A frame read after such a change can be a coalesced
//! superframe, carry a pseudo-header checksum residue or have lost its VLAN
//! tag, the same as with offload left on at startup.
//!
//! The guard only ever stops the bridge. It never turns forwarding back on.
//! Three sources feed it:
//!
//! 1. Link notifications (`RTNLGRP_LINK`). The kernel queues `RTM_NEWLINK`
//!    for every feature change (`NETDEV_FEAT_CHANGE`), admin up/down, carrier
//!    change, rename, MTU change and master change, and `RTM_DELLINK` when a
//!    device goes away. The message is queued inside the system call that
//!    makes the change, before `ethtool -K` or `ip link` returns. The bridge
//!    subscribes before it reads either port. It drains the queue after it
//!    reads a frame and before each image it sends. So a change whose command
//!    has returned before a frame is read stops the bridge before that frame
//!    or any later one is forwarded. This is not atomic with `send`: a change
//!    that lands between the last drain and a `send` is seen at the next
//!    drain, and the image already in flight comes from a frame read before
//!    the change. A lost notification (`ENOBUFS`), one that does not parse,
//!    or one about an interface other than loopback and the two ports is a
//!    stop too.
//! 2. A full re-read of both ports at least [`RECHECK_INTERVAL`] apart, on
//!    every wake of the bridge, busy or idle. It compares name and ifindex
//!    both ways, the up/running flags, MTU, master and every active feature
//!    word with the startup snapshot. It bounds a change that sent no
//!    notification.
//! 3. Per-frame `PACKET_AUXDATA`. A frame the kernel marks as
//!    `CHECKSUM_PARTIAL`, a frame whose VLAN tag was moved into metadata, a
//!    TCP GSO train or a frame longer than MTU plus the Ethernet header is not
//!    forwarded. This covers a frame coalesced in the instant between a
//!    feature write and its notification.
//!
//! The guard does not watch XDP or tc programs, xfrm states, addresses or
//! sysctls. Those are checked once at startup or not at all; see
//! `docs/geneva-live-bridge.md`.

use super::offload::{self, FeatureBlock, OffloadError};
use std::fmt;
use std::time::{Duration, Instant};

/// Longest gap between two full re-reads of the ports while the bridge runs.
/// The bridge also wakes at least this often, so a change that sends no
/// notification stops it within two intervals.
pub const RECHECK_INTERVAL: Duration = Duration::from_millis(100);
/// Ethernet header without a VLAN tag.
pub const ETH_HLEN: usize = 14;
/// Link notifications drained in one call. More than this is treated as a
/// storm, not as a backlog to skip.
pub const MAX_NOTIFICATIONS: usize = 1024;

pub const IFF_UP: u32 = 0x1;
pub const IFF_RUNNING: u32 = 0x40;
/// Flags whose change means the link went up or down. Both `SIOCGIFFLAGS` and
/// `ifinfomsg.ifi_flags` carry them.
const LINK_FLAGS: u32 = IFF_UP | IFF_RUNNING;

/// `tpacket_auxdata.tp_status` bits (`linux/if_packet.h`).
pub const TP_STATUS_CSUMNOTREADY: u32 = 1 << 3;
pub const TP_STATUS_VLAN_VALID: u32 = 1 << 4;
pub const TP_STATUS_VLAN_TPID_VALID: u32 = 1 << 6;
pub const TP_STATUS_GSO_TCP: u32 = 1 << 8;

const NLMSG_HDRLEN: usize = 16;
const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_OVERRUN: u16 = 4;
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
const IFINFOMSG_LEN: usize = 16;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_MASTER: u16 = 10;
const NLA_TYPE_MASK: u16 = 0x3fff;
const IFNAMSIZ: usize = 16;

/// Kernel state of one bridge port at one moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortState {
    pub ifindex: u32,
    pub name: String,
    pub flags: u32,
    pub mtu: u32,
    pub master: bool,
    /// `ETH_SS_FEATURES` name table, `ETH_GSTRING_LEN` bytes per feature.
    pub names: Vec<u8>,
    pub blocks: Vec<FeatureBlock>,
}

impl PortState {
    /// A port the bridge may forward on: offload policy satisfied, link up
    /// with carrier, no master.
    pub fn usable(&self) -> Result<(), GuardError> {
        offload::assess(&self.names, &self.blocks).map_err(|error| GuardError::Offload {
            port: self.name.clone(),
            error,
        })?;
        if self.ifindex == 0 || self.mtu == 0 {
            return Err(self.changed("interface has no index or MTU"));
        }
        if self.flags & LINK_FLAGS != LINK_FLAGS {
            return Err(self.changed("link must be up with carrier before forwarding"));
        }
        if self.master {
            return Err(self.changed("interface has a master"));
        }
        Ok(())
    }

    fn active(&self) -> impl Iterator<Item = u32> + '_ {
        self.blocks.iter().map(|block| block.active)
    }

    fn changed(&self, what: &'static str) -> GuardError {
        GuardError::Changed {
            port: self.name.clone(),
            what,
        }
    }
}

/// What the kernel reported about one received frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameMeta {
    /// Length of the frame on the socket (the `MSG_TRUNC` result).
    pub len: usize,
    /// `tpacket_auxdata.tp_status`, `None` when no auxdata arrived.
    pub status: Option<u32>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum GuardError {
    Offload { port: String, error: OffloadError },
    Changed { port: String, what: &'static str },
    Frame { port: String, what: &'static str },
    Notification(&'static str),
    Io { port: String, reason: String },
}

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Offload { port, error } => write!(f, "{port}: {error}"),
            Self::Changed { port, what } => write!(f, "{port}: {what}; forwarding stopped"),
            Self::Frame { port, what } => {
                write!(f, "{port}: {what}; frame not forwarded, forwarding stopped")
            }
            Self::Notification(what) => {
                write!(f, "link notifications: {what}; forwarding stopped")
            }
            Self::Io { port, reason } => write!(f, "{port}: {reason}"),
        }
    }
}

impl std::error::Error for GuardError {}

/// Kernel access the guard needs. The bridge implements it over real
/// sockets. Tests implement it over a scripted kernel.
pub trait PortIo {
    /// Copy the next queued link notification datagram into `buffer` without
    /// blocking. `Ok(false)` means none is queued. A lost notification is an
    /// error, not an empty queue.
    fn link_datagram(&mut self, buffer: &mut Vec<u8>) -> Result<bool, GuardError>;
    /// Read the current state of `port` (0 or 1) by its startup name and
    /// bound ifindex.
    fn read_port(&mut self, port: usize) -> Result<PortState, GuardError>;
    /// Send one image out of `port`.
    fn transmit(&mut self, port: usize, image: &[u8]) -> Result<(), GuardError>;
}

/// One `RTM_NEWLINK` or `RTM_DELLINK`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkMessage {
    pub removed: bool,
    pub ifindex: u32,
    pub flags: u32,
    pub name: Option<String>,
    pub mtu: Option<u32>,
    pub master: Option<u32>,
}

fn align4(len: usize) -> usize {
    len.next_multiple_of(4)
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Parse one rtnetlink datagram from the link group. Anything other than
/// link messages and no-ops is an error: the bridge subscribes to nothing
/// else.
pub fn link_messages(datagram: &[u8]) -> Result<Vec<LinkMessage>, GuardError> {
    if datagram.is_empty() {
        return Err(GuardError::Notification("empty datagram"));
    }
    let mut messages = Vec::new();
    let mut rest = datagram;
    while !rest.is_empty() {
        if rest.len() < NLMSG_HDRLEN {
            return Err(GuardError::Notification("truncated message header"));
        }
        let len = u32_at(rest, 0) as usize;
        if len < NLMSG_HDRLEN || len > rest.len() {
            return Err(GuardError::Notification("message length"));
        }
        let body = &rest[NLMSG_HDRLEN..len];
        match u16_at(rest, 4) {
            NLMSG_NOOP | NLMSG_DONE => {}
            NLMSG_ERROR => return Err(GuardError::Notification("kernel reported an error")),
            NLMSG_OVERRUN => return Err(GuardError::Notification("kernel reported lost messages")),
            kind @ (RTM_NEWLINK | RTM_DELLINK) => {
                messages.push(link_message(kind == RTM_DELLINK, body)?)
            }
            _ => return Err(GuardError::Notification("unexpected message type")),
        }
        let step = align4(len);
        if step >= rest.len() {
            break;
        }
        rest = &rest[step..];
    }
    Ok(messages)
}

fn link_message(removed: bool, body: &[u8]) -> Result<LinkMessage, GuardError> {
    if body.len() < IFINFOMSG_LEN {
        return Err(GuardError::Notification("truncated ifinfomsg"));
    }
    let ifindex = i32::from_ne_bytes([body[4], body[5], body[6], body[7]]);
    if ifindex <= 0 {
        return Err(GuardError::Notification(
            "link message without an interface index",
        ));
    }
    let mut message = LinkMessage {
        removed,
        ifindex: ifindex as u32,
        flags: u32_at(body, 8),
        name: None,
        mtu: None,
        master: None,
    };
    let mut rest = &body[IFINFOMSG_LEN..];
    while !rest.is_empty() {
        if rest.len() < 4 {
            return Err(GuardError::Notification("truncated attribute header"));
        }
        let len = u16_at(rest, 0) as usize;
        if len < 4 || len > rest.len() {
            return Err(GuardError::Notification("attribute length"));
        }
        let payload = &rest[4..len];
        match u16_at(rest, 2) & NLA_TYPE_MASK {
            IFLA_IFNAME => {
                let end = payload
                    .iter()
                    .position(|byte| *byte == 0)
                    .ok_or(GuardError::Notification("interface name is not terminated"))?;
                if end == 0 || end >= IFNAMSIZ {
                    return Err(GuardError::Notification("interface name length"));
                }
                let name = std::str::from_utf8(&payload[..end])
                    .map_err(|_| GuardError::Notification("interface name is not UTF-8"))?;
                if message.name.replace(name.to_string()).is_some() {
                    return Err(GuardError::Notification("duplicate interface name"));
                }
            }
            IFLA_MTU => message.mtu = Some(single_u32(payload, message.mtu, "MTU attribute")?),
            IFLA_MASTER => {
                message.master = Some(single_u32(payload, message.master, "master attribute")?)
            }
            _ => {}
        }
        let step = align4(len);
        if step >= rest.len() {
            break;
        }
        rest = &rest[step..];
    }
    Ok(message)
}

/// A 4-byte attribute that may appear once.
fn single_u32(payload: &[u8], seen: Option<u32>, what: &'static str) -> Result<u32, GuardError> {
    if payload.len() != 4 || seen.is_some() {
        return Err(GuardError::Notification(what));
    }
    Ok(u32_at(payload, 0))
}

/// Startup snapshot of both ports plus the rules that stop forwarding.
pub struct Guard {
    ports: [PortState; 2],
    loopback: Option<u32>,
    checked: Instant,
    buffer: Vec<u8>,
}

impl Guard {
    /// `ports` are the states read before the packet sockets were bound.
    /// `loopback` is the namespace's `lo` ifindex: its notifications are
    /// ignored. A notification about any other interface stops the bridge,
    /// because the namespace must contain only `lo` and the two ports.
    pub fn new(
        ports: [PortState; 2],
        loopback: Option<u32>,
        now: Instant,
    ) -> Result<Self, GuardError> {
        for port in &ports {
            port.usable()?;
            if Some(port.ifindex) == loopback {
                return Err(port.changed("loopback cannot be a bridge port"));
            }
        }
        if ports[0].ifindex == ports[1].ifindex || ports[0].name == ports[1].name {
            return Err(ports[0].changed("both bridge ports are the same interface"));
        }
        Ok(Self {
            ports,
            loopback,
            checked: now,
            buffer: Vec::new(),
        })
    }

    /// Largest frame `port` can deliver without coalescing.
    pub fn frame_limit(&self, port: usize) -> usize {
        self.ports[port].mtu as usize + ETH_HLEN
    }

    /// Refuse a frame whose kernel metadata shows offload at work.
    pub fn admit(&self, port: usize, frame: &FrameMeta) -> Result<(), GuardError> {
        let refuse = |what| {
            Err(GuardError::Frame {
                port: self.ports[port].name.clone(),
                what,
            })
        };
        let Some(status) = frame.status else {
            return refuse("frame arrived without PACKET_AUXDATA");
        };
        if status & TP_STATUS_CSUMNOTREADY != 0 {
            return refuse("frame checksum is unfinished (CHECKSUM_PARTIAL)");
        }
        if status & (TP_STATUS_VLAN_VALID | TP_STATUS_VLAN_TPID_VALID) != 0 {
            return refuse("VLAN tag was moved out of the frame");
        }
        if status & TP_STATUS_GSO_TCP != 0 {
            return refuse("frame is a TCP GSO train");
        }
        if frame.len > self.frame_limit(port) {
            return refuse("frame is longer than MTU plus Ethernet header (coalesced)");
        }
        Ok(())
    }

    /// Drain queued link notifications, then re-read both ports if the last
    /// re-read is at least [`RECHECK_INTERVAL`] old.
    pub fn tick<I: PortIo>(&mut self, io: &mut I, now: Instant) -> Result<(), GuardError> {
        self.drain(io)?;
        if now.saturating_duration_since(self.checked) >= RECHECK_INTERVAL {
            self.recheck_all(io, now)?;
        }
        Ok(())
    }

    /// Drain notifications and re-read both ports now. The bridge calls this
    /// once after both packet sockets are bound: the subscription predates
    /// the startup reads, so a change in between is in the queue or in the
    /// re-read.
    pub fn recheck_all<I: PortIo>(&mut self, io: &mut I, now: Instant) -> Result<(), GuardError> {
        self.drain(io)?;
        for port in 0..2 {
            self.recheck(io, port)?;
        }
        self.checked = now;
        Ok(())
    }

    /// Gate one received frame, then send its images out of the other port.
    /// Every image is preceded by a drain, so nothing is sent after a queued
    /// notification shows a change.
    pub fn forward<I: PortIo>(
        &mut self,
        io: &mut I,
        port: usize,
        frame: &FrameMeta,
        images: &[Vec<u8>],
        now: Instant,
    ) -> Result<u64, GuardError> {
        self.admit(port, frame)?;
        self.tick(io, now)?;
        for (index, image) in images.iter().enumerate() {
            if index > 0 {
                self.drain(io)?;
            }
            io.transmit(1 - port, image)?;
        }
        Ok(images.len() as u64)
    }

    fn drain<I: PortIo>(&mut self, io: &mut I) -> Result<(), GuardError> {
        let mut count = 0;
        while io.link_datagram(&mut self.buffer)? {
            count += 1;
            if count > MAX_NOTIFICATIONS {
                return Err(GuardError::Notification("too many notifications at once"));
            }
            for message in link_messages(&self.buffer)? {
                self.observe(io, &message)?;
            }
        }
        Ok(())
    }

    fn observe<I: PortIo>(&self, io: &mut I, message: &LinkMessage) -> Result<(), GuardError> {
        let Some(port) = self
            .ports
            .iter()
            .position(|state| state.ifindex == message.ifindex)
        else {
            if let Some(name) = &message.name {
                if let Some(state) = self.ports.iter().find(|state| state.name == *name) {
                    return Err(state.changed("another interface now has this port's name"));
                }
            }
            if Some(message.ifindex) == self.loopback && !message.removed {
                return Ok(());
            }
            return Err(GuardError::Changed {
                port: format!("ifindex {}", message.ifindex),
                what: "an unselected interface appeared or changed in the bridge namespace",
            });
        };
        let base = &self.ports[port];
        if message.removed {
            return Err(base.changed("interface was removed"));
        }
        if message
            .name
            .as_deref()
            .is_some_and(|name| name != base.name)
        {
            return Err(base.changed("interface was renamed"));
        }
        if message.flags & LINK_FLAGS != base.flags & LINK_FLAGS {
            return Err(base.changed("link went down or up"));
        }
        if message.mtu.is_some_and(|mtu| mtu != base.mtu) {
            return Err(base.changed("MTU changed"));
        }
        if message.master.is_some_and(|master| master != 0) {
            return Err(base.changed("interface gained a master"));
        }
        // A feature change shows nothing above. Re-read before going on.
        self.recheck(io, port)
    }

    fn recheck<I: PortIo>(&self, io: &mut I, port: usize) -> Result<(), GuardError> {
        let now = io.read_port(port)?;
        let base = &self.ports[port];
        if now.ifindex != base.ifindex {
            return Err(base.changed("interface index changed (device replaced)"));
        }
        if now.name != base.name {
            return Err(base.changed("interface was renamed"));
        }
        if now.flags & LINK_FLAGS != base.flags & LINK_FLAGS {
            return Err(base.changed("link went down or up"));
        }
        if now.mtu != base.mtu {
            return Err(base.changed("MTU changed"));
        }
        if now.master {
            return Err(base.changed("interface gained a master"));
        }
        if now.names != base.names {
            return Err(base.changed("feature name table changed"));
        }
        if !now.active().eq(base.active()) {
            return Err(base.changed("offload state changed"));
        }
        now.usable()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::offload::ETH_GSTRING_LEN;
    use std::collections::VecDeque;

    const OUT: u32 = 7;
    const IN: u32 = 8;
    const LO: u32 = 1;
    const UP: u32 = IFF_UP | IFF_RUNNING;

    /// The required names plus a few the policy allows to stay on.
    const TABLE: &[&str] = &[
        "tx-scatter-gather",
        "tx-checksum-ipv4",
        "tx-checksum-ip-generic",
        "highdma",
        "tx-vlan-hw-insert",
        "rx-vlan-hw-parse",
        "tx-generic-segmentation",
        "tx-lockless",
        "rx-gro",
        "rx-lro",
        "tx-tcp-segmentation",
        "rx-checksum",
    ];

    fn table(active: &[&str]) -> (Vec<u8>, Vec<FeatureBlock>) {
        let mut names = Vec::new();
        let mut word = 0u32;
        for (index, name) in TABLE.iter().enumerate() {
            let mut slot = [0u8; ETH_GSTRING_LEN];
            slot[..name.len()].copy_from_slice(name.as_bytes());
            names.extend(slot);
            if active.contains(name) {
                word |= 1 << index;
            }
        }
        (
            names,
            vec![FeatureBlock {
                available: word,
                requested: word,
                active: word,
                never_changed: 0,
            }],
        )
    }

    fn port(ifindex: u32, name: &str, active: &[&str]) -> PortState {
        let (names, blocks) = table(active);
        PortState {
            ifindex,
            name: name.to_string(),
            flags: UP,
            mtu: 1500,
            master: false,
            names,
            blocks,
        }
    }

    const QUIET: &[&str] = &["tx-scatter-gather", "highdma", "tx-lockless"];

    fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut bytes = ((4 + payload.len()) as u16).to_ne_bytes().to_vec();
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(payload);
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
        bytes
    }

    fn name_attr(name: &str) -> Vec<u8> {
        let mut payload = name.as_bytes().to_vec();
        payload.push(0);
        attr(IFLA_IFNAME, &payload)
    }

    fn message(kind: u16, ifindex: u32, flags: u32, attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![0u8, 0];
        body.extend(1u16.to_ne_bytes());
        body.extend((ifindex as i32).to_ne_bytes());
        body.extend(flags.to_ne_bytes());
        body.extend(0u32.to_ne_bytes());
        for attr in attrs {
            body.extend(attr);
        }
        let mut bytes = ((NLMSG_HDRLEN + body.len()) as u32).to_ne_bytes().to_vec();
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(0u16.to_ne_bytes());
        bytes.extend(0u32.to_ne_bytes());
        bytes.extend(0u32.to_ne_bytes());
        bytes.extend(body);
        bytes
    }

    /// `RTM_NEWLINK` as `netdev_features_change` sends it: same name, flags
    /// and MTU, plus `IFLA_EVENT = IFLA_EVENT_FEATURES`.
    fn feature_change(ifindex: u32, name: &str) -> Vec<u8> {
        message(
            RTM_NEWLINK,
            ifindex,
            UP,
            &[
                name_attr(name),
                attr(IFLA_MTU, &1500u32.to_ne_bytes()),
                attr(44, &2u32.to_ne_bytes()),
            ],
        )
    }

    /// Scripted kernel: port state, a notification queue, and the frames that
    /// actually left.
    struct Kernel {
        ports: [PortState; 2],
        queue: VecDeque<Result<Vec<u8>, GuardError>>,
        sent: Vec<(usize, Vec<u8>)>,
        reads: usize,
    }

    impl Kernel {
        fn new() -> Self {
            Self {
                ports: [port(OUT, "out0", QUIET), port(IN, "in0", QUIET)],
                queue: VecDeque::new(),
                sent: Vec::new(),
                reads: 0,
            }
        }

        fn guard(&self, now: Instant) -> Guard {
            Guard::new(self.ports.clone(), Some(LO), now).unwrap()
        }

        /// `ethtool -K out0 <name> on`: the feature word changes and the
        /// kernel queues one notification before the command returns.
        fn ethtool_on(&mut self, name: &str) {
            let mut active = QUIET.to_vec();
            active.push(name);
            let (names, blocks) = table(&active);
            self.ports[0].names = names;
            self.ports[0].blocks = blocks;
            self.queue.push_back(Ok(feature_change(OUT, "out0")));
        }
    }

    impl PortIo for Kernel {
        fn link_datagram(&mut self, buffer: &mut Vec<u8>) -> Result<bool, GuardError> {
            match self.queue.pop_front() {
                None => Ok(false),
                Some(Ok(datagram)) => {
                    buffer.clear();
                    buffer.extend(datagram);
                    Ok(true)
                }
                Some(Err(error)) => Err(error),
            }
        }

        fn read_port(&mut self, port: usize) -> Result<PortState, GuardError> {
            self.reads += 1;
            Ok(self.ports[port].clone())
        }

        fn transmit(&mut self, port: usize, image: &[u8]) -> Result<(), GuardError> {
            self.sent.push((port, image.to_vec()));
            Ok(())
        }
    }

    fn clean(len: usize) -> FrameMeta {
        FrameMeta {
            len,
            status: Some(1),
        }
    }

    fn frame(tag: u8) -> Vec<Vec<u8>> {
        vec![vec![tag; 70]]
    }

    #[test]
    fn feature_enabled_after_start_stops_forwarding_before_the_next_frame() {
        let start = Instant::now();
        for name in [
            "rx-gro",
            "rx-checksum",
            "tx-tcp-segmentation",
            "rx-vlan-hw-parse",
        ] {
            let mut kernel = Kernel::new();
            let mut guard = kernel.guard(start);
            assert_eq!(
                guard.forward(&mut kernel, 0, &clean(70), &frame(1), start),
                Ok(1),
                "{name}"
            );
            kernel.ethtool_on(name);
            // Same instant: the periodic re-read is not due. Only the queued
            // notification can stop this frame.
            assert_eq!(
                guard.forward(&mut kernel, 0, &clean(70), &frame(2), start),
                Err(GuardError::Changed {
                    port: "out0".to_string(),
                    what: "offload state changed",
                }),
                "{name}"
            );
            assert_eq!(kernel.sent, vec![(1, vec![1u8; 70])], "{name}");
        }
    }

    #[test]
    fn unsignalled_change_stops_forwarding_within_the_recheck_interval() {
        let start = Instant::now();
        let mut kernel = Kernel::new();
        let mut guard = kernel.guard(start);
        let (names, blocks) = table(&["tx-scatter-gather", "highdma", "tx-lockless", "rx-gro"]);
        kernel.ports[0].names = names;
        kernel.ports[0].blocks = blocks;
        // No notification. Inside the interval the change is not yet seen.
        let early = start + RECHECK_INTERVAL / 2;
        assert_eq!(
            guard.forward(&mut kernel, 0, &clean(70), &frame(1), early),
            Ok(1)
        );
        let due = start + RECHECK_INTERVAL;
        assert_eq!(
            guard.forward(&mut kernel, 0, &clean(70), &frame(2), due),
            Err(GuardError::Changed {
                port: "out0".to_string(),
                what: "offload state changed",
            })
        );
        assert_eq!(kernel.sent, vec![(1, vec![1u8; 70])]);
    }

    #[test]
    fn idle_tick_stops_on_a_change_without_traffic() {
        let start = Instant::now();
        let mut kernel = Kernel::new();
        let mut guard = kernel.guard(start);
        kernel.ethtool_on("rx-gro");
        assert!(guard.tick(&mut kernel, start).is_err());
        assert!(kernel.sent.is_empty());
    }

    #[test]
    fn link_down_rename_removal_and_master_stop_forwarding() {
        let start = Instant::now();
        let cases = [
            (
                message(RTM_NEWLINK, OUT, IFF_UP, &[name_attr("out0")]),
                "link went down or up",
            ),
            (
                message(RTM_NEWLINK, OUT, 0, &[name_attr("out0")]),
                "link went down or up",
            ),
            (
                message(RTM_NEWLINK, OUT, UP, &[name_attr("evil0")]),
                "interface was renamed",
            ),
            (
                message(RTM_DELLINK, OUT, UP, &[name_attr("out0")]),
                "interface was removed",
            ),
            (
                message(
                    RTM_NEWLINK,
                    OUT,
                    UP,
                    &[name_attr("out0"), attr(IFLA_MASTER, &9u32.to_ne_bytes())],
                ),
                "interface gained a master",
            ),
            (
                message(
                    RTM_NEWLINK,
                    OUT,
                    UP,
                    &[name_attr("out0"), attr(IFLA_MTU, &9000u32.to_ne_bytes())],
                ),
                "MTU changed",
            ),
        ];
        for (datagram, what) in cases {
            let mut kernel = Kernel::new();
            let mut guard = kernel.guard(start);
            kernel.queue.push_back(Ok(datagram));
            assert_eq!(
                guard.forward(&mut kernel, 0, &clean(70), &frame(1), start),
                Err(GuardError::Changed {
                    port: "out0".to_string(),
                    what,
                })
            );
            assert!(kernel.sent.is_empty(), "{what}");
        }
    }

    #[test]
    fn replaced_or_renamed_device_is_caught_by_the_re_read() {
        let start = Instant::now();
        for (ifindex, name, what) in [
            (
                OUT + 10,
                "out0",
                "interface index changed (device replaced)",
            ),
            (OUT, "other0", "interface was renamed"),
        ] {
            let mut kernel = Kernel::new();
            let mut guard = kernel.guard(start);
            kernel.ports[0].ifindex = ifindex;
            kernel.ports[0].name = name.to_string();
            assert_eq!(
                guard.forward(
                    &mut kernel,
                    0,
                    &clean(70),
                    &frame(1),
                    start + RECHECK_INTERVAL
                ),
                Err(GuardError::Changed {
                    port: "out0".to_string(),
                    what,
                })
            );
            assert!(kernel.sent.is_empty());
        }
    }

    #[test]
    fn other_interfaces_and_name_takeover_stop_forwarding() {
        let start = Instant::now();
        for (datagram, port, what) in [
            (
                message(RTM_NEWLINK, 30, UP, &[name_attr("veth9")]),
                "ifindex 30",
                "an unselected interface appeared or changed in the bridge namespace",
            ),
            (
                message(RTM_NEWLINK, 31, UP, &[name_attr("in0")]),
                "in0",
                "another interface now has this port's name",
            ),
        ] {
            let mut kernel = Kernel::new();
            let mut guard = kernel.guard(start);
            kernel.queue.push_back(Ok(datagram));
            assert_eq!(
                guard.forward(&mut kernel, 0, &clean(70), &frame(1), start),
                Err(GuardError::Changed {
                    port: port.to_string(),
                    what,
                })
            );
            assert!(kernel.sent.is_empty());
        }
    }

    #[test]
    fn lost_or_malformed_notifications_stop_forwarding() {
        let start = Instant::now();
        let mut truncated = feature_change(OUT, "out0");
        truncated.truncate(20);
        for queued in [
            Err(GuardError::Notification("lost (ENOBUFS)")),
            Ok(truncated),
            Ok(message(NLMSG_OVERRUN, OUT, UP, &[])),
            Ok(message(20, OUT, UP, &[])),
        ] {
            let mut kernel = Kernel::new();
            let mut guard = kernel.guard(start);
            kernel.queue.push_back(queued);
            assert!(matches!(
                guard.forward(&mut kernel, 0, &clean(70), &frame(1), start),
                Err(GuardError::Notification(_))
            ));
            assert!(kernel.sent.is_empty());
        }
    }

    #[test]
    fn frame_metadata_from_offload_is_not_forwarded() {
        let start = Instant::now();
        for (meta, what) in [
            (
                FrameMeta {
                    len: 70,
                    status: None,
                },
                "frame arrived without PACKET_AUXDATA",
            ),
            (
                FrameMeta {
                    len: 70,
                    status: Some(1 | TP_STATUS_CSUMNOTREADY),
                },
                "frame checksum is unfinished (CHECKSUM_PARTIAL)",
            ),
            (
                FrameMeta {
                    len: 70,
                    status: Some(1 | TP_STATUS_VLAN_VALID | TP_STATUS_VLAN_TPID_VALID),
                },
                "VLAN tag was moved out of the frame",
            ),
            (
                FrameMeta {
                    len: 70,
                    status: Some(1 | TP_STATUS_GSO_TCP),
                },
                "frame is a TCP GSO train",
            ),
            (
                FrameMeta {
                    len: 1500 + ETH_HLEN + 1,
                    status: Some(1),
                },
                "frame is longer than MTU plus Ethernet header (coalesced)",
            ),
        ] {
            let mut kernel = Kernel::new();
            let mut guard = kernel.guard(start);
            assert_eq!(
                guard.forward(&mut kernel, 0, &meta, &frame(1), start),
                Err(GuardError::Frame {
                    port: "out0".to_string(),
                    what,
                })
            );
            assert!(kernel.sent.is_empty(), "{what}");
        }
    }

    #[test]
    fn change_during_a_batch_stops_the_remaining_images() {
        let start = Instant::now();
        let mut kernel = Kernel::new();
        let mut guard = kernel.guard(start);
        struct Racing<'a>(&'a mut Kernel);
        impl PortIo for Racing<'_> {
            fn link_datagram(&mut self, buffer: &mut Vec<u8>) -> Result<bool, GuardError> {
                self.0.link_datagram(buffer)
            }
            fn read_port(&mut self, port: usize) -> Result<PortState, GuardError> {
                self.0.read_port(port)
            }
            fn transmit(&mut self, port: usize, image: &[u8]) -> Result<(), GuardError> {
                self.0.transmit(port, image)?;
                // The change lands while the first image is on its way.
                self.0.ethtool_on("rx-gro");
                Ok(())
            }
        }
        let images = [vec![1u8; 60], vec![2u8; 60], vec![3u8; 60]];
        assert!(guard
            .forward(&mut Racing(&mut kernel), 0, &clean(70), &images, start)
            .is_err());
        assert_eq!(kernel.sent, vec![(1, vec![1u8; 60])]);
    }

    #[test]
    fn active_bit_beyond_the_names_is_refused_at_start_and_on_re_read() {
        // TABLE names 12 features in one block; bits 12..=31 have no name.
        let start = Instant::now();
        let mut tailed = port(OUT, "out0", QUIET);
        tailed.blocks[0].active |= 1 << 31;
        assert!(matches!(
            Guard::new([tailed, port(IN, "in0", QUIET)], Some(LO), start),
            Err(GuardError::Offload { .. })
        ));
        let mut kernel = Kernel::new();
        let mut guard = kernel.guard(start);
        kernel.ports[0].blocks[0].active |= 1 << 12;
        assert_eq!(
            guard.forward(
                &mut kernel,
                0,
                &clean(70),
                &frame(1),
                start + RECHECK_INTERVAL
            ),
            Err(GuardError::Changed {
                port: "out0".to_string(),
                what: "offload state changed",
            })
        );
        assert!(kernel.sent.is_empty());
    }

    #[test]
    fn harmless_notifications_keep_forwarding() {
        let start = Instant::now();
        let mut kernel = Kernel::new();
        let mut guard = kernel.guard(start);
        // Loopback activity, and a port notification that changes nothing
        // (for example a queue length change), cost one re-read each.
        kernel
            .queue
            .push_back(Ok(message(RTM_NEWLINK, LO, UP, &[name_attr("lo")])));
        kernel.queue.push_back(Ok(feature_change(IN, "in0")));
        assert_eq!(
            guard.forward(&mut kernel, 1, &clean(70), &frame(5), start),
            Ok(1)
        );
        assert_eq!(kernel.sent, vec![(0, vec![5u8; 70])]);
        assert_eq!(kernel.reads, 1);
        // The snapshot is exact: even an allowed feature turning off stops
        // the port.
        let mut allowed = QUIET.to_vec();
        allowed.retain(|name| *name != "tx-scatter-gather");
        let (names, blocks) = table(&allowed);
        kernel.ports[1].names = names;
        kernel.ports[1].blocks = blocks;
        kernel.queue.push_back(Ok(feature_change(IN, "in0")));
        assert_eq!(
            guard.forward(&mut kernel, 1, &clean(70), &frame(6), start),
            Err(GuardError::Changed {
                port: "in0".to_string(),
                what: "offload state changed",
            })
        );
        assert_eq!(kernel.sent.len(), 1);
    }

    #[test]
    fn periodic_re_read_is_bounded_by_the_interval() {
        let start = Instant::now();
        let mut kernel = Kernel::new();
        let mut guard = kernel.guard(start);
        for step in 0..10u32 {
            guard
                .tick(&mut kernel, start + RECHECK_INTERVAL * step / 4)
                .unwrap();
        }
        // Ten wakes over 2.25 intervals: two re-reads of two ports.
        assert_eq!(kernel.reads, 4);
    }

    #[test]
    fn startup_refuses_unusable_ports() {
        let start = Instant::now();
        let down = PortState {
            flags: IFF_UP,
            ..port(OUT, "out0", QUIET)
        };
        assert_eq!(
            Guard::new([down, port(IN, "in0", QUIET)], Some(LO), start).err(),
            Some(GuardError::Changed {
                port: "out0".to_string(),
                what: "link must be up with carrier before forwarding",
            })
        );
        let enslaved = PortState {
            master: true,
            ..port(OUT, "out0", QUIET)
        };
        assert!(Guard::new([enslaved, port(IN, "in0", QUIET)], Some(LO), start).is_err());
        assert!(matches!(
            Guard::new(
                [port(OUT, "out0", &["rx-gro"]), port(IN, "in0", QUIET)],
                Some(LO),
                start
            ),
            Err(GuardError::Offload { .. })
        ));
        assert!(Guard::new(
            [port(OUT, "out0", QUIET), port(OUT, "out0", QUIET)],
            Some(LO),
            start
        )
        .is_err());
        assert!(Guard::new(
            [port(LO, "lo", QUIET), port(IN, "in0", QUIET)],
            Some(LO),
            start
        )
        .is_err());
    }

    #[test]
    fn link_messages_parse_kernel_layout() {
        let mut datagram = feature_change(OUT, "out0");
        datagram.extend(message(RTM_DELLINK, 9, 0, &[name_attr("x")]));
        datagram.extend(message(NLMSG_NOOP, 0, 0, &[]));
        assert_eq!(
            link_messages(&datagram).unwrap(),
            vec![
                LinkMessage {
                    removed: false,
                    ifindex: OUT,
                    flags: UP,
                    name: Some("out0".to_string()),
                    mtu: Some(1500),
                    master: None,
                },
                LinkMessage {
                    removed: true,
                    ifindex: 9,
                    flags: 0,
                    name: Some("x".to_string()),
                    mtu: None,
                    master: None,
                },
            ]
        );
        // Nested-attribute flag bits are masked off the type.
        let nested = message(
            RTM_NEWLINK,
            OUT,
            UP,
            &[attr(IFLA_IFNAME | 0x8000, b"out0\0")],
        );
        assert_eq!(
            link_messages(&nested).unwrap()[0].name.as_deref(),
            Some("out0")
        );
    }

    #[test]
    fn link_messages_refuse_malformed_input() {
        let good = feature_change(OUT, "out0");
        let mut bad_len = good.clone();
        bad_len[0..4].copy_from_slice(&((good.len() + 4) as u32).to_ne_bytes());
        let mut bad_attr = good.clone();
        bad_attr[NLMSG_HDRLEN + IFINFOMSG_LEN..NLMSG_HDRLEN + IFINFOMSG_LEN + 2]
            .copy_from_slice(&200u16.to_ne_bytes());
        let unterminated = message(RTM_NEWLINK, OUT, UP, &[attr(IFLA_IFNAME, b"out0")]);
        let long = message(RTM_NEWLINK, OUT, UP, &[name_attr("a-name-of-16-byte")]);
        let duplicate = message(
            RTM_NEWLINK,
            OUT,
            UP,
            &[name_attr("out0"), name_attr("out1")],
        );
        let short_mtu = message(RTM_NEWLINK, OUT, UP, &[attr(IFLA_MTU, &[1, 2])]);
        let no_index = message(RTM_NEWLINK, 0, UP, &[]);
        let error = message(NLMSG_ERROR, 0, 0, &[]);
        let mut short_body = message(RTM_NEWLINK, OUT, UP, &[]);
        short_body.truncate(NLMSG_HDRLEN + 8);
        short_body[0..4].copy_from_slice(&((NLMSG_HDRLEN + 8) as u32).to_ne_bytes());
        for datagram in [
            Vec::new(),
            good[..10].to_vec(),
            bad_len,
            bad_attr,
            unterminated,
            long,
            duplicate,
            short_mtu,
            no_index,
            error,
            short_body,
        ] {
            assert!(
                matches!(link_messages(&datagram), Err(GuardError::Notification(_))),
                "{datagram:?}"
            );
        }
    }

    #[test]
    fn display_names_the_port_and_the_stop() {
        assert_eq!(
            GuardError::Changed {
                port: "out0".to_string(),
                what: "offload state changed",
            }
            .to_string(),
            "out0: offload state changed; forwarding stopped"
        );
        assert_eq!(
            GuardError::Frame {
                port: "in0".to_string(),
                what: "frame is a TCP GSO train",
            }
            .to_string(),
            "in0: frame is a TCP GSO train; frame not forwarded, forwarding stopped"
        );
    }
}
