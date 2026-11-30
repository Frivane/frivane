//! Explicit Linux packet bridge. Never changes routes, namespaces, addresses,
//! iptables, sysctls or NIC offload; dropping this process leaves its two
//! ports disconnected. A port with any active feature outside the offload
//! allowlist is refused before any frame is read. While the bridge runs, a
//! change of a port's offload, identity or link state stops it before the
//! next frame is sent (see `live::guard`).
#[cfg(target_os = "linux")]
mod linux {
    use aegis_geneva::{
        live::{
            guard::{FrameMeta, Guard, GuardError, PortIo, PortState},
            offload,
            program::{Disposition, Program},
            wire::MAX_FRAME,
        },
        packet::model::Direction,
    };
    use rand::SeedableRng;
    use std::{
        ffi::CString,
        fs,
        io::{self, Write},
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        time::{Duration, Instant},
    };
    fn isolated_ports(a: &str, b: &str) -> Result<(), Box<dyn std::error::Error>> {
        let ports = fs::read_dir("/sys/class/net")?
            .map(|e| e.map(|v| v.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>, _>>()?;
        if ports.iter().any(|n| n != "lo" && n != a && n != b) {
            return Err("namespace contains an unselected interface".into());
        }
        if fs::read_to_string("/proc/sys/net/ipv4/ip_forward")?.trim() != "0"
            || fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding")?.trim() != "0"
        {
            return Err("namespace has kernel routing enabled".into());
        }
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: getifaddrs owns this linked list until freeifaddrs; no pointers escape.
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut row = head;
        let mut addressed = false;
        while !row.is_null() {
            let value = unsafe { &*row };
            let name = unsafe { std::ffi::CStr::from_ptr(value.ifa_name) }.to_string_lossy();
            if (name == a || name == b) && !value.ifa_addr.is_null() {
                let family = unsafe { (*value.ifa_addr).sa_family } as i32;
                if family == libc::AF_INET || family == libc::AF_INET6 {
                    addressed = true;
                }
            }
            row = value.ifa_next;
        }
        unsafe { libc::freeifaddrs(head) };
        if addressed {
            return Err("bridge ports must have no kernel IP addresses".into());
        }
        Ok(())
    }
    fn socket(
        name: &str,
        control: &OwnedFd,
    ) -> Result<(OwnedFd, PortState), Box<dyn std::error::Error>> {
        if name.is_empty()
            || name.len() > 15
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err("invalid interface".into());
        }
        let base = format!("/sys/class/net/{name}");
        match fs::symlink_metadata(format!("{base}/master")) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => return Err("interface already has a master".into()),
            Err(error) => return Err(format!("{name}: master link unreadable: {error}").into()),
        }
        if fs::read_to_string(format!("{base}/type"))?.trim() != "1"
            || fs::read_to_string(format!("{base}/mtu"))?
                .trim()
                .parse::<usize>()?
                > 65535
        {
            return Err("unsupported interface".into());
        }
        ensure_offload_disabled(name)?;
        // Identity, link flags, MTU, master and features in one snapshot. The
        // link subscription is already open, so a change after this read is
        // queued for the guard or seen by its post-bind re-read.
        let state = port_state(control.as_raw_fd(), name, None)?;
        state.usable()?;
        let index = state.ifindex;
        // SAFETY: no pointer arguments. Ownership immediately transfers to OwnedFd.
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                (libc::ETH_P_ALL as u16).to_be() as i32,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let enabled: libc::c_int = 1;
        // PACKET_IGNORE_OUTGOING (23): refusing an unsupported kernel avoids forwarding loops.
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_PACKET,
                23,
                (&enabled as *const libc::c_int).cast(),
                std::mem::size_of_val(&enabled) as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error().into());
        }
        // Per-frame tpacket_auxdata: the guard refuses CHECKSUM_PARTIAL,
        // stripped VLAN tags and GSO trains frame by frame.
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_PACKET,
                PACKET_AUXDATA,
                (&enabled as *const libc::c_int).cast(),
                std::mem::size_of_val(&enabled) as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        addr.sll_ifindex = index as i32;
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_ll).cast(),
                std::mem::size_of_val(&addr) as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error().into());
        }
        // Read the binding back: the index was resolved by name before bind.
        let mut bound: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut size = std::mem::size_of_val(&bound) as libc::socklen_t;
        // SAFETY: bound is a writable sockaddr_ll and size holds its length.
        let rc = unsafe {
            libc::getsockname(
                fd.as_raw_fd(),
                (&mut bound as *mut libc::sockaddr_ll).cast(),
                &mut size,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error().into());
        }
        if bound.sll_ifindex != index as i32 {
            return Err(format!("{name}: packet socket is bound to another interface").into());
        }
        Ok((fd, state))
    }
    const PACKET_AUXDATA: libc::c_int = 8;
    const AUXDATA_LEN: usize = 20;
    const RTMGRP_LINK: u32 = 1;
    const LINK_BUFFER: usize = 65536;
    fn name_to_index(name: &str) -> Option<u32> {
        let name = CString::new(name).ok()?;
        // SAFETY: a valid NUL-terminated interface name; 0 means absent.
        match unsafe { libc::if_nametoindex(name.as_ptr()) } {
            0 => None,
            index => Some(index),
        }
    }
    fn index_to_name(index: u32) -> Option<String> {
        let mut buffer: [libc::c_char; libc::IF_NAMESIZE] = [0; libc::IF_NAMESIZE];
        // SAFETY: buffer holds IF_NAMESIZE bytes as if_indextoname requires.
        let name = unsafe { libc::if_indextoname(index, buffer.as_mut_ptr()) };
        if name.is_null() {
            return None;
        }
        // SAFETY: on success the kernel wrote a NUL-terminated name into buffer.
        let name = unsafe { std::ffi::CStr::from_ptr(buffer.as_ptr()) };
        name.to_str().ok().map(str::to_string)
    }
    fn ifreq(name: &str) -> libc::ifreq {
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        for (dst, src) in ifr.ifr_name.iter_mut().zip(name.bytes().take(15)) {
            *dst = src as libc::c_char;
        }
        ifr
    }
    fn ifreq_ioctl(fd: i32, request: libc::c_ulong, ifr: &mut libc::ifreq) -> io::Result<()> {
        loop {
            // SAFETY: fd is an open datagram socket and ifr a valid ifreq with
            // a NUL-terminated name. SIOCGIF* only read device state.
            if unsafe { libc::ioctl(fd, request, std::ptr::addr_of_mut!(*ifr)) } == 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
    fn control_socket() -> io::Result<OwnedFd> {
        // SAFETY: no pointer arguments. Ownership transfers to OwnedFd.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
    /// Subscribe to rtnetlink link notifications. Opened before any port is
    /// read, so every later change of a port is either in this queue or in a
    /// later re-read.
    fn link_socket() -> io::Result<OwnedFd> {
        // SAFETY: no pointer arguments. Ownership transfers to OwnedFd.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_groups = RTMGRP_LINK;
        // SAFETY: addr is a valid sockaddr_nl for the call.
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of_val(&addr) as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }
    /// Current state of one port, read by name. The name is resolved again at
    /// the end; a different index means the device changed during the read.
    fn port_state(control: i32, name: &str, bound: Option<u32>) -> Result<PortState, GuardError> {
        let port = || name.to_string();
        let gone = || GuardError::Changed {
            port: port(),
            what: "interface is gone or was renamed",
        };
        let failed = |what: &str, error: io::Error| {
            if error.raw_os_error() == Some(libc::ENODEV) {
                gone()
            } else {
                GuardError::Io {
                    port: port(),
                    reason: format!("{what}: {error}"),
                }
            }
        };
        let index = name_to_index(name).ok_or_else(gone)?;
        let current = index_to_name(bound.unwrap_or(index)).ok_or_else(|| GuardError::Changed {
            port: port(),
            what: "bound interface is gone",
        })?;
        let mut ifr = ifreq(name);
        ifreq_ioctl(control, libc::SIOCGIFFLAGS, &mut ifr)
            .map_err(|error| failed("SIOCGIFFLAGS", error))?;
        // SAFETY: SIOCGIFFLAGS filled the flags member of the union.
        let flags = u32::from(unsafe { ifr.ifr_ifru.ifru_flags } as u16);
        let mut ifr = ifreq(name);
        ifreq_ioctl(control, libc::SIOCGIFMTU, &mut ifr)
            .map_err(|error| failed("SIOCGIFMTU", error))?;
        // SAFETY: SIOCGIFMTU filled the mtu member of the union.
        let mtu = u32::try_from(unsafe { ifr.ifr_ifru.ifru_mtu }).unwrap_or(0);
        let base = format!("/sys/class/net/{name}");
        // Only a missing entry means absent; any other error refuses.
        match fs::symlink_metadata(&base) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(gone()),
            Err(error) => return Err(failed("sysfs interface entry", error)),
        }
        let master = match fs::symlink_metadata(format!("{base}/master")) {
            Ok(_) => true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(failed("sysfs master link", error)),
        };
        let (names, block_bytes) = read_ethtool_features(control, name)
            .map_err(|error| failed("ETHTOOL_GFEATURES", error))?;
        let blocks =
            offload::feature_blocks(&block_bytes).map_err(|error| GuardError::Offload {
                port: port(),
                error,
            })?;
        if name_to_index(name) != Some(index) {
            return Err(GuardError::Changed {
                port: port(),
                what: "interface identity changed during the read",
            });
        }
        Ok(PortState {
            ifindex: index,
            name: current,
            flags,
            mtu,
            master,
            names,
            blocks,
        })
    }
    /// One frame with its `PACKET_AUXDATA` status. The length is the frame's
    /// real length (`MSG_TRUNC`), not the copied length.
    fn receive(fd: i32, buffer: &mut [u8]) -> io::Result<FrameMeta> {
        let mut iov = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        let mut control = [0u64; 8];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&control);
        // SAFETY: msg points at a live iovec over buffer and an 8-byte aligned
        // control area; both outlive the call.
        let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_TRUNC) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "packet auxdata truncated",
            ));
        }
        let mut status = None;
        // SAFETY: CMSG_* walk the control area the kernel filled, bounded by
        // msg_controllen; each header is checked before its data is read.
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        while !cmsg.is_null() {
            let header = unsafe { &*cmsg };
            if header.cmsg_level == libc::SOL_PACKET && header.cmsg_type == PACKET_AUXDATA {
                let needed = unsafe { libc::CMSG_LEN(AUXDATA_LEN as libc::c_uint) };
                if header.cmsg_len < needed as _ {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "packet auxdata is short",
                    ));
                }
                let mut word = [0u8; 4];
                unsafe {
                    std::ptr::copy_nonoverlapping(libc::CMSG_DATA(cmsg), word.as_mut_ptr(), 4)
                };
                status = Some(u32::from_ne_bytes(word));
            }
            cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
        }
        Ok(FrameMeta {
            len: n as usize,
            status,
        })
    }
    /// Real sockets behind the guard.
    struct Kernel {
        control: OwnedFd,
        link: OwnedFd,
        names: [String; 2],
        bound: [u32; 2],
        packets: Vec<OwnedFd>,
        notification: Vec<u8>,
    }
    impl Kernel {
        fn open(names: [String; 2]) -> io::Result<Self> {
            Ok(Self {
                link: link_socket()?,
                control: control_socket()?,
                names,
                bound: [0, 0],
                packets: Vec::new(),
                notification: vec![0u8; LINK_BUFFER],
            })
        }
    }
    impl PortIo for Kernel {
        fn link_datagram(&mut self, buffer: &mut Vec<u8>) -> Result<bool, GuardError> {
            loop {
                let mut from: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
                let mut size = std::mem::size_of_val(&from) as libc::socklen_t;
                // SAFETY: notification is a writable buffer of its length and
                // from/size describe a writable sockaddr_nl.
                let n = unsafe {
                    libc::recvfrom(
                        self.link.as_raw_fd(),
                        self.notification.as_mut_ptr().cast(),
                        self.notification.len(),
                        libc::MSG_DONTWAIT | libc::MSG_TRUNC,
                        (&mut from as *mut libc::sockaddr_nl).cast(),
                        &mut size,
                    )
                };
                if n < 0 {
                    let error = io::Error::last_os_error();
                    return match error.raw_os_error() {
                        Some(libc::EINTR) => continue,
                        Some(libc::EAGAIN) => Ok(false),
                        Some(libc::ENOBUFS) => Err(GuardError::Notification(
                            "the kernel dropped notifications (ENOBUFS)",
                        )),
                        _ => Err(GuardError::Io {
                            port: "link notifications".to_string(),
                            reason: error.to_string(),
                        }),
                    };
                }
                let n = n as usize;
                if n > self.notification.len() {
                    return Err(GuardError::Notification("datagram larger than the buffer"));
                }
                if size as usize != std::mem::size_of_val(&from) || from.nl_pid != 0 {
                    return Err(GuardError::Notification("datagram not sent by the kernel"));
                }
                buffer.clear();
                buffer.extend_from_slice(&self.notification[..n]);
                return Ok(true);
            }
        }
        fn read_port(&mut self, port: usize) -> Result<PortState, GuardError> {
            port_state(
                self.control.as_raw_fd(),
                &self.names[port],
                Some(self.bound[port]),
            )
        }
        fn transmit(&mut self, port: usize, image: &[u8]) -> Result<(), GuardError> {
            // SAFETY: image is a live buffer of its length; the socket is owned.
            let n = unsafe {
                libc::send(
                    self.packets[port].as_raw_fd(),
                    image.as_ptr().cast(),
                    image.len(),
                    0,
                )
            };
            if n < 0 || n as usize != image.len() {
                return Err(GuardError::Io {
                    port: self.names[port].clone(),
                    reason: "frame transmit failed; link remains fail-closed".to_string(),
                });
            }
            Ok(())
        }
    }
    const SIOCETHTOOL: u64 = 0x8946;
    const ETHTOOL_GSTRINGS: u32 = 0x0000_001b;
    const ETHTOOL_GSSET_INFO: u32 = 0x0000_0037;
    const ETHTOOL_GFEATURES: u32 = 0x0000_003a;
    const ETH_SS_FEATURES: u32 = 4;
    #[repr(C)]
    struct EthtoolSsetInfo {
        cmd: u32,
        reserved: u32,
        mask: u64,
        data: u32,
    }
    // The kernel's `ethtool_sset_info` is 16 bytes; the count is written at
    // that offset. A trailing `u32` is padded to the struct alignment, so the
    // Rust size is not 20. The count still lands in `data`.
    const _: () = assert!(std::mem::offset_of!(EthtoolSsetInfo, mask) == 8);
    const _: () = assert!(std::mem::offset_of!(EthtoolSsetInfo, data) == 16);
    fn ethtool_ioctl(fd: i32, name: &str, data: *mut u8) -> io::Result<()> {
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        for (dst, src) in ifr.ifr_name.iter_mut().zip(name.bytes()) {
            *dst = src as libc::c_char;
        }
        ifr.ifr_ifru.ifru_data = data.cast();
        for _ in 0..8 {
            // SAFETY: fd is an open datagram socket. name is at most 15 bytes
            // and the rest of ifr_name stays NUL from zeroed(). data points at
            // a writable ethtool buffer that outlives the call. These ETHTOOL_G*
            // commands do not change device state.
            let rc = unsafe { libc::ioctl(fd, SIOCETHTOOL, &mut ifr) };
            if rc == 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "ethtool ioctl interrupted",
        ))
    }
    fn read_ethtool_features(fd: i32, name: &str) -> io::Result<(Vec<u8>, Vec<u8>)> {
        if name.is_empty() || name.len() > 15 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid interface",
            ));
        }
        let mut info = EthtoolSsetInfo {
            cmd: ETHTOOL_GSSET_INFO,
            reserved: 0,
            mask: 1u64 << ETH_SS_FEATURES,
            data: 0,
        };
        ethtool_ioctl(fd, name, (&mut info as *mut EthtoolSsetInfo).cast())?;
        if info.mask & (1u64 << ETH_SS_FEATURES) == 0 || info.data == 0 || info.data > 512 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ETH_SS_FEATURES unavailable",
            ));
        }
        let count = info.data as usize;
        let mut strings = vec![0u8; 12 + count * aegis_geneva::live::offload::ETH_GSTRING_LEN];
        strings[0..4].copy_from_slice(&ETHTOOL_GSTRINGS.to_ne_bytes());
        strings[4..8].copy_from_slice(&ETH_SS_FEATURES.to_ne_bytes());
        strings[8..12].copy_from_slice(&(count as u32).to_ne_bytes());
        ethtool_ioctl(fd, name, strings.as_mut_ptr())?;
        let reported = u32::from_ne_bytes([strings[8], strings[9], strings[10], strings[11]]);
        if reported as usize != count {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "feature name count changed",
            ));
        }
        let words = count.div_ceil(32);
        let mut features = vec![0u8; 8 + words * 16];
        features[0..4].copy_from_slice(&ETHTOOL_GFEATURES.to_ne_bytes());
        features[4..8].copy_from_slice(&(words as u32).to_ne_bytes());
        ethtool_ioctl(fd, name, features.as_mut_ptr())?;
        let reported_words =
            u32::from_ne_bytes([features[4], features[5], features[6], features[7]]);
        if reported_words as usize != words {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "feature block count changed",
            ));
        }
        Ok((strings[12..].to_vec(), features[8..].to_vec()))
    }
    fn ensure_offload_disabled(name: &str) -> Result<(), Box<dyn std::error::Error>> {
        let control = control_socket()?;
        let (names, block_bytes) = read_ethtool_features(control.as_raw_fd(), name)
            .map_err(|error| format!("{name}: ethtool offload state unreadable: {error}"))?;
        let blocks =
            offload::feature_blocks(&block_bytes).map_err(|error| format!("{name}: {error}"))?;
        offload::assess(&names, &blocks).map_err(|error| format!("{name}: {error}"))?;
        Ok(())
    }
    pub fn run() -> Result<(), Box<dyn std::error::Error>> {
        let args: Vec<String> = std::env::args().collect();
        if args.len() == 2 && args[1] == "--version" {
            println!(
                "aegis-geneva-bridge {} source {} live-linux",
                env!("CARGO_PKG_VERSION"),
                option_env!("AEGIS_BUILD_GIT_SHA").unwrap_or("unknown")
            );
            return Ok(());
        }
        if args.len() != 6 {
            return Err("usage: aegis-geneva-bridge OUTBOUND_PORT INBOUND_PORT STRATEGY_FILE SECONDS PACKET_LIMIT".into());
        }
        let seconds: u64 = args[4].parse()?;
        let budget: u64 = args[5].parse()?;
        if !(1..=900).contains(&seconds) || !(1..=100000).contains(&budget) || args[1] == args[2] {
            return Err("invalid finite bridge limits/ports".into());
        }
        if fs::read_link("/proc/self/ns/net")? == fs::read_link("/proc/1/ns/net")? {
            return Err("requires an explicitly isolated network namespace".into());
        }
        let mut strategy = Program::parse(&aegis_geneva::live::input::load(
            std::path::Path::new(&args[3]),
        )?)?;
        // Subscribe to link notifications before anything about the ports
        // is read.
        let mut kernel = Kernel::open([args[1].clone(), args[2].clone()])?;
        isolated_ports(&args[1], &args[2])?;
        let loopback = name_to_index("lo");
        let (first, first_state) = socket(&args[1], &kernel.control)?;
        let (second, second_state) = socket(&args[2], &kernel.control)?;
        kernel.bound = [first_state.ifindex, second_state.ifindex];
        kernel.packets = vec![first, second];
        let mut guard = Guard::new([first_state, second_state], loopback, Instant::now())?;
        // Anything that changed between the reads above and the binds is
        // either queued or visible now.
        guard.recheck_all(&mut kernel, Instant::now())?;
        let mut poll = [
            libc::pollfd {
                fd: kernel.packets[0].as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: kernel.packets[1].as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: kernel.link.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        println!("bounded bridge ready");
        io::stdout().flush()?;
        let mut buffer = vec![0u8; MAX_FRAME + 1];
        let mut rng = rand::rngs::StdRng::from_entropy();
        let start = Instant::now();
        let deadline = Duration::from_secs(seconds);
        let mut received = 0u64;
        let mut sent = 0u64;
        while start.elapsed() < deadline {
            let ms = (deadline - start.elapsed().min(deadline))
                .as_millis()
                .min(100) as i32;
            let ready = unsafe { libc::poll(poll.as_mut_ptr(), poll.len() as libc::nfds_t, ms) };
            if ready < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err.into());
            }
            for entry in &poll[..2] {
                if entry.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                    return Err("packet socket failed".into());
                }
            }
            if poll[2].revents & (libc::POLLHUP | libc::POLLNVAL) != 0 {
                return Err("link notification socket failed".into());
            }
            // Every wake, idle or busy: drain notifications (POLLERR on the
            // link socket is ENOBUFS and fails here) and re-read the ports
            // when the interval is due.
            guard.tick(&mut kernel, Instant::now())?;
            let readable = [
                poll[0].revents & libc::POLLIN != 0,
                poll[1].revents & libc::POLLIN != 0,
            ];
            for (i, ready) in readable.into_iter().enumerate() {
                if !ready {
                    continue;
                }
                let frame = receive(kernel.packets[i].as_raw_fd(), &mut buffer)?;
                if frame.len > MAX_FRAME {
                    return Err("frame limit exceeded".into());
                }
                if received >= budget {
                    return Err("receive budget exhausted before forwarding".into());
                }
                received += 1;
                // Every received frame passes the offload guard first, so a
                // frame that F58 would discard as malformed (a GSO train, a
                // coalesced or CHECKSUM_PARTIAL frame) still stops the bridge
                // (F59). `forward` repeats this pure check before sending.
                guard.admit(i, &frame)?;
                // A malformed admitted frame is discarded whole and counted;
                // the program state is unchanged and the bridge continues.
                // Trusted-program/action refusals still stop it, as does any
                // transmit failure below.
                let images = match strategy.execute_admitted(
                    &buffer[..frame.len],
                    if i == 0 {
                        Direction::Outbound
                    } else {
                        Direction::Inbound
                    },
                    &mut rng,
                )? {
                    Disposition::Emit(images) => images,
                    Disposition::Discard(_) => continue,
                };
                if sent + images.len() as u64 > 1000000 {
                    return Err("transmit budget exhausted before batch".into());
                }
                // The guard checks the frame's auxdata, drains notifications
                // and re-reads when due before each image goes out.
                sent += guard.forward(&mut kernel, i, &frame, &images, Instant::now())?;
            }
        }
        // Kernel capture loss is a failure, not a successful unmeasured bridge.
        for socket in &kernel.packets {
            let mut stats = [0u32; 2];
            let mut size = std::mem::size_of_val(&stats) as libc::socklen_t;
            if unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_PACKET,
                    libc::PACKET_STATISTICS,
                    stats.as_mut_ptr().cast(),
                    &mut size,
                )
            } != 0
                || size as usize != std::mem::size_of_val(&stats)
                || stats[1] != 0
            {
                return Err("capture statistics unavailable or loss detected".into());
            }
        }
        let accounting = strategy.accounting();
        println!(
            "bounded bridge completed: received={received} emitted={sent} \
             malformed_outbound={} malformed_inbound={} elapsed_ms={}",
            accounting.malformed_outbound,
            accounting.malformed_inbound,
            start.elapsed().as_millis()
        );
        Ok(())
    }
    #[cfg(test)]
    mod tests {
        #[test]
        fn offload_is_checked_before_the_packet_socket_exists() {
            let src = include_str!("bridge.rs");
            let socket_fn = src.find("fn socket(").expect("socket");
            let body = &src[socket_fn..];
            let check = body.find("ensure_offload_disabled").expect("offload check");
            let packet = body.find("AF_PACKET").expect("packet socket");
            assert!(
                check < packet,
                "offload must be refused before an AF_PACKET socket exists"
            );
        }
        #[test]
        fn ethtool_ioctl_number_matches_libc() {
            assert_eq!(super::SIOCETHTOOL, libc::SIOCETHTOOL);
        }
        #[test]
        fn loopback_checksum_offload_is_refused_without_unrelated_fixed_features() {
            let error =
                super::ensure_offload_disabled("lo").expect_err("lo keeps fixed checksum offload");
            let text = error.to_string();
            let list = text
                .split_once("frames: ")
                .unwrap_or_else(|| panic!("{text}"))
                .1
                .split(", ")
                .collect::<Vec<_>>();
            for name in ["rx-checksum", "tx-checksum-ip-generic", "tx-checksum-sctp"] {
                assert!(list.contains(&name), "{text}");
            }
            for name in [
                "tx-scatter-gather",
                "tx-scatter-gather-fraglist",
                "highdma",
                "vlan-challenged",
                "tx-lockless",
                "netns-local",
                "loopback",
                "tx-gso-robust",
                "rx-lro",
                "rx-vlan-hw-parse",
                "tx-vlan-hw-insert",
                "rx-vlan-stag-hw-parse",
                "tx-vlan-stag-hw-insert",
            ] {
                assert!(!list.contains(&name), "{name} in {text}");
            }
            let mut sorted = list.clone();
            sorted.sort();
            assert_eq!(list, sorted, "{text}");
        }
        #[test]
        fn frames_leave_only_through_the_guarded_transmit() {
            let src = include_str!("bridge.rs");
            let send = ["libc::", "send("].concat();
            assert_eq!(src.matches(send.as_str()).count(), 1);
            for other in ["sendto(", "sendmsg(", "write("] {
                assert!(!src.contains(&["libc::", other].concat()), "{other}");
            }
            let transmit = &src[src.find("fn transmit(").expect("transmit")..];
            let body = &transmit[..transmit.find("\n        }\n").expect("end")];
            assert!(body.contains(send.as_str()));
            let run = &src[src.find("pub fn run(").expect("run")..];
            assert!(run.contains("guard.forward(&mut kernel"));
        }
        #[test]
        fn link_notifications_are_subscribed_before_any_port_is_read() {
            let src = include_str!("bridge.rs");
            let run = &src[src.find("pub fn run(").expect("run")..];
            let order = [
                "Kernel::open(",
                "isolated_ports(&args",
                "socket(&args[1]",
                "socket(&args[2]",
                "Guard::new(",
                "guard.recheck_all(",
                "bounded bridge ready",
            ]
            .map(|needle| run.find(needle).unwrap_or_else(|| panic!("{needle}")));
            assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "{order:?}");
        }
        #[test]
        fn loopback_state_is_read_by_name_and_index() {
            use std::os::fd::AsRawFd;
            let control = super::control_socket().unwrap();
            let state = super::port_state(control.as_raw_fd(), "lo", None).unwrap();
            assert_eq!(Some(state.ifindex), super::name_to_index("lo"));
            assert_eq!(state.name, "lo");
            assert_eq!(super::index_to_name(state.ifindex).as_deref(), Some("lo"));
            assert!(state.mtu > 0);
            assert!(!state.master);
            let count = state.names.len() / aegis_geneva::live::offload::ETH_GSTRING_LEN;
            assert!(count > 0);
            assert_eq!(state.blocks.len(), count.div_ceil(32));
            // lo keeps fixed checksum offload, so the guard refuses it too.
            assert!(matches!(
                state.usable(),
                Err(super::GuardError::Offload { .. })
            ));
            assert!(matches!(
                super::port_state(control.as_raw_fd(), "absent-port0", None),
                Err(super::GuardError::Changed { .. })
            ));
        }
        #[test]
        fn link_subscription_delivers_only_kernel_link_messages() {
            use super::PortIo;
            let mut kernel = super::Kernel::open(["lo".to_string(), "lo".to_string()]).unwrap();
            let mut buffer = Vec::new();
            for _ in 0..64 {
                if !kernel.link_datagram(&mut buffer).unwrap() {
                    return;
                }
                aegis_geneva::live::guard::link_messages(&buffer).unwrap();
            }
            panic!("link notifications did not drain");
        }
    }
}
fn main() {
    #[cfg(target_os = "linux")]
    if let Err(error) = linux::run() {
        eprintln!("geneva bridge failed: {error}");
        std::process::exit(1);
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("geneva bridge requires Linux");
        std::process::exit(1);
    }
}
