//! F20 (security audit 2026-10-10): narrow privileged capture owner and
//! unprivileged packet worker for the Linux full-wide TUN profile.
//!
//! The owner (`aegis-client capture-helper serve`, `aegis-client-capture.service`)
//! is the only process with `CAP_NET_ADMIN`. It creates the AEGIS TUN device,
//! owns its anchor address and the IPv6 capture/exclusion routes, publishes a
//! random generation and hands exactly one already-open TUN descriptor to the
//! worker over a credential-checked UNIX socket. It never parses relay or
//! media payloads; its only other answer is a bounded conntrack
//! original-destination lookup for one REDIRECTed IPv4 UDP flow.
//!
//! The worker (`aegis-client.service` under a dedicated system account) keeps
//! no network administration or raw-socket capability and cannot change routes.
//!
//! Wire, admission, route-plan and descriptor-transfer logic is
//! platform-neutral and tested on every Unix host. The Linux kernel wrappers
//! compile for Linux-like targets only; installed acceptance (TUN, routes,
//! leaks, restart and rollback) is a separate native gate.
#![deny(unsafe_op_in_unsafe_fn)]

use std::net::Ipv6Addr;

pub mod cli;
#[cfg(unix)]
pub mod fdpass;
#[cfg(unix)]
pub mod handoff;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod helper;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod linux;
#[cfg(unix)]
pub mod peer;
pub mod policy;
pub mod route_plan;
pub mod units;
pub mod wire;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod worker;

/// systemd `RuntimeDirectory=aegis-client-capture` (root:<worker group> 0710).
pub const RUNTIME_DIR: &str = "/run/aegis-client-capture";
/// The owner's `SOCK_SEQPACKET` listener (root:<worker group> 0660).
pub const GRANT_SOCKET: &str = "/run/aegis-client-capture/tun.sock";
/// The owner's random generation (root:<worker group> 0640).
pub const GENERATION_FILE: &str = "/run/aegis-client-capture/generation";
/// Worker opt-in; only the fixed [`GRANT_SOCKET`] value is admitted.
pub const GRANT_SOCKET_ENV: &str = "AEGIS_CAPTURE_GRANT_SOCKET";
/// The only service cgroup whose processes may obtain a grant.
pub const WORKER_UNIT: &str = "aegis-client.service";
pub const DEFAULT_IFNAME: &str = "aegis-tun0";
/// The single IPv6 address the userspace stack owns on the TUN.
pub const ANCHOR: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xae61, 0, 0, 0, 0, 0, 1);
/// Literal IPv6 relay excludes the owner pins off the capture.
pub const MAX_PINNED: usize = 8;
/// Routing protocol of every IPv6 WAN exclude pin (F43 T7): the owner's and
/// the legacy root client's. A delete names it, so a route of the same
/// prefix, gateway and device that another owner added is never removed.
pub const WAN_PIN_PROTO: u8 = 242;
/// The owner's private WAN pin ledgers (systemd `StateDirectory=`, root
/// 0700). Unlike [`RUNTIME_DIR`] it survives the owner's crash and restart.
pub const PIN_LEDGER_DIR: &str = "/var/lib/aegis-client-capture";
/// The owner runs only these `ip` binaries, with only [`TOOL_PATH`]: its
/// route plan and its WAN pin journal alike.
pub const IP_CANDIDATES: [&str; 4] = ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"];
pub const TOOL_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
