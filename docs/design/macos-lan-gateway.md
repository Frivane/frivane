# macOS LAN gateway: sharing the AEGIS tunnel with a local network

Design note, 7 November 2026. Base: `degree/release-next-20261107` at
`27de64e6`. The owner decisions D1–D5 were taken on 7 November 2026
([§11](#11-owner-decisions)). G1–G6 exist **in code** on
`degree/b06-mac-gateway-20261107` (unit tests on mac-builder; not signed, not
installed, no gateway traffic); see [§13](#13-implementation-status-7-november-2026).
G0 has run its read-only and parse-only steps only
([§10.4](#104-g0-status-7-november-2026)). Nothing here is acceptance
evidence.

This is the macOS counterpart of the Linux B-14 LAN gateway (branch
`degree/b14-bridge-product-20261104`,
`docs/operations/linux-auto-configuration.md` → "B-14 LAN gateway"). It keeps
the B-14 security model: explicit opt-in, a scope of interface and client
CIDRs (plus port and MAC where the platform can see them), no direct egress,
a lease bound to the live tunnel and a clean opt-out.

Evidence labels used below:

- **[DOC]** Apple documentation or man page.
- **[SRC]** XNU or AEGIS source read for this note.
- **[OBS]** observed read-only on a Mac on 7 November 2026.
- **[ANEC]** third-party reports (issues, forums, gists).
- **[INF]** inference that a prototype step must confirm.

## 1. Decision in one page

**Mechanism (M1): pf `route-to` into the AEGIS utun, owned by a root helper,
closed by default, with kernel IP forwarding held off.**

1. A root launchd daemon (`SMAppService.daemon`, shipped inside AEGIS.app,
   Developer ID signed and notarized with it) owns one pf anchor,
   `com.apple/250.AegisGateway`. The stock `/etc/pf.conf` already evaluates
   every `com.apple/*` sub-anchor, so `/etc/pf.conf` is never edited.
2. While gateway mode is enabled, the helper holds
   `net.inet.ip.forwarding=0` and `net.inet6.ip6.forwarding=0`. The kernel
   then forwards nothing. pf's input hook runs before the forwarding check,
   so a pf `route-to` rule still moves the packets it matches ([SRC] §3.2).
3. In the ADMITTED state, the anchor passes TCP and UDP from admitted client
   addresses on the admitted LAN interface (Internet Sharing's `bridge100`,
   or a vmnet bridge) with `route-to utunN` (macOS takes the bare
   interface form, §5.3). utunN is the AEGIS
   tunnel interface. The packets reach the existing AEGIS provider, and its
   smoltcp engine terminates them exactly as it terminates the Mac's own
   flows. Replies return with a stateless `route-to bridge100` rule on
   utunN. Both directions bypass the routing table and NECP. There is no NAT.
4. LAN DNS (UDP and TCP port 53, to any address) is redirected with `rdr` to
   the engine's in-tunnel DNS anchor `198.19.255.2:53`. Answers are the
   engine's usual fake-IP answers.
5. Everything else from the LAN is dropped with `block quick`: IPv6, ICMP to
   the Internet, spoofed or unlisted sources, other interfaces.
6. The provider gets a gateway gate. It accepts packets from a LAN source only
   while its session is Ready under a live PolicyAck lease, the scope digest
   matches and the helper's heartbeat is fresh (at most 500 ms old). This is
   the macOS form of B-14's 500 ms kernel lease.

**It fails closed for direct egress, and that does not depend on any process
staying alive.** Forwarding is off. The only forwarding path is pf
`route-to`, and its target is the AEGIS utun. If the utun is gone (tunnel
down, reconnect, extension upgrade, provider crash), `pf_route` drops the
packet (`DROP_REASON_PF_NULL_IFP`, [SRC]). If pf itself is disabled or
flushed, forwarding is still off, so nothing is forwarded. Inside the
tunnel, the provider can only reach the relay. The remaining leak windows
need two independent failures at the same time; see [§6](#6-leak-and-fail-closed-analysis).

**A root helper is required.** The packet tunnel and the packet filter
provider must run in a sandboxed system extension ([DOC], Quinn), and
`/dev/pf` is `crw------- root wheel` ([OBS]). The host app is not sandboxed
(`packaging/entitlements/host.entitlements` has no `app-sandbox`), so it can
register a non-sandboxed daemon. Since macOS 14.2 a sandboxed app cannot.

**Main Apple risk.** TN3165 says Packet Filter "is not considered API" and
asks shipping products not to use it ([DOC]). No Network Extension API can
route forwarded packets: a packet filter provider can only allow or drop.
M1 therefore ships against an explicit Apple warning. It needs an owner
decision (D1, [§11](#11-owner-decisions)) and an OS-build allowlist. A
pf-free variant (M2, [§4](#4-mechanisms-considered)) is measured in the
prototype. It could replace M1 for sharing over physical ports if the
measurements allow.

**Effort.** The prototype and decision on mac-builder take 2–3 agent days plus
about 1.5–2 hours of the owner's time at mac-builder, in three sessions. A first
owner-testable installed build takes about 3 weeks. B-14-parity installed
acceptance (MA01–MA10) takes about 3 more weeks. That includes macOS 14 and
15 coverage, which needs test machines we do not have today. Details are in
[§9](#9-implementation-plan) and [§10](#10-prototype-plan-on-mac-builder).

## 2. Requirements carried over from B-14

| B-14 requirement | macOS form in this design |
| --- | --- |
| Explicit administrator opt-in; the ordinary client stays local | Off by default. Opt-in comes from the host (CLI or menu) under an administrator authorization right. The helper must be approved in Login Items. No pf, sysctl or provider change happens before a valid scope is admitted. |
| Non-empty interface allowlist and client scope before any change | The config names the LAN interface, its generation (name, ifindex, bridge address and subnet) and the client CIDRs. An invalid config is refused before mutation (MA01). |
| Admit only listed interfaces and clients; reject spoofed or unlisted sources and WAN ingress | The pf rules match the interface and `<gw_clients>`. Forwarding is held at 0, so unlisted bridges and WAN ingress cannot forward. A second layer can drop any inbound packet with `from !(self) to !(self)` (§5.3). The provider gate repeats the CIDR check. |
| Port and MAC scope (`port_scopes`, `source_macs`, schema 2) | pf has no layer-2 match. Port and MAC scope can be enforced only where the leak guard sees member frames (physical Ethernet or USB members of the bridge; [INF], P1-7). For vmnet `vmenet*` and the `bridge100` interface itself they cannot be enforced. This is an Apple limit, and the UI must say so. |
| Carry TCP, UDP and DNS (UDP and TCP); a missing family must not create direct egress | IPv4 TCP and UDP go through `route-to`. DNS uses `rdr` to the engine anchor. IPv6 is denied (B-14 `ipv6_policy: deny`). ICMP to the Internet is dropped, as B-14 carries no ICMP. |
| Kill switch installed before admission; deny new and established flows on tunnel, grant, ACK or worker loss; survive process death | The CLOSED anchor and forwarding=0 come first. Tunnel loss: the utun disappears and `route-to` drops. Grant or ACK loss: the provider gate drops and aborts LAN flows. Helper death: the heartbeat stops and the gate closes within 500 ms. States are killed on CLOSED. |
| Journal and own route, forwarding, DNS and firewall changes; verify against baseline; opt-out restores | The helper journal records CLOSED, ADMITTED and RETIRING, the pf `-E` token, the forwarding baseline and the rendered rule digest. A strict verifier reads back `pfctl -a … -sr/-sn/-vv` (§5.2). Opt-out flushes the anchor, kills states, releases the token and restores forwarding. |
| User's own config; no fleet addresses | The scope is local administrator input. The decision on an issuer-signed capability is D2 (§11). |

## 3. What macOS does today (question 1)

### 3.1 Apple documentation

- **includeAllNetworks** [DOC]: "the system routes network traffic through
  the tunnel except traffic for designated system services". The listed
  exceptions are DHCP and other control-plane traffic, captive portal,
  some cellular services and companion devices.
  <https://developer.apple.com/documentation/networkextension/nevpnprotocol/includeallnetworks>
- **Routing guide** [DOC]: with includeAllNetworks "the system scopes network
  connections, with certain exceptions, to the VPN tunnel". It also says
  "When the VPN transitions away from the connected state, the system drops
  network traffic", and that enforceRoutes is ignored when
  includeAllNetworks is true.
  <https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic>
- **enforceRoutes** [DOC]: when includeAllNetworks is false it "scopes the
  included routes to the VPN" and "supersedes the system routing table and
  scoping operations by apps".
  <https://developer.apple.com/documentation/networkextension/nevpnprotocol/enforceroutes>
- **excludeLocalNetworks** [DOC]: it excludes "network connections to hosts
  on the local network", only together with includeAllNetworks or
  enforceRoutes. The default is false on macOS.
  <https://developer.apple.com/documentation/networkextension/nevpnprotocol/excludelocalnetworks>
- **No Apple text mentions forwarded, bridged or Internet Sharing traffic.**
  The documentation talks about "network connections", which are sockets.
  Apple's only related statements are indirect:
  - TN3165 lists Internet Sharing among the system services a pf product
    must test with.
  - An Apple reply on a forum thread about a pf NAT to a VPN says "VPN
    doesn't integrate properly" with it
    (<https://developer.apple.com/forums/thread/757461>, [ANEC]).
  - Quinn on iOS Personal Hotspot: "There's no guarantee that packet tunnel
    providers will see all traffic"
    (<https://developer.apple.com/forums/thread/63017>).

AEGIS's saved profile is includeAllNetworks=true with every exclusion false
and enforceRoutes=false (`src/configuration.rs`, `fullwide_protocol`). The
tunnel settings include the IPv4 and IPv6 default routes, no excluded routes
and DNS matchDomains `[""]` (`src/apple.rs`, `network_settings`).

### 3.2 XNU source (tag `xnu-12377.121.6`, macOS 26; same paths in 14 and 15)

Sources: <https://github.com/apple-oss-distributions/xnu>. The 14 and 15
tags checked are `xnu-10063.141.1` and `xnu-11417.140.69`.

- **IPv4 forwarding.** `bsd/netinet/ip_input.c`, `ip_forward()`, sets
  `PKTF_FORWARDED` (line 3256). It calls `ip_output(..., IP_FORWARDING |
  IP_OUTARGS, ...)` (line 3259) after an unscoped route lookup. Forwarded
  packets therefore follow the global default route, which is the utun while
  AEGIS is up.
- **pf runs before NECP on output.** In `bsd/netinet/ip_output.c` the pf hook
  is at lines 1122–1131. The NECP block is at 1230–1323: drop, rebind to a
  tunnel, or `necp_packet_is_allowed_over_interface`.
- **Forwarded packets have no socket policy id and can hit "drop all".**
  `bsd/net/necp.c`, `necp_ip_output_find_policy_match()` (line 11350),
  returns DROP when `necp_drop_all_order > 0` and no IP-layer policy matches
  (early exit lines 11384–11398; comment at 11492: "Apply drop-all only to
  packets which have never matched a primary policy"). The bypass check
  uses `current_proc()`, which is the kernel for forwarded packets.
  - **Unknown:** which NECP policies NetworkExtension installs for
    includeAllNetworks (closed source). That decides whether forwarded IPv4
    is dropped or passed.
  - The `net.necp.drop_all_level` and `net.necp.ip_policy_count` sysctls
    are readable without root ([OBS]). P1 reads them while AEGIS is
    connected.
- **IPv6 forwarding never consults NECP.** `bsd/netinet6/ip6_forward.c` runs
  pf (line 745) and then `nd6_output()` (lines 778 and 794). The file has no
  NECP reference. **includeAllNetworks cannot fail-close forwarded IPv6.**
- **utun delivers whatever is routed to it.** `bsd/net/if_utun.c`,
  `utun_output()` (line 2987), enqueues to the control socket (line 3022)
  or the netif channel. It does not check where a packet came from.
- **pf input runs before the forwarding check.** In `ip_input.c`,
  `ip_input_first_pass` calls the pf input hook (lines 1236–1262). A
  consumed packet returns `IPINPUT_FREED`. The `ipforwarding == 0` drop is
  later, in the second pass (line 1606). **A `route-to` packet therefore
  moves even with net.inet.ip.forwarding=0.** M1 relies on this.
- **`route-to` bypasses routing and NECP and fails closed.** `bsd/net/pf.c`,
  `pf_route()` (line 9218):
  - It drops with `DROP_REASON_PF_NULL_IFP` when the target interface is gone
    (line 9324).
  - It runs `pf_test_mbuf(PF_OUT, ifp)` on the new interface, so that
    interface's rules and translations apply.
  - It then calls `ifnet_output()` directly (line 9365), not `ip_output()`.
  - pf.conf(5) [DOC]: when a `route-to` rule creates state, "Packets passing
    in the opposite direction (replies) are not affected and are routed
    normally". That is why M1 adds a separate reply rule on the utun.

### 3.3 Real-world reports [ANEC]

- **Shared or vmnet VMs behind a VPN.**
  - xhyve: packets "exiting to utun0 still carry the internal, host-only IP
    address". The workaround was a pf NAT on utun
    (<https://github.com/machyve/xhyve/issues/84>).
  - Docker Desktop (Virtualization.framework, 192.168.64.0/24): the fix was
    `nat on utunN ... -> (utunN:0)` loaded into Internet Sharing's own
    `shared_v4` anchor (<https://github.com/docker/for-mac/issues/7266>,
    <https://gist.github.com/DanielThomas/8acc505ae822c36ee349606cbcd91724>).
- **Mullvad.** VMs on a Shared Network get no connectivity while Mullvad is
  connected; QEMU's emulated VLAN, which re-originates traffic from host
  sockets, works (<https://github.com/mullvad/mullvadvpn-app/issues/5213>).
  UTM with Mullvad in Shared mode: "No connection at all"
  (<https://github.com/utmapp/UTM/issues/6788>).
- **Tailscale.** "Setting a Tailscale Exit Node on MacOS breaks Internet
  Sharing" is still open
  (<https://github.com/tailscale/tailscale/issues/15730>).
- **WireGuard.** In 2019 a user reported that Internet Sharing clients lose
  connectivity when the tunnel is up
  (<https://lists.zx2c4.com/pipermail/wireguard/2019-January/003757.html>).
- **No public report covers includeAllNetworks with a vmnet "shared" VM.**
  P1 is the first measurement.

### 3.4 Read-only observations, 7 November 2026

All observations are [OBS]; no sudo, no change.

- **mac-builder** (macOS 26.3.1 (a), build 25D771280a, arm64, 14 cores, 36 GiB):
  - Default route en7. No bridge100. No VPN service.
  - `net.inet.ip.forwarding=0` and `net.inet6.ip6.forwarding=0`; 0 packets
    forwarded; 0 "dropped due to NECP policy".
  - `net.necp.drop_all_level=0`, `net.necp.ip_policy_count=0`.
  - `/dev/pf` is root-only (`pfctl -s info`: Permission denied).
    `/etc/pf.conf` is stock: `scrub-`, `nat-`, `rdr-`, `dummynet-` and
    `anchor "com.apple/*"`. `/etc/pf.anchors/com.apple` holds
    `200.AirDrop/*` and `250.ApplicationFirewall/*`.
  - LaunchDaemons `com.apple.NetworkSharing`, `bootps` and `com.apple.pfctl`
    are present.
  - **VM tooling: none** (no UTM, tart, Lima, vfkit or QEMU). Homebrew,
    Xcode and Swift 6.3.1 are present. Docker Desktop is installed but uses
    its own user-space networking, so it is not a bridge100 client.
  - **Data volume: 32 GiB free.** The 25 GB floor leaves about 7 GB for the
    prototype.
- **Owner's Mac** (macOS 26.5.2, build 25F84; "AEGIS full-wide"
  Disconnected):
  - forwarding 1/1; 11,503,549 packets forwarded and 383,075 dropped by NECP
    since boot. These counts are not attributed to anything.
  - `net.necp.drop_all_level=0`; `net.necp.ip_policy_count=911` while
    disconnected. Something installs IP-layer NECP policies here, possibly
    the enabled leak-guard filter; not attributed.

### 3.5 What AEGIS itself does with shared traffic today [SRC]

- **The leak guard** (`src/leak_guard.rs`):
  - It classifies `utun*`/`ipsec*` as Tunnel and `lo*` as Loopback.
    Everything else, including `bridge*`, `ap*` and `en*` members, is
    Guarded (`classify_interface`).
  - While guarding, it drops every non-relay packet on Guarded interfaces.
  - It allows only DHCP *client* traffic: outbound 68→67, inbound 67→68. So
    the Mac's bootpd serving clients on a visible member interface would be
    dropped.
  - It already counts drops for the `bridge_ap_anpi` class. That gives P1 a
    free visibility probe.
  - The filter is presented frames by the Skywalk netif filter. That filter
    supports Ethernet, utun and ipsec families and is auto-attached only to
    Ethernet and cellular interfaces (`nx_netif_filter.c`, `dlil.c`). So
    `bridge100` and `vmenet*` are probably invisible to it, while physical
    members such as USB Ethernet are probably visible ([INF], P1-7).
- **The provider has no IP-source admission.** `bridge::validate_packet`
  checks only length and version. The engine runs smoltcp with
  `set_any_ip(true)` (`aegis-client/src/packet_engine/engine.rs`). Any packet
  routed into the utun, including a forwarded IPv6 packet from an Internet
  Sharing client (which bypasses NECP), would be served through the relay.
  That is not a direct leak, but it is an accidental, un-opted-in gateway.
  Adding source admission is step G2.
- **The engine already does B-14's broker job.** It terminates TCP and UDP
  and carries them as relay streams and datagrams. It serves DNS only at the
  anchor `198.19.255.2:53` with fake-IP answers from `198.18.0.0/16`
  (`Dns::is_resolver`). No separate socket broker is needed on macOS.

### 3.6 Answer to question 1

| Tunnel shape | Forwarded IPv4 from bridge100 while AEGIS is up | When AEGIS is down or reconnecting | Forwarded IPv6 |
| --- | --- | --- | --- |
| includeAllNetworks=true (AEGIS today) | Routed to the utun by the default route. NECP then either drops it (drop-all, no matching IP policy) or passes it into the provider with the LAN source address. Which one happens is closed source; P1 measures it. If it reaches the provider, AEGIS serves it (no source check). | Default route returns to en0. Internet Sharing NATs to en0. While the leak guard is armed, non-relay packets on en0 are dropped. Once the gate is Open (user disconnect) the traffic goes straight to the WAN. **Fails open.** | Bypasses NECP. Goes into the utun while up and out en0 while down. **Fails open.** |
| Default route without includeAllNetworks | Goes into the utun with the LAN source; no NECP drop-all. | Out en0 via Internet Sharing NAT. **Fails open.** | Same. |
| enforceRoutes=true (includeAllNetworks=false) | Documented as scoping of connections; no evidence it affects forwarded packets. Expect the same as the row above. | **Fails open.** | Same. |
| excludeLocalNetworks | Affects "network connections to hosts on the local network" only. It is unknown whether NE's pass policy covers the bridge subnet. AEGIS's accepted shape forbids it anyway. | — | — |

**Conclusion.** Without our own policy, shared clients either get nothing or
get served opportunistically, and they fail open when the tunnel goes down
or for IPv6. No tunnel flag gives a fail-closed gateway. Hence M1.

## 4. Mechanisms considered

| | Mechanism | Fail-closed? | Needs root / pf? | Covers vmnet and Internet Sharing? | Verdict |
| --- | --- | --- | --- | --- | --- |
| **M1** | pf `route-to` into the utun (both directions, no NAT), forwarding held at 0, provider gate | Yes, by construction (§6) | Yes / yes | Yes: rules are per interface and IP, independent of filter visibility | **Chosen** |
| M2 | pf-free: kernel routing into the utun, leak guard guards LAN member interfaces when not admitted | Only for interfaces the filter sees. During extension upgrade or filter restart it is unknown whether packet filters fail open. | No / no | Physical members only, if visible; not vmnet; Wi-Fi AP unknown | Measured in P1. If NECP passes forwarded traffic both ways and members are visible, a possible pf-free variant for physical ports. Follows TN3165. |
| M1-NAT | `nat on utunN from <clients> -> (utunN)` with kernel forwarding (the xhyve and Docker workaround) | No. Forwarding must stay on, so when the tunnel drops the default route sends traffic to en0 through Internet Sharing NAT. Replies are forwarded by the kernel and so subject to NECP. | Yes / yes | Yes | Rejected. Also no provider-side lease: the provider cannot tell LAN traffic from local after NAT. |
| M3 | User-space re-origination: pf `rdr` to a local proxy plus `DIOCNATLOOK`, as Tailscale exit nodes, vpnkit and OrbStack do | No. Re-originated sockets go direct when the user disconnects (includeAllNetworks stops blocking), unless the proxy races the tunnel state. | Yes (root proxy holding user traffic) / yes | Yes | Rejected. Double termination, a larger root attack surface, and UDP original-destination recovery is weak. |
| M4 | Internet Sharing "Share your connection from: AEGIS" | No. Not guaranteed to list NE VPNs; reports of Wi-Fi AP failing with a WireGuard source ([ANEC] <https://discussions.apple.com/thread/255719377>); no fail-closed; no API (Apple, <https://developer.apple.com/forums/thread/656877>). | No | — | Rejected. |
| M5 | Change the tunnel shape for gateway mode (enforceRoutes, excludeLocalNetworks) | No (§3.6) | No | — | Rejected. It also breaks the accepted B-06 shape (`provider_shape_matches`). |

## 5. Design

### 5.1 Data path

```
LAN client ──► bridge100 (Internet Sharing / vmnet) ── pf input on bridge100
   rdr  udp/tcp :53 (any dst) ─► 198.19.255.2:53
   pass in quick route-to utunN    [admitted iface + <gw_clients>, tcp/udp]
   block drop quick                [everything else; inet6; ICMP to WAN]
        │  (pf_route: ifnet_output, no ip_output, no NECP; forwarding=0)
        ▼
   utunN ─► AEGIS provider: gateway gate (scope, lease, quota)
            ─► smoltcp engine terminates TCP/UDP/DNS ─► relay carrier
   provider writes reply (dst = client) ─► utunN input ─► pf input on utunN
   pass in quick on utunN route-to bridge100 [to <gw_clients>, no state]
        ▼
   bridge100 ─► LAN client          (never en0; Internet Sharing NAT unused)
```

### 5.2 Root helper (`dev.aegis.macos.Gateway`)

**Packaging**
- Plist `Contents/Library/LaunchDaemons/dev.aegis.macos.Gateway.plist` with
  `BundleProgram` (for example `Contents/MacOS/aegis-gateway-helper`),
  `MachServices`, `RunAtLoad` and `KeepAlive`.
- Registered by the host with `SMAppService.daemon(plistName:)` (macOS 13+;
  AEGIS's minimum is 14.4). `SMJobBless` is deprecated.
- Hardened runtime. No sandbox. No special entitlement: it spawns only
  `/sbin/pfctl` with fixed argv, an empty environment and the rules on
  stdin, never through a shell; the sysctls are read and written with
  `sysctlbyname` (as implemented, no `sysctl(8)` process).
- Signed with the app's Developer ID and notarized with it by
  `packaging/build-sign-notarize.sh`.
- Sources: <https://developer.apple.com/documentation/servicemanagement/smappservice/daemon(plistname:)>,
  <https://developer.apple.com/documentation/servicemanagement/updating-helper-executables-from-earlier-versions-of-macos>.

**User approval**
- macOS posts "Background Items Added". The user enables AEGIS under System
  Settings → General → Login Items & Extensions → Allow in the Background,
  with administrator authentication.
- Until then the status is `.requiresApproval`, and it returns to that after
  a revoke.
- MDM can pre-approve with the `com.apple.servicemanagement` payload.
- Sources: WWDC22 session 10096; Quinn,
  <https://developer.apple.com/forums/thread/802443>.

**Peers**
- The host app connects to the helper's Mach service. The helper connects to
  the provider's existing `NEMachServiceName` listener (`src/provider_xpc.rs`;
  the name carries the build, `src/provider_service_name.rs` finds it)
  with a new `gateway-*` verb.
- The provider is sandboxed and must not look up arbitrary global Mach names.
  It therefore never dials the helper.
- Both ends pin the peer's code-signing requirement: Team `ABCDE12345` plus
  the exact identifier, through `setCodeSigningRequirement` (macOS 13+) or an
  audit-token check like the existing one.

**Responsibilities**

1. **Admission.** Accept a scope only with an administrator authorization
   right (`dev.aegis.macos.gateway-change`, password-only, as the existing
   `identity-change` and `leak-guard-change` rights). Validate:
   - the interface exists, is a bridge or Ethernet interface, and is not the
     primary WAN;
   - its IPv4 subnet matches Internet Sharing or vmnet;
   - the CIDRs are private and lie inside that subnet;
   - MAC and port entries refer only to visible physical members.

   The helper stores the root-owned config
   `/Library/Application Support/AEGIS/gateway.json` (root 0644) and its
   journal next to it.
2. **CLOSED first.** On start, opt-in, every error and every unknown state:
   - record the baseline;
   - `pfctl -E` (keep the token);
   - load the CLOSED rules;
   - set both forwarding sysctls to 0;
   - kill states for the client CIDRs (`pfctl -k <cidr>`,
     `pfctl -k 0.0.0.0/0 -k <cidr>`);
   - verify twice.
3. **ADMITTED.** Only after the provider answers `gateway-heartbeat` with
   `gate_open=true` and names its utun. The helper cross-checks that the utun
   exists, is point-to-point and carries `198.19.255.1`. It then renders the
   ADMITTED rules for that exact utun name, ifindex and bridge generation,
   and verifies them.
4. **Lease.** Heartbeat every 200 ms. With no reply for 1 s, on a utun
   departure (XNU has no `RTM_IFANNOUNCE`: the routing socket's
   `RTM_IFINFO`, `RTM_NEWADDR`, `RTM_DELADDR`, `RTM_ADD`, `RTM_DELETE` and
   `RTM_CHANGE` wake the helper, which re-reads the utun), on a bridge generation
   change or on opt-out, re-render CLOSED immediately. Utun numbers are
   reused, so a stale `route-to utunN` must never outlive the AEGIS
   interface that had that name.
5. **Tamper monitor.** Poll at 250 ms or less, and also react to SCDynamicStore
   and routing-socket events. Re-assert the following when they change, and
   journal a `tamper` event:
   - pf enabled, with our token in `pfctl -s References`;
   - the main ruleset still contains `anchor "com.apple/*"`;
   - our anchor's digest;
   - forwarding=0. InternetSharing sets it to 1 when sharing starts, and
     other software rewrites it too (in UTM #3634 a VPN reset it to 0,
     [ANEC]), so measure re-assertion in P2-10.
6. **Strict verifier.** Rebuild the expected rule text from the same inputs
   and compare it with `pfctl -a com.apple/250.AegisGateway -sr`, `-sn` and
   `-s Tables`, normalising only whitespace. This mirrors B-14's
   source-derived verifier.
7. **Opt-out.** RETIRING, then:
   - flush the anchor (`-F all`);
   - kill states;
   - restore forwarding to the recorded baseline, or to 1 if Internet Sharing
     or vmnet is still active;
   - release the token (`pfctl -X`);
   - verify that the anchor is absent and that foreign anchors are unchanged
     (Internet Sharing, AirDrop, ALF).
   - A crash at any point resumes from the journal.
   - `uninstall-app.sh` refuses to run while a gateway journal exists, unless
     the opt-out has completed.

### 5.3 pf rules

The helper renders these rules for one admitted generation. The example uses
vmnet's default subnet. Internet Sharing over Ethernet or Wi-Fi uses its own
subnet (often `192.168.2.0/24`); the helper reads it from the bridge.

The rules below are the implemented renderer's output (`gateway_pf.rs`,
pinned by golden tests). They are written in `pfctl`'s own print form, one
rule per protocol, so the loaded text and `pfctl -sr`/`-sn` print the same
lines. The G0 parse-only probe on mac-builder (macOS 26.3.1, kernel 25D2128,
`pfctl -nvf`, no root) corrected the first draft:

- `route-to (utun6)` is a **syntax error** on macOS. The bare form
  `route-to utun6` is accepted. With no address, `pf_route` keeps the
  packet's destination as the next hop: on the bridge that is the client
  itself (ARP finds the right host), and on the point-to-point utun it does
  not matter.
- The default `basic` optimizer **reorders** adjacent `block quick` rules,
  which the strict verifier would refuse. Every load uses `pfctl -o none`.
  With it, both anchors print back byte for byte (receipts
  `*-g0-pfctl-golden-o-none.txt`; the reordered run is kept as
  `*-g0-pfctl-golden.txt`).
- A `<gw_self>` table (the bridge's own, network and broadcast addresses)
  is blocked as a source, so a client cannot spoof the Mac's bridge
  address inside a client CIDR. The provider refuses those sources too.

CLOSED (`com.apple/250.AegisGateway`), for vmnet's default bridge:

```
table <gw_clients> const { 192.168.64.0/24 }
table <gw_local> const { 192.168.64.1 192.168.64.255 255.255.255.255 224.0.0.0/4 }
table <gw_self> const { 192.168.64.1 192.168.64.0 192.168.64.255 }
block drop in quick on bridge100 inet6 all
block drop out quick on bridge100 inet6 all
pass in quick on bridge100 inet proto udp from any port = 68 to any port = 67 no state
block drop in quick on bridge100 inet from <gw_self> to any
block drop in quick on bridge100 inet proto tcp from any to any port = 53
block drop in quick on bridge100 inet proto udp from any to any port = 53
pass in quick on bridge100 inet from <gw_clients> to <gw_local> no state
block drop in quick on bridge100 all
```

ADMITTED, with `utun6` (the provider-reported name) and MTU 1280:

```
table <gw_clients> const { 192.168.64.0/24 }
table <gw_local> const { 192.168.64.1 192.168.64.255 255.255.255.255 224.0.0.0/4 }
table <gw_self> const { 192.168.64.1 192.168.64.0 192.168.64.255 }
scrub in on bridge100 inet proto tcp from <gw_clients> to any max-mss 1240 fragment reassemble
rdr on bridge100 inet proto udp from <gw_clients> to any port = 53 -> 198.19.255.2 port 53
rdr on bridge100 inet proto tcp from <gw_clients> to any port = 53 -> 198.19.255.2 port 53
block drop in quick on bridge100 inet6 all
block drop out quick on bridge100 inet6 all
pass in quick on bridge100 inet proto udp from any port = 68 to any port = 67 no state
block drop in quick on bridge100 inet from <gw_self> to any
block drop in quick on bridge100 inet from ! <gw_clients> to any
block drop in quick on bridge100 inet from any to 127.0.0.0/8
block drop in quick on bridge100 inet from any to 169.254.0.0/16
pass in quick on bridge100 route-to utun6 inet proto udp from <gw_clients> to 198.19.255.2 port = 53 keep state
pass in quick on bridge100 route-to utun6 inet proto tcp from <gw_clients> to 198.19.255.2 port = 53 flags S/SA keep state
block drop in quick on bridge100 inet from any to 198.19.0.0/16
pass in quick on bridge100 inet from <gw_clients> to <gw_local> no state
pass in quick on bridge100 route-to utun6 inet proto tcp from <gw_clients> to any no state
pass in quick on bridge100 route-to utun6 inet proto udp from <gw_clients> to any no state
block drop in quick on bridge100 all
pass in quick on utun6 route-to bridge100 inet proto tcp from ! <gw_clients> to <gw_clients> no state
pass in quick on utun6 route-to bridge100 inet proto udp from ! <gw_clients> to <gw_clients> no state
block drop in quick on utun6 inet from any to <gw_clients>
```

Notes, each with the P2 test that must confirm it:

- **DHCP.** The DHCP pass precedes the spoof block because DISCOVER comes
  from `0.0.0.0`. The Mac's bootpd keeps serving the LAN.
- **DNS.** The DNS reply is reverse-translated when the utun→bridge
  `route-to` runs `pf_test(PF_OUT, bridge100)` and matches the rdr state
  (pf state-key semantics, P2-3).
- **ICMP.** ICMP to the Internet falls through to `block` (B-14 parity).
  Ping to the bridge address passes through `<gw_local>`.
- **Stateless or stateful.** `no state` keeps the reply path simple. If P2
  shows a need, the request rule can use `keep state (if-bound)` instead.
  The man page says replies to a route-to state "are routed normally",
  which is why the reply rule is separate either way.
- **Second layer (optional, P2-9).** `block drop in quick inet from !(self)
  to !(self)`, with broadcast and multicast exceptions before it, makes the
  forwarding boundary independent of the forwarding sysctl during Internet
  Sharing re-assert races. Its side effects on the Mac's own LAN discovery
  must be measured before it ships.
- **Rule order.** `quick` rules in our anchor decide before Internet
  Sharing's later non-quick `pass on en0 ... keep state`. Internet Sharing's
  NAT on en0 is never reached because LAN packets never get there. pf
  translation is first-match: our rdr is in `com.apple/*`, and Internet
  Sharing inserts no rdr on port 53 (P0b captures its real rule text).

### 5.4 Provider changes (system extension)

1. **Source admission for every packet from the utun, gateway or not.**
   Accept only `198.19.255.1`, `fd00:ae61::1` and, while the gateway gate is
   open, the admitted IPv4 client CIDRs. Count and drop everything else.
   This closes the accidental-gateway gap in §3.5.
   - **As implemented:** while gateway mode is off, a foreign source is only
     counted (`foreign_observed`), never dropped, because the owner's
     invariant keeps the existing NE behaviour unchanged with the gateway
     off. Dropping in all modes is an open owner decision (§13).
2. **Gateway gate.** Open only while all of these hold:
   - the session is Ready under a live PolicyAck lease;
   - the scope digest from the helper equals the configured one (or the
     signed capability, D2);
   - the last helper heartbeat is at most 500 ms old.

   On close, drop LAN-source input and abort the engine's LAN-source TCP
   and UDP flows (RST or close), so held flows die (B-14 A06).
3. **Utun identity.** Report the utun name, ifindex and epoch through
   `gateway-heartbeat`. The provider finds its own utun by
   `getsockopt(SYSPROTO_CONTROL, UTUN_OPT_IFNAME)` on its control socket, the
   method WireGuard's NE uses. The helper cross-checks the address.
4. **Quotas.** A per-source flow and byte budget inside the engine's shared
   limits (`MAX_PORTS`, flow caps), so LAN clients cannot starve the Mac.
5. Answer AAAA from gateway sources with an empty NOERROR (D3). The shared
   engine's source-scoped policy applies to both UDP and TCP DNS, not the
   Mac's own resolver. If a relayed ANY/other answer contains AAAA in any
   section, return NODATA for the whole question rather than move opaque,
   possibly compressed or signed RDATA. See the 8 November follow-ups (§13).

### 5.5 Leak-guard changes

- **Allowance.** Add a gateway allowance for admitted *physical* member
  interfaces only. Allow frames whose LAN-side IPv4 address is in scope,
  whose source MAC is in the allowlist if one is set, and DHCP *server*
  traffic (67→68 out, 68→67 in). This is the only place where B-14's port
  and MAC scope can be enforced on macOS.
- **Guard when not admitted.** While gateway mode is enabled and not
  admitted, the guard drops LAN-member frames even when the tunnel gate is
  Open. This covers the boot window before the helper runs (§6).
- **Startup implementation (8 November).** Before registering either NE
  class or the Mach listener, read the root journal and the provider's
  durable pending-opt-in marker. Only verified absence of both means OFF;
  unreadable/unknown/RETIRING state means CLOSED. Before the helper verifies
  CLOSED, drop all non-loopback frames, including NATed WAN egress and other
  VPNs' tunnel interfaces,
  independent of member discovery and the tunnel guard's Open state. After
  the helper's CLOSED self-test, the ordinary Mac relay guard may connect
  the tunnel; LAN source admission still requires Ready and a fresh lease.
  This does not establish what the OS drops before the filter attaches.
- **Invisible interfaces.** If P1 shows `bridge100`/`vmenet*` are not
  visible, no allowance is needed for them, and there is no MAC scope there.

### 5.6 DNS

- **Resolution path.** Clients keep the DNS server Internet Sharing's DHCP
  gives them (the bridge address). Every port-53 packet from the LAN, to any
  address, is redirected to `198.19.255.2:53`. Plain DNS therefore never
  reaches mDNSResponder's sharing proxy and never leaves through the WAN.
  The answers are the engine's fake IPs.
- **Fake-IP lifetime.** Fake IPs live 60 s TTL with a recycle after at least
  1 h idle. After a provider restart, stale answers fail closed: the flows
  enter the utun and the engine has no mapping.
- **Encrypted DNS.** DoH and DoT are ordinary TCP flows through the tunnel.
- **No resolver on the WAN.** The rdr and pass rules exist only on the LAN
  interface. Requests to the anchor arriving on any other interface are not
  admitted.

### 5.7 States and lease (B-14 parity)

```
OFF ──opt-in(admin, valid scope)──► CLOSED ──provider gate_open + utun verified──► ADMITTED
ADMITTED ──utun gone | no heartbeat 1 s | generation change | tamper──► CLOSED
CLOSED/ADMITTED ──opt-out──► RETIRING ──verified baseline──► OFF
helper start (any journal state) ──► CLOSED (journal resume)
```

The provider gate is the lease. It closes within 500 ms of the last helper
heartbeat and immediately when the ACK lapses. The helper's 1 s timeout is
the second, slower layer.

### 5.8 Host UI and CLI

- **CLI.** `--gateway-status`, `--gateway-enable IFACE CIDR[,CIDR…] [--mac …]`
  and `--gateway-disable`, run as children by the menu app.
- **Menu.** A "Share AEGIS with this Mac's network…" item shows:
  - the prerequisite: Internet Sharing must be turned on by the user in
    System Settings → General → Sharing. AEGIS cannot turn it on; there is
    no API.
  - the detected sharing bridges and their subnets;
  - an editable CIDR list;
  - whether MAC scope is enforceable;
  - the current state and its reason.
- **Text.** The text states the trade-offs:
  - while gateway mode is on, the Mac forwards nothing except admitted
    clients through AEGIS, so other VMs' shared networking stops;
  - clients have no Internet while AEGIS is disconnected;
  - IPv6 and ICMP are not carried;
  - the Mac must stay awake.

## 6. Leak and fail-closed analysis

| Event | What stops direct WAN egress for LAN clients | Gateway service |
| --- | --- | --- |
| Opt-in done, AEGIS never connected | forwarding=0, CLOSED anchor | none (by design) |
| User disconnects AEGIS | utun destroyed → `route-to` NULL_IFP drop; forwarding=0 | none until reconnect + ADMITTED |
| Relay loss / reasserting (utun kept) | packets enter provider; gate closed (not Ready) → dropped inside the tunnel | resumes on Ready |
| Provider crash, extension upgrade | utun destroyed → drop; helper sees `RTM_IFANNOUNCE` → CLOSED; new utun re-admitted only after heartbeat | resumes after re-admission |
| Utun number reused by another VPN | helper re-renders CLOSED on the AEGIS utun departure (ms); provider identity check on re-admission | — |
| PolicyAck expiry / revocation | provider gate closes, LAN flows aborted; helper → CLOSED on `gate_open=false` | none |
| Helper killed, crashes or is disabled in Login Items | anchor stays (CLOSED or ADMITTED) and forwarding stays 0; provider gate closes in ≤500 ms; launchd restarts helper → CLOSED-first | none until the helper is back |
| Another product runs `pfctl -d` or `-F all` | forwarding=0 still holds → nothing forwarded; helper re-enables and re-renders | interrupted |
| Another product runs `pfctl -f /etc/pf.conf` | `com.apple/*` is re-referenced, so our anchor is evaluated again ([INF], P2-8); forwarding=0 holds meanwhile | unaffected or briefly interrupted |
| InternetSharing re-asserts forwarding=1 while pf rules are intact | our `quick` rules cover the admitted bridge; unlisted bridges forward until the helper resets the value (≤250 ms) → optional second layer §5.3 | unaffected |
| pf disabled **and** forwarding=1 **and** tunnel down | **leak window** = helper detection latency (≤250 ms) for un-NATed packets out en0 (Internet Sharing NAT is also gone with pf); the leak guard drops non-relay egress on en0 only while armed | — |
| Reboot with Internet Sharing enabled at boot | **leak window** from InternetSharing start to helper start (no launchd ordering). Physical members: the leak guard (§5.5) covers it if visible. vmnet VMs start only after login, so the helper is already up. Measure in MA08. | — |
| IPv6 | blocked on the LAN interface in both directions; ip6 forwarding=0 | not carried |
| Mac sleep | no forwarding at all | none |

Residual risks are both windows above (two simultaneous failures, or boot).
They are bounded and measured in acceptance; they are not closed by design.

## 7. Risks and Apple limits

1. **TN3165, "Packet Filter is not API".**
   - Rules "might clash with" the user, macOS services or third-party
     products.
   - Apple asks to file feedback when no provider fits. Action: file a
     Feedback Assistant request for "packet tunnel provider as a gateway for
     Internet Sharing clients" and keep M2 under evaluation.
   - Mitigations: ship only on an allowlist of tested OS builds, run a
     self-test at every helper start, and stay CLOSED on any unexpected
     readback.
   - <https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api>
2. **Closed-source NECP behaviour.** NE's includeAllNetworks behaviour for
   forwarded packets is undocumented. M1 avoids depending on it: both
   directions use `route-to`, which goes through `ifnet_output`. A future
   macOS could add NECP checks there.
3. **Internet Sharing has no API.**
   - It can re-create bridge100 with a new ifindex or subnet, re-insert its
     anchors and set forwarding to 1.
   - The helper treats every generation change as CLOSED followed by
     re-admission (B-14 A07).
4. **pf co-tenancy.**
   - Mullvad, PIA, IVPN and Cisco manipulate pf.
   - `pfctl -d` invalidates every enable token (`pf_ioctl.c`).
   - Cisco AnyConnect rewrites `/etc/pf.conf`
     ([ANEC] <https://community.cisco.com/t5/vpn/cisco-anyconnect-4-8-00175-crashes-constantly-on-macos-10-15-5/m-p/4517801>).
   - Our design survives these through forwarding=0 plus the monitor; test
     it in MA09.
5. **`com.apple/` sub-anchor precedent.**
   - Bitmask VPN ships `com.apple/250.BitmaskFirewall`
     (<https://github.com/leapcode/bitmask-vpn/blob/main/pkg/helper/darwin.go>).
   - No Apple document guarantees `anchor "com.apple/*"` stays in
     `/etc/pf.conf`. The helper verifies it and refuses (CLOSED with an
     error) if it is missing.
6. **No MAC or port scope on vmnet and bridge100.** pf has no layer 2, and
   the filter probably cannot see these interfaces. Scope there is interface
   plus IPv4 CIDR only.
7. **IPv6 is not carried.** B-14 parity. Clients may stall on AAAA (§5.4
   item 5).
8. **Performance.** All LAN flows share the Mac's single engine (smoltcp)
   and carrier pool. Per-source quotas are needed. MSS clamping is needed
   for the tunnel MTU, as is PMTU behaviour for UDP with DF set.
9. **Sleep.** The Mac must stay awake. Tailscale documents the same for
   macOS exit nodes
   (<https://tailscale.com/kb/1103/exit-nodes?tab=macos>).
10. **Internet Sharing over Wi-Fi.** The WAN must then be non-Wi-Fi. Wi-Fi
    AP mode with a VPN source has known failures ([ANEC]).
11. **Visibility of the packet filter on bridge members.** This is
    undocumented: Apple says only that "multiple filtering sources" present
    frames. Matt Eaton describes the filter as securing a route "that will
    eventually egress the machine"
    (<https://developer.apple.com/forums/thread/693200>).
12. **macOS 14 and 15 coverage.** We have only macOS 26 machines (mac-builder on
    26.3.1, the owner's Mac on 26.5.2). macOS VMs do not fit mac-builder's disk
    budget.

## 8. Prior art

| Product | Mechanism | Shares the VPN to a LAN on macOS? | Fail-closed for shared clients | Source |
| --- | --- | --- | --- | --- |
| WireGuard (wireguard-apple) | NE packet tunnel; includeAllNetworks only on an experimental branch | No; breakage reported | No | [ANEC] mailing list 2019; [SRC] wireguard-apple |
| Tailscale (App Store / standalone / tailscaled) | Exit node and subnet router in a userspace netstack that "terminates TCP and UDP connections" | Tailnet peers yes; Internet Sharing with an exit node is broken (#15730) | Not documented | [DOC] <https://tailscale.com/kb/1177/kernel-vs-userspace-routers>, <https://tailscale.com/kb/1019/subnets?tab=macos> |
| Mullvad | root daemon + utun + pf anchor `mullvad` (block-all `quick`), pfctl-rs `DIOCINSERTRULE` | No; Shared-network VMs blocked (#5213) | Yes, by blocking everything | [SRC] <https://github.com/mullvad/mullvadvpn-app/blob/main/talpid-core/src/firewall/macos.rs> |
| PIA | root daemon, pf root anchor, `-E`/`-X` token | "Routed packets" option is Linux-only | — | [SRC] <https://github.com/pia-foss/desktop/blob/master/kapps_net/src/mac/pf_firewall.cpp> |
| IVPN | root daemon, pf anchor after existing rules, token | Not found | — | [SRC] <https://github.com/ivpn/desktop-app/blob/master/daemon/References/macOS/etc/firewall.sh> |
| Bitmask VPN | root helper, `com.apple/250.BitmaskFirewall` | Not found | — | [SRC] link above |
| Viscosity | utun client | "beyond its scope"; user NAT scripts | No | [ANEC] <https://www.sparklabs.com/forum/t/share-internet-connection-not-working-with-vpn-connection/306> |
| OrbStack, Docker vpnkit, Parallels Shared | VM traffic re-originated from host sockets | VMs only, by inheritance | Inherits the host VPN; fails open when it is off | [DOC] <https://docs.orbstack.dev/docker/network>, <https://github.com/moby/vpnkit> |

No shipping macOS VPN that we could find shares its tunnel with Internet
Sharing clients in a fail-closed way. M1 combines the pf-from-root-daemon
practice (Mullvad, PIA, IVPN, Bitmask) with the "terminate in the VPN
process" practice (Tailscale). The new parts are forwarding=0 and
`route-to`.

## 9. Implementation plan

Each step lands as source with tests. No step closes acceptance by itself.

| Step | Work | Tests (source) | Estimate |
| --- | --- | --- | --- |
| G0 | Prototype P0–P2 on mac-builder (§10). Decide M1, or M1 plus the M2 element, from measurements | the P-test matrix with receipts | 2–3 agent days + owner sessions |
| G1 | Shared scope schema and capability: macOS form of B-14 `aegis_lan_gateway_capability_v1` (scope digest, `capture: macos_utun_route_to`, IPv4 only, IPv6 deny), coordinated with the B-14 port | schema accept/refuse tables; digest stability | 1–2 days |
| G2 | Provider: source admission (all modes), gateway gate and lease, LAN flow abort, per-source quotas, `gateway-heartbeat` XPC verb with utun identity | pure Rust units: admission matrix, gate timing at 499 and 501 ms, abort on ACK lapse, quota; XPC peer requirement negatives | 4–5 days |
| G3 | Leak guard: physical-member allowance (CIDR, MAC, DHCP server), guard while not admitted | `leak_guard_tests.rs`: allowed and dropped frames per rule, gate interplay, malformed and spoofed frames | 2 days |
| G4 | Helper binary: config admission, renderer, strict verifier, journal (CLOSED, ADMITTED, RETIRING), forwarding hold, routing-socket and pf monitor, XPC both ways, opt-out, crash resume | golden renders; verifier negative controls (extra rule, missing quick, wrong utun, wrong table); journal resume at every phase (inert); argv and stdin only, no shell | 6–8 days |
| G5 | Host CLI verbs, authorization right, `SMAppService` register, status and unregister; menu item and strings (EN and RU) | `menu_model` and `menu_flow` tests; CLI exit-code table | 2–3 days |
| G6 | Packaging: plist and `BundleProgram`, assembler, sign, notarize, `uninstall-app.sh` gateway refusal and inverse; known-limits and user docs | assembler tests; bundle inspection; uninstall refusal tests | 1–2 days |
| G7 | Installed acceptance MA01–MA10 below, on macOS 26 (mac-builder and owner); 14 and 15 need machines (D5) | nonce traffic, independent observer, retained failures | 5–8 days + owner windows |

Installed acceptance (macOS mirror of B-14 A01–A10; all **NOT RUN**):

| Case | Required execution |
| --- | --- |
| MA01 | Off by default: no anchor, no sysctl change, no provider change. An invalid or empty scope refuses before any mutation. |
| MA02 | The admitted client works. An unlisted IP, a spoofed source, a second bridge (another VM network) and WAN ingress cannot use the gateway or the resolver. |
| MA03 | Real IPv4 TCP transfer (large enough to exercise MSS), with en7 and relay-side observation showing only relay tuples. |
| MA04 | IPv4 UDP request/reply and a sustained flow; no direct fallback. |
| MA05 | DNS over UDP and TCP to the bridge address and to an arbitrary address answered by the engine; no port 53 on the WAN; no resolver reachable from the WAN. |
| MA06 | User disconnect, relay loss, provider kill, extension upgrade, helper kill and ACK expiry each deny new and held TCP, UDP and DNS flows. |
| MA07 | Internet Sharing toggled, VM restart (bridge re-created), bridge or utun renumbering, sleep/wake and Wi-Fi change each stay CLOSED until valid re-admission. |
| MA08 | Install, distinct-version upgrade, restart and reboot (with Internet Sharing enabled at boot) keep opt-in, scope and the kill switch; the boot window is measured. |
| MA09 | Injected failures at each helper phase, authorized opt-out and third-party `pfctl -d`, `-F all` and `-f /etc/pf.conf` each restore the baseline or stay closed. Internet Sharing, AirDrop and ALF anchors are preserved. |
| MA10 | Independent exact-source and artifact review, required CI, OS and architecture coverage, verified cleanup. |

**Total.** About 3 weeks to a first owner-testable installed build (G0–G6
minimal) and about 3 more to MA01–MA10 on macOS 26. macOS 14 and 15 are
extra and depend on D5.

## 10. Prototype plan on mac-builder

The rules in `~/.aegis-lab/MACHINES.md` apply:
- no signing on mac-builder: the notarized build comes from the owner's Mac;
- keep at least 25 GB free (32 GiB now; the prototype budget is 3 GB or
  less);
- do not touch the owner's files; work only in `~/aegis-agents/mac-gateway`;
- coordinate the window with the agents that run NE tests and LiveKit on
  mac-builder. A connected AEGIS with includeAllNetworks routes all of mac-builder's
  traffic through the tunnel.

No product code is needed. The current provider has no source check, so the
M1 data path can be prototyped on build 48 as it is.

### 10.1 Probe (read-only, no sudo)

The probe runs before and after every step. Its output goes to
`~/aegis-agents/mac-gateway/receipts/<UTC>-<step>.txt`. Retries get new
names, and failed receipts are kept.

```sh
date -u +%FT%TZ; sw_vers -productVersion
sysctl net.inet.ip.forwarding net.inet6.ip6.forwarding \
       net.necp.drop_all_level net.necp.ip_policy_count net.necp.socket_policy_count
netstat -s -p ip | grep -E 'forwarded|not forwardable|NECP'
netstat -rn -f inet | head -20; netstat -rn -f inet6 | grep -E '^default'
ifconfig | grep -E '^(utun|bridge|vmenet|ap|en)[0-9]+:'
ifconfig bridge100 2>/dev/null
scutil --nc list
# with AEGIS installed (H = the host executable of AEGIS.app):
"$H" --filter-status    # drop counters by class, including bridge_ap_anpi
```

### 10.2 Steps

- **P0 (done, §3.4).** Baseline without a VM or AEGIS.
- **P0b: LAN client.**
  - Tooling: vfkit from Homebrew (a notarized binary with the virtualization
    entitlement, about 10 MB).
  - Guest: a small arm64 Linux cloud image (for example Debian
    `genericcloud` arm64 raw, about 350 MB download and 1–2 GB used),
    seeded with an agent-generated SSH key through vfkit `--cloud-init`.
  - NIC: `--device virtio-net,nat`. vmnet "shared" gives the same bridge100,
    InternetSharing NAT and bootpd path as Internet Sharing.
  - Record the probe and the client's DHCP lease, DNS and reachability.
    The owner captures Internet Sharing's real pf rules with sudo (§10.3, B2).
  - Fallback if vfkit or the image is unsuitable: tart or Lima, after a
    disk check.
- **P1: AEGIS connected, no gateway rules.** This answers question 1 by
  measurement.
  - P1-1: connected sysctls `drop_all_level` and `ip_policy_count`.
  - P1-2: the client's IPv4 TCP, UDP and DNS. Does it work, through the
    relay or directly?
  - P1-3: client IPv6.
  - P1-4: NECP drop counter delta.
  - P1-5: provider flow log, to see whether LAN-source flows appear.
  - P1-6: disconnect while client flows are held, to measure the
    fail-open behaviour.
  - P1-7: filter-status drop classes during client traffic (filter visibility
    of bridge100 and vmenet).
  - P1-8: M2 feasibility, decided from P1-2, P1-4 and P1-7.
- **P2: manual M1 anchor** (owner sudo; prototype anchor name
  `com.apple/250.AegisGatewayProto`).
  - P2-1: CLOSED denies everything except DHCP and the bridge address.
  - P2-2: ADMITTED TCP (1 MB and 100 MB downloads; MSS).
  - P2-3: ADMITTED DNS (UDP and TCP) through rdr to the anchor; reply
    reverse translation.
  - P2-4: ADMITTED UDP to a controlled echo target through the relay.
  - P2-5: user disconnect with held flows: zero client frames on en7 (nonce
    filter) and no reply.
  - P2-6: reconnect with a new utun name: the stale rule drops; re-render
    restores service.
  - P2-7: provider kill (`sudo kill -9` of the sysext process).
  - P2-8: `pfctl -f /etc/pf.conf`: is our anchor still evaluated?
  - P2-9: `pfctl -d` with forwarding=0: nothing forwarded. Measure the
    optional second-layer rule's side effects.
  - P2-10: does InternetSharing set forwarding back to 1 by itself (VM
    restart, 5-minute watch)?
  - P2-11: IPv6 denied with no v6 frames on en7.
  - P2-12: the stateful variant of the request rule.
- **Observers.**
  - Independent: a disposable unprivileged listener on a private LAN host
    the relay cannot reach. A nonce arriving there proves direct egress. Use
    `linux-builder` only if the Linux agent's timing lock is absent and its
    firewall already admits the port; never change that host. Otherwise use
    relay-side capture by relay ops.
  - Supporting only: `sudo tcpdump -i en7` on mac-builder (post-filter BPF, see
    known-limits S20f).

### 10.3 Exact owner actions on mac-builder

Every step here needs the owner at mac-builder's own keyboard and display. macOS
may ignore remote Screen Sharing clicks on security approvals.

**Session A: install and enrol (about 45 minutes, once).**
1. **Approve the plan and a window**, and note it in
   `~/.aegis-lab/MACHINES.md`. Allow the agent to:
   - copy the stapled build 48 ZIP and its receipt from the owner's Mac to
     `~/aegis-agents/mac-gateway/` on mac-builder (a file copy only, no signing);
   - run `brew install vfkit` and download one Linux cloud image (3 GB or
     less on disk in total).
2. **Create an Enroll invitation** for a new device (suggested id
   `mac-builder-gw`) and place the `.aegis-invite` file on mac-builder privately, for
   example in `~/Downloads`, mode 0600. It must never go into Git or a
   journal. On the relay side, grant a second device.
3. **Install.** Unzip the build and drag AEGIS into Applications. Open it,
   and click **Open** if Gatekeeper asks.
4. **Setup → network extension.** In the welcome window click **Set Up
   Now**, then **Continue**. Open **System Settings → General → Login Items
   & Extensions**, click ⓘ next to **Network Extensions** and switch
   **AEGIS** on (password if asked). Back in the shield menu, choose
   **Finish Setup**.
5. **Leak guard.** At "AEGIS would like to filter network content", click
   **Allow**.
6. **Invitation.** Click **Choose File…** and pick the `.aegis-invite`.
   When macOS asks for the **administrator password**, enter it. Then
   click **Delete File**.
7. **VPN configuration.** Click **Continue**. At "AEGIS would like to Add
   VPN Configurations", click **Allow** and authenticate within 30 s.
8. **Connect.** Choose **Connect** in the shield menu, check that the menu
   shows Connected, and leave it connected for P1. After that, the agent
   connects and disconnects over SSH with the host CLI. No further prompt is
   expected.

These are the same steps as `docs/platforms/macos/friends-guide-ru.md`
sections 1–3. Menu labels follow the system language.

**Session B: VM and Internet Sharing capture (about 15 minutes).**
1. **Approve starting the VM.** It creates bridge100, turns on IP
   forwarding and loads Internet Sharing's NAT for the VM's lifetime. It is
   a network state change, and it reverts when the VM stops.
2. **Run with sudo yourself** (read-only, about 1 minute). Type the commands
   into a Terminal on mac-builder, or in an SSH session you open, while the VM
   runs:

   ```sh
   { sudo pfctl -s References; sudo pfctl -s info; sudo pfctl -v -s Anchors
     sudo pfctl -a '*' -sn; sudo pfctl -a '*' -sr; } 2>&1 \
     | tee ~/aegis-agents/mac-gateway/receipts/is-anchors-$(date -u +%Y%m%dT%H%M%SZ).txt
   ```

   pfctl(8) documents `-a '*'` as printing the main ruleset recursively,
   which includes `com.apple.internet-sharing/*`.

**Session C: prototype anchor (about 30 minutes, owner present for sudo).**
1. **Enable pf and arm the rollback first.** Start the independent dead-man
   rollback before any rule loads. It runs as root in the background and
   does not depend on the agent:

   ```sh
   sudo pfctl -E          # note the printed Token
   sudo sh -c 'nohup sh -c "sleep 900; pfctl -a com.apple/250.AegisGatewayProto -F all; \
     pfctl -k 192.168.64.0/24; pfctl -k 0.0.0.0/0 -k 192.168.64.0/24; \
     sysctl -w net.inet.ip.forwarding=1 net.inet6.ip6.forwarding=1; pfctl -X TOKEN" \
     >/var/tmp/aegis-gw-proto-rollback.log 2>&1 &'
   ```

   The rollback restores forwarding to 1 because vmnet needs it. Use the
   P0b baseline value if it differs.
2. **Load rules and hold forwarding at 0** at the agent's request:
   - `sudo pfctl -o none -a com.apple/250.AegisGatewayProto -f <closed|admitted>.pf`
     (`-o none`: §5.3; the files are `aegis-gateway-helper --render` output)
   - `sudo sysctl -w net.inet.ip.forwarding=0 net.inet6.ip6.forwarding=0`

   The rule files are the §5.3 text with mac-builder's utun, bridge and subnet
   values, written by the agent and shown to the owner before loading.
3. **Run the disruptive cases with sudo:** P2-7 kill, P2-8 reload and P2-9
   `pfctl -d`.
4. **Roll back and verify.** Run the rollback commands now, without waiting
   for the timer, then check that `sudo pfctl -a com.apple/250.AegisGatewayProto
   -sr` is empty, `pfctl -s References` no longer lists the token, and the
   forwarding values equal the P0b baseline.

SSH access to mac-builder is unaffected throughout. Those packets are addressed
to the Mac itself on en7, and no rule touches en7.

An alternative to the owner typing sudo for every step is a time-limited
`NOPASSWD` sudoers entry for one root-owned prototype script. That is a
persistent configuration change, so it needs the owner's explicit choice
and its removal afterwards. It is not recommended.

**Session D: after the prototype (about 10 minutes, optional).**
- **Keep for G7, or remove.**
  - Disconnect.
  - `"$H" --remove-filter` (administrator prompt).
  - `packaging/uninstall-app.sh` (administrator prompt).
  - Remove the VPN entry in System Settings → VPN.
  - Turn AEGIS off in Login Items & Extensions.
- **Delete the VM files and `brew uninstall vfkit`.** The agent can do this.
- **Free-space check.** Free space must be back to at least the P0 level.

### 10.4 G0 status, 7 November 2026

Run so far: the read-only probe (§10.1) and parse-only `pfctl -n` checks,
no sudo, no change. Receipts are on mac-builder under
`~/aegis-agents/mac-gateway/receipts/` (failed and superseded ones kept).

- **P0 again** (`20261107T205950Z-p0-probe.txt`): macOS 26.3.1 (a), product
  build 25D771280a, **kernel build 25D2128** (`kern.osversion`; the
  allowlist keys on it), arm64. Forwarding 0/0, nothing forwarded, NECP
  `drop_all_level` 0, `ip_policy_count` 0, `socket_policy_count` 955. No
  bridge100, no AEGIS installed, pf root-only, stock `/etc/pf.conf` and
  `com.apple` anchors (AirDrop, ALF). No vfkit; Lima 2.2.1 and Colima are
  now present (installed on 7 November by the Linux agent, its Colima
  stand profile).
- **Parse-only pfctl** (`*-g0-pfctl-parse.txt`, `*-g0-pfctl-golden*.txt`):
  the `route-to` syntax and optimizer findings of §5.3. The helper's own
  renderer (`aegis-gateway-helper --render`) round-trips unchanged through
  `pfctl -o none -nvf` on mac-builder.
- **Disk:** 51 GiB free at the probe, 28 GiB at 22:00 UTC with the other
  agents' builds; the floor is 25 GiB. P0b needs about 2–3 GiB.
- **Not run:** P0b, P1 and P2. Each needs the owner at mac-builder (install and
  enrolment, approval to start a VM that creates bridge100 and turns
  forwarding on, and sudo for every pf change).
- **Changes to §10.3:** P0b can use the installed Lima with
  Virtualization.framework NAT (`vmType: vz`, `networks: [{vzNAT: true}]`),
  the same attachment as vfkit's `virtio-net,nat`, so no Homebrew install is
  needed. While Session B or C runs, no other VM may use shared networking
  on mac-builder (the Linux agent's Colima): the CLOSED and ADMITTED anchors drop
  every other host on bridge100 and forwarding 0 stops their NAT (D4).
  Session C loads `aegis-gateway-helper --render` output with `pfctl -o
  none` and checks the kernel read-back with `aegis-gateway-helper
  --verify-readback`.

## 11. Owner decisions

The owner accepted every recommendation below on 7 November 2026. The
questions are kept as asked; each **Decided** line is the binding answer.

- **D1: accept pf in the product (M1) despite TN3165.** If yes, gateway mode
  ships only on an allowlist of tested OS builds, and a Feedback Assistant
  request is filed. If no, only M2 remains: physical ports, and only if P1
  is positive.
  - **Decided (7 Nov): yes, pf in the product.** Gateway mode is offered
    only on an allowlist of tested OS builds; on any other build the helper
    refuses admission and stays OFF. The owner files the Feedback Assistant
    request later.
- **D2: issuer-signed gateway capability (B-14 parity) or local
  administrator opt-in only.** The recommendation is local opt-in for the
  prototype and the first build, with the signed capability for acceptance.
  - **Decided (7 Nov): local administrator opt-in for the prototype and the
    first build; the issuer-signed capability (B-14 parity,
    `aegis_lan_gateway_capability_v1`) is required for acceptance.** MA01–MA10
    cannot pass on local opt-in alone.
- **D3: IPv4 only, with IPv6 and ICMP denied (B-14 parity).** Recommended:
  yes.
  - **Decided (7 Nov): IPv4 only; IPv6 and ICMP denied.**
- **D4: all other forwarding on the Mac stops while gateway mode is on**
  (B-14 FORWARD drop parity). Recommended: yes, stated in the UI.
  - **Decided (7 Nov): yes.** The menu and CLI text state it.
- **D5: macOS 14 and 15 test machines or VMs** for MA10 coverage (none
  today).
  - **Decided (7 Nov): macOS 14 and 15 coverage on VMs on mac-builder, set up
    later.** No VM is created in the implementation run that starts G1–G6.

## 12. References

- **Apple**
  - Documentation:
    - [includeAllNetworks](https://developer.apple.com/documentation/networkextension/nevpnprotocol/includeallnetworks)
    - [enforceRoutes](https://developer.apple.com/documentation/networkextension/nevpnprotocol/enforceroutes)
    - [excludeLocalNetworks](https://developer.apple.com/documentation/networkextension/nevpnprotocol/excludelocalnetworks)
    - [Routing your VPN network traffic](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic)
    - [TN3165](https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api)
    - [SMAppService.daemon](https://developer.apple.com/documentation/servicemanagement/smappservice/daemon(plistname:))
    - [setCodeSigningRequirement](https://developer.apple.com/documentation/foundation/nsxpcconnection/setcodesigningrequirement(_:))
    - [ServiceManagement managed login items](https://developer.apple.com/documentation/devicemanagement/servicemanagementmanagedloginitems)
  - WWDC22 session 10096.
  - Developer Forums threads 63017, 656877, 693200, 744930, 757461, 762151,
    776505 and 802443.
  - Local man pages pf.conf(5) and pfctl(8).
- **XNU** (<https://github.com/apple-oss-distributions/xnu>, tag
  `xnu-12377.121.6`): `bsd/netinet/ip_input.c`, `bsd/netinet/ip_output.c`,
  `bsd/net/necp.c`, `bsd/netinet6/ip6_forward.c`, `bsd/net/pf.c`,
  `bsd/net/if_utun.c`.
- **AEGIS source**
  - `tools/macos/aegis-network-extension/src/configuration.rs`, `apple.rs`,
    `leak_guard.rs`, `bridge.rs`, `provider_xpc.rs`, `policy.rs`.
  - `aegis-client/src/packet_engine/engine.rs`.
  - B-14 on `degree/b14-bridge-product-20261104`:
    `scripts/lib/aegis_gateway_control.py` and
    `aegis-core/src/gateway_capability.rs`.
- **Prior art and reports:** the links in §3.3 and §8.

## 13. Implementation status, 7 November 2026

Branch `degree/b06-mac-gateway-20261107` (from `degree/release-next-20261107`
at `f06312f1`). **In code** only: unit-tested on mac-builder (macOS 26.3.1,
kernel 25D2128), not signed, not notarized, not installed, no gateway
traffic. Modules are in `tools/macos/aegis-network-extension/src/`.

| Step | Source | What exists |
| --- | --- | --- |
| G1 | `gateway_scope`, `gateway_json` | Scope schema 1 and 2 in B-14's `lan`/`port_scopes` shape; one sharing bridge (`bridge100`+); RFC 1918 IPv4; B-14's canonical-JSON SHA-256 over `{capture, ip_families, lan}`; the macOS form of `aegis_lan_gateway_capability_v1` (`capture: macos_utun_route_to` replaces `listen_port`; neither platform accepts the other's); D2 policy; D1 kernel-build allowlist; live bridge admission. |
| G2 | `gateway_gate`, `bridge`, `packet_engine`, `provider_xpc`, `gateway_ifaddrs` | Source admission before the queue; 500 ms heartbeat lease; per-source byte, SYN and source budgets; engine output to a client only while open; LAN TCP flows reset towards the engine when the gate closes; XPC `gateway-heartbeat` (root peer only); listener pins the host or the Gateway helper (Team Developer ID); own utun by `UTUN_OPT_IFNAME`. |
| G3 | `gateway_guard`, `leak_guard` | Allowance for physical bridge members named by port scopes (client CIDR and MAC list inbound, DHCP server, link control, the Mac's own LAN addresses); not admitted, only the local LAN passes even while the tunnel gate is Open. One atomic load while off. |
| G4 | `gateway_pf`, `gateway_journal`, `gateway_wire`, `gateway_helper`, `gateway_sys`, `gateway_service`, `gateway_proto`, `bin/gateway_helper.rs` | Renderer and strict verifier; journal with CLOSED-first resume; the state machine over a `System` trait (tested with a fake Mac, including a crash at every mutation); the macOS system (fixed-argv `pfctl`, `sysctlbyname`, `getifaddrs`, `RTM_GET`, root-owned atomic files); the helper process (Mach service pinned to the host, routing-socket wakes, 200 ms tick). |
| G5 | `gateway_host`, `identity_authorization`, `host_lifecycle`, `gateway_menu`, `menu_flow`, `menu_model`, `bin/host/menu_app.rs` | `--gateway-status`, `--gateway-enable BRIDGE CIDR[,CIDR]`, `--gateway-disable`; right `dev.aegis.macos.gateway-change` whose form the root helper verifies itself; SMAppService register, status and unregister; exit codes 50–54; menu items in More with English and Russian text. |
| G6 | `assemble-unsigned.py`, `packaging/build-sign-notarize.sh`, `packaging/uninstall-app.sh` | Opt-in `--gateway-helper-binary` / `--gateway-helper`: the helper and `Contents/Library/LaunchDaemons/dev.aegis.macos.Gateway.plist`; signing and verification of the helper (identifier `dev.aegis.macos.Gateway`); uninstall refuses while the helper journal exists and unregisters a helper that is off. |

Deviations from the draft above, each reflected in its section:

- `route-to utunN` (bare), `pfctl -o none`, `<gw_self>` (§5.3).
- No `RTM_IFANNOUNCE` on XNU (§5.2 item 4); sysctls via `sysctlbyname`.
- The right is `dev.aegis.macos.gateway-change`.
- Source admission drops foreign sources only while gateway mode is on
  (§5.4 item 1).

8 November source follow-ups (`degree/b06-gpt-macgw-followups-20261108`):

- Boot/order independence: `gateway_gate`, `gateway_guard`, `gateway_sys`,
  `apple`, `provider_xpc`. The provider reads the root journal through a
  read-only sandbox exception for the non-secret AEGIS state directory.
  A root-helper Hold is acknowledged only after the provider's own App
  Group marker `aegis-gateway-enabled-v1` is atomically written and fsynced.
  This closes a provider restart between Hold and the helper journal write.
  Opt-in now requires a reachable provider listener (not a connected
  tunnel). Hold/lock never return to OFF. A completed opt-out removes the
  journal before the explicit OFF acknowledgement; lost OFF acknowledgements
  are retried, reported as `provider_off_pending`.
- Startup self-test: strict CLOSED readback twice, main anchor references,
  pf enabled/token and both forwarding sysctls; recheck before the first
  Admit heartbeat and after loading ADMITTED. Any mismatch keeps CLOSED,
  revokes provider admission and reports the verifier code or
  `selftest_forwarding_enabled`.
- IPv4-only DNS: the source policy is an opt-in `RelayServices` callback
  (default false), used by the shared engine for UDP and TCP. A/other
  non-AAAA replies and the Mac's DNS keep their prior behaviour. AAAA in
  ANY/additional/authority data also cannot reach a gateway client.
- Helper upgrade: the new journal writer emits v2; a frozen previous-release
  v1 record is accepted only through CLOSED-first reconstruction/readback,
  preserving scope, ownership and forwarding baseline. Unknown schemas stay
  LOCKED (`journal_schema_unsupported`) until explicit administrator
  re-enablement. Downgrade to the old v1-only helper also locks safely.
- These are source changes, **not installed acceptance**. The initial five
  gateway regressions and two DNS regressions were observed RED (0 passed /
  5 failed and 0 passed / 2 failed), then intermediate GREEN (5/0 and 2/0).
  After the second session recovery, the final expanded regression suite
  passed again through `remote-cargo` on mac-builder: 18 NE tests with
  `apple,enrolled-quic` and 2 shared-engine DNS tests (20 passed, 0 failed).
  The complete `aegis-client` suite again finished with exit 0 using
  `-- --test-threads=1`: bin 1117 passed / 0 failed / 24 ignored;
  integration tests 67 / 0 / 1; a separate full lib confirmation was
  174 / 0 / 2. Both crates' all-target clippy with `-D warnings` passed
  (NE with `apple,enrolled-quic`). The full NE retry was again
  1181 passed / 1 failed / 7 ignored: the unchanged
  `link_fresh_acks_cost_three_round_trips_where_a_dial_costs_four_or_more`
  measured a 613.215 ms median against its unchanged 595 ms limit
  (first full run: 611.947 ms). The final isolated retry was 0 passed /
  1 failed, median 615.197 ms. This remains an open latency failure, not
  gateway RED evidence; its cause is not established. No thresholds or
  unrelated test code were changed. All newly submitted remote jobs reached
  a final exit status. No signed/reboot/upgrade traffic evidence is claimed.

Merge review onto release-next `25611310` (`degree/b06-macgw-merge-20261108`,
8 November). The gateway diff applies on top of the current provider: client
packets are admitted only by `gateway_gate` and then use the same
`PacketEngineOwner` → `HeldRelayServices` → `flow_pool` / web carrier →
`carrier_pool` → `enrolled_outer_connector` path as the Mac. With `apple`,
that connector is Chrome-class when the profile selects it. No gateway path
calls `relay::secure::explicit_outer_tls`.

Checked, no code defect found:

- **DNS.** UDP and TCP answers for a configured LAN source suppress AAAA,
  including AAAA inside ANY, authority and additional sections. The Mac's
  own tunnel address and every source while the gate is unconfigured keep
  the previous dual-stack answers. Port 53 from clients is `rdr`'d to
  `198.19.255.2` and `route-to`'d into the utun; other TCP/UDP, including
  DoT and DoH, is `route-to`'d as an ordinary flow.
- **IPv6.** `block drop` of `inet6` both ways on the bridge, `ip6.forwarding`
  held at 0, and non-local IPv6 dropped in the utun source check.
- **ICMP.** ICMP to the Internet matches neither the TCP/UDP `route-to` nor
  `<gw_local>` and falls through to `block drop`. The engine has no ICMP
  forwarder.
- **Direct egress.** Admitted client TCP/UDP is `route-to` the provider utun.
  CLOSED has no `route-to` and ends in `block drop`. Forwarding is held at 0
  while the helper is not OFF.
- **Gateway off.** No journal and no provider marker: the helper does not
  touch pf or forwarding, and the provider only counts foreign utun sources.
- **Crash, reboot, helper upgrade.** Resume is CLOSED-first. A v1 journal is
  accepted only into that resume and rewritten as v2. An unknown schema
  stays LOCKED until an administrator opts in again. Opt-out removes the
  journal before the provider is told OFF, and a lost OFF acknowledgement
  is retried.
- **Entitlements.** The provider gains a read-only sandbox exception for
  `/Library/Application Support/AEGIS/` (the non-secret gateway directory)
  and no read-write exception. The helper is a separate Developer ID
  identity; the provider listener accepts the app or that helper, and
  `gateway-heartbeat` still requires root.

Residuals left as already recorded, not patched here: the pre-filter boot
window, the two-failure window in §6, schema-2 members unread, D6, and no
installed MA run.

Source checks on mac-builder, 8 November, of `73edd1b8` (offline cargo, shared
target dirs, no install and no pf change). `aegis-client` clippy with
`chrome-like-tls,chrome-like-quic` and the NE clippy with
`apple,enrolled-quic` both passed `--all-targets -D warnings`. Tests:
`packet_engine` 45 passed / 0 failed; `relay::` 386 passed / 0 failed /
4 ignored. NE `--lib --test-threads=4`: 1192 passed / 0 failed / 7 ignored.
NE `--lib --test-threads=1`: 1191 passed / 1 failed / 7 ignored. The single
failure is the known
`provider_session::link::link_fresh_acks_cost_three_round_trips_where_a_dial_costs_four_or_more`:
link median 616.8 ms against `RTT * 3 + RTT / 2` (595 ms at the default
RTT). The same test passed in the four-thread run. Its limit was not
changed; the team lane, series T, owns it. A `--features apple` release build of the host,
provider and helper, then `assemble-unsigned.py` with no signature and no
profiles, placed the helper and `dev.aegis.macos.Gateway.plist` in the
bundle. That bundle is not an installable product.

### Owner installed check (not run)

Reviewed the merge onto `25611310` and the two docs commits on top of it.
The changelog was the only conflict; both histories stayed. The auto-merge
kept the Chrome-class features, the `renewal_ca_transition` check, the
gateway helper binary and the current legal pin together. No further code
change came out of that reading. The steps below are what the owner does
for an installed check. They were not executed.

1. On the owner's Mac, use a clean checkout of
   `degree/b06-macgw-merge-20261108` at this commit. Note the window in
   `~/.aegis-lab/MACHINES.md`. Signing, notarization and the Apple keys
   stay on that Mac.
2. Run `packaging/build-sign-notarize.sh` with stages
   `build,assemble,sign,verify,zip,notarize,staple,assess`,
   `--gateway-helper`, and `--features apple`. `apple,enrolled-quic` is the
   test set and is not a legal package feature set. Short version
   `0.3.50`. `CFBundleVersion` is the next value above the packaging ledger
   and the installed app. Notarize only after approving the ZIP SHA-256
   the zip stage prints (`--approve-zip-sha256`).
3. Copy that stapled ZIP and its receipt to mac-builder over the LAN. The
   unsigned bundle from this build's stand log directory (`unsigned-bundle`)
   is the layout check from the source build above: it has the helper and
   the launchd plist, and it has no provisioning profiles. The install
   uses the stapled ZIP.
4. At mac-builder's keyboard, install and enrol as in §10.3 Session A (the same
   prompts as `docs/platforms/macos/friends-guide-ru.md` sections 1–3):
   open the app, enable the network extension, allow the content filter,
   choose the invite, allow the VPN configuration, and connect.
5. Before opt-in, confirm `kern.osversion` is still an allowlist Candidate
   (the G0 probe saw `25D2128`). Stop other shared-networking guests on
   mac-builder, including the Colima stand profile: while the gateway
   is on, forwarding stays 0 and the anchor covers every other host on
   the bridge (D4). The owner turns Internet Sharing on in System
   Settings. AEGIS has no switch for it.
6. Opt in with the owner present, from the menu item "Share AEGIS with
   this Mac's network…" or the host CLI
   `--gateway-enable IFACE CIDR[,CIDR…]`. That load is the first pf and
   forwarding change. The first observation is MA01: gateway off leaves
   no anchor and no sysctl change, and an empty scope refuses before any
   mutation. MA02–MA10, and G0 sessions B and C when a VM and sudo are
   wanted, stay the owner sessions in §10.2 and §10.3. This build's
   opt-in is local administrator (D2). The issuer-signed capability is
   still required before MA01–MA10 can pass.

Still open:

- Installed proof of the read-only sandbox exception and the new durable
  marker, exact-version helper replacement, the pre-filter-attachment boot
  window (§6 reboot row) and physical/vmnet visibility. Do not infer that
  user-space startup policy protects an interface before the OS attaches it.
- MAC and port scope: the helper does not read bridge members yet, so a
  schema-2 scope is refused (`port_not_a_bridge_member`) until P1-7 shows
  which members the filter sees.
- The issuer-signed capability is parsed and enforced by policy, but the
  provider has no held source for it yet (it belongs in the signed device
  profile, coordinated with the B-14 port); this build runs
  `LocalOptInAllowed` (D2, first build).
- The kernel allowlist holds two Candidate builds (25D2128, 25F84); none is
  Tested before its P2 and MA receipts.
- The optional second-layer rule (§5.3, P2-9).
- Installed MA08 distinct-version/reboot acceptance and macOS 14 and 15
  coverage (D5, VMs later).
- G7 (MA01–MA10) has not started.

Open owner decision:

- **D6 (new): drop foreign utun sources in every mode?** The draft (§5.4
  item 1) closes the accidental-gateway gap for everyone; the owner's
  invariant keeps the NE unchanged while gateway mode is off. The code
  counts them (`foreign_observed`) and drops them only in gateway mode.
