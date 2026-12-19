# Profile limits

This page lists what each profile and transport does and where its tests stop.
It separates code from evidence: an entry here is not a release approval.

## Architecture

Applications enter through local SOCKS5 or an explicitly selected system tunnel.
The client chooses a configured carrier, and the relay connects to the requested
destination:

```text
Applications -> AEGIS client -> authenticated relay -> destination

Fronted or enrolled profiles:
TCP -> grpc_stream over HTTPS
UDP -> device-enrolled grpc_datagram over HTTP/2
    -> older shared-token policy may select direct MASQUE/QUIC with an HTTP/2 fallback
```

The general source defaults use adaptive selection from `https_ws`,
`grpc_stream` and `masque_derived`. Without a separate UDP plan, the older UDP
path filters that list to carriers that can move UDP. These defaults differ from
the Cloudflare-fronted and device-enrolled policies below.

| Component | Purpose |
|---|---|
| Client | Local entry, routing, authenticated relay sessions, scoped operating-system integration |
| Relay | TCP/UDP forwarding, device authorization, policy publication and health checks |
| Brain | Outcome classification, route scoring, cooldown and recovery decisions |
| Geneva | Offline strategy engine and a narrower, opt-in live IPv4 TCP bridge |

Cloudflare fronting uses `grpc_stream`; RFC 8441 `https_ws` is not accepted for that path.
MASQUE is direct QUIC to the relay; `grpc_datagram` preserves datagrams over a
separate fronted H2 stream. It is not MASQUE over a CDN. The direct MASQUE attempt
shows the relay's address to the access network. A carrier policy can disable it;
the HTTP/2 fallback then adds TCP head-of-line blocking. Enrolled profiles with
inner TLS accept only `grpc_datagram` for UDP on the HTTP/2 path and refuse the
older direct-MASQUE plan. The enrolled QUIC route of a carrier program is a
different carrier with device authentication.

Enrolled profiles use inner TLS with certificates on both sides, and the client
trusts the relay independently of the outer connection. The access network, a
terminating CDN, the relay administrator and the local host remain separate trust
boundaries. A relay can observe destinations and traffic timing, and the content
of applications without their own encryption. AEGIS is not an anonymity system.

## Capabilities and limits

| Capability | Boundary |
|---|---|
| Fronted TCP | Forced `grpc_stream`. An earlier shared-token profile was tested through Cloudflare. The enrolled fronted path, with a CDN origin-key check and renewal on the same port, has been tested only against a local CDN-like server; real-CDN tests remain open |
| Owned HTTPS bridge | Opt-in source implementation: a public site and privately admitted H2 carrier on one TLS authority, preserving inner device mTLS and separate enrollment; no Cloudflare dependency, installed and target-network acceptance open |
| Relay UDP | Enrolled profiles disable UDP or use `grpc_datagram` on HTTP/2; older profiles may use direct MASQUE with an HTTP/2 fallback. When a required path fails, traffic is not sent outside the tunnel |
| Linux `full-wide-tun` | Relay-only guard and capture. Installed behavior depends on the exact package and host; this is not a guarantee for all traffic |
| DNS capture | Preview (`supported_preview`) names a narrow capture tier, not release acceptance. A leak-free claim needs a strict policy and platform tests; checking the response question alone is not enough |
| Generic UDP capture | Experimental (`guarded_unstable`); controlled checks do not establish broad application or network coverage |
| Adaptive routing | Uses progress and failure signals, including session freezes and throughput collapse; a successful socket call alone is not application success |
| ECH | Explicit pinned configuration in TCP and QUIC source paths; the enrolled carrier rotates keys only through authenticated retry configurations that keep the pinned public name; discovery at run time and tests of a deployment remain open |
| Geneva | Explicit opt-in IPv4 TCP profiles; the selected relay path can be the fallback behind the Chrome-shaped TCP carrier; tested against controlled middleboxes, not against real DPI systems |

The source client enforces RFC 9849 ECH from an explicitly pinned, authenticated
ECHConfigList in both rustls TCP and QUIC/MASQUE TLS crypto. Required ECH must be
accepted before application credentials are sent. Controlled in-memory QUIC
handshake tests cover acceptance and refusal; authenticated HTTPS/SVCB discovery,
deployed MASQUE wire evidence and target-network acceptance remain open.
ECH or enrollment alone does not select a TLS backend or a carrier: look at the
pinned profile and the features of the build. Neither ECH nor an earlier JA4
measurement shows that a session looks like a current browser.

Geneva is **not enabled by default** in the full-wide path. The separate
`full-wide-hybrid-geneva` profile can try direct IPv4 Geneva before a replay-safe
relay handoff; an ambiguous post-send failure blocks without replay.
That hybrid handoff uses the older shared-token profile; device-enrolled
inner-TLS profiles reject this combination.
Direct Geneva reveals the destination IP to the access network. The managed
`relay.outer_geneva` profile instead operates on the IPv4 TCP connection to the
relay. It requires an explicit pinned selection, the complete device guard and
recovery sidecar, and a bounded lease that the client renews by an orderly
restart. It is not selected by default. With `"activation": "fallback"` it is
the last carrier behind the ordinary Chrome-shaped TCP carrier and is used
only after a pre-authentication block signal there; UDP and QUIC never use it,
and IPv6 relays are refused. Installed lifecycle, independent physical capture
and real external DPI are not measured. See the
[installed relay profile](../relay-geneva-installed-profile.md) and
[Geneva roadmap](../GENEVA-ROADMAP.md).

Direct and auto route history stays in memory by default; `persist_state` enables
explicit optional persistence. Relay mode and forensic-safe operation keep route
history in memory only. Stored calibration input and live route learning have
separate owners and lifetimes.

## Platforms

| Platform | Scope |
|---|---|
| Linux | First-release plan: Ubuntu 24.04, Ubuntu 26.04, Debian 13 and AlmaLinux 9.8. Package tests and tests on installed clients are separate |
| macOS | First-release plan |
| Android | First-release plan. In real use on phones; formal acceptance of an exact build remains open |
| Windows x64 | Deferred until after the first release. Source includes a tunnel adapter, traffic filter and service; an unsigned kit is a development input, not a release |

The operating systems accepted by the own-server installer are listed in
[What to prepare](../users/self-hosted.md#what-to-prepare).

The [Windows system tunnel guide](../platforms/windows/windows-system-tunnel.md) describes its
implementation. Production Authenticode signing is not yet provisioned.

## Readiness

Release and source acceptance are tracked per exact commit and package. A source
build or merged feature does not carry over a test result of an earlier package.
Published changes are listed in the [changelog](../../CHANGELOG.md).

There is no stable release. A stable release still needs tests of exact installed
clients, independent capture, acceptance on target networks and in day-long runs,
independent review and release approval. A result recorded for an earlier build
is not acceptance of the current source.

The [owned HTTPS guide](../operations/https-bridge.md) describes private
credential custody, role separation and supported manual preparation. A reachable
endpoint IP is still required. Additional opt-in Rust commands provide an
[owned web-response stream](../operations/web-response-carrier.md) and an
[owned WebRTC DataChannel](../operations/webrtc-native.md), both preserving
inner device authentication and target policy. Their real client/server loopback
tests cover data transfer, refusal and cancellation; they are development
source, outside current installed-release acceptance. WebRTC requires an explicit
build feature and verified private signaling. In the ordinary release build,
a service-mediated SFU call and
cloud-provider ephemeral ingress are not connected.

The [traffic privacy runtime](../operations/traffic-privacy.md) adds optional
bounded framing, recent-outcome route selection and a measured leakage/cost
report. Its finite MEC codec and binary-query privacy accountant have restricted
mathematical scopes; the whole network flow has no differential-privacy guarantee.
The [research matrix](../research/implementation-and-composition.md) describes
eleven methods, their callers and their assumptions. They are off by default and
need explicit paired profiles. The
[transport laboratory](../../tools/transport-lab/README.md) contains controlled
fixtures and offline models; these are not deployed Snowflake, Protozoa, Huma or
CensorLess transports.
