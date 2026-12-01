# Carrier program: implementation and acceptance boundary

## G1 read-only inventory and plan protection — 3 November 2026

The actual account-token verification and exact zone/account lookup on frozen
`8b3e1c923732b5e536d2cf8be136bf316cf7a6e8` passed. The subsequent
`f94a2400` inventory stopped at the provider's undefined `grpc` setting; its
private raw replies and failed receipt remain retained. Successor
`44c024f5498eac13024ea2e88e5ded874ab3a840` collected all 13 GETs under a
75-second worker bound, with 128 KiB per-response limits, an exact endpoint
allowlist, no redirects and no mutation path. It observed 10 HTTP 200 replies,
two absent-rule HTTP 404 replies and the `grpc` HTTP 400/code 1003. Its exit is
1 and `snapshot_complete=false`, although `inventory_complete=true`.

The observed zone has `ssl=strict`, `min_tls_version=1.0`, `tls_1_3=on`,
`0rtt=off`, `origin_max_http_version=2`, `ech=on`, and Bot Fight Mode off.
The diagnostic hostname has no address records. No value was changed. The
available dashboard session required login, so no dashboard gRPC state was
verified. The API error establishes an unavailable read, not missing token
scope, a disabled feature, or an accepted gRPC carrier.

The bounded actual receipt is
`/private/tmp/aegis-g1-fronted-snapshot-44c024f5-actual-r2/receipt.json`
(SHA-256 `2cad1d5e1c8e8ace146ac92efd96740fbb68e22233c64a7b37ff297ca815a8d3`);
its private snapshot SHA-256 is
`f3aa0153dd74967a829b4b6a4173f85c949fe50ad445c8fa1fc7cb9f336e7670`.
Raw replies, account identifiers and rule material stay outside Git.

Qualified source `501656b13ea2fd81467a09f3637527d3b7a4abb2` adds complete
pre-effect rejection of stale TLS downgrade/Bot Fight Mode disable plans and
refuses an incomplete settings snapshot. It preserves a stronger TLS minimum
instead of replacing it with 1.2. Actual offline checks pass 11/11 and 8/8;
the 3,176-file source manifest SHA-256 is
`7b8e0f63949d3dfe4e0cea7e35cc02f37420de922939716eca6b709b3342658e`.
The qualification receipt SHA-256 is
`9b6f6a9591c2ce7a03ca381c37d3d0f0ca95ca1d9bc42573c9c44c6f4145954f`.

Remaining: a source-bound origin deployment and independent inverse, a valid
way to establish gRPC availability, zone write authority, actual DNS/certificate
and host-scoped rules, enrolled renewal/positive traffic, ECH G3/G4 and all
installed, physical capture, independent/endurance and exact-final-CI gates.
These read and planner results provide no installed or release credit.

## Enrolled WebSocket fallback contract

## Enrolled direct QUIC carrier candidate

The signed `masque_quic` route is a distinct direct UDP/443 H3 CONNECT
carrier for the existing enrolled device TLS stream. It is admitted only
together with a signed direct H2 route: after it (the fallback order), or
as the first route directly ahead of it (CHG-2026-11-12-07: QUIC preferred,
direct H2 its fallback; a blocked UDP path falls back before device
authentication). Its UDP socket may equal the `IP:port` of a TCP route —
an own server serves UDP 443 beside TCP 443 on one address — while two TCP
routes, or two QUIC routes, still need distinct sockets. Endpoint learning
keys attempts by socket text and refuses such a shared socket. The macOS
provider's held pool admits the same UDP/TCP pair. Its fixed synthetic CONNECT authority is
`device.aegis.invalid:443`; it is never resolved or dialed as a target. The
server must opt in with `transport.secure_quic_authority` on an inner-TLS-only
origin with an empty legacy token. This opt-in makes the QUIC listener require
the issued device certificate in its outer TLS handshake; a bare H3 CONNECT
without that certificate never receives the special enrolled H3 200. This
outer check proves issuer possession. A source successor now also checks
the exact outer leaf against the current static pin or watched enrollment
registry before the enrolled 200. A revoked, unlisted or stale-registry leaf
receives the ordinary H3 decoy instead. This second check has no target lease;
the independent inner registry still authorizes the target. These new
negative checks and the prior route regressions passed 9/9 focused macOS
ARM64 Rust tests at exact `a372ee34`. This is local source execution, without
installed or restricted-network acceptance. The client presents
the same protected device identity only on this signed direct QUIC route.
The independent inner TLS registry and authorization lease still decide
target access and revocation. The QUIC socket and TLS authority are
those of the signed endpoint; alternate MASQUE sockets, CDN/fronted ECH,
and legacy token CONNECT/CONNECT-UDP are excluded. The client trusts only
the issued outer CA, then performs the unchanged device certificate and
target policy exchange. The QUIC admission permit is promoted only after
device authentication. A dedicated endpoint closes on cancellation, and the
existing bounded QUIC keepalive/idle policy applies. This first enrolled
route carries TCP only; signed
UDP continues through the admitted direct gRPC datagram endpoint. Existing
legacy MASQUE direct UDP is a separate operator profile and is not silently
admitted into an enrolled device bundle.

The exact `fa726812` focused macOS ARM64 batch passed seven local Rust
selections, including QUIC no-certificate H3 non-200, wrong-device refusal
and device-target reverse FIN. Installed Linux and macOS, physical leak checks,
and independent Europe/Russia observation are still required. It makes no
Cloudflare QUIC claim.

The signed route `https_ws` is admitted only after one direct H2 route, with
distinct numeric endpoint pins and no fronted ECH or HTTPS bridge credential.
The route implies the fixed protocol path `/v2/device/ws`; the client does not
read the local legacy `websocket_path` to select it. The server enables this
path explicitly with `transport.secure_websocket_path = "/v2/device/ws"` on an
inner-TLS-only origin. Configuration refuses path overlap with legacy
WebSocket or gRPC, a shared token, or an own-bridge gate. RFC 8441 binary
frames contain the unchanged device TLS stream; an empty binary frame marks
one direction's FIN, leaving reverse responses available. Text frames refuse.
The client may try the declared WebSocket endpoint only after a typed failure
before device authentication; target opens and application bytes are never
replayed. UDP continues to use the direct H2 endpoint. Exact source
`4fa8f9ecfcf51b2b26a7b6c21e208da3b35ae748` passed four focused
`cargo test --locked --offline` selections on macOS ARM64: two bounded WS
adapter checks, one server path/auth check and one real local client/server
direct-failure → signed-WS → device-TLS → half-close/response check. The
private focused receipt is
`/private/tmp/aegis-b08-ws-focused-evidence-4fa8f9ec-r1/receipt.json`
(SHA-256 `1379406189f50aec64dbfb74ea7c366b48e236819423064f252a3641a5053286`).
The earlier undefined fixture, sandbox bind refusal and H2 `CANCEL` failure
remain in that receipt. The latter revealed that binary FIN must also finish
the underlying H2 send half; the final test passes after that source fix.
There is no installed transfer, CI, public edge or Kaliningrad acceptance.

## Separate-role renewal on one public 443

`scripts/render-carrier-443-sni.py` creates a candidate HAProxy TCP front for
two distinct public TLS names on one IP:443. It routes raw TLS to two distinct
loopback listeners, leaving the relay and enrollment authority as separate
processes with separate TLS and signing keys. It rejects nonnumeric public
binds, public backend binds, the same SNI/loopback target for both roles and
existing/unsafe output files. An unknown SNI has no backend server. This does
not route by encrypted HTTP path, install HAProxy, bind a fleet port, alter
firewall rules or grant renewal access. The public bundle must pin the same
public IP:443 for `relay_server` and `enrollment.authority_server` with the
corresponding distinct outer TLS names; each backend must have its own valid
certificate and existing inner authentication. Do not place an ECH-enabled
profile behind this SNI front: HAProxy sees only the outer ClientHello name,
which its [configuration manual](https://docs.haproxy.org/2.8/configuration.html#req.ssl_sni)
warns cannot identify the encrypted inner destination. The separate
Cloudflare/ECH path needs its own reviewed routing. Real same-port renewal
remains an independent acceptance check.
