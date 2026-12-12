# Android on mobile data: latency per connection and per-connection speed (12 November 2026)

Branch `degree/android-mobile-latency-20261112`, based on the Android release
line `2cf2069a` (r2). Change log entry CHG-2026-11-12-29.

## Field report

A user in Kaliningrad, Android r1 or r2, live relay the US test relay (Los
Angeles). On mobile data browsing feels slow although a speed test shows about
10 Mbit/s; on Wi-Fi at the same place it is fine. ICMP RTT to the relay is
about 191-195 ms from wired hosts. Later detail: the phone uses a travel or
roaming **eSIM**. Such eSIMs usually route home: GTP to the provider's gateway
in another country, then to the relay. That adds 50-200 ms, and the provider
may shape or cap the rate.

## Short answer

Two separate things, both measured in the lab:

1. **Latency per new connection and per new name** (the Kaliningrad report).
   Each new connection and each new host name pays a fixed number of round
   trips to the relay, each one the full phone-to-Los-Angeles RTT. Browsing is
   mostly new connections and names, so it scales with RTT; a speed test does
   not. On Wi-Fi at 150-190 ms it adds a few hundred milliseconds per page; on
   a 250-450 ms roaming path with loss it adds seconds, and a page burst lost
   4 of 20 connections outright.
2. **A per-connection download cap in the packet engine** (the owner's "speed
   slightly lower" on 5G). The bandwidth-delay hypothesis is refuted: the
   windows on the long leg are 1-6 MiB and the carrier alone moved 30-74 Mbit/s
   in one connection at 150-400 ms. But one download through the tun engine
   was held at **15.4 Mbit/s at every RTT, 0 to 400 ms**, because smoltcp sends
   one segment per socket per poll and the engine polled once per pass. A
   multi-connection speed test hides it. Fixed on this branch: 44-45 Mbit/s per
   connection in the same stand.

## What a new connection costs (code, `2cf2069a`)

One Android TCP flow goes `smoltcp accept` (local, about 0 ms) →
`AndroidRelay::tcp` → `run_relay_tunnel` → `secure::run_with_endpoint` →
`open_with_endpoint`. Outer TCP + Chrome-like TLS + HTTP/2 is **pooled**
(`outer_grpc`, up to 4 connections, a connection is reused while it carries a
stream or has been silent less than `IDLE_REUSE` = 15 s). Every flow is a new
HTTP/2 POST with its **own inner TLS 1.3 handshake** (device certificate, an
Android Keystore signature), its own Open request and its own Open ACK.
UDP flows and relayed DNS questions are the same, one inner session each.

Round trips to the relay before the first response byte of an HTTPS request
(RTT = phone-relay; relay-site legs not counted):

| Path | Round trips | Where they go |
|---|---|---|
| No VPN | 3 | TCP, TLS, HTTP |
| AEGIS, warm carrier | 4 | inner TLS, Open ACK, site TLS, HTTP |
| AEGIS, cold carrier (first flow, or after 15 s idle) | 7 | + outer TCP, outer TLS, HTTP/2 200 |

The existing `assert_fresh_carrier_flights` test already counts these
flights. DNS on Android: A questions get a local fake-IP answer (0 round
trips, TTL 60 s, the relay resolves the name). **Every other type, AAAA
included, went through the relay as its own inner session**: 2 round trips to
a refusal, 3 with a resolver, +3 on a cold carrier. The live public bundle
(7 November) has its resolver only in `macos_packet.dns_upstream`; Android read
only a top-level `dns_upstream`, then `net.dns1` (not readable on Android 8 and
later), then fell back to `127.0.0.1:9`, which the relay refuses. So every
AAAA lookup cost two relay round trips and returned SERVFAIL, while the system
resolver held the A answer back for it.

Idle and NAT: the pool never reuses a connection silent for 15 s, so a dead
NAT mapping after an idle phone does not hang the next request; the next
request pays the cold 7 round trips instead. The relay itself closes an
HTTP/2 connection 30 s after its last authenticated stream (`read_timeout_ms`)
and PINGs do not extend that; a client keepalive therefore cannot keep a warm
carrier past 30 s. Outer sockets use Chrome's 45 s TCP keepalive. App flows
idle for 60 s are closed by the engine (`run_ready_with_services` idle) and by
the relay (`idle_timeout_ms` 60 s), so a browser's kept-alive connection to a
site does not survive a one-minute reading pause. The RTT shown in the app
comes from a separate PING-only HTTP/2 connection (`watch_outer_ping`, every
5 s); the relay closes it after 30 s without an authenticated stream, so it is
redialled about every 30 s and never serves traffic.

Loss: the phone's TCP ends locally at smoltcp, so there is no TCP-in-TCP
congestion loop, but all flows share one outer TCP connection and one lost
segment stalls every stream on it. Android "Auto" is always Chrome TLS over TCP
(`android_screen::session_transport`); QUIC runs only when the user picks it.

Windows (the bandwidth-delay hypothesis). Every buffer on a flow's path, r2
(the same in r1):

| Leg | RTT on a phone | Window or buffer | Source |
|---|---|---|---|
| app TCP to smoltcp (tun) | about 1-2 ms (local; the engine loop sleeps 1 ms per pass) | 16 KiB receive and send per socket, no window scaling at that size; the pump hands the app at most 8 KiB per flow per pass | `packet_engine/engine.rs` `TCP_SOCK_BUF`, `ingress/wide/tcp_stream_pump.rs` |
| engine to relay task | loopback | kernel TCP pair, autotuned | `engine.rs` `stream_pair` |
| inner TLS | — | no window; 64 KiB copy chunks | `secure_channel::CARRIER_COPY_CHUNK` |
| outer HTTP/2, download | phone-relay | client grants 6 MiB per stream (Chrome SETTINGS) and 15 MiB per connection; relay queues 1 MiB per stream | `chrome-stable.toml`, `session/grpc.rs` |
| outer HTTP/2, upload | phone-relay | relay grants 1 MiB per tunnel stream (128 KiB in SETTINGS, raised by WINDOW_UPDATE); client queues 1 MiB | `session/grpc.rs` `GRPC_TUNNEL_RECV_WINDOW`, `SECURE_CARRIER_SEND_BUFFER` |
| outer TCP | phone-relay | no `SO_RCVBUF`/`SO_SNDBUF` on either side, so autotuning is on; `TCP_NODELAY` and Chrome's 45 s keepalive on both | `relay/android_dial.rs`, `aegis-server/src/tcp_nodelay.rs` |

The 16 KiB smoltcp window sits on the phone-local leg, not on the 250 ms
leg, so it does not scale with the mobile RTT. (`tun_smoltcp_engine.rs` is the
Linux lab engine, not the Android one; its `window_scale: None` lines are in
its test module.) The `Android13` stack profile in `aegis-core/src/mimicry.rs`
pins 128 KiB socket buffers, but only the direct and mimicry dials use it,
not the secure carrier. The windows on the long leg are 1-6 MiB, 20-120 times
the 16-64 KiB that would cap a flow at 0.5-2 Mbit/s.

Resumption: none on the Android path. The outer Chrome-like TLS has no
resumption and no 0-RTT by design; the inner TLS disables resumption. C-06
variant C (inner TLS 1.3 resumption, `58cef348`) is only on
`degree/round12-cursor-mimicry-c06-20261111`. Without 0-RTT it saves no round
trip; it saves the Keystore signature, the certificate flight and the PQ key
exchange work of each inner handshake.

## r1 and r2 on these paths

The live relay can enroll only r1 (APK `f1f05a7a...`, built 9 November at
17:41 on mac-builder). Its library carries the `aegis-android-rtt` probe and the
`1.1.1.1:53` / `dns-upstream` strings and no Keystore code, so its source is
`88f0fd81` (9 Nov 17:37, after the task-95 note's `7c005989`, before the
Keystore commit `f4cbb21c`). Between `88f0fd81` and r2 `2cf2069a`:

| Path | r1 (`88f0fd81`) | r2 (`2cf2069a`) |
|---|---|---|
| Outer pool, `IDLE_REUSE` 15 s, per-flow inner TLS, Open ACK | same | same |
| Engine: 128 flows, 60 s flow idle, MTU 1280, A = local fake IP | same | same |
| Relay handshake budget (16 per address), 30 s relay idle close | same relay | same relay |
| RTT probe: separate PING-only HTTP/2 connection every 5 s | same | same |
| Auto transport | Chrome TLS (H2) | Chrome TLS (H2) |
| Other DNS types, AAAA included | relayed to **1.1.1.1:53**, answered: 3 round trips | relayed to **127.0.0.1:9**, refused: 2 round trips, SERVFAIL |
| Inner device key | file key | **Android Keystore** P-256: one Keystore signature per new connection (not measured) |
| QUIC setting | MASQUE-derived priority | enrolled QUIC channel |

`packet_engine/` is identical in r1 and r2 (no diff between `88f0fd81` and
`2cf2069a`), so the 15 Mbit/s single-download cap is in r1 too. The carrier,
idle and burst numbers below hold for r1 as measured. For r1 an AAAA lookup
costs the "relayed to the signed resolver" row (3 round trips) instead of the
refused row. The fixes apply to r1's code the same way: AAAA on the device
saves r1 three round trips per lookup; the queue and the egress flush are
shared code. The owner's r1 phone on 5G ("speed slightly lower") matches the
engine cap: a multi-connection test loses little, one large download is held
near 15 Mbit/s in the lab (a phone's CPU may hold it lower).

## Lab stand

`relay::mobile_latency_tests::mobile_latency_stand` (ignored test) runs the
Android per-flow entry points against an in-process relay with live defaults
(30 s read timeout, 60 s inner idle, 5 s connect timeout, one endpoint, gRPC
carrier) and, beside them, the same HTTPS and DNS requests without the tunnel.
The target is a real TLS 1.3 HTTPS origin. The app side of a tunnel flow is a
loopback pair, as smoltcp is on the phone. It ran in one Ubuntu 24.04 KVM guest
on linux-builder (2 vCPU, restrict=on network, debug build) with netem on loopback for
the relay address (127.0.0.2) and the direct target (127.0.0.3), both
directions; the relay's side of the origin (127.0.0.4) is not shaped, which is
the CDN case. Delay, jitter and loss below are per direction:

```sh
ip link set lo mtu 1500; ethtool -K lo tso off gso off gro off
tc qdisc add dev lo root handle 1: prio bands 3 priomap 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2
tc qdisc add dev lo parent 1:1 handle 10: netem delay ${D}ms ${J}ms distribution normal loss ${L}% [rate 10mbit] limit 100000
tc qdisc add dev lo parent 10:1 handle 11: pfifo limit 100000   # keeps order under jitter
for ip in 127.0.0.2 127.0.0.3; do
  tc filter add dev lo parent 1:0 protocol ip prio 1 u32 match ip dst $ip/32 flowid 1:1
  tc filter add dev lo parent 1:0 protocol ip prio 1 u32 match ip src $ip/32 flowid 1:1
done
```

| Profile | Delay | Jitter | Loss | Rate | Measured ping to relay |
|---|---|---|---|---|---|
| wifi150 | 75 ms | 0 | 0 | — | 150.2 ms |
| mobile250 | 125 ms | 21 ms | 1 % | — | 261 ms avg (213-308) |
| roaming400 (eSIM) | 200 ms | 28 ms | 1 % | 10 Mbit/s shared | 422 ms avg (363-490) |

"before" is `0900a8b8` (DNS fix in, handshake queue not) and "after" is
`f10a5344`, each with the stand as first committed (`7fd32d6c`, since amended
into `a963630f`); binaries `d926fa13...` and `eacbc5e2...`. The QUIC runs used
`23eea87f...` (the stand with its QUIC mode). All hashes are in
`bench-binaries.sha256`. The stand calls the relay entry points directly, so
the DNS rows show what one relayed question costs; after the fix AAAA never
reaches them (0 round trips, unit-tested).

Medians in milliseconds ("p90" where it differs much). Sequential rows are
20 connections; DNS rows 10 lookups; idle rows 3; page and bulk rows are one
sample each, except the roaming400 page rows: three runs each. Sequential, DNS, idle and bulk come from the "before" run; the
"after" run agrees within noise on all of them (the fixes do not touch those
paths), except that AAAA no longer reaches the relay.

| Metric | wifi150 | mobile250 | roaming400 |
|---|---|---|---|
| New HTTPS connection, first byte, **no VPN** | 455 | 782 | 1308 |
| New HTTPS connection, first byte, **AEGIS warm** | 615 | 1062 | 1738 |
| First AEGIS connection, cold carrier | 1104 | 2383 | 3066 |
| AEGIS, first request after 16 s idle | 1072 | 2174 (p90 2259) | 3010 (p90 4618) |
| AEGIS, first request after 8 s idle | 616 | 1013 | 1794 |
| No VPN, request after 8 s idle | 456 | 821 | 1334 |
| DNS, no VPN (resolver at the same distance) | 152 | 246 | 409 |
| DNS AAAA through the relay, **before** (refused resolver, SERVFAIL) | 307 | 567 (p90 1205) | 909 |
| DNS AAAA, **after** | 0 (local) | 0 (local) | 0 (local) |
| DNS other types through the relay to the signed resolver, after | 460 | 798 | 1325 |
| Page, 20 parallel × 20 kB, no VPN | 611 | 1175 | 2070-3500 (6 runs) |
| Page after 16 s idle, AEGIS **before** | 1545, **4 of 20 lost** | 3913, **4 lost** | 5962 / 6250 / 6988, **4 lost each** |
| Page after 16 s idle, AEGIS **after** | 1681, 0 lost | 3100, 0 lost | 6776 / 6795 / 9707, 0 lost |
| Page warm, AEGIS **before** | 767, **4 lost** | 4180, **4 lost** | 3679 / 5440 / 6539, **4 lost each** |
| Page warm, AEGIS **after** | 926, 0 lost | 2327, 0 lost | 5829 / 7149 / 7613, 0 lost |
| Bulk 8 MiB, no VPN / AEGIS (Mbit/s) | 31.8 / 26.0 | 1.11 / 0.76 | 0.68 / 0.69 |

Unshaped floor (same guest): AEGIS warm 6.2 ms against 1.6 ms direct, cold
45 ms, relayed DNS 3.5 ms, page 19 ms direct.

Reading the table: AEGIS warm is the no-VPN time plus one RTT (the inner TLS
handshake and the Open ACK take the place of the TCP handshake: two round
trips instead of one). A cold carrier adds three more. Loss makes every extra round trip dearer, because a lost SYN or
handshake flight waits for a retransmission timeout: at mobile250 the cold
connection cost 2.4 s against 0.8 s without the VPN. Bulk is the same with and
without AEGIS at the same loss; 1 % loss each way is harsher than the field
path that gave 10 Mbit/s.

The source rows, the logs of individual runs, the scenarios and the binary
hashes are kept outside Git in the private receipt of the mobile measurements
of 12.11.2026. The receipt on the owner's machine contains
`matrix*-<profile>*.log`, `bench-*.log` and `bench-binaries.sha256`. After the
transfer, the lab guest, its lock and the build trees were removed.

### Enrolled QUIC (the app's QUIC setting)

| Metric | mobile250 H2 / QUIC | roaming400 H2 / QUIC |
|---|---|---|
| New HTTPS connection, first byte (warm H2) | 1062 / 2246 | 1738 / 3078 |
| First request after 16 s idle | 2174 / 2265 | 3010 / 3029 |
| Relayed DNS question | 798 / 1889 | 1325 / 2639 |
| Page warm, 20 × 20 kB | 2327 / 4650 | 7149 / 6213 |
| Bulk 8 MiB (Mbit/s) | 1.00 / cut at 6.2 MiB | 0.69 / 4.60 |

Every QUIC flow dials its own QUIC connection, so it never has a warm
carrier: about 6 round trips per new connection, against 4 warm and 7 cold on
H2. Under 1 % loss at 400 ms one QUIC transfer moved 4.6 Mbit/s against
0.7-0.8 for TCP with and without AEGIS, but at 250 ms the transfer stopped at
6.2 of 8 MiB (n=1, not investigated). For browsing today the QUIC setting is
slower, not faster.

### Per-connection throughput (the bandwidth-delay check)

`relay::mobile_latency_tests::mobile_throughput_stand` measures one 16 MiB
download, one 8 MiB upload and four parallel 4 MiB downloads (a speed test's
shape) on three paths: **direct**; **carrier**, the app on a loopback pair
into `run_relay_tunnel`; and **engine**, the phone's own path: a Linux tun in
the guest, `packet_engine::run_ready_with_services` with the Android limits
(128 flows, 60 s idle, MTU 1280, smoltcp 16 KiB sockets) and the carrier
behind it. The rate excludes connection setup. No loss here; the profiles
differ only in delay. Direct and carrier columns come from the "after" runs
(binary from `33cdd6f8`, sha256 `4646c5e1...`), engine "before" from
`a963630f` (`f6a5985c...`); the capped rows ran once, before. One run each. Mbit/s:

| RTT | direct down / up / 4× | carrier down / up / 4× | engine **before** down / up / 4× | engine **after** down / up / 4× |
|---|---|---|---|---|
| 0 | 5487 / 6043 / 6164 | 833 / 696 / 895 | **15.4** / 47 / 49 | **44.6** / 47 / 107 |
| 150 ms | 68.6 / 37.1 / 55.7 | 73.6 / 31.0 / 107.2 | **15.4** / 31.1 / 32.3 | **44.8** / 41.5 / 65.8 |
| 250 ms | 35.7 / 24.3 / 27.8 | 43.7 / 18.9 / 58.6 | **15.4** / 18.8 / 27.2 | **45.2** / 26.2 / 54.4 |
| 400 ms | 25.8 / 15.2 / 22.3 | 30.4 / 9.8 / 30.3 | **15.5** / 11.9 / 20.6 | **44.4** / 15.1 / 26.8 |
| 250 ms, 10 Mbit/s cap | 7.6 / 6.5 / 7.8 | 7.6 / 6.8 / 8.4 | 9.0 / 6.6 / 8.4 | — |
| 400 ms, 10 Mbit/s cap | 7.0 / 5.9 / 7.2 | 7.2 / 5.6 / 7.9 | 8.8 / 5.4 / 7.9 | — |

With loss, 1 % each way at 250 ms (4 MiB down, 2 MiB up, one run before and
one after, noisy): one download direct 1.3-2.9, carrier 0.7-0.9, engine
0.8-0.9 Mbit/s; four parallel downloads direct 2.5-3.0, carrier 0.6-0.7,
engine 0.6-0.8. All tunnel connections share one outer TCP connection and its
loss-limited window, so four of them get about one TCP's worth, where four
direct connections get four.

Reading it: the carrier is not window-limited (one connection reaches what a
direct connection does at the same RTT, and more, because its TCP is already
warm). The engine was flat at 15.4 Mbit/s for one download whatever the RTT,
which is a per-pass limit, not a bandwidth-delay one: two 1240-byte segments
per pass of about 1.2 ms. Below that rate (the eSIM's 10 Mbit/s cap) nothing
changes; above it a single download, a video segment or a large file was
capped while a speed test with several connections was not. After the fix the
next limit is the pump's 8 KiB per flow per pass, about 45 Mbit/s (P11).
Uploads were never capped by the engine.

## Causes, ranked by measured impact

Measured cost against the same request without the VPN, roaming400 first
(the eSIM case), then mobile250. Items 1-5 scale with RTT and loss; that is
why the same phone is fine on Wi-Fi. Item 6 does not.

1. **Cold carrier after a reading pause** — not fixed (P1). After 15 s without
   traffic the next tap dials outer TCP, TLS and HTTP/2 again: first byte
   3.0 s (p90 4.6 s) against 1.7 s warm and 1.3 s without the VPN; 2.2 s
   against 1.1 s and 0.8 s at mobile250. **+1.3 s / +1.1 s on nearly every
   click** while browsing. A client-only keepalive cannot fix it: the relay
   closes a connection 30 s after its last authenticated stream whatever the
   PINGs.
2. **AAAA through the relay** — fixed. Every lookup not in a cache spent two
   relay round trips on a refused resolver and returned SERVFAIL, and the
   system resolver held the local A answer until then: **+0.91 s / +0.57 s
   (p90 1.2 s) per host name**, more on a cold carrier (+3 RTT) or if the
   resolver retried the SERVFAIL.
3. **Page bursts lost connections** — fixed. The relay's budget of 16
   concurrent device handshakes per address reset **4 of 20** parallel
   connections at every RTT tested, so parts of a page failed; the 16 that
   arrived took 3.7-6.5 s warm against 2.1-3.5 s for all 20 without the VPN
   (roaming400, three runs).
4. **One more round trip per new connection** — not fixed (P2, P3). **+0.43 s
   / +0.28 s** per connection, warm.
5. **Loss on one shared TCP carrier** — not fixed (P8). Every extra round trip
   above is another chance to wait for a retransmission timeout, and one lost
   segment stalls every stream on the carrier: the warm 20-connection page took
   2.3 s with AEGIS against 1.2 s without at mobile250 even after the queue fix.
   One bulk connection is about the same (0.69 against 0.68 Mbit/s at
   roaming400), but parallel connections are not: with 1 % loss at 250 ms four
   downloads through AEGIS got 0.6-0.8 Mbit/s together against 2.5-3.0 direct,
   because they share one outer TCP window.
6. **One download held at 15 Mbit/s by the packet engine** — fixed. Not a
   cause on the 10 Mbit/s eSIM, and RTT-independent; it is what a fast 5G or
   Wi-Fi link feels as "slightly lower speed" for one large transfer. 15.4 →
   44.6 Mbit/s per connection in the lab.

## Fixes on this branch

1. **AAAA answered on the device** (`c733b625`, RED `6eb2e3d2`).
   `AndroidRelay::dns_ipv4_only` returns `android_routes::dns_ipv4_only()`,
   now `true`: AAAA gets NODATA from the tun, as the macOS gateway path already
   does per source. HTTPS/SVCB answers that carry an `ipv6hint` become NODATA
   (existing filter). IPv6 literals still enter the tun.
2. **Signed resolver for the remaining questions** (same commits).
   `android_routes::bundle_dns_upstream` takes the top-level `dns_upstream`,
   else the signed `macos_packet.dns_upstream` of the same profile, and refuses
   loopback, unspecified, multicast and port 0. TXT, SRV, HTTPS and the rest now
   resolve instead of returning SERVFAIL.
3. **Handshake queue** (`f10a5344`, RED `0900a8b8`). The relay admits 16
   concurrent device handshakes per client address and resets the stream of
   every one past that. `open_with_endpoint` now takes one of 12 slots per relay
   before the outer dial and keeps it until the Open ACK (sent by the relay after
   it released its own permit), so flows past the budget wait instead of being
   lost. Nothing changes on the wire.
4. **Engine egress flush** (`33cdd6f8`, RED `98101521`). After the pump fills
   the smoltcp sockets the engine polls until nothing more is sent (at most 64
   rounds, the device queue still stops at 512 packets) instead of once.
   smoltcp 0.12 emits one segment per socket per poll. The RED test queued
   8 KiB and saw one pass send 1240 bytes; GREEN sends every full segment.

What a user on the roaming eSIM (about 400 ms to the relay) should notice:

- **AAAA on the device:** a site or link to a host name not in a cache starts
  about 0.9 s sooner (0.6 s on a 250 ms path), and more after a pause, when the
  relayed lookup also paid for a cold carrier. Nothing else changes.
- **Signed resolver:** no speed change. Apps that need TXT, SRV, MX or HTTPS
  records (mail clients, some messengers, Chrome's HTTPS records) get answers
  instead of SERVFAIL. Those questions still cost 3 relay round trips.
- **Handshake queue:** heavy pages stop losing connections: no missing images
  or scripts and no "connection reset" from a burst of new connections. The
  connections past 12 start one handshake later, so a 20-connection page needs
  two waves. At roaming400 the whole page took 5.8-9.7 s with all 20 objects
  (median warm 7.1 s) against 3.7-7.0 s with 16 of 20 before (median warm
  5.4 s); a browser that retries the 4 lost ones pays at least another 4 round
  trips (1.7 s) for them. Raising the relay's budget (P6) removes the wait.
- **Engine egress flush:** nothing on a 10 Mbit/s eSIM. On faster links a
  single download (a video segment, an update, a large page asset) is no
  longer held near 15 Mbit/s; the owner's 5G phone would see it.

The first three help on Wi-Fi too, proportionally less. On the eSIM the biggest
remaining costs are the cold carrier after a pause (+1.3 s) and the extra
round trip per connection (+0.43 s); only P1-P3 below remove them. A client
keepalive alone cannot: the relay ends an idle carrier at 30 s whatever the
client sends.

C-06 checks, carrier shape, the pool's no-frame idle retirement and the
security policy are unchanged by these four fixes. No new frame, header or
timer is sent by them. P1 below does change how long an authenticated
carrier is kept; that pattern is measured in the 2026-11-13 section.

## Proposals

P1, P5 and P11 are implemented on this branch. Their before/after numbers
are below the table. The other rows are still proposals.

Savings in round trips to the relay, and in milliseconds at RTT 150 / 250 /
400 ms (Wi-Fi, mobile, roaming eSIM). A change to the idle pattern is
described for review in `~/.aegis-lab/handoff/latency-idle-pattern-20261113.md`.
C-06 checks were not weakened.

| # | Change | Saves | 150 / 250 / 400 ms |
|---|---|---|---|
| P1 | **Warm carrier across reading pauses.** The relay keeps a connection that has carried an authenticated stream for a longer, separate post-authentication idle (for example 120 s) and signs it into the profile; the client's `IDLE_REUSE` follows it instead of the fixed 15 s. The Android RTT probe rides the pooled traffic connection, as the r1 design described, instead of its own PING-only connection that the relay drops every 30 s. | 3 RTT on the first request after 15-120 s idle | 450 / 750 / 1200 |
| P2 | **Optimistic Open.** Send the app's first bytes with the Open request instead of after the ACK; the relay buffers them until the target connects. Same no-replay rule as UDP: nothing is replayed once the payload left. | 1 RTT per new connection | 150 / 250 / 400 |
| P3 | **One inner session per carrier, flows multiplexed inside it.** No inner TLS, no Keystore signature and no relay handshake permit per flow. With P2 a new connection costs the same 3 round trips as without the VPN. Largest change: one POST per flow is today's carrier shape. | 1 RTT per new connection (2 with P2) | 150 / 250 / 400 |
| P4 | **Fresh carrier writes the body first,** as a reused one already does, instead of waiting for HTTP 200. Touches the pre-authentication failure classification used by failover. | 1 RTT on a cold carrier | 150 / 250 / 400 |
| P5 | **Longer idle for app flows.** Engine (60 s, `android_session`) and relay `idle_timeout_ms` (60 s) to about 300 s, the time a browser keeps a used connection. A site visited again after a 1-5 minute pause reuses the browser's own connection. | the whole setup per origin: 4 RTT warm, 7 cold | 600-1050 / 1000-1750 / 1600-2800 |
| P6 | **Relay handshake budget in the signed profile.** Raise `max_handshakes_per_peer` on the relay and let the client queue follow the signed value: a 20-connection page opens in one wave, not two. | 2 RTT on a burst past 12 | 300 / 500 / 800 |
| P7 | **C-06 variant C (inner TLS resumption, `58cef348`).** No 0-RTT, so no round trip; removes the per-connection Keystore signature and certificate flight. Worth it if the phone's Keystore (TEE or StrongBox) is slow; not measured. | 0 RTT, CPU and one Keystore operation per connection | — |
| P8 | **Pooled QUIC, then QUIC in Auto when UDP works.** Today the enrolled QUIC channel dials a **new QUIC connection for every flow** (`dial_enrolled_quic`, a fresh endpoint each time): the stand measured 2.2 s per new connection at mobile250 against 1.06 s on the warm H2 carrier, and an 8 MiB download over it stopped at 6.2 MiB (n=1). With one pooled QUIC connection and a stream per flow it would keep the warm 4 round trips, add no cross-stream head-of-line blocking under loss and dial in one round trip less than TCP + TLS. Only then may Auto prefer it on a path that passes UDP. | 1 RTT on a cold carrier, loss stalls per stream | see QUIC table |
| P9 | **Dead pooled carrier.** A reused POST that sees no byte before the connect timeout fails the pooled connection, so the next flow dials. Today a connection kept by a long-lived stream stays in the pool after its NAT mapping died, and each new flow waits 5 s there. | up to 5 s per flow in that case | — |
| P11 | **Larger engine sockets and pump.** 32 KiB smoltcp buffers and a pump that fills the whole free send space instead of 8 KiB per pass would lift the next per-connection limit (about 45 Mbit/s) roughly twofold to fourfold. Worst-case memory: up to 256 sockets (flows plus pending listeners) × 64 KiB = 16 MiB, against 8 MiB now. | throughput, not round trips | — |
| P10 | **Relay congestion control.** BBR with fq on the relay host for bulk on lossy long paths (operator setting). The stand saw 0.9-1.2 Mbit/s single-connection CUBIC at 1 % loss and 250 ms. Not measured with BBR. | throughput, not round trips | — |

## Measured 2026-11-13 (P1, P5, P11)

Same guest and netem as above (Ubuntu 24.04, 2 vCPU, loopback only, 127.0.0.2
and 127.0.0.3 shaped). Debug binaries, one run each. "Before" is `cbde369b`
plus a measurement-only `/hold` and a 70 s probe; the product timeouts were
left at 60 s and the client reuse window at 15 s. "After" is `39620ac9`: the
stand signs `carrier_idle_ms = 120000` on the in-memory relay settings
(not in `bundle.json`; see `carrier-idle-compat-20261113.md`), the stand
relay's inner idle is 300 s, and the server default post-auth idle in
that measurement is 120 s. Hashes
`3102cde7ae9b250508757b12e28b8a457dc5287334af504f9ccae87aa7722033` and
`518a22e7fc6c8c183039f0cc7fdd4eb350df198df9a2e3bee336da5a03d95453`.
The logs are kept in the private receipt of the mobile measurements of
13.11.2026. The guest was removed after the run. As above, the debug build adds
a few milliseconds of CPU time.

`rtt150` / `rtt250` / `rtt400` are delay only (75 / 125 / 200 ms each way).
`rtt150loss` adds 1 % loss. `rtt250loss` is the mobile250 shape (21 ms jitter,
1 % loss). `rtt400loss` is the roaming400 shape (28 ms jitter, 1 % loss,
10 Mbit/s). The throughput loss row is 125 ms and 1 % loss, without jitter.

### P1. First request after 16 s

Milliseconds, three samples. With no loss the after samples match the request
after 8 s (the warm carrier). The saving is about three round trips:
455 / 755 / 1205 ms.

| Profile | Before, after 16 s | After, after 16 s | After, after 8 s |
|---|---|---|---|
| rtt150 | 1073, 1071, 1073 | 618, 618, 618 | 619, 617, 618 |
| rtt250 | 1772, 1773, 1772 | 1017, 1019, 1018 | 1018, 1017, 1018 |
| rtt400 | 2822, 2823, 2824 | 1618, 1618, 1615 | 1615, 1613, 1614 |
| rtt150loss | 1264, 1072, 1263 | 617, 619, 1173 | 614, 617, 619 |
| rtt250loss | 2823, 1937, 2098 | 1064, 1160, 1011 | 1469, 1055, 1019 |
| rtt400loss | 3099, 3242, 3694 | 2986, 2442, 1689 | 1643, 2771, 1802 |

The 20-connection page after 16 s, one sample, no loss: 1537 → 1238 ms at
150 ms, 2537 → 1795 at 250 ms, 4049 → 3229 at 400 ms. Under loss that single
page moved both ways (3837 → 5948, 4977 → 7760, 13435 → 7920). The three
single requests above are the P1 measurement; one lossy page is not.

### P5. Same app connection after 70 s

`closed` means the second request on that TCP failed. Before, both the
carrier and the engine were closed. After, both answered.

| Profile | Before carrier / engine | After carrier / engine |
|---|---|---|
| unshaped | closed / closed | ok / ok |
| rtt250loss | closed / closed | ok / ok |

### P11. One 16 MiB download through the engine

Mbit/s after setup is excluded, the same `rate()` as the throughput stand.
The engine was flat at about 44 Mbit/s before. After, it is about 110 Mbit/s
until the path itself is slower. At 1 % loss and 250 ms the engine stays
near 1.1 Mbit/s; the larger buffer does not move that.

| Profile | Engine before | Engine after | Carrier after |
|---|---|---|---|
| unshaped | 43.9 | 112.0 | 807 |
| rtt150 | 43.8 | 110.7 | 74.4 |
| rtt250 | 43.7 | 108.1 | 47.9 |
| rtt400 | 45.2 | 74.5 | 25.8 |
| 250 ms, 1 % loss | 1.11 | 1.07 | 1.37 |

## Measured again 2026-11-13 (second idle review)

Same guest and netem as the 2026-11-13 table above. One debug run of
`relay::mobile_latency_tests::mobile_latency_stand` per profile, binary
`9f4df33efb465152e530129d272cc794f7bca8258edd0f02934f352532b0f1f4`,
source `aba7c981`. The stand sets `post_auth_idle_ms = 150000` explicitly
and the in-memory client window to 120 000 ms. A binary with no
`post_auth_idle_ms` key keeps `read_timeout_ms`.
The logs are kept in the private receipt of the repeated mobile measurements.
The guest was removed after the run.

The column `39620ac9` is that measurement's "After, after 16 s" (post-auth
was 120 s there). The cold 15 s numbers stay in the table above.

| Profile | 39620ac9 after 16 s | aba7c981 after 16 s | aba7c981 after 8 s |
|---|---|---|---|
| rtt150 | 618, 618, 618 | 615.9, 618.6, 616.3 | 615.4, 617.0, 615.9 |
| rtt250 | 1017, 1019, 1018 | 1018.6, 1016.5, 1017.9 | 1018.7, 1018.3, 1016.7 |
| rtt400 | 1618, 1618, 1615 | 1617.8, 1616.6, 1614.2 | 1617.4, 1614.5, 1616.0 |
| rtt150loss | 617, 619, 1173 | 616.4, 617.6, 617.6 | 978.6, 617.0, 975.2 |
| rtt250loss | 1064, 1160, 1011 | 1020.5, 1624.8, 1080.8 | 1033.4, 1106.9, 1043.8 |
| rtt400loss | 2986, 2442, 1689 | 1756.5, 1807.7, 2676.4 | 1789.2, 1669.8, 2898.8 |

With no loss, the request after 16 s still matches the request after 8 s.
Under loss a sample sometimes pays one extra round trip; it does not fall
back to the cold 15 s setup (about 1073 / 1772 / 2823 ms).

The 20-connection page after 16 s, one sample: 1227 ms at 150 ms (0 lost),
2028 at 250 ms (0 lost), 3236 at 400 ms (0 lost). Under loss, one sample
each: 5201 (0 lost), 9992 (0 lost), 14517 (2 of 20 lost). One lossy page
is not the P1 measurement.

The 70 s app-idle probe and the engine throughput stand were not re-run.
This round does not change the 300 s TCP flow idle or the 32 KiB sockets.

## Field check for the friend (browser only)

Install nothing. You need the phone's browser (Chrome) and 15 minutes. Every
result is a screenshot; send all the screenshots to the owner afterwards.

**Preparation.** Turn Wi-Fi off and mobile data (eSIM) on. Stand in one place.

**Step 1. AEGIS off.**
- If "block connections without VPN" is on, there will be no internet without
  AEGIS. Turn it off temporarily: AEGIS → Settings → "Always-on VPN and block
  connections without VPN" → "Open VPN settings" → for AEGIS, turn off "Block
  connections without VPN". **Turn it back on after step 1.**
- In AEGIS, tap the owl; the status is "Disconnected".

1. Open `https://www.cloudflare.com/cdn-cgi/trace`. Take a screenshot. The
   important lines are `ip=`, `loc=` (the country through which the eSIM
   reaches the internet) and `colo=` (the code of the nearest Cloudflare
   node, usually the airport code of a city).
2. Open `https://ipinfo.io`. Take a screenshot of the top part: city, country
   and organization (the operator that owns the address).
3. Open `https://speed.cloudflare.com` and wait for the test to finish (about
   a minute). Take a screenshot of the results: Download, Upload, Latency,
   Jitter and, if shown, Packet Loss.
4. Open `https://fast.com`, wait for the result, tap "Show more info". Take a
   screenshot: Latency (Unloaded and Loaded) and where the servers are.

**Step 2. AEGIS on, mobile data.** Turn "Block connections without VPN" back
on if you turned it off. In AEGIS, tap the owl and wait for "Protected". Take
a screenshot of the AEGIS main screen (it shows "Latency"). Repeat items 1-4.
With AEGIS, `loc=` should show US: that is the AEGIS server.

**Step 3 (if Wi-Fi is nearby).** Turn Wi-Fi on, with AEGIS on. Take a
screenshot of the AEGIS main screen and do item 3.

**What this will show.** If in step 1 `loc=` is not RU and `colo=` is a node of
another country, the eSIM routes traffic through an operator abroad, and every
request takes an extra path to the AEGIS server in the US. The Latency of step
2 against step 3 gives the latency of the mobile path through AEGIS against
Wi-Fi; Jitter and Packet Loss show how uneven the path is.

## Not verified

- The Android target was not compiled. A `cargo check --target
  aarch64-linux-android` on mac-builder stopped at its 21 GiB guard (floor 20 GiB;
  482 MiB built) and was deleted. The Android-only change is two call sites in
  `android_session.rs`; the logic is in host-compiled `android_routes.rs` and
  `relay/secure.rs`.
- No phone and no emulator run. The latency stand's app side is a loopback
  pair; only the throughput stand runs the packet engine on a tun, in a Linux
  guest, not on Android (`thread::sleep(1 ms)` per pass and the CPU differ on a
  phone). The inner identity is a file Ed25519 key, not an Android
  Keystore P-256 key, so Keystore signing time (TEE or StrongBox) is not in
  these numbers and is added once per new connection on a phone.
- Android's resolver behaviour on a SERVFAIL AAAA (retry count) and Chrome's
  behaviour on a connection reset during TLS were not observed.
- The live relay's congestion control, `read_timeout_ms`, `idle_timeout_ms`
  and handshake budget were not read (relay-host not touched); the stand uses
  the code defaults.
- No NAT idle-drop simulation; the idle analysis above is from code.
- Debug build: carrier CPU adds about 5 ms per new connection (unshaped run:
  tunnel 6.2 ms against 1.6 ms direct).
