# Safari on Apple: forge the fingerprint or call the system network stack

A study under §6.3 item 5a of the phase 0 survey. Only analysis of documentation,
SDK headers (macOS SDK 26.5 from Xcode on the author's machine) and repository code;
no outside requests were made. The conclusion is at the end.

## 1. Facts the conclusion rests on

1. **The Safari ClientHello is the ClientHello of the OS network stack.** Safari 26.3.1,
   WKWebView and URLSession on macOS 26.3.1 send the same ClientHello
   (JA4 `t13d2013h2_a09f3c656075_7f0f34a4126d`, length 1523 with SNI
   `localhost`); the fixtures and the check are in `aegis-family-safari/fixtures`,
   `scripts/qa/safari-fixtures/check.py`.
2. **iOS.** In the iOS 26.5 simulator, Safari loads the iOS runtime's own
   `libboringssl.dylib` (not the host's), and all 16 of its ClientHellos
   matched macOS 26.3.1 in structure (`fixtures/simulator`). A device
   build was not checked.
3. **QUIC.** URLSession with `assumesHTTP3Capable` gives the QUIC Initial of the Apple
   stack: 1200 bytes, DCID 8, SCID 0, packet numbers from 0, its own set of
   transport parameters with the private `0xff080808` (§4 of the survey).
4. **HTTP/2.** SETTINGS (`2:0, 4:4194304, 3:100, 9:1`) and the window 10485760 are the same for
   WKWebView and URLSession; the order of ordinary headers differs
   (WebKit adds `sec-fetch-*` and its own order), that is, the H2 frames come from
   CFNetwork, and the headers from whoever makes the request.
5. **What DPI on the path sees.** The TCP ClientHello and the QUIC Initial (its keys
   are derived from the DCID). H2 and the headers are encrypted: only our server
   or a CDN front sees them. So for DPI the ClientHello and the Initial decide.

## 2. What the system APIs provide

### Network.framework (C API, `nw_*`, `sec_protocol_options_*`)

Available (headers `Network.framework/Headers`, `Security.framework/Headers/SecProtocolOptions.h`):

- TCP+TLS and QUIC as `nw_connection_t`; QUIC streams through
  `nw_connection_group`; QUIC datagrams (`nw_quic_set_stream_is_datagram`).
- TLS: ALPN (`sec_protocol_options_add_tls_application_protocol`), SNI,
  minimum and maximum versions, cipher set
  (`sec_protocol_options_append_tls_ciphersuite`), tickets, resumption,
  OCSP, SCT, False Start, PSK.
- Custom certificate verification: `sec_protocol_options_set_verify_block` —
  SPKI pinning can be done.
- QUIC: initial limits (`nw_quic_set_initial_max_data`,
  `..._stream_data_*`, `..._streams_*`), idle timeout, max UDP payload,
  max datagram frame size, ALPN.

Not available:

- extension order, GREASE, custom extensions, certificate compression,
  key_share — the system decides itself (which is what we need: the fingerprint is real);
- **ECH**: `sec_protocol_options_set_enable_encrypted_client_hello` in SDK 26.5
  is marked "For experimental use only" and `API_UNAVAILABLE(macos, ios, …)` —
  ECH cannot be enabled publicly and our own ECHConfig cannot be passed;
- H2 — Network.framework does not have it: HTTP/2 exists only in URLSession.

An important unknown: **whether the ClientHello of a bare `nw_connection` matches the
ClientHello of URLSession.** URLSession is built on top of Network.framework, but
CFNetwork sets its own TLS parameters (ALPN `h2, http/1.1`, OCSP, SCT, zlib
compression and possibly undocumented ones). If the default parameters differ,
the `nw_connection` ClientHello will be "an Apple application", but not "Safari".
The same for QUIC: the URLSession transport parameters (`max_data 16 MiB`, streams
2 MiB, `uni 8`, no bidi) are set by CFNetwork; a bare `nw_quic` may have
different defaults. This is checked by measurement (§5).

### URLSession

- The TLS, QUIC and H2 fingerprint is real and updates itself with the OS.
- Headers: the UA and most headers can be set, but the order of ordinary
  headers is chosen by CFNetwork, and some headers are reserved
  (`Host`, `Connection`, `Content-Length` and others). Whether the order will match
  Safari with a manual `sec-fetch-*` was not measured.
- Streaming: the request body as a stream (`uploadTask(withStreamedRequest:)`)
  and the response as a stream through the delegate. Full duplex within a single H2 request
  is not promised by the documentation — to be checked by experiment.
- Pinning: the delegate `urlSession(_:didReceive:completionHandler:)`.
- ECH: only the way the system does it itself; it cannot be controlled.
- It does not give a tunnel socket: everything goes through the HTTP request model.

## 3. What this changes in the architecture

Today the client's outer connection is made by our stack: AWS-LC (Chrome class,
`aegis-core/src/chrome_outer_tls*`, `aegis-client/src/relay/tls_backend/aws_lc*`)
or rustls, QUIC is `aegis-quic-boring` on top of quinn, H2 is the vendored h2.

The "system TLS/QUIC, everything else our own" option (recommended for the experiment):

- A new outer TLS backend "apple-native" next to AWS-LC: Network.framework opens
  TCP+TLS (and QUIC), and passes up a decrypted byte stream
  (or QUIC streams); H2 and the carrier protocol work over it as now.
- On the path: the ClientHello and Initial are genuine, with no AWS-LC patches for Safari
  (3DES, the repeat of `0x0805`, GREASE in signatures, zlib become unnecessary on
  Apple — and outside Apple, Safari is forbidden by the family rule).
- H2 is still ours: the server and CDN front need SETTINGS `2,4,3,9` and
  the pseudo-header order `m,s,p,a` (the h2 patch from this branch).
- Keys: `aegis-network-extension` is already in Rust with objc2/block2 — the same path
  for `nw_*` (blocks, `dispatch_queue`), with no new language in the shipped product.
- Inside the Packet Tunnel Provider (macOS and iOS), the provider's own connections
  through Network.framework are not wrapped into the tunnel — there is no
  routing loop.
- The network extension: a bridge "Network.framework callbacks ↔ tokio" (receive through
  `nw_connection_receive`, send with confirmation — backpressure),
  cancellation and timeouts; this is the main work.

The "everything through URLSession" option — only as a carrier over HTTP requests
(long requests/responses as streams). It gives real H2 and CFNetwork headers,
but does not suit the current carriers, which need a byte stream, and is worse
to control (reconnects, connection pools, cache, cookies are decided by the system).

## 4. Limits and risks

| What | Native stack | Own stack (the AWS-LC plan) |
|---|---|---|
| ClientHello and Initial | genuine, updated with the OS | a copy of 26.3.1; goes stale with every OS update, requalification needed |
| ECH with our own ECHConfig | **not possible** (no public API) | possible (real AWS-LC ECH) |
| Pinning | yes (verify block / delegate) | yes |
| ALPN control | yes | yes |
| H2 fingerprint for server/CDN | Network.framework — our h2; URLSession — genuine, but without control | our h2 with patches |
| QUIC transport parameters | only what `nw_quic_*` gives; the private `0xff080808` and the rotation are set by the system — whether they match URLSession is not known | our recipe with rotation |
| Catalog qualification | the fingerprint depends on the device OS version: the catalog entry is "Apple stack", the fixtures are per OS version for audit, not for byte-for-byte reproduction | as with Chrome: byte-for-byte fixtures of one version |
| Effort | the Network.framework ↔ tokio bridge, backend, on-device tests: 8–12 days after the experiment | 1.5–2 days of patches + application + requalification for every OS version |

The main drawback of the native path is ECH: on paths where the client now sends
a real ECH, the native stack will not provide it. There our own stack remains (and then
the profile on the path is not Safari) or giving up ECH on Apple.

The qualification policy changes in substance: "an unknown ID is an error" and
"each entry has its own measured fixtures" stay, but the entry
`safari-native` means "whatever the device OS sends". This is the owner's
decision (attestation, the requalification rule on OS update).

## 5. Recommendation

1. **First a 2–3 day experiment, before investing in AWS-LC patches for Safari.**
   A small probe on Network.framework (Swift in QA, like
   `urlsession_probe.swift` of phase 0, or Rust through objc2): `nw_connection`
   TCP+TLS with ALPN `h2, http/1.1` and `nw_quic` with ALPN `h3` to a loopback listener;
   compare the ClientHello and Initial with the URLSession/Safari fixtures
   (`check.py`). Where to capture is decided by the coordinator (the campaign VM is suitable).
2. If the `nw_connection` ClientHello matches Safari (or matches after
   `sec_protocol_options_*` settings), — **on macOS and iOS make the Safari
   family native** (the "apple-native" backend + our h2 with the SETTINGS patch), and
   keep the AWS-LC Safari patch as a fallback path (for ECH and for tests on the
   Linux build).
3. If it does not match — keep the AWS-LC plan (the patch from this branch), and
   use the native stack only as a reference for qualification on the
   device.
4. QUIC on the native path — as a second step: first compare the `nw_quic` transport
   parameters with URLSession.
5. The owner's decision is needed on two points: ECH on Apple with the native path and
   the qualification rule for the "OS stack" entry.

## 6. Experiment of 17.11.2026: `nw_connection` and `nw_quic` against the fixtures

The probe is `tools/qa/apple-native-probe/` (closed QA, not shipped):
a Swift console process, with no signing and no entitlements; certificate
verification is turned off in the probe itself (this is a fingerprint probe, not a product
connection). Host: macOS 26.5.2, SDK 26.5. The listener is our own loopback
(`scripts/qa/safari-fixtures/sim_capture.py`): it records the ClientHello and the first
QUIC flight, and presents no certificate. The trust store, keychain and settings were
not changed; the system asked for neither a password nor a consent. The fixtures are
`aegis-family-safari/fixtures/native-probe/`, marked "probe" and with
`PROVENANCE.json`; they are not written into the Safari profile. The comparison is field by field
and the extension order against the first entry of the URLSession fixture
(`tools/qa/apple-native-probe/analyze.py`).

### 6.1 TLS over TCP

| Probe setting | With SNI | By IP | Differences from Safari/URLSession |
|---|---|---|---|
| ALPN `h2, http/1.1` | 10 | 10 | **none**: the same ciphers with 3DES, groups, key_share, signatures with the `0805` repeat, zlib compression, versions, extension order; JA4 `t13d2013h2_a09f3c656075_7f0f34a4126d` and `t13i2012h2_…`, length 1523/1505 |
| ALPN + OCSP, SCT, TLS 1.2–1.3, no tickets | 10 | 10 | none (these settings are the default anyway) |
| default, no ALPN | 10 | 10 | only the ALPN extension is missing (JA4 `t13d201200_…`) |
| control: TLS 1.3 only + an added cipher | 5 | — | ciphers, versions, order change: an application can spoil the similarity |

**Matched.** A bare `nw_connection` with ALPN `h2, http/1.1` gives the Safari
ClientHello byte for byte in structure — on macOS 26.5.2 against the Safari 26.3.1
fixtures. So the stack's ClientHello did not change between 26.3.1 and 26.5.2.

### 6.2 QUIC (`nw_quic`, ALPN `h3`)

| Setting | Connections | QUIC ClientHello | Initial | transport parameters |
|---|---|---|---|---|
| default | 10 SNI + 10 IP | as URLSession (JA4 `q13d0311h3_55b375c5d22e_f2a83c8e78ae`) | 1200 bytes, DCID 8, SCID 0, CRYPTO+PADDING | **differ**: `max_idle_timeout` 30000 and `initial_max_streams_bidi` 8 are present, the private `0xff080808` is absent |
| URLSession limits, idle and bidi = 0 | 10 + 10 | as URLSession | the same | the same list of seven `04 05 06 07 09 0e 0f` with the same values and the same rotation; **only `0xff080808 = 07` is absent** |

`0xff080808` cannot be set through the public API: CFNetwork adds it for HTTP/3.
DPI that decrypts the Initial will tell `nw_quic` from Safari by this one
parameter. The rotation of `nw_quic` with the URLSession limits: shifts 5 (9 times),
0 (5), 4 (3), 3 (2), 2 (1) out of 20 — this is the first distribution, but for
`nw_quic`, not for Safari.

### 6.3 What the application controls

| Can | Cannot |
|---|---|
| ALPN (changes the ClientHello), min/max TLS version, cipher set (`append_tls_ciphersuite`), tickets, resumption, OCSP, SCT, SNI; certificate verification by own code (`set_verify_block`) — SPKI pinning; QUIC limits, idle, max UDP payload, datagram frame | extension order, GREASE, key_share, certificate compression, custom extensions; ECH (`API_UNAVAILABLE`); private QUIC parameters; H2 — Network.framework does not have it |

**Our own H2 over `nw_connection` works.** An experiment with a TLS server
(`tools/qa/apple-native-probe/tls_echo.py`, TLS 1.3, ALPN `h2`, `http/1.1`):
the application reads the negotiated ALPN from the metadata (`h2`, `http/1.1` or
empty); the first bytes after TLS at the server are exactly our preamble
`PRI * HTTP/2.0…`. The system itself, when `h2` is negotiated, sends nothing and
parses nothing: the byte stream is ours, and H2 is done by our vendored h2. That is 7 connections in
three ALPN variants, all identical.

### 6.4 The network extension (PacketTunnel), from the documentation and our code

- Network.framework is available in the Packet Tunnel Provider process on macOS
  (system extension) and iOS (app extension). Our provider is already
  sandboxed with `com.apple.security.network.client`
  (`tools/macos/aegis-network-extension/packaging/entitlements/provider.entitlements`):
  no new entitlement is needed for outgoing `nw_connection`.
- The loop (correction of 17.11, see `safari-apple-native-backend-design.md` §6):
  the claim "the provider's own traffic is not wrapped into its tunnel"
  is wrong for our mode — with `includeAllNetworks` the tunnel also captures
  the provider's new sockets (`relay_socket.rs`), so binding to an interface
  is mandatory. Our provider currently also binds each
  relay socket to the physical interface (`IP_BOUND_IF`,
  `src/relay_socket.rs`). For `nw_connection` the same technique is
  `nw_parameters_require_interface` with the interface from `nw_path`; so the exclusion
  is explicit and does not depend on system behavior.
- The Apple bindings are already in Rust (objc2/block2); `nw_*` is a C API with blocks, the same
  path. The main work is the bridge of `nw_connection_receive`/`send` callbacks with
  tokio and backpressure. On iOS the extension has a hard memory limit —
  the bridge must keep buffers bounded.
- Not checked by experiment: running the probe inside a real extension (this is
  installing and approving a system extension — the owner's hands).

### 6.5 What follows from this

- **TCP: the native stack is suitable.** On macOS (and, per the simulator, on iOS)
  `nw_connection` with ALPN `h2, http/1.1` gives the genuine Safari ClientHello without
  a single AWS-LC patch. The AWS-LC Safari patch (3DES, the `0805` repeat, GREASE in
  signatures) is not needed on Apple; keep it as a fallback path or postpone it.
- **H2 is ours**, over the decrypted stream; the h2 SETTINGS patch from this
  branch is needed for the server and the CDN front.
- **QUIC: almost.** The parameter set matches, except the private `0xff080808`.
  Options: (a) accept the difference — it is still the real Apple QUIC stack,
  which is how applications on Network.framework behave; (b) do not use QUIC on Apple
  for the Safari profile, only TCP; (c) URLSession for HTTP/3 —
  genuine, but it is a request model, not a byte stream. The recommendation is (b) until
  a decision, then (a), if the owner agrees that "an Apple application" is a
  sufficient cover story for QUIC.
- **Next step**: the "apple-native" backend for TCP (the `nw_connection` ↔
  tokio bridge, ALPN, pinning through the verify block, interface binding), 8–12 days,
  then a check inside the extension on macOS and on an iPhone.

## 7. Two questions for the owner

**1. ECH on Apple devices with the native stack.** The system does not let us enable
ECH and pass our own ECH key (the function is closed in the SDK). So on iPhone and Mac
with the native stack, the name of our server in the ClientHello will be visible (SNI), as with
ordinary Safari going to a site without ECH.

- Option A — the native stack without ECH. The fingerprint is real Safari, updated
  by itself; the SNI is visible, so the server name must be "ordinary". Cost: 8–12 days
  for the backend, no AWS-LC patches for Safari needed.
- Option B — where ECH is needed, go with our own stack on Apple (AWS-LC with real
  ECH). The fingerprint is then not Safari (Safari has no ECH), but Chrome — on an iPhone
  a Chrome fingerprint is implausible. Cost: the same work plus a path
  selection rule.
- Option C — wait until Apple opens ECH. The timing is unknown.

Recommendation: A for the Safari profile; ECH on Apple only where it cannot be done
without, and then knowingly not Safari.

**2. How to qualify the "OS stack" entry.** With the native stack, the fingerprint is changed by
Apple with a system update, not by us with a release. Today the rule is "a catalog
entry has its own measured fixtures and hash".

- Option A — a `safari-native` entry without a byte-for-byte reference: at every
  macOS/iOS update we do a control measurement (TCP + QUIC, half an hour on the
  stand) and keep fixtures per OS version for audit; the client replaces nothing itself.
  Cost: a measurement for every OS version; risk — a short window when an unmeasured
  version is in place (but the fingerprint is still real).
- Option B — allow the entry only on OS versions we have measured, and
  refuse on new ones until we measure. Cost: users wait for our measurement
  after an OS update; more reliable for qualification, worse for availability.

Recommendation: A — authenticity here is provided by the system itself, and the per-version
measurements confirm it after the fact.
