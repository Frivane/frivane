# Plan to close the remaining Chrome 157 mimicry gaps

Basis: `bd2e7bf5` (`example-org/degree/round12-candidate-20261108`, 2026-11-08). The
object was already in the local repository; `git fetch` was not repeated. This
document changes no product code. There were no builds, no `cargo` and no calls to
linux-builder and mac-builder.

The roadmap snapshot (`docs/ROADMAP.md:19-27`) says that the outer TLS of
enrolled carriers, the HTTP/2 fetch POST, enrolled QUIC and WebRTC/SFU of tasks 33
and 37 are already like Chrome 157, and that three items are open: GREASE in
`signature_algorithms`, the position of `0x12e0`/`0xca34`, and LiveKit version 9
instead of 15. Below is what can be seen in the code and in the fixtures of this
tree. The commits of task 37 are not ancestors of `bd2e7bf5`: `50da7e46`
(`docs/operations/grant-readiness-2026-10-11.md:70`) and `09d9ec28`, which holds
`aegis-webrtc/src/chrome_rtp.rs`. The RTP header extensions and the edits to the
signaling request from that branch are absent from this commit. The readiness
register already records this; the roadmap paragraph does not.

Already matching the capture and not included in this plan as open work:

- the set of fields of the TCP ClientHello of the enrolled seam, the JA4 and the
  family after dropping GREASE
  (`aegis-client/src/relay/secure/chrome_family_tests.rs:89-104`);
- the bodies of `0x12e0` (`0000`) and `0xca34` (186 bytes) on enrolled TCP and
  enrolled QUIC;
- QUIC: ciphers, groups, signatures without GREASE, ALPN `h3`, the Initial
  transport parameters after the bytes are rewritten;
- DTLS ClientHello and ICE per the task 33 fixture;
- HTTP/2 SETTINGS, the connection window and the HEADERS weight of the fetch POST
  of gRPC-like secure-h2 and web-response.

## Status of §1 and §2 (11 November)

Variants 1 of §1 and §2 were chosen, as one patch of the vendored `aws-lc-sys`
0.44.0 (`third_party/aws-lc-sys/AEGIS-PATCH.md`). The difference from the plan of
§2: the built-in extensions of the outer ClientHello keep AWS-LC's own
permutation, and `0x12e0` and `0xca34` are inserted into it at random places. So
the order of the compressed extensions of the inner ECH
(`ech_outer_extensions`) still matches the outer one. The first version of the
patch (fifth pass; the commit subject is in the journal at CHG-2026-11-11-17)
drew an independent permutation for the outer ClientHello and broke accepted ECH.
Checks: `CHG-2026-11-11-17` in the
change log.

## Addendum, 16 November: a previously unaccounted QUIC first-flight gap

An independent analysis of one headed CfT157.0.8103.78 capture added four
important differences that were not in the original register of 8 November.
Chrome was measured; our side in that report is **derived from code/tests, not
taken off the wire**: DCID 8 versus default 20; Initial 1250 versus 1200; PN 1/2
and head+tail/split/permuted CRYPTO/PING/PADDING versus PN 0/1/contiguous
CRYPTO/end padding; silent-peer retries ≈0.3/0.9/2.1 s and failure ≈4 s versus an
initial PTO ≈1 s.

RED/original candidate GREEN/invariants/measurement commands.
The new implementation is only an opt-in of the actual Chrome crypto-provider
client; default rustls/server do not change. Until BUILD + an independent capture
of our GREEN bytes, the gap is **not closed**, carrier flag=false. This is not an
extension of the qualified catalog and not a promise of a match on all QUIC/H3/
Retry/resumption/OS/Finch paths.
Decisions on the other TLS/H2/gRPC gaps before beta.

## 1. GREASE in `signature_algorithms` (TCP only)

### What Chrome 157 has on the wire

All records in the repository were analyzed, not a description from memory:

- `aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos.hex` — 6
  ClientHellos, Chrome for Testing 157.0.8103.38, 2026-11-08, URL on an IP, no
  SNI, 19 extensions;
- `aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos-sni.hex` — 2
  ClientHellos of the same build, with SNI, 20 extensions.

In all eight, extension 13 (`signature_algorithms`) has a list length of 12
schemes: one GREASE (`0x?a?a`) and then exactly the profile list
`aegis-chrome-profile/chrome-stable.toml:23`:

`0904 0905 0906 0403 0804 0401 0503 0805 0501 0806 0601`.

The GREASE values in these eight records: `1a1a`, `2a2a`, `eaea`, `3a3a`, `baba`,
`8a8a`, `caca`, `7a7a`. There is no `0x0201` tail. The first extension is an
empty GREASE, the last is a GREASE with a 1-byte body.

Other captures of the same build contain no GREASE in the signatures:

- QUIC. There is no raw Initial in the tree. The recorded list is
  `aegis-quic-boring/tests/chrome_quic_clienthello.rs:59-61` (capture
  2026-11-06): nine schemes without GREASE, `0x0201` at the end. The same in
  `chrome-stable.toml:53`. The live comparison of 2026-11-08 is the ignored test
  `live_chrome_initial_matches_the_enrolled_quic_flight`
  (`aegis-client/src/relay/masque_crypto/chrome_live_quic_tests.rs:324-326`); it
  requires equal lists and does not store bytes.
- DTLS. `aegis-webrtc/fixtures/chrome-157-dtls-clienthello.bin` (1413 bytes)
  contains exactly one signature extension, matching
  `third_party/rtc-dtls/src/flight/chrome_client_hello.rs:31-34`: nine schemes
  without GREASE and without `0x0904`, with `0x0201`. There are no `0904` bytes in
  the fixture.

So the fix is needed only for the TCP stack. Putting GREASE into QUIC or DTLS
would be a new mismatch with their fixtures.

### Where the code is

Enrolled TCP builds the ClientHello in `aegis-client/src/chrome_outer_tls.rs`:

- `230` — `SSL_CTX_set_grease_enabled` turns on GREASE of the cipher, the group,
  the versions and two extensions;
- `249-256` — the profile list without GREASE goes into
  `SSL_CTX_set_verify_algorithm_prefs`;
- the comment at `41-42` names the gap directly.

The profile stores the schemes without GREASE (`chrome-stable.toml:23`). The test
`aegis-client/src/relay/tls_backend/aws_lc.rs:691-717`
(`aws_lc_rejects_a_grease_signature_algorithm`) expects AWS-LC to return 0 for a
list that starts with `0x0a0a`. The old seam of the same file at `813` compares
the signatures of the flight with the profile list without GREASE.

Why the green family test does not see the gap.
`tools/measure/src/client_hello_family.rs:255-259` drops GREASE from the
signatures before the comparison and before JA4. `enrolled_outer_clienthello_is_the_live_chrome_157_family`
compares already cleaned lists. JA4 does not hash GREASE, so a JA4 match does not
prove this byte. `first_flight_greases_where_chrome_157_does`
(`chrome_outer_tls_tests.rs:226-238`) checks the GREASE of the cipher, the group
and the outer extensions, not the bytes of extension 13.

### Why AWS-LC 0.44 writes it this way

The client and QUIC stack is `aws-lc-sys` 0.44.0 (`Cargo.lock`, packages
`aegis-client` and `aegis-quic-boring`). In the already downloaded tree
`~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/aws-lc-sys-0.44.0`:

- `ssl/extensions.cc:965-981` — `ext_sigalgs_add_clienthello` writes only
  `tls12_add_verify_sigalgs`;
- `ssl/extensions.cc:352-358` — this list has no prefix;
- `ssl/ssl_privkey.cc:711-733` — `set_sigalg_prefs` rejects a code for which
  `get_signature_algorithm` returns null, that is, any GREASE;
- `ssl/internal.h:1745-1753` — the GREASE indexes: cipher, group, extension1,
  extension2, version, ticket, ech. There is no signature index.

The local `aws-lc-sys` 0.45.0 and 0.46.0 have the same indexes. Raising the
version within the cache already present does not close the gap. `aws-lc-rs`
1.18.1 pulls 0.45.0 and does not relate to the ClientHello of the enrolled seam.

### Options

1. A patch of the vendored AWS-LC 0.44 in `ext_sigalgs_add_clienthello`: with
   `grease_enabled` and not QUIC, add one `ssl_get_grease_value` with a new index
   before the real schemes. Do not touch the `verify_sigalgs` list: GREASE must
   not become an accepted certificate signature. This matches the fixture (a
   random `0x?a?a`, then 11 schemes). Scope: one index in `internal.h`, two or
   three lines in `extensions.cc`, a patch record next to the rest of the AWS-LC
   vendoring, and a fix of the test that now requires the API to refuse.
   Estimate: 1–2 days.
2. A flag or a call to `SSL_CTX_set_verify_algorithm_prefs` with a list that
   starts with GREASE. Today the API returns 0 (`ssl_privkey.cc:730-732`). Even if
   the refusal is lifted, GREASE would enter the list for checking someone else's
   signature. Do not take this path.
3. Append the byte to the already built ClientHello with our own code. The
   transcript is computed by AWS-LC. Editing the BIO after the build breaks the
   handshake. Do not take it.

QUIC and DTLS are not part of this patch: QUIC already has `grease = false` in the
profile, and DTLS has the list hard-coded in `CHROME_SIGNATURES`.

Risk: low if GREASE is only in the ClientHello extension. Medium if it is put into
`verify_sigalgs`. The relay server does not choose its leaf signature from the
schemes of the extension; ECDSA P-256 (`0x0403`) stays in the list. The owner and
a new relay are not needed.

Test on the wire: the first flight of `ChromeOuterConnector` (the same method as
`chrome_outer_tls_tests.rs`). The first element of extension 13 is GREASE, the
tail is byte for byte equal to `chrome-stable.toml` `[tls]`. Separately run the
eight fixtures and require the same form. Keep JA4 and `ClientHelloFamily::diff`,
but do not treat them as proof. Negative checks: the QUIC flight from
`chrome_quic_clienthello.rs` is still without GREASE and with `0x0201`; the DTLS
fixture is still without GREASE.

## 2. Position of `0x12e0` and `0xca34`

### What is in the capture

The same eight TCP records. The body of `0x12e0` is `0000` everywhere, the body of
`0xca34` is the 186 profile bytes everywhere (`chrome-stable.toml:36-42`). The
positions:

- without SNI, zero-based indexes among 19 extensions: `0x12e0` at 4, 6, 8, 9, 15,
  17; `0xca34` at 1, 3, 6, 11, 15;
- with SNI, among 20: `0x12e0` at 2 and 3, `0xca34` at 1 and 18.

In none of the eight are they the last pair of extensions without GREASE, and in
none are they adjacent. The relative order also changes (`0x12e0` before `0xca34`
in 2 of 8). The profile test `aegis-chrome-profile/src/lib.rs:832-863` already
requires that the positions in these files are not constant.

### Where the code is

Registration: `chrome_outer_tls.rs:737-763` (`add_opaque_extensions`) and, for
QUIC, `aegis-quic-boring/src/config/extensions.rs:50-80`. Both shuffle only the
registration order of the two extensions.

AWS-LC writes them differently from the built-in ones.
`ssl/extensions.cc:3431-3470`:

1. an empty GREASE (`ssl_grease_extension1`);
2. the permutation of `kExtensions`;
3. `custom_ext_add_clienthello` — `0x12e0` and `0xca34` go here;
4. a GREASE with one byte (`ssl_grease_extension2`).

The inner ECH ClientHello (`ssl_add_clienthello_tlsext_inner`,
`extensions.cc:3319-3365`) does not call this hook. DPI sees the outer flight; the
inner one is not in the repository captures.

The test `built_in_extensions_are_permuted_and_opaque_ones_trail_them`
(`chrome_outer_tls_tests.rs:247-279`) pins the current gap: after GREASE is
removed, the tail of two types is always `{0x12e0, 0xca34}`, and both orders of
the tail occur. The QUIC test
`quic_client_hello_sends_the_profile_opaque_extensions`
(`chrome_quic_clienthello.rs:135-174`) requires the same for the tail. The live
QUIC test compares the set of extensions, not the position
(`chrome_live_quic_tests.rs:304-307`).

The old `relay/tls_backend` seam does not send these extensions at all
(`aws_lc.rs:819-822`). This is a separate item 5.

### Options

1. An AWS-LC patch: include the client custom extensions in the same permutation
   as `kExtensions`, before the final GREASE, and do it in
   `ssl_add_clienthello_tlsext` before the message enters the transcript. Do not
   touch the inner ECH until there is a capture of the inner one. Scope: the
   extension build function and the test that today requires the tail. Estimate:
   2–3 days together with item 1, if the patch is one.
2. Our own code that reorders the extensions in the BIO. The transcript will
   diverge from the bytes on the socket. Do not take it.
3. Wait for an AWS-LC build where `0x12e0` and TrustAnchorIDs become built in. In
   0.44–0.46 from the local cache they are not there. The version alone will not
   fix the position.

Patch risk: medium because of ECH. Today the custom extensions lie after the
permutation and are not part of the compressed inner set. If they are inserted
into the permutation of the outer ClientHello and `ech_outer_extensions` is not
reconciled, real ECH will diverge from what the server decrypts. The patch must
keep the current rule "opaque only on the outer flight" or cover both flights with
one test with a real ECHConfigList. The relay server already accepts these
extensions as unknown or as a TrustAnchorIDs hint; the position is not semantic
for a rustls server. The owner is not needed. A separate server rollout is not
needed.

Test on the wire: 24 flights of `ChromeOuterConnector`, as in the existing test.
After the fix, the tail without GREASE must not be constantly `{0x12e0, 0xca34}`,
and at least once the two types must not be adjacent. The fixture stays the
reference of the property (the positions change, the bodies are the same), not the
reference of one order: Chrome has permuted extensions since 110. JA4 does not
depend on the order and will not prove the closure. The same criterion on the QUIC
flight of `aegis-quic-boring`: the bodies are those, the position is not the tail.

## 3. LiveKit: `protocol=9` and the JS client with `protocol=15`

### What this tree sends

Two clients, both inside TLS, both visible to the SFU server:

- the device, `aegis-webrtc/src/sfu_livekit.rs:728`:
  `GET /rtc?protocol=9&sdk=rust&version=0.1.0`. Then the Chrome headers
  (`chrome_carrier.rs:62-74`) and `Authorization: Bearer`. There is no token
  query. A `Sec-WebSocket-Extensions` reply is rejected (`sfu_livekit.rs:544-549`).
- the relay as a LiveKit client, `aegis-server/src/sfu_bootstrap.rs:1563-1565`:
  `protocol=9&sdk=rust&version=` plus `CARGO_PKG_VERSION`. The test
  `sfu_bootstrap.rs:2743` requires that the string start exactly this way. The
  token is also in `Authorization`, not in the query (`2744-2748`).

A capture of Chrome against LiveKit 1.13.9 is not in the tree as a file. It was
recorded by the report of task 33: a query with the token, `sdk=js`,
`protocol=15`, `permessage-deflate`. The branch of task 37 (`09d9ec28`, not an
ancestor of this commit) changed the sdk, the token place and deflate and left
`protocol=9`. `bd2e7bf5` does not have even that: it still has `sdk=rust` and
Bearer.

The sources of LiveKit and `livekit-client` are not in the tree or in
`~/.cargo/registry`. The protobuf the decoder relies on is named in the code and
in the audit: `livekit/protocol` `a935cd67`
(`docs/operations/sfu-livekit-signal-response-audit.md`,
`aegis-webrtc/src/sfu_peer.rs:117`). The version predicates were taken from the
LiveKit 1.13.9 binary in the FINDING of task 37 (`2512c726`), not from a Go file.
The analysis of the binary cannot be repeated here: linux-builder is unavailable. Below
is only that FINDING and how our decoder reacts to the named flags.

FINDING: the comparison in the binary is `v > N`. At both 9 and 15, the flags up
to and including `SupportsDisconnectedUpdate` (`v > 8`) are true: packed stream
id, protobuf, data packets, subscriber-as-primary, speaker, transceiver reuse,
connection quality, session migrate, ICE lite, unpublish, fast start. At 15 these
are true and at 9 false:

| predicate | threshold | what our decoder does now |
|---|---|---|
| `SupportsSyncStreamID` | `v > 9` | there is no separate field. Already at 9 we expect a packed `PA\|TR` or a bare participant SID (`sfu_peer.rs:1934-1950`) |
| `SupportsConnectionQualityLost` | `v > 10` | field 12 is accepted as a status without parsing the body, if the protobuf is intact (`sfu_livekit.rs:446-448`, `sfu_peer.rs:276-280`) |
| `SupportsAsyncRoomID` | `v > 11` | `verify_join` requires a non-empty `room.sid` at once (`sfu_livekit.rs:495-501`) |
| `SupportsIdentityBasedReconnection` | `v > 11` | field 19 `reconnect` is not in the permitted set (`sfu_livekit.rs:300-308`, the name in `sfu_peer.rs:100`) |
| `SupportsRegionsInLeaveRequest` | `v > 12` | `terminal_leave` accepts only fields 1, 2 and 3 and only action 0 (`sfu_livekit.rs:335-378`) |
| `SupportsNonErrorSignalResponse` | `v > 14` | field 22 `request_response` is not in the permitted set (`sfu_livekit.rs:300-308`; the field name is in `sfu_peer.rs:103`) |

At 15, `SupportsMoving` (`v > 15`) and `SupportsPacketTrailer` (`v > 16`) are also
false. They do not need to be enabled to match JS SDK 15.

`sdk=js`, the token in the query and `permessage-deflate` do not switch these
predicates. The FINDING of task 37 already separated them from the version. They
are also not done in this tree, but that is a different, smaller diff inside TLS:
the SFU server sees them, DPI from outside sees only the fact of WebSocket.

### What the server must be able to do

The SFU in the stand is LiveKit 1.13.9. The predicates are already in its binary;
a separate SFU build is not needed to accept the number 15. Our `aegis-server`
does not implement an SFU: it is a second client (`sfu_bootstrap.rs`). It must
send the same string as the device and tolerate the same replies. While the
decoder drops the session on field 22, an extra Leave field or an empty room sid,
changing the number to 15 turns on, on the server, behavior that the client treats
as a failure.

### Options

1. Leave 9. The request fingerprint for the SFU server stays `sdk=rust` /
   `protocol=9`. The call functions that already exist at `v > 8` are kept. Scope
   zero. This is the current state.
2. Set 15 with one string replacement. The tests `sfu_bootstrap.rs:2743` and
   `2836` would have to change, and a session on LiveKit 1.13.9 may break on the
   first `request_response` or a leave with regions. Do not do this.
3. First teach both decoders to tolerate what the flag turns on, without changing
   the number: field 22 as an operation refusal without dropping media, a Leave
   with an unknown field as a terminal disconnect only if the action is still 0,
   and a deferred room sid not accepted blindly (either wait for a separate
   `room_update`, or keep the refusal and do not declare 15). Then change the
   string with one edit both on the device (`sfu_livekit.rs:728`) and on the relay
   (`sfu_bootstrap.rs:1563`). Decoder estimate: 3–5 days plus a LiveKit 1.13.9
   stand. Without the stand the number is not set.

Risk of option 3: medium. Field 22 and reconnect must not be turned into a media
grant. `room_moved` (field 24) and a non-terminal leave stay a refusal. The owner
is needed for the stand and for deciding whether to set 15 before the RTP
descriptor (item 4) is closed: these are independent wires and can be separate
tasks. Changing the LiveKit server is not required. A rollout of `aegis-server` is
needed at the same moment as the client, otherwise the relay keeps presenting
itself as version 9.

Test on the wire: bring up LiveKit 1.13.9, capture the first request of both
clients and one full SignalResponse exchange. The string contains `protocol=15`.
The session survives quality, a leave with an extra field and a request_response,
without opening media from these messages. The D6 echo stays in its previous band.
Before the stand — unit tests on synthetic protobuf of those fields, without
changing the number.

Separately, and only after the number, if the owner wants a match with JS inside
TLS: `sdk=js`, the token in the query (as on branch 37, with zeroizing),
`permessage-deflate` with both `no-context-takeover`. Today the reply parser
rejects such a header (`sfu_livekit.rs:544-549`). This is not visible to DPI and
is not needed for the predicates. Upper estimate: 1–2 days on top of option 3. The
FINDING called the query version `0.1.0` / `CARGO_PKG_VERSION` unreplaced by
`2.5.9`; the JS SDK file is not in the tree, so do not plan this replacement
without a stand.

## 4. Dependency descriptor and PLI (FINDING of task 37)

This code is not in `bd2e7bf5`. `aegis-webrtc/src/sfu_rtp.rs:9-12` and `78-86`:
the RTP header is 12 bytes, there are no extensions, and the VP8 packet carries
only the payload descriptor. The file `chrome_rtp.rs` does not exist.

On branch `09d9ec28` (not merged), the SDP offer contains the Chrome 157 extmap,
including id 13
`https://aomediacodec.github.io/av1-rtp-spec/#dependency-descriptor-rtp-header-extension`,
and only transport-cc (id 4) is put on the packet. FINDING of item 3 of that task:
with the descriptor on the packet, LiveKit 1.13.9 sends PLI (PSFB, fmt 1) and does
not forward VP8 either for the suffix `12 40` (template 5, as in steady Chrome
packets) or for the three-byte form. Without id 13, with only transport-cc, the
echo passed at 29926 B/s. Chrome has id 4, then id 13 on the same packets. The RTP
extension header is not encrypted by SRTP: DPI sees the id and the length.

The roadmap that attributes the RTP header extensions of task 37 to this commit
describes not `bd2e7bf5`.

### Options

1. Move from `09d9ec28` the SDP list and transport-cc on the packet, keep the
   descriptor in the SDP, do not put it on the packet. The echo, per the FINDING,
   lives. On the wire a difference from Chrome remains: there is no id 13. Scope:
   moving the module and tests, resolving conflicts with round12. Estimate: 1–2
   days, without a claim of closing the FINDING. Changing the LiveKit server is
   not needed.
2. Find a body of id 13 that LiveKit 1.13.9 forwards. Two forms have already been
   rejected by the stand. The next attempt is again the stand, not one more
   blindly hard-coded suffix. The estimate is unknown until one form gives a
   return PT 96. The owner and LiveKit 1.13.9 are needed. If no Chrome form
   passes, closure requires another SFU build or a LiveKit patch; this is an owner
   decision, not a client commit.
3. Remove id 13 from the SDP too. Then there will be no PLI because of the
   descriptor, but the offer also stops being the Chrome list. This is a step back
   relative to branch 37.

Order: option 1 can be done without a stand. Option 2 only on the stand and only
after option 1. Until option 2 gives forwarding, the packet stays as in the
FINDING.

Test on the wire for option 1: the SDP offer contains the Chrome extmap and does
not contain id 12; the PT 96 packet has `0xBEDE` and one element with id 4; the D6
echo of 262144 bytes is in the previous band. For option 2 this is added with id 13
on the packet and a non-zero return PT 96 without a drop on PLI. A unit test
against a fixture without LiveKit does not prove option 2: the FINDING showed
exactly that a plausible body is not forwarded by the server.

## 5. The other carriers of this tree

### Enrolled TCP: one seam, the same two gaps

`prepared_outer_tls.rs:225-237` — `enrolled_outer_connector`. Through it go
secure-h2, the secure-ws of the channel, web-response, registration and the held
carriers of the NE. All of them share items 1 and 2. Registration has no separate
ClientHello: `Purpose::Enrollment` is the same POST
(`prepared_outer_tls.rs:418-421`).

HTTP/2 over this seam:

- secure-h2 and gRPC POST set the fetch POST weight from the profile
  (`chrome-stable.toml:79`, 219) through `secure.rs:1733-1734` and
  `prepared_outer_tls.rs:460-463`;
- web-response takes `chrome_profile_h2_builder(true)`
  (`aegis-web-carrier/src/client.rs:89-128`);
- secure-ws (RFC 8441) does not set a weight (`secure.rs:1737-1741`, NE
  `prepared_crypto.rs:1074-1078`). The profile has no capture of the HEADERS of
  exactly the extended CONNECT. This is an unclosed measurement, not a proven
  difference. The weight must not be changed before a Chrome capture;
- the order of the ordinary fetch POST headers is applied only to POST
  (`relay.rs:626-631` and the call at `691`). WebSocket, extended CONNECT and
  MASQUE CONNECT stay in the build order. There is no Chrome capture for these
  frames in the tree. The work starts with taking a frame, not with a reordering.

### WebRTC signaling on the device

The CLI (`aegis-client/src/webrtc.rs:353-364`) and the NE
(`sfu_media_owner.rs:66-74`) take `ChromeOuterConnector` with ALPN only
`http/1.1`. The Chrome WebSocket in the capture of task 33 looked the same (JA4
with `h1`, empty ALPS). Items 1 and 2 concern this ClientHello too: it is the
same AWS-LC. ALPN `h2,http/1.1` here would be a difference from that capture.

### Relay → LiveKit

`sfu_bootstrap.rs:1877-1882`: rustls, ALPN only `http/1.1`, no GREASE and no
profile. FINDING of task 33: `chrome_outer_tls` lives in `aegis-client`, and the
server is not made to depend on that crate. This is the ClientHello of the relay
itself to the SFU, not of the phone. DPI on the device side does not see it.
Closure: a shared small outer-TLS crate, or a server dependency on the already
existing connector, then a rollout of `aegis-server`. Estimate: 2–3 days and a
rollout. Do not introduce a circular dependency `aegis-server` → `aegis-client`:
the client already depends on the server (`Cargo.lock`). The owner is needed for
the rollout, not for the shape of the patch.

### The old `tls_backend` seam

`relay/tls_backend.rs:159-169`, with `chrome_like_experimental`, calls
`aws_lc::connect_aws_lc_tls`, which does not set the opaque extensions. This
covers:

- `LegacyTls` always (`relay.rs:1039-1049` → `run_legacy_tls_tunnel`, the set at
  `2162-2168`). ALPN `http/1.1` (`surface.rs:244-253`);
- the `HttpsWs` family always (`relay.rs:1051-1060` → `websocket.rs:171-179`).
  This is not `outer_secure_ws`. The offer's ALPN is `h2,http/1.1`, but without
  `0x12e0` and `0xca34`, so the set of extensions and JA4 are not equal to the
  fixture;
- `GrpcStream` only when `inner_tls` is empty (`relay.rs:1063-1087` →
  `grpc.rs:147`). ALPN of `h2` alone (`grpc.rs:18-24`), not `h2,http/1.1`.

An enrolled profile with `inner_tls` and a secure-h2 / secure-ws / web-response /
QUIC channel does not land on this seam. If such a profile still selects LegacyTls
or the old HttpsWs, there will be a different fingerprint on the wire. Options:
move these branches to `enrolled_outer_connector` or remove them from the device
profile. The owner decides which list of carriers is still alive. Estimate after
the decision: 1–2 days. Without the decision do not touch the code: an old relay
may not accept the new ClientHello on the legacy port.

### QUIC

Enrolled QUIC sends the same opaque bodies and the same position gap (item 2). The
signatures match the QUIC profile; there must be no GREASE there (item 1).

The Initial bytes are rewritten, the quinn state is not
(`aegis-quic-boring/src/session/chrome_transport.rs:1-10`, `tls_session.rs:62-70`).
`active_connection_id_limit`, `grease_quic_bit` and `min_ack_delay` are removed;
`version_information`, `0x3128 = ORIGNOIP` and `max_datagram_frame_size` 65536 are
put into the hello. Quinn still counts its own values. `EndpointConfig::default()`
(`aegis-client/src/relay/secure.rs:1997`, `prepared_enrolled_quic.rs:310`) leaves
`grease_quic_bit: true` — this is the default of `quinn-proto` 0.11.18
(`config/mod.rs:63` and the setter at `132`). The outgoing bit greasing depends on
the server's parameter, not on this flag; the flag affects the reception of a
packet with a cleared fixed bit.

A patch of our own code, without forking quinn: `grease_quic_bit(false)` on the
endpoint, if the Chrome capture does not contain the parameter `0x2ab2` (the live
test already requires this). The datagram limit 65536 is clamped in quinn by
`u16` (the comment in `chrome_transport.rs`). Removing the clamp is a quinn edit,
or an agreement that the hello promises 65536 while the stack accepts 65535.
Scope: 1–2 days for the flag and a test of the following Initial/Handshake, not
only the ClientHello. The relay server ignores unknown parameters; a rollout is
needed only if the fix changes what the server must understand. Today the server
already accepts the rewritten hello.

`max_ack_delay` is recorded in the profile and not applied: this quinn has no
setter, and the live test requires the parameter to be absent on both sides. This
is not an open mismatch.

### A build without `chrome-like-tls`

`effective_tls_backend` reports the fallback to rustls (`tls_backend.rs:35-41`).
The rustls hello is `t13d0910h2_…` (`chrome_family_tests.rs:110-118`). For a
shipped client with the feature this is not a gap. A gap appears if the package
was built without the feature and the event still calls the backend experimental:
the event code already reports the effective backend. Watch for it during the
build, a separate patch is not needed.

## Order and estimate

One engineer, local tests, no GitHub CI. The days are work, not a calendar with a
stand.

| step | work | days | server / owner | closes |
|---|---|---|---|---|
| 1 | One AWS-LC 0.44 patch: GREASE only in the TCP `signature_algorithms`; custom extensions of the outer ClientHello in the shared permutation. Tests of items 1 and 2. QUIC and DTLS get no GREASE | 3–4 | not needed | the two open roadmap items on the ClientHello |
| 2 | `EndpointConfig`: `grease_quic_bit(false)`; describe explicitly the remaining datagram clamp 65535/65536 | 1–2 | not needed if the server already accepts the hello | QUIC behavior after the Initial |
| 3 | Move the SDP and transport-cc from `09d9ec28` without id 13 on the packet | 1–2 | not needed for the unit tests | partial RTP mimicry that round12 does not have. Does not close the FINDING |
| 4 | A decoder for the fields that protocol 15 turns on, on synthetic data. Do not change the number | 3–5 | not needed until the number | client readiness |
| 5 | `protocol=15` on the device and in `sfu_bootstrap` together, a run on LiveKit 1.13.9 | 1–2 after step 4 | stand, relay rollout at the same moment | signaling version |
| 6 | The body of id 13 that LiveKit forwards | unknown | LiveKit 1.13.9 stand; if none is found, an owner decision about an SFU patch | FINDING of task 37 |
| 7 | The ClientHello relay→LiveKit with the same outer stack, without a dependency cycle | 2–3 | server rollout | the fingerprint of the relay, not of the device |
| 8 | A decision whether LegacyTls, the old HttpsWs and gRPC without inner TLS are alive. Then a move to the enrolled seam or switching off | 1–2 after the decision | the owner names the list | the old `tls_backend` |
| 9 | A Chrome capture of HEADERS for extended CONNECT and MASQUE, then the weight and the order | 1–2 after the capture | Chrome stand | unmeasured H2 |

Steps 1 and 2 give the visible ClientHello of enrolled TCP and do not break
QUIC/DTLS. Steps 3–6 are WebRTC; 3 can be done in parallel with 1. Do not start
step 5 before step 4. Step 6 does not block 1 and must not set id 13 "like Chrome"
while there is no forwarding. Steps 7–9 are not visible as the ClientHello of the
phone on the enrolled channel.

The sum of steps 1–2: about a week. The sum of 3–5 before declaring `protocol=15`
on a live LiveKit: about another week and a stand. A full match of the RTP packet
with Chrome on LiveKit 1.13.9 is not promised by step 6.

The proof of closing step 1 is a byte analysis of the first flight against the
eight TCP fixtures, not JA4. The proof of step 5 is a recording of the request and
the survival of the session on LiveKit 1.13.9. The proof of step 6 is a return RTP
without continuous PLI. GitHub CI was not run for this document and does not
replace these runs for closing the items.
