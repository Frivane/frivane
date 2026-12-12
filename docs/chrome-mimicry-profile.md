# Chrome mimicry profile

TCP TLS, QUIC and HTTP/2 read one file, `aegis-chrome-profile/chrome-stable.toml`.
The crate parses it at build time and again in tests. A profile whose HTTP/2
SETTINGS or connection window do not match
`aegis-chrome-profile/fixtures/h2-connection-preface.hex` does not build.

## Measured profile identity (source preparation)

The catalog currently has one entry: the checked-in Chrome for Testing
`157.0.8103.38` capture. Its identity combines that full measured version and
SHA-256 of the exact TOML bytes. A same-version edit to the wire fields gets a
different identity; an unknown identity is refused by the catalog API. The
build checks the H2 preface fixture against the TOML. The weekly refresh treats
a new full Chrome build as drift even when its measured wire fields match.
A new version and its identity need a separate review; there is no automatic PR.

The signed Linux bundle can select the current Chrome 157 identity, and the
installed client checks it before a broker or dial. An issuer can bind an
operator-owned cohort to exact catalog identities; the release catalog still
contains only Chrome 157. A second entry must prove its effective compiled
TLS/QUIC backends before any dial, bind D6 DTLS/ICE/RTP assets separately,
and retain old measured entries until all signed bundles using them expire or
are replaced. A weekly refresh cannot silently strand an issued identity.

What the file drives:

- TLS 1.3 and TLS 1.2 cipher order, groups, signature algorithms, GREASE,
  extension permutation, OCSP, SCTs, certificate compression, ALPS and ECH GREASE.
- The same lists for QUIC, with GREASE, OCSP and SCTs off unless the file says
  otherwise. QUIC transport numbers are recorded under `[quic.transport]` and
  applied to the MASQUE client only when `apply = true`. `max_ack_delay_ms` is
  recorded and not applied: the quinn version in this tree has no setter for it.
- HTTP/2 SETTINGS in the listed order, the connection WINDOW_UPDATE
  (`65535 + connection_window_increment`), and the order of ordinary headers.
  That order and the HEADERS priority were measured on a fetch POST. The order
  is applied to the gRPC POST shape only; WebSocket upgrades, extended CONNECT
  and MASQUE CONNECT keep the order they are built in. The priority is set on
  connections from the Chrome-like h2 builder; an h2 client built without the
  profile writes no PRIORITY flag. web-response uses that builder, including
  the fetch POST weight. The CLI secure WebSocket and the macOS extension's
  secure-ws use the same SETTINGS and WINDOW_UPDATE and do not set PRIORITY.
  Pseudo-header order is `:method`, `:authority`, `:scheme`, `:path`. That
  order is applied by the vendored `h2` patch (`third_party/h2/AEGIS-PATCH.md`);
  the profile parser rejects any other order.

## Update it by hand

Install Chrome stable or Chrome for Testing somewhere other than the system
applications folder. Then, from the repository root:

```
python3 scripts/refresh-chrome-profile.py --chrome /path/to/chrome --write
```

The tool opens a local TCP listener, a self-signed HTTP/2 server and a UDP
Initial catcher. It does not export TLS keys. Exit 0 means the file already
matches. Exit 2 means it wrote a new profile and preface fixture. Then run:

```
cargo test -p aegis-chrome-profile
cargo test -p aegis-client --bin aegis-client h2_preface_matches_the_profile_fixture
cargo test -p aegis-quic-boring --features boring --test chrome_quic_clienthello
```

Ignored live tests (`chrome_live_ja4`) compare a fresh capture with this file.
The weekly `.github/workflows/chrome-profile-refresh.yml` by default
runs `python3 -I -B scripts/refresh-chrome-profile.py --require-chrome`
**without `--write`** and saves the artifact `chrome-profile-report-<run>-<attempt>`.
A full matching measurement returns 0; drift returns 2; an incomplete H2/QUIC/POST or
a measurement error is a refusal, not MATCH. This is a diagnostic report, not wire acceptance.

On a manual dispatch, `publish_branch=true` separately allows publishing the branch
`chrome-profile-refresh-<run>-<attempt>` without a PR; `open_pr=true` separately
allows the branch and the PR. Both flags default to `false`; the schedule never
publishes. A PR needs separate permission from the owner. Profile write/tests
run only after opt-in; a future version still cannot
overwrite the release profile through a plain `--write` and needs qualification.
The measurement job has only a read token without persisting it in the checkout; writing
the branch and creating the PR are split into jobs with minimal scopes. The workflow
uses only `GITHUB_TOKEN` and does not run on push/PR. Changing the
modes is not by itself a workflow run, a push or a publication.

## Capture an isolated candidate for another Chrome build

Use a dedicated, empty directory owned by the current user with mode `0700`,
outside the source tree. Supply its canonical absolute path (no symlinked
parents). For example, after creating the directory under `/private/tmp`:

```
python3 scripts/refresh-chrome-profile.py --chrome /path/to/chrome --require-chrome --write --output-dir /private/tmp/chrome-candidate-unique
```

This writes `candidate-profile.toml`, `h2-connection-preface.hex`, and
`capture-metadata.json` with exclusive `0600` files. It refuses a populated or
replaced output directory and never writes the checked-in Chrome 157 profile.
The metadata records the exact reported Chrome build, host OS/release/architecture,
file hashes, and `qualified: false`; a partial failed attempt is kept without
the final metadata marker. An explicit manual `--write` for the current version keeps
the previous checked-in output; the ordinary weekly run now only reports drift.

The candidate is preparation for review, not a second enrolled profile. The
script inherits fields from the 157 template, including opaque TLS extension
bodies that it does not remeasure. Its loopback captures do not establish DNS
SNI behavior, completed H3, or WebRTC/DTLS/ICE/RTP identity. Do not copy it
into the release catalog or claim installed selection until those fields are
measured and the separate acceptance gates pass.

## ECH

AWS-LC 0.44 exposes real client ECH (`SSL_set1_ech_config_list`). When a relay
profile carries an ECHConfigList, the Chrome-like backend offers that list on
the same TLS stack as the rest of the profile and does not add ECH GREASE.
`SSL_ech_accepted` must be true after the handshake. An authenticated rejection
is the same `AuthenticatedEchRetry` the rustls path already admits into the
in-memory rotation cache. The socket that failed cannot be reused, so the next
dial is the one that offers the retry list.

`tls_backend = rustls` is still the explicit opt-out. Its ClientHello is not
Chrome's: no GREASE, no extension permutation, and not the profile's cipher,
group or signature lists. JA4 for that path will not match Chrome. Full parity
on the rustls path would mean teaching rustls the same lists, GREASE and
permutation, which this profile does not do.

Chrome 157 prepends one GREASE value to the TCP signature_algorithms
extension. A capture on 2026-11-06 started with `0x5a5a`, then the real
schemes. The profile stores those schemes only. The vendored AWS-LC 0.44
(`third_party/aws-lc-sys`) writes one `0x?a?a` in front of that list on TCP
ClientHellos when GREASE is enabled. `SSL_CTX_set_verify_algorithm_prefs`
still returns 0 when the list starts with a GREASE code point, so the prefix
is not a certificate verify preference. JA4 ignores GREASE. QUIC, measured
on the same Chrome, sends no GREASE and the same signature list the profile
already had, including the trailing `rsa_pkcs1_sha1` (`0x0201`) that TCP
does not send. The patch does not add signature GREASE on QUIC or DTLS.

## Enrolled carriers

The memory-BIO implementation is shared in
`aegis_core::chrome_outer_tls` (feature `chrome-like-tls`); the client module
re-exports it without changing the client API or ECH retry error identity.
The server's `webrtc-carrier` feature enables that same backend for relay →
LiveKit. This WSS hop retains ALPN `http/1.1` only (no ALPS), its single
configured private root, exact configured DNS name, handshake deadline and
token-after-authentication ordering. It now requires TLS 1.3, like the client
backend, while advertising Chrome's TLS 1.2/1.3 version list. There is no rustls
fallback for this hop. The default server without SFU does not enable the
backend. Other server TLS listeners and the legacy client `relay/tls_backend`
seam are unchanged.

`aegis-server/src/sfu_bootstrap_tls_tests.rs` compares the production LiveKit
first flight with the checked-in Chrome DNS fixture using the release stand's
family parser. Because that fixture is HTTPS/h2, the reference adapts only ALPN
to `http/1.1` and removes h2 ALPS, pinning WebSocket JA4
`t13d1517h1_8daaf6152771_2295c334e001`. A plain-rustls negative control must
differ. The existing pinned-root/name rejection and hybrid/classic key-exchange
tests exercise the shared backend; this is fixture evidence, not live C-06
admission or a claim of byte-for-byte Chrome identity.

The enrolled outer TLS of secure-h2, secure WebSocket, web-response, the
standalone web carrier, enrollment and the NetworkExtension's held carriers
goes through one seam, `aegis_client::prepared_outer_tls::enrolled_outer_connector`.
With `chrome-like-tls` and `tls_backend = chrome_like_experimental` (the normal
rendered device choice, not every enrollment/ECH caller) it is `aegis_client::chrome_outer_tls`: this
profile on AWS-LC over memory BIOs. This describes the client-side first flight,
including an own-HTTPS-bridge route, not a browser fingerprint of the bridge
server or its gRPC envelope. Explicit rustls, real-ECH enrollment selection in
`device_bundle_online.rs`, and effective feature downgrades must be considered
separately; an enrolled route alone does not prove Chrome was selected.
Enrolled QUIC uses the profile's QUIC lists
through aegis-quic-boring (`aegis_client::chrome_enrolled_quic`, with
`chrome-like-quic`). What the rustls stack enforced is kept:

- only the explicit outer roots authenticate the relay; the rustls WebPKI
  verifier runs in AWS-LC's certificate callback and no AWS-LC or platform
  store is loaded;
- TLS 1.2 is offered as Chrome offers it and refused in that callback, before
  the client key exchange; QUIC is TLS 1.3 only;
- required ECH is offered on this stack or the dial fails before I/O, must be
  accepted, and a rejection is verified for the ECH public name with the same
  roots before its retry configs reach the existing one-retry rotation;
- ALPN is Chrome's `h2, http/1.1`; every carrier still refuses anything but h2;
- no resumption, 0-RTT or key log; transport resets keep their I/O kind
  (retryable) and every TLS refusal is `InvalidData` (terminal).

`tls_backend = rustls` keeps the rustls ClientHello. A build without the
features also uses rustls, and `effective_tls_backend` reports the downgrade.
Like Chrome, the Chrome-class stack offers no Ed25519 server signature. The
outer CA may be Ed25519: the chain is verified by the rustls WebPKI verifier
against the pinned root, and AWS-LC verifies only the leaf's CertificateVerify.
So an ECDSA P-256 leaf under an existing Ed25519 CA works on both stacks, TCP
and QUIC, with bundles and device profiles unchanged
(`relay::secure::outer_key_tests`, `enrolled_quic_outer_leaf_keys_under_an_ed25519_ca`).
An Ed25519 leaf is refused as
`aegis_core::outer_tls_refusal::RelayOuterKeyNotChromeCompatible`: a rustls relay
answers with handshake_failure before any certificate, and a relay that still
presents the Ed25519 leaf is refused after authentication. Over TCP both are
terminal, with no rustls retry; enrolled QUIC keeps only the second, because an
alert before the certificate is not authenticated there and only moves the session
to the next carrier. Runtime events carry `relay_error_kind =
relay_outer_key_not_chrome_compatible`; web-response keeps that reason too.
`scripts/generate-relay-materials.sh` and `tools/macos/relay-ops`
`make_credentials` issue ECDSA P-256 outer leaves.

The test `enrolled_outer_clienthello_is_the_live_chrome_157_family` compares
the first flight of the production seam with two live captures of Chrome for
Testing 157.0.8103.38 on 2026-11-08, through the privacy stand's own
normalization (`tools/measure/src/client_hello_family.rs`):
`aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos.hex` (the stand,
URL on an IP, so no SNI: `t13i1517h2_8daaf6152771_4980c97edce0`) and
`chrome-157-tcp-clienthellos-sni.hex` (a private lo-only namespace,
`https://relay.test/`: `t13d1518h2_8daaf6152771_4980c97edce0`). The test also
requires the IP capture with SNI added to equal the DNS capture. The stand's
live Chrome reference now opens `https://relay.lab.invalid` with
`--host-resolver-rules=MAP relay.lab.invalid 10.0.0.1` and a lab certificate
SAN of that name, so the captured hello is this DNS-SNI family rather than
the IP-literal `t13i` hello. The veth is still not a public network.

### Opaque extensions and the remaining gaps

`[[tls.opaque_extensions]]` holds the two Chrome 157 TCP extensions that AWS-LC
0.44 cannot build: `0x12e0` (body `0000`) and the draft TrustAnchorIDs
`0xca34` (Chrome's 186-byte list). The enrolled stack sends them verbatim.
TrustAnchorIDs is a certificate-selection hint; a server answer is validated
and never installed as trust, and any other echoed opaque extension is
refused. `scripts/refresh-chrome-profile.py` does not refresh these bodies.

Measured gaps against Chrome 157 that remain:

- The legacy, non-enrolled AWS-LC TCP path does not send the opaque
  extensions. It does send the TCP signature GREASE prefix, because that
  prefix is in the vendored stack and this path enables GREASE. Enrolled
  QUIC sends the same `[[tls.opaque_extensions]]` bodies through the same
  custom-extension hook. A live Chrome 157 QUIC Initial on 2026-11-08
  (`--origin-to-force-quic-on` against an unanswered UDP socket, so not a
  finished HTTP/3 session) sends both `0x12e0` and `0xca34`, and the enrolled
  flight does too. The vendored patch inserts those two at uniformly random
  slots among the permuted built-in extensions of the outer ClientHello (TCP
  and QUIC). The built-ins keep AWS-LC's own permutation order, because a
  real ECH inner hello lists its compressed extensions in that order and the
  server looks them up in the same order in the outer hello. The inner ECH
  ClientHello does not carry the two opaque extensions. That same
  Initial's transport parameters are applied on the enrolled client by
  rewriting the bytes quinn encoded, before BoringSSL copies them into the
  ClientHello: `version_information` (`0x11`, chosen version 1, then version
  1 and one `0x?a?a?a?a` grease version), private `0x3128` = `ORIGNOIP`, and
  `max_datagram_frame_size` 65536. `active_connection_id_limit`,
  `grease_quic_bit` and draft `min_ack_delay` are removed from those bytes.
  Parameter order is shuffled, the same way Chrome randomizes it.

  The enrolled endpoint also sets `grease_quic_bit(false)`. The Chrome 157
  measurement in this tree does not contain transport parameter `0x2ab2`:
  `[quic.transport]` does not name it, and the ignored live Initial comparison
  requires its absence. There is no raw QUIC Initial fixture. The
  `chrome_quic_clienthello` test holds only the raw transport-parameter
  bodies of three Chrome 157.0.8103.38 Initials captured on 2026-11-15, and
  none of them has `0x2ab2` (CHG-2026-11-15-QUIC-TP-FIXTURE). With the flag
  off, a later Initial, Handshake, or 1-RTT datagram whose fixed bit is clear
  is dropped, not only omitted from the ClientHello. Packets this client
  sends still clear that bit only when the peer sent `0x2ab2`. The Network
  Extension uses the same held endpoint and does not build another one.

  The datagram limit is 65536 on both sides of the hello. Stock quinn-proto
  0.11.18 clamped `max_datagram_frame_size` with `u16::MAX` (65535). Vendored
  `third_party/quinn-proto` encodes `min(buffer, 65536)`. The default receive
  buffer is 1_250_000, so the stored parameter and the ClientHello rewrite
  both say 65536.

The 8 November stand run on `relay.lab.invalid` predates the vendored AWS-LC
patch. `ClientHelloFamily::diff` sorts extension ids, sorts cipher suites, and
drops GREASE before it compares, so an empty TCP diff (secure-h2 and
web-response, all 42 pairs, JA4 `t13d1518h2_8daaf6152771_4980c97edce0`) means
the stable set matches the live Chrome hello. It still does not prove the
opaque-extension positions or the leading signature GREASE. Those are pinned
against the 2026-11-08 captures by `first_flight_is_the_chrome_157_capture_byte_for_byte`
and `opaque_extensions_take_chrome_157_positions`
(`aegis-client/src/chrome_outer_tls_tests.rs`), and through the production
seam by `enrolled_outer_clienthello_is_the_live_chrome_157_family`. The byte
test compares a canonical form (`aegis-client/src/chrome_157_canonical.rs`):
every GREASE code point becomes `0a0a` where it stands, random, session id,
key shares and the GREASE ECH config id, enc and payload are zeroed, and the
permuted middle extensions are sorted by type; everything else, including
each extension body and all lengths, must be equal. The GREASE ECH payload
length is only checked to be one of the four lengths AWS-LC and BoringSSL
draw (144, 176, 208, 240 bytes); the eight captures show 176 and 208, which
is too few hellos to compare distributions. The gate
still refuses every TCP pair: a matching hello with different bursts is not
admission. Enrolled QUIC's Initial matched the pinned 2026-11-06 field list
(`differed` empty, `live_http3` false) and the gate refused it against the
TCP Chrome reference (`q13d…` against `t13d…`, no HTTP/2). That refusal is
the rule. Weakening it, or treating the sorted set as wire order, would hide
the gap rather than close it. `chrome_like_quic_on_this_carrier` in the QUIC
note is the constant `false`, not a probe of the binary.

## Not in this profile

The embedded catalog has a checked per-entry profile/H2-fixture seam
(`CHG-2026-11-12-48`). The release catalog still registers only this measured
Chrome 157 document. A deliberately artificial `999.0.0.0` entry exists only
inside unit tests to prove distinct content IDs, H2 prefaces and selection;
it is never an admitted runtime identity. An independent review also found
that a leading zero or `+` sign could alias an existing full version;
canonical decimal parsing now refuses both and overflow. A future entry needs an independent
capture and matching fixture. QUIC transport, D6, installed no-leak and
exact CI gates remain separate.

The C-06 Linux reference stand has source-only support for a separate,
exact-version Chrome for Testing candidate (`CHG-2026-11-12-26`). It retains
the DNS-SNI and completed H3 checks and refuses admission of the unqualified
candidate. This does not add a second profile to this file, a release selector,
or an installed-client result.

Firefox and Safari ClientHellos are not implemented by this Chrome profile.
By owner decision 16.11, separate browser-family modules (Chrome, Edge, Opera,
Firefox, Safari, with a possible shared Chromium base) are planned; see the
[browser survey §§5.4–6](design/browser-survey-20261116.md). This is a roadmap,
not a claim of readiness or qualification for another family. The SFU carrier's DTLS
ClientHello and ICE Binding requests follow the Chrome 157 capture in
`third_party/rtc-dtls` and `third_party/rtc-ice`; this profile file does not
encode them. A local self-signed HTTP/2 server completes TLS with Chrome 157 and
then receives no preface, because Chrome closes that connection before the
request. SETTINGS, the connection window and HEADERS priority were taken from
Chrome's own net log of a real HTTPS request on 2026-11-06: SETTINGS
65536 / push 0 / 6291456 / 262144, window increment 15663105, and an exclusive
HEADERS dependency on stream 0 with fetch POST wire weight octet 219
(netlog 220). QUIC transport parameters come from the Chrome 157
Initial captured on 2026-11-06: initial_max_data 15728640, stream data
6291456, 100 bidirectional and 103 unidirectional streams, idle 30000 ms.
A required QUIC ECH rejection is remembered for the next dial; the
socket that failed is not redialed in the same call.

## Signed MASQUE endpoint selection (CHG-2026-11-12-54)

The signed Chrome 157 MASQUE paths now use the selected profile's endpoint
recipe as well as its TLS and transport parameters. CONNECT-TCP and both
CONNECT-UDP paths build one endpoint for the pinned ID; its measured recipe
sets `grease_quic_bit=false` and a zero-length source connection ID. An
unsigned legacy path still uses Quinn's default endpoint. Unknown IDs,
non-Chrome backends, missing Chrome QUIC support and incomplete recipes
refuse before an endpoint binds a socket. The release catalog still contains
only Chrome 157. This local source check does not qualify Chrome 158 or prove
installed wire parity, no-leak behavior or exact-commit CI.

## Linux candidate capture isolation (CHG-2026-11-12-72)

A local Chrome 158 candidate attempt on Ubuntu reached TCP/H2/QUIC but failed
before a fetch POST HEADERS witness. A held private netlog from one diagnostic
showed an attempted background request to a public update host despite
`--disable-background-networking`; the log alone does not prove packet egress.
Both attempts and the diagnostic remain failed private evidence. The Linux
`--output-dir` and `--dns-sni-only` candidate paths now refuse before opening
the output directory or browser unless the process sees exactly one network
interface, `lo`, and check again before their completion marker. The next
reference run must use a fresh network namespace containing only loopback;
it must not change host routes or firewall state. The ordinary weekly refresh
path is separate and does not provide isolated candidate evidence.

The local fetch server now sends HTTP/2 SETTINGS and a bounded CORS/PNA
response so Chrome 158 can send its actual POST HEADERS. Synthetic server
exchange tests were RED before that source change and GREEN after it; 29
focused Python tests pass. One corrected Ubuntu run on exact source
`93f4f8c7` inside a fresh `unshare --net` namespace with only `lo` captured
Chrome for Testing `158.0.8127.18` IP TCP and QUIC Initial. Independent review
found that its netlog selector could accept an OPTIONS preflight as the POST;
the r3 H2 POST claim is withdrawn. A causal selector test was RED before the
repair and GREEN after exact method, authority, scheme, path, event type and
uniqueness checks. One fresh `candidate-ip-r5` on exact source `d123a38a` in
a new loopback-only namespace returned 2 for expected 157→158 drift and
recorded the actual local H2 POST HEADERS beside IP TCP and QUIC Initial.
All three r5 files are owner-private, and the candidate remains unqualified.
Its private candidate TOML SHA-256 is
`eac79d838a989e4bc7591973ff9b9f95942d321dd8b3da824ac6b9e5edc3eed6`,
matching separate macOS arm64 candidate bytes; this does not prove full wire
parity. Linux metadata remains `qualified=false` and explicitly lacks
DNS-SNI, completed H3 and D6. This
is not installed-product no-leak PASS or an enrolled second profile.
The separate Linux DNS-SNI mode now recognizes the official `chrome-linux64/chrome`
layout on amd64 after a causal RED→GREEN test. One exact isolated run on
`a1596636` wrote a private 1943-byte DNS-SNI ClientHello for
`aegis-profile-capture.invalid` with SHA-256
`b7072d86780173347cddb2af38812823937c1bb16429954c991d74baef97ab8e`.
Its metadata remains `qualified=false`; completed H3, D6 and installed wire
acceptance are still absent.

## Future signed QUIC catalog selection (CHG-2026-11-12-68)

The enrolled and MASQUE QUIC clients now use an authenticated catalog ID
with a complete transport recipe instead of requiring that the resolved
entry be the Chrome 157 pointer. The QUIC TLS builder retains that entry for
ciphers, groups, extensions and ALPN; the transport rewrite and endpoint
read the same entry. A signed incomplete recipe or ALPN mismatch refuses
before creating a usable crypto configuration. The embedded catalog still
contains only Chrome 157, so Chrome 158 remains unsupported. A synthetic
second-profile test exercises different TLS and QUIC bytes; its causal
RED/GREEN passed on Ubuntu amd64 at `5ddd589d`/`ae603069`. Four further
causal pairs covered Windows refusal, installed route preflight, direct TLS
downgrade and the public rustls builder. Final code `7225d732` passed
feature-on/off focused checks and workspace fmt. This source evidence still
requires review on the eventual combined commit. H3 one-RTT, D6,
installed switching and no-leak acceptance remain separate gates.
The Windows BIO adapter still implements only the Chrome 157 TLS profile;
it explicitly refuses any distinct signed catalog entry before its TLS
context is created. Windows multi-version TLS remains open.
On Linux, the installed browser-profile session rejects an incomplete
selected QUIC recipe during route-set admission, including when MASQUE is a
fallback route. This source gate is separate from field no-leak acceptance.
The direct legacy relay connector applies the same catalog/backend refusal
before using its TCP stream, so a signed identity cannot take its rustls or
feature-off downgrade path.
The shared rustls ClientConfig builder also refuses signed browser IDs for
direct callers, including MASQUE and enrolled routes.
The embedded catalog is append-only after its exact historical Chrome 157
entry. Parser and build-time guards pin slot zero's content ID so legacy
no-ID clients and issuer defaults cannot switch versions due to a reorder.
The exact causal source test on Ubuntu amd64 failed 0/1 at `28c44b48`
when a synthetic second entry occupied slot zero and passed 1/1 at
`9f1771f7` after the guard. Each run used a separate build target and
compiled the profile crate from its pinned source archive.

## Installed Linux two-version acceptance still required

After a second exact Chrome ID has independently qualified TLS, H2, QUIC H3
one-RTT, D6 and no-leak evidence, build one Linux artifact containing both
catalog entries, with the historical Chrome 157 entry first. Use two exact
public bundles and same-CA, signed ProfileTransition v2 statements. Keep
ingress stopped during each change and retain every failed receipt:

1. Install Chrome 157 from a clean host. Verify the public bundle, installed
   settings, protected pin and first TLS/H2/QUIC wire all name its exact ID.
2. Renew toward Chrome 158. The renewal request must still use the protected
   predecessor identity; only the authenticated response and exact successor
   bundle may commit the new digest and ID. Restart and verify every fixed
   primary and fallback route uses the successor recipe, or refuses before
   network output if its recipe or backend is unavailable.
3. Inject cuts before the response journal, after its durable write, and
   between pin and record updates. Check stopped-ingress recovery against the
   exact successor bundle, then reject a foreign bundle, altered signed ID,
   stale settings, unknown catalog ID and missing response without any dial.
4. Roll back only through a new signed reverse transition to the retained
   Chrome 157 bundle; a raw bundle/config copy must refuse. Restart and
   compare the restored exact TLS/H2/QUIC identity, protected pin and
   failover behavior. Run packet/DNS/SNI/no-leak checks across cold boot,
   switch, cut recovery and rollback, plus feature-off refusal and D6 gates.

This is an acceptance plan, not an executed installed result. The current
catalog has only Chrome 157 and no natural two-ID receipt exists.

## Integrated Chrome profile and D6 source (CHG-2026-11-12-73)

On merged source `23b9d6d9`, the Chrome catalog, Linux 158 candidate collector
and isolated D6 broker coexist. The combined inert Python set passed 139/139.
Independent source review found no merge regression: explicit signed D6 still
refuses before broker admission, and the D6 root harness source SHA pins still
match. The installed SFU caller currently uses the legacy Chrome 157 WebSocket
User-Agent helper; selected-profile propagation is a remaining source task.
Chrome 158 remains outside the release catalog. H3 one-RTT and D6 field proof,
installed two-ID switching/no-leak and exact-commit CI remain open.

## Future catalog completeness (CHG-2026-11-13-84)

`parse_catalog` now refuses any entry whose QUIC transport/endpoint recipe is incomplete before assigning its content ID. A version-only copy of Chrome 157 cannot inherit the exact legacy fallback. The synthetic future entry supplies every recipe field explicitly and is used only in tests; `EMBEDDED_PROFILES` still ships one Chrome 157 entry. Focused Ubuntu RED on `3b62dca5` failed as intended; source `f5297660` passed 23 Chrome-profile tests with one ignored, and independent review gave scoped SOURCE GO. Receipts and log hashes are in the change log. This is a structural gate, not Chrome 158 qualification or installed switch acceptance.

## Issuer admission for a signed successor ID (CHG-2026-11-13-91)

A CA-signed `ProfileTransition` version 2 is not enough to make an unqualified browser ID issuable. Ordinary issuer startup now requires its successor ID in the binary's release catalog after signature and same-CA binding checks. The causal old-source test failed on Ubuntu at the intended startup assertion. Recovery-only startup retains exact signed-journal completion after a downgrade, without accepting new exchanges; a separate interrupted-issuance case exercises that edge. The client still refuses the unqualified successor before network or identity mutation. The release catalog contains only Chrome 157; an installed 157→158→157 cycle remains blocked on native Chrome 158 qualification and separate installed acceptance.

## Recovery admission before durable replay (CHG-2026-11-13-86)

The Linux client now checks the signed successor's browser backend in read-only mode before replay of a pending renewal response. This prevents a local backend drift from changing the protected pin/record before a later refusal. Exact old-source Ubuntu `--bin aegis-client --features chrome-like-tls` test failed as intended; fixed `d73785b7` passed 1/1, independently reviewed for source scope. A first `--lib` invocation ran zero tests and is preserved as failed verification. Receipt hashes are in the change log. The fixture does not replace the installed two-ID cut/recovery/rollback/no-leak matrix.

CHG91 Ubuntu acceptance update: with the host's umask set to 077, old-source issuer startup failed the exact unsupported-successor assertion as intended. The guarded issuer passed 1/1, and the Linux client refused an unreleased Chrome 158 ID before network or identity mutation in 1/1. An independent source review gave scoped GO. Three earlier attempts were blocked at trusted-parent fixture setup by umask002 and remain as separate receipts; no production guard was relaxed. The recovery-only test covers a retained legacy pending issuance, not a real second-browser installed rollout.

## CHG-2026-11-13-96 — refuse inherited Chrome 157 future fields

The isolated refresh helper now requires one pinned Chrome executable to supply
both a DNS-SNI TCP ClientHello and a QUIC Initial transport-parameter payload
in the same local attempt. The two opaque TLS extension bodies in the template
must agree byte for byte between IP TCP and DNS-SNI ClientHellos; the future
candidate gets those own bytes. Required QUIC parameters 0x01, 0x04–0x09 and
0x0f must be present. Duplicate, malformed, unknown non-GREASE, unequal
stream-limit, and Initial-header/TP source-CID evidence is refused. Explicit
optional absence is retained. Private raw DNS-SNI and TP files are SHA-bound
to the completion marker, alongside the executable and source-template
digests; the template is checked again before the marker. Future plain
`--write` refuses; normal Chrome 157 refresh remains usable.

The sixteen QUIC decisions have these witnesses: `initial_max_data`=TP04,
`initial_max_stream_data`=equal TP05/06/07, `initial_max_streams_bidi`=TP08,
`initial_max_streams_uni`=TP09, `max_idle_timeout_ms`=TP01,
`max_datagram_frame_size`=TP20 or observed absence,
`google_connection_options`=TP3128 or observed absence,
`source_connection_id_length`=TP0f and matching Initial header SCID, and
`version_information`=TP11 presence. `apply` is a local enable switch;
`version_information_grease`, `grease_quic_bit`,
`retain_active_connection_id_limit`, `retain_min_ack_delay`,
`retain_google_initial_rtt`, and `max_ack_delay_present` are local recipe
choices inferred from TP11 contents or TP2ab2/0e/ff04de1b/3127/0b presence.
They are **not measured implementation parity**. If TP0b is present,
`max_ack_delay_ms` is parsed separately. Metadata names those inferred knobs.

This is source construction and synthetic refusal evidence only. Natural
Chrome 158 field capture, independent packet and one-executable review,
unknown-extension classification, H3/D6, installed endpoint wire parity,
signed 157→158→157/no-leak and exact CI remain open. The candidate stays
`qualified=false`; no Chrome 158 catalog or H3 release-gate change follows.

### CHG-2026-11-13-96b — complete known TP validation and capture tuple binding

Independent CHG96 review was NO-GO: accepted known QUIC parameters could contain
invalid values, a reserved GREASE parameter could repeat, an empty TLS extension
57 could precede a second copy, and Initial CRYPTO fragments could come from
different UDP source tuples with the same CIDs. Test-only code first reproduced
all ten parameter cases and both capture cases as 12 causal failures.

The future candidate parser now validates the exact integer encoding of every
accepted known integer parameter, including values that do not appear in the
16-field release recipe. It enforces the RFC 9000 bounds for 0x03 (at least
1200), 0x0a (at most 20), 0x0b (below 16384), 0x0e (at least 2), and 0x08/09
(at most 2^60); 0x0c is empty by RFC 9000, and 0x2ab2 is empty by RFC 9287.
Duplicate parameter IDs are rejected before skipping reserved 31*N+27
parameters. A single reserved parameter can still contain arbitrary bytes.
The TLS parser rejects a second extension 57 even when the first was empty.
One local QUIC Initial CRYPTO assembly requires matching CIDs and exact UDP
source IP/port for every authenticated fragment. The source tuple rule is a
local capture-custody bound; it does not claim that QUIC forbids rebinding.

The focused 22/22, existing isolated 17/17, DNS-SNI 12/12 and combined Chrome
Python 199/199 checks passed on Mac, with a positive RFC boundary fixture.
Detailed receipt paths and hashes are in the incident log. No natural browser,
Ubuntu, catalog admission, installed transition, H3/D6 parity or CI was
executed or accepted by this correction. `qualified=false` remains required.
Normative bounds: [RFC 9000 §§4.6, 18.1–18.2](https://www.rfc-editor.org/rfc/rfc9000.html)
and [RFC 9287 §3](https://www.rfc-editor.org/rfc/rfc9287.html).

### CHG-2026-11-13-100 — independent candidate content ID

`abc2cf6d` adds a public candidate-ID function that accepts a future profile
only with its own exact H2 preface fixture and complete QUIC recipe. A
synthetic second profile proves that its changed H2 bytes produce a new ID
without entering `EMBEDDED_PROFILES`; the signed Chrome 157 ID is unchanged.
The old library failed the new integration import as intended, and a separate
review gave scoped source GO. A three-file external test on Ubuntu against the
exact `09fe1e56` test-built RLIB passed 3/3; production non-test linking still
needs exact Cargo/CI. This enables validation of a future measured candidate, not Chrome 158
release admission or installed switching.

### CHG-2026-11-13-105 — one Linux Chrome 158 candidate

The corrected helper ran once on Ubuntu .134 against pinned Chrome for Testing
158.0.8127.18 in a loopback-only namespace. It wrote a separate private
candidate with one executable supplying IP TCP, DNS-SNI TCP, H2 POST and QUIC
transport-parameter observations; all five files and the completion marker
passed hash/mode/owner checks, with zero actors left. Its H2 preface matched
the Chrome 157 fixture byte for byte. The public candidate-ID API validated
the new TOML against that fixture and produced
`chrome-158.0.8127.18-57c9d9104336d60023a489f5d3f46cd528c3fd4a2927e870f9a22a6585209f5b`;
the release catalog still refuses it. Exact private receipt hashes are in the
change log. The helper did not retain independent IP/QUIC pcap or complete
browser process provenance. H3/D6/installed acceptance remains open and
`qualified=false` is unchanged.

The next source batch `38174859..52e2a6d1` adds bounded raw L4/process
records and an independent loopback pcap attestor, without admitting a second
catalog entry or running another browser. Its Mac inert tests and 210 combined
Chrome Python checks passed, but independent source review returned NO-GO for
another field attempt: the attestor did not rehash the candidate TOML/H2/
DNS-SNI/QUIC files and pin their directory identity, did not prove closure
of detached Chrome children, and did not check a short final write. It also
asked for exact TCP/QUIC flow attribution, verified tcpdump UID and a
loopback/sysfs preflight. These are source/evidence defects under repair, not
accepted Chrome 158 wire evidence. A causal RED/GREEN and repeat independent
review must precede the second browser capture; `qualified=false`, the
Chrome157-only release catalog and installed 157→158→157 gate remain.

### CHG-2026-11-13-107 — installed ingress binding hardening

The last installed pre-broker check now refuses a configured signed Chrome
ID when no authenticated `BrowserProfileSession` reached that ingress. A
causal exact-function Rust test failed 1/2 before `1baa7c8c` and passed 2/2
after it; independent review gave scoped SOURCE GO. This closes one missing
binding guard only. TLS/H2/QUIC already carry the signed selection, while
the release catalog still admits only Chrome157. Signed D6/SFU selection,
Chrome158 fixtures, installed switch/rollback, VP8/libvpx packaging, full
feature-on Cargo and no-leak remain open.

### CHG-2026-11-13-105b–105d — second candidate field source and pre-actor refusal

The extended Linux field collector now holds candidate files under root custody,
uses a transient numeric UID and independent cgroup watchdog, checks exact
loopback pcap packet multisets and source tuples, and pins the live `tcpdump`
image. Causal old-source failures, 223/223 combined Chrome checks and two
independent scoped source reviews precede any browser run; details and hashes
are in the change log. The second fresh r2 source stage and 10/10 host pin
preflight passed, but an isolated-netns check refused before browser, capture
or cgroup: `tcpdump -L -i lo` advertised EN10MB on stderr while the runner
checked stdout. The r2 stage and failure remain. Commit `9a789caf` captures
both bounded output streams and still requires exact EN10MB. Its causal RED,
focused GREEN and 238/238 combined Chrome suite passed; independent review
and a fresh r3 stage are pending. The original candidate ID remains
`qualified=false`; raw independent packet/process proof, H3/D6, signed
installed 157→158→157/no-leak and exact CI remain OPEN.

The subsequent independent read-only review gave scoped SOURCE GO for one
fresh r3 source stage and unqualified field capture after host preflight;
r2 may not be reused. This does not qualify Chrome158.

### CHG-2026-11-13-105e — r3 packet-proof refusal

One exact fresh r3 Chrome158 capture after pinned host preflight left eight
root-held candidate files and a 102,605-byte loopback pcap, with no remaining
Chrome/tcpdump actor or cgroup. The independent packet attestor refused
`pcap packet escaped expected loopback IPv4`; its field result remains
`qualified=false`. The complete 20-file SHA/mode closure manifest, failed
result and earlier r1/r2 data are retained (hashes in the change log).
An independent header-only audit is locating the exact violating condition.
No second r3 run or new browser capture is planned before a causal test and
review; a new offline attestation of immutable r3 evidence is preferred if
possible. H3/D6, installed switch/no-leak and release admission stay OPEN.

Independent header-only audit located the exact refusal: of 735 complete
Ethernet/IPv4 frames, 81 TCP and 6 UDP use exact 127.0.0.1 peers, while
648 local DNS-stub UDP requests go from 127.0.0.1 to 127.0.0.53:53. There
were no external, truncated, fragmented, non-IPv4 or bad-padding packets.
The broad capture filter included local DNS, but the attestor required both
addresses to be 127.0.0.1. Original r3 remains NO-GO. A separate strict
offline reanalysis of the immutable r3 evidence can classify those exact DNS
packets and keep selected TCP/QUIC payload/tuple proof, after causal tests
and independent source/result review. It must retain `qualified=false` and
must not alter the r3 failure or assert installed no-leak/H3/D6.

Source `b0413053` added the narrow DNS-stub packet class and a separate
r3-specific offline verifier; causal DNS RED and 238/238 Chrome local checks
passed. Independent review returned SOURCE NO-GO before any Ubuntu run:
the new root-run verifier and imported parser lacked an immutable root-owned
entrypoint/pin, and the closure check omitted saved/fs UID and all GID slots.
These require causal tests, correction and re-review. Original r3 evidence
and `qualified=false` remain unchanged.

### CHG-2026-11-13-105g–105h — sealed r3 offline witness

The strict parser now checks one complete bounded DNS question, including
the 255-byte name limit, QTYPE and class; the protected launcher checks
exact source/tool and original-r3 hashes before and after a clean pinned
Python execution. Old-code causal RED, corrected 246/246 Chrome tests and
independent source/stage GO preceded one Ubuntu offline run. Its independent
post-run audit accepted only a separate `qualified=false` packet witness:
735 complete packets, selected TCP ClientHello 1, QUIC Initial datagrams 2,
local DNS-stub queries 648. The root0600 evidence SHA-256 is
`23dca532384854d344ac7b0c9efc884fb5b7f9327a853d279f3375750a947006`;
all original 19 r3 hashes and its refused result remain unchanged. The
offline witness cannot recheck the ended live namespace, so r3 field NO-GO,
Chrome158 catalog admission, H3/D6, installed 157→158→157/no-leak and
exact final CI remain OPEN. Full receipt and source hashes are in the
change log.

### CHG-2026-11-13-105i — r4 preflight source only

The fresh r4 preflight and protected launcher at `daecd71b` pin six capture source files, the strict DNS attestor, selected prior r3 refusal and separate offline witness. They reject unexpected source-tree entries, active transient identities, actors, cgroup child, held shared lock, stale r4 output and insufficient disk. Causal old roster RED, corrected 4/4, combined Chrome 254/254 and independent scoped source review passed. An eight-file archive was SHA-verified in a private unprivileged Ubuntu directory. Root stage, host preflight and browser capture have not run; original r3 remains field NO-GO. See the change log for exact hashes.

### CHG-2026-11-13-105j — r4 live unqualified field packet witness

One new r4 browser capture passed protected stage and read-only preflight checks, ran in a loopback-only namespace, and returned rc0. The independent post-run audit accepted 8/8 root-held candidate files and a 102,815-byte pcap containing 736 complete records: one selected TCP ClientHello, two QUIC Initial datagrams and 648 exact local DNS-stub queries. Its attestor ran in the live namespace with pinned executable, process and capture provenance; tcpdump exited without loss and the watchdog reported clean closure. No Chrome/UID62081, cgroup, mount or shared-lock residue remained; original r3 refusal and separate offline witness stayed unchanged. The result is `field_evidence_written_unqualified` with `qualified=false`: it is a field packet witness, not full Chrome158 profile qualification or catalog entry. Independent wire/profile comparison, H3 one-RTT, D6 media and installed 157→158→157/no-leak acceptance remain OPEN. Exact receipt hashes are in the change log.

### CHG-2026-11-13-105k — complete known extension classification for future candidates

The future capture constructor now refuses an unmodelled non-GREASE TLS
extension in its TCP, DNS-SNI TCP or QUIC ClientHello, and requires shared
opaque extension bodies to agree across those three paths. Four old-source
refusal checks failed, and 43 related checks passed after the correction.
An offline replay of the sealed Chrome 158 r4 files parsed 19 TCP extensions
and 12 QUIC extensions from two Initial datagrams; the new guard accepted
that exact known set and reproduced the candidate TOML byte-for-byte.
Original r4 receipts and `qualified=false` are unchanged. This does not
resolve inherited unmeasured fields, completed H3/D6, installed switching
and no-leak, independent release acceptance or exact CI. Exact hashes are
in the change log.

### CHG-2026-11-13-138 — actor-free Chrome 158 H2 r2 stage

The root-owned Ubuntu stage contains the exact official Chrome 158 ZIP, extracted executable and all pinned H2 helpers/tools. Independent read-only audit matched its 322 entries and the 12-entry source set with exact hashes, modes and owners; the root-private stage receipt SHA-256 is `07224f7aff8c241df1c5cc14086476cc8e8cabaf8d5e6c6fad25ef2df910a935`. A first read-only audit used the wrong expected owner for empty role directories and its failed receipt is retained; corrected audit passed with no actor or residue. A one-shot wrapper, fresh protected preflight and independent command review still block a field run. No observed H2 wire header order, second release ID or installed switch is claimed.

### CHG-2026-11-13-141 — one H2 actor-free preflight, field still held

The SHA-pinned one-shot H2 r2 wrapper passed 12 local tests and independent
source/command review for actor-free staging. A first stage request refused on
the shared lock before creating protected files; its unique receipt remains.
The fresh root0444 wrapper stage and one `--preflight-only` command passed with
root-private receipt SHA `bbc60cc0…`, `qualified=false`, `actor_started=false`.
Independent audit rehashed all 334 source/stage entries and found no role,
cgroup, mount, FD or lock residue. An exact protected `--execute` command with
external timeout and independent rollback is still required before one H2
field diagnostic; this is no wire or release evidence.
### CHG-2026-11-14-329 — outer TLS callback ownership

The isolated `aegis-core` change on base `d42f5694` moves the boxed verifier state before the SSL owner in setup, so an error after ex_data attachment frees SSL before the state. Certificate callback writes use interior mutability through a shared state pointer. A feature-enabled old-source test failed on the reversed drop order; the corrected error and normal paths passed, with focused tests 4/4 and strict Clippy passing. Source comparison found the SSL call roster and Chrome 157 profile file unchanged. It does not qualify a new Chrome profile, prove a live wire match or close installed no-leak/CI acceptance. Receipt identities and the preserved zero-test NO_RUN are in the change log.

CHG-2026-11-14-330 combined C-06/F57 source uses the same Chrome 157 profile
bytes and SSL call order. Two newly merged F57 ownership tests first failed
before their assertions because the minimal test transport block lacked the
required source CID. The test helper now uses the complete enrolled Quinn
fixture; focused 2/2, full feature-enabled QUIC 90/90, C-06 outer TLS 4/4,
strict Clippy and fmt passed. This neither admits Chrome 158 nor establishes
live QUIC/TLS parity, installed no-leak, Miri or exact-source CI.

CHG-2026-11-15-QUIC-TP-FIXTURE: the `chrome_quic_clienthello` suite had kept
the old one-parameter transport block, so every session start was refused for
the missing source CID (1/5 on rc1 `89be9539`). Three live Chrome for Testing
157.0.8103.38 Initials, captured on mac-builder with the refresh helper's
`capture_quic()`, all send an empty `initial_source_connection_id` with an
empty header SCID, one GREASE parameter, and the non-GREASE set `0x01`,
`0x03`, `0x04`–`0x09`, `0x0f`, `0x11`, `0x20`, `0x3128` in a different order
each time. The product matches that set byte for byte, apart from the random
`version_information` GREASE label. The suite now starts from the enrolled
Quinn block and compares its transport parameters with the raw captured
bodies (test-only `36683917`, RED 1/5 → GREEN 7/7 on mac-builder, four product
mutants caught). This is not a Linux run, an exact-SHA CI result, a completed
HTTP/3 comparison or evidence for `0x3127`.

### CHG-2026-11-16-MIMICRY-TLS-FINISH — pinned-source Chrome 157 wire model

The wire-v1 verifier now applies the source model `chrome157-direct1250-chaos-v1`
(chromium `a733b5af`, BoringSSL `5b83e5d1`, QUICHE `541aa2a7`; read-only receipt
`chromium157-src-receipt-20261116`). The team implemented the ECH and constructive
chaos families; the other author finished the work after that lane stopped. Tolerances are finite source sets:
ECH GREASE payload {144,176,208,240} (extension {186,218,250,282}), one GREASE
transport parameter (id ≡ 27 mod 31, 0..15 bytes) and one GREASE version, the
QUICHE transport-parameter permutation, source default values, 0x3128 `ORIG`
or the measured Finch `ORIGNOIP`, 0x3127 only for a source RTT branch (absent
for a fresh direct capture), and the client Initial chaos protector at 1250
bytes. The long header and every other field stay strict. A profile that
contradicts the source randomization facts refuses. The macOS extension also
refuses a signed finite fetch route before the legacy web-response POST, and
an idle-stream WINDOW_UPDATE is refused. These are synthetic source checks
plus focused/full NE tests on mac-builder. No new browser capture, installed
parity, no-leak or exact CI result follows. See the change log and
runbook.
