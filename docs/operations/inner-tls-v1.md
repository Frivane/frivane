# Inner TLS: first implementation in the source code

The current contract was refined on 11 October 2026. The snapshot of the first
version from 10–11 September is kept separately below; the statement "not
included in RC18" applies only to that historical candidate.

## Current profile and limits of the evidence

The source H2-only profile with `inner_tls` uses TCP `["grpc_stream"]`, UDP
`[]` or `["grpc_datagram"]`, an explicit outer CA and a non-zero connect
timeout. This is not the full current set of signed routes: enrolled QUIC and
other explicit carrier roles are implemented in source, and own-server QUIC may
precede H2. The backend TLS is determined by the profile and the build, not by
the mere presence of `inner_tls`. The shared token and native Direct/Auto do
not become a way around authentication
(B-06, B-07,
B-08). The regular H2 enrolled carrier uses the
fixed path `/tunnel.v1.Channel/Connect`; legacy gRPC pools do not apply to it.
The separate opt-in [HTTPS bridge](https-bridge.md) uses an explicitly agreed
route and keeps the internal device authentication.

The outer `outer-ca.pem` of the public profile authenticates the HTTPS
endpoint (with a CDN, the public edge), `inner-ca.pem` authenticates the
internal relay, and `device-ca.pem` the issuer of device certificates.
Cloudflare Origin CA belongs to edge→origin and does not replace the client's
trust in the edge. When `inner_tls` is on, the server does not accept legacy
shared-token authentication. The historical CDN acceptance of legacy
`grpc_stream` is not an acceptance of the enrolled profile through a real CDN;
for a new candidate this boundary remains separate.

The explicit [ECH of the public profile](../transports/public-profile-ech.md)
and online enrollment are implemented in the
source contract. Required ECH must be accepted without a cleartext/GREASE
fallback; the single backend must not be inferred from the word ECH — the
effective stack of a specific profile/build is needed
(B-07). Configuration delivery, issuer/registry
readiness, policy publication and application, renewal/revocation across the
whole pool and the installed lifecycle each require their own evidence. ECH adds
no DNS discovery and does not promise access through an IP/domain allowlist or
resistance to general DPI.

The current source contract of [private policy delivery over
SSH](device-policy-ssh-pull.md) describes refresh authority, pinned pull and
durable application of a generation on relays, including the [separate
authority UID](device-policy-ssh-pull.md#separate-enrollment-authority-uid).
Explicit relay pools v4
and online enrollment
complement this contract. The existence of code and instructions does not mean
that SSH/timer, the issuer, fleet-wide policy acknowledgement or the native
lifecycle are already accepted.

The current admission limits distinguish new handshakes from established
sessions: by default 128 handshakes and 1024 sessions globally, 16 handshakes
and 128 sessions per peer; the limits are configurable. The number 128 in the
historical snapshot below is not the current global limit of established
connections.

Key exchange (since 8 November 2026, task 39): the device inner TLS and the
enrollment TLS prefer hybrid post-quantum X25519MLKEM768 (0x11ec), then X25519;
the ciphers are unchanged (ChaCha20-Poly1305, then AES-128-GCM), and signature
verification keeps the previous classical set (ECDSA P-256/P-384, Ed25519,
RSA). A device or relay/authority without ML-KEM negotiates X25519 without
HelloRetryRequest: the client puts both shares into the ClientHello. The
provider is set explicitly (`aegis_core::tls_provider::inner`, aws-lc-rs) and
does not depend on the process default provider. The relay's outer TLS, its
QUIC, the authority's outer TLS and the relay's TLS clients (enrollment
forwarding, SFU bootstrap) use `aegis_core::tls_provider::relay` with the
groups X25519MLKEM768, X25519, P-256, P-384; the ClientHello of clients
(Chrome-class and rustls) does not change.

The refinement relies on the configuration, the renderer and the saved contract
metadata. The protected gRPC implementation/native tests, Audit15 and the
live/CDN acceptance were not independently re-checked in this documentation
reconciliation. The dated PASS results below remain the results of their
original checks, not of a new run.

## Historical snapshot of the first version, 10–11 September 2026

Status of that snapshot: **SOURCE / LOCAL TESTS; NOT INCLUDED IN RC18**.
All subsections below, to the end of the document, belong to this dated
snapshot. Its "not yet" and the plans for the next stages do not describe the
current state of the sources; for that, use the current section above and the
related procedures.

TCP and UDP over HTTP/2/gRPC → inner TLS 1.3 with device authentication →
relay → destination are implemented. The code is in
`aegis-core/src/secure_channel/`, `aegis-client/src/relay/secure.rs` and
`aegis-server/src/session/secure.rs`. The implementation and the checks are
written in Rust. This is the first stage of the project (archived:
`docs/archive/checkpoints/SECURE-TRANSPORT-DESIGN-2026-09-09.md`), not the
completion of the whole project or a stable release.

### Properties implemented in the 10–11 September snapshot

- Inner trust is set by a separate CA and a check of the relay name. System and
  external CDN roots are not added to it automatically.
- Inner TLS 1.3 only, X25519, ChaCha20-Poly1305 or AES-128-GCM. The provider is
  set explicitly; the priority is currently fixed, and there is no automatic
  cipher choice by CPU performance yet.
- The server requires a client certificate and additionally checks the SHA-256
  of its DER representation against a static list or an updatable device
  registry. The device's private key is not transmitted. The shared
  `auth_token` is not used on this path.
- The destination address and the whole application stream are carried inside
  the inner TLS. User bytes are sent after the protected confirmation of the
  open.
- 0-RTT, session resumption and session key export are disabled. The
  `SSLKEYLOGFILE` setting does not enable key export for the new path,
  including the outer TLS.
- The size of a gRPC message, of a control request, and of certificate and key
  files is limited. On Unix, files are opened without following a final
  symlink; the owner is root or the service user, and group/other write is
  forbidden. A private key accessible to group/other users is rejected.
- On the server the global limit is 128 new protected channels at the same
  time. There is a connection establishment deadline and a timeout for the
  absence of application activity.
- When inner TLS is on, the regular TLS/MASQUE helpers also reject the call:
  bypassing the upper scheduler does not open the old channel. On the server,
  enabling `inner_tls` disables shared-token authentication on all old paths.
- UDP is carried inside TLS with datagram boundaries preserved, including an
  empty datagram; the maximum length is 65 507 bytes. A retry after the payload
  write has begun is forbidden. A lost reply does not cause the same request
  to be sent to a backup relay.
- The registry closes already running TCP/UDP channels after a certificate is
  revoked or replaced. A corrupted, unavailable or stale registry denies
  access.

### Preconditions in the 10–11 September snapshot

Both sides must be built from the new source code. The signed RC18 does not
understand this setting. Separate certificates and private keys of the
server/device and trusted CAs, prepared in advance, are required. [Device
enrollment](device-enrollment-v1.md) supports local key/CSR creation, a
one-time invitation, issuance, renewal and revocation through the operator CLI.
At the date of this snapshot there was no automatic network wizard and no
distribution of the registry to all relay servers yet. The device key must be
created on the device itself; sending a certificate request to the server and
issuing the certificate require an authenticated procedure. Test keys from
temporary test directories are not working keys.

Client configuration of the first stage:

```toml
mode = "relay"

[ingress]
primary = "socks5"

[relay]
server = "relay.example.net:443"
server_name = "relay.example.net"
auth_token = ""  # A field of the old configuration scheme; the new path does not send it.
ca_cert = "outer-trust.pem"
transport_priority = ["grpc_stream"]
udp_transport_priority = ["grpc_datagram"]
tls_backend = "rustls"
wire_mimicry_mode = "disabled"
connect_timeout_ms = 10000

[relay.inner_tls]
server_name = "inner.example.net"
server_ca = "inner-ca.pem"
cert = "device.pem"
key = "device.key"
```

`outer-trust.pem` authenticates the outer HTTPS endpoint; `inner-ca.pem`
authenticates our inner server. These are different trust boundaries. The
outer path of the new version also requires TLS 1.3 and ALPN `h2`. Explicit
outer trust prevents a repeated blocking search for system CAs during an
asynchronous connection. Local configuration/key files are loaded
synchronously; the network establishment deadline starts after they are
loaded. The paths of certificates and keys of the new mode, including the outer
CA, are resolved relative to the client configuration file.

Server addition to the existing configuration:

```toml
[transport.inner_tls]
cert = "inner-server.pem"
key = "inner-server.key"
client_ca = "device-ca.pem"
allowed_client_sha256 = ["REPLACE_WITH_DEVICE_CERTIFICATE_DER_SHA256"]
handshake_timeout_ms = 5000
# idle_timeout_ms = 7500000
```

For TCP the server waits 125 minutes without data by default. The five extra
minutes let an application return to the same connection after two hours.
Values of 1–86 400 000 ms are allowed. An explicit old value stays in effect.
After one direction closes, the other can still carry data, but its pause is
limited to five minutes or to a smaller configured timeout. For UDP, values
up to 3 600 000 ms work as before. With a larger value or without the key,
UDP keeps a five-minute wait.

System TCP keepalive on the egress side and on the outer TCP connection checks
that the peer is reachable after 45 seconds of silence. Transport probes do
not extend the data wait. An open stream keeps the H2 connection in the pool.
QUIC uses Quinn's standard keepalive. There are no new periodic messages
inside the tunnel. The destination server and an intermediate proxy can
close the connection earlier.

Replace `REPLACE_WITH_DEVICE_CERTIFICATE_DER_SHA256` with the real fingerprint of
the allowed certificate: 64 hexadecimal characters. The fingerprint of the PEM
text or of the public key does not fit. The list cannot be empty, contain
duplicates or hold more than 4096 certificates. Wrong certificates, keys and
list prevent the server from starting before the network listeners are opened.
The server resolves the relative paths of these files relative to its own TOML.

The existing settings of the outer TLS, addresses, egress policy and limits are
kept. With `inner_tls`, the shared `auth_token` can be removed, and
`legacy_auth_tokens` must be empty. Such an origin accepts only an individually
authenticated new channel. An old client needs a separate legacy origin for the
period of an explicitly planned migration; the new client does not switch to
it. The legacy protocol itself does not get whole-stream protection or a fix
for replays from this change.

### Limits of the first version on 10–11 September

| Area | State on 10–11 September 2026 |
| --- | --- |
| SOCKS TCP over gRPC | Implemented and checked locally |
| TLS 1.2 / client without a certificate / foreign inner trust | Refused |
| UDP over gRPC | A single request, a persistent stream and a SOCKS UDP association are implemented; boundaries and the retry ban are checked |
| Linux wide ingress | The configuration is accepted with the new TCP/UDP channel; native full-wide acceptance of the new candidate remains open |
| MASQUE, WebSocket, Direct/Auto | Forbidden for a client with `inner_tls`; no weakening fallback |
| Switching endpoints on error | Allowed on a typed refusal/timeout of TCP before the connection is established. After TCP, on a TLS, open or data error — stop; a retry only through the same mandatory protected protocol |
| Device revocation | Static list — at startup; dynamic registry — live revocation/rotation with closing of existing TCP/UDP channels. Distribution and reconciliation across the whole pool still need separate acceptance |
| Idle channel | Closed by `idle_timeout_ms`, including an unfinished half-close; instant detection of all cancellations of an individual H2 request is not claimed |
| Storage and diagnostics | An explicit key backend, migration without a neighboring duplicate and private logs by default were added. This is not full disk encryption; see the related procedures |
| ECH and metadata protection | Not added |
| Full transport adaptation | Not added; a switch to an available endpoint before the handshake and a ban on weakening protection are implemented |
| Linux VPS / signed candidate / real CDN | This implementation has not yet passed separate acceptance |

The HTTP route `/tunnel.v1.Channel/Connect`, addresses, timing and volumes
remain metadata. The browser profiles of the previous transport do not apply to
the new carrier and must not appear in its evidence as applied. The relay still
sees destinations and open application protocols. A local check of content
hiding is not proof of unrecognizability.

### Checks of 10 September

Environment: Darwin arm64, Rust 1.97.1. This is not a check of Linux ARM64 or
Raspberry Pi. All test keys are synthetic; external VPS and public mirrors were
not changed. The commands, results and SHA-256 of the changed sources are kept
in the check record
(`evidence-archive/security/2026-09-10/inner-tls-v1/summary.json`). The four
test logs keep Cargo's original trailing blank line; for these exact files an
exception is set for the blank-at-EOF check only.

| Check | Result |
| --- | --- |
| Nine new checks of the cryptographic module | PASS |
| Five client integration/policy checks | PASS |
| All 231 core unit tests, including the nine new ones | PASS |
| 51 existing relay dispatcher checks | PASS |
| Clippy, three affected packages, all targets, `-D warnings` | PASS on the standard feature set |

Checked: a stream of 4 350 000 bytes through an observable lab carrier, and the
absence in it of the control content and destination; 3 840 000 bytes through
the real client and server HTTP/2 handlers with an exact SHA-256 match after a
TCP refusal of the first endpoint; a reply after half-close; wrong trust, a
missing certificate, TLS 1.2, a non-allowed certificate, a mismatched
configuration, timeouts, truncated messages, key file permissions and the
absence of a switch to the backup endpoint after an inner authentication
error. Content substitution on a real CDN, a full independent cryptographic
audit and fleet-wide revocation are not confirmed by these checks.

The first integration check failed because of the blocking search for system
CAs in the old outer TLS helper. The new path uses an explicit outer CA; after
the fix the exchange finished within the original limit, without raising the
timeouts. An endpoint-order error in the negative test configuration was also
fixed; the final check does reach the certificate error of the primary
endpoint and confirms that no connection to the backup is made.

### Changes and checks of 11 September

The client handlers pass seven inner TLS integration checks, including TCP
failover, accuracy of a large stream, empty/multiple UDP datagrams and the ban
on retry after a lost reply. Seven server checks cover the authentication
limiter, refusal of the old protocol and live revocation/rotation of real TCP
and UDP. Linux ARM64 `cargo check --all-features --tests` passes in a local
container; the execution of Linux tests is accounted for separately in the new
register (archived: `docs/audit/security-remediation-2026-09-11.md`).

In the macOS UDP test the maximum payload is limited to 8192 bytes because of
the system `net.inet.udp.maxdgram=9216`; on Linux the same test sends 60 000
bytes. An independent framer check passes 60 000 bytes through a channel of
capacity three bytes on both platforms. The system limit was not changed.

The next stages are the enrollment install wizard, distribution of trust and
the registry to the pool, issuing a signed candidate, a real CDN check, a full
Linux wide lifecycle and a restricted network. [Private
diagnostics](private-diagnostics.md) and [explicit key
storage](state-key-storage.md) are applied, but their deployment also needs a
check of the new candidate. The main plan (archived:
`docs/archive/checkpoints/PLAN.md`) keeps the stable NO-GO.
