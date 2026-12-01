# Owned WebRTC native transport

## 10 November 2026 — relay → LiveKit TLS requirements

The relay's WSS connection uses the shared Chrome outer-TLS backend. The
LiveKit WSS terminator must support **TLS 1.3** and a **non-Ed25519 leaf key**
(for example ECDSA P-256 or RSA with a Chrome-offered signature scheme).
Ed25519 is deliberately absent from the Chrome signature-algorithm offer;
installing an Ed25519 leaf or a TLS-1.2-only terminator will not work. There
is no fallback that changes the Chrome offer or disables authentication.
The configured private CA and exact DNS authority must validate before any
bearer is written. An optional numeric dial address does not replace SNI/name
verification. The existing five-second dial/handshake bounds remain in force.

Relay failures use `BootstrapError::RelayTls`, displayed as
`sfu_relay_tls_failed: <reason>`: `dial_timeout`, `dial_failed`,
`handshake_timeout`, `certificate_name_ca_or_validity_rejected`,
`tls_version_or_signature_incompatible`, `peer_tls_alert`,
`handshake_transport_failed`, or `handshake_rejected`. These are static
diagnostics, not endpoint, token, certificate contents or backend error text.
An alert can hide the peer's precise version/signature refusal; check the WSS
terminator configuration without relaxing TLS policy.

## 2 November 2026 — unified D1–D6 source candidate

Source `2160ab21` fast-forwards the owned Linux+D4–D6 union after merging
the author's D1/D2/D3 line. The merge parent `a19c92ac` includes D1/D2. The
source-only independent review of `9c667215` checked the 16 mixed paths,
including D3 failover ticket and D4 per-channel credential/ECH isolation,
the TCP-only signed FrontedH2 datagram boundary, and combined H2 response
trailers plus receive-window policy. The child `2160ab21` changes only a
positive SFU test fixture to satisfy the previously added strict local ICE
preflight. Filtered source manifest SHA-256
`1cd5010d8dd273feda0816f55ace8cdb96999dccd76b6d7cce143d8b7e02766a`
is retained in private permanent text evidence. Exact Rust 1.97.1 workspace
format passed; local Cloudflare fake-API controls passed 6/6, and local SFU
fixture controls passed 12/12. An earlier full SFU-control attempt failed
one stale positive fixture and a sandbox loopback bind; both are retained,
and the corrected fixture suite passed with authorized local loopback.

The combined source has no Rust compile, installed artifact, real Cloudflare
deployment, successful LiveKit media session, restricted-network result or
exact-final CI. Earlier SFU R8/R9 failures remain failures. Native media,
package notices/SBOM and installed leak checks remain open.

The source-only Alma build batch for default D4/D5 client/server plus
`chrome-like-tls` is specified in the archived `scripts/qa/b08-alma-native-build.md`
(see `docs/operations/evidence-archive.md`).
It targets the reviewed coldboot union `5b477fe7`, retaining the old executable bytes before
reusing its compiler cache, and requires offline strict Clippy before release.
The old Alma cache has a different lockfile; no build or ABI claim follows
from its presence. Source preparation did not itself establish a build.

The first guarded Alma attempt failed at Clippy before compilation because
`rustup run 1.97.1` named a toolchain absent on that host. It left no release
binary or installed result. A source successor selects the exact installed
`stable-x86_64-unknown-linux-gnu` toolchain only with launcher/binary SHA and
full 1.97.1 release/host checks. The
unique failed attempt, old ELF backup and stopped/swap-off closure are retained.

R3 selected the exact toolchain but the offline cache refused locked `libc
0.2.190` before compilation. A full 436-package public-registry lock audit
found 242 archives missing, with zero existing checksum mismatch. The bounded
public-cache hydration operator is source only; it requires a target-filtered
fetch, actual offline all-features metadata and exact selected archive/index
checks before one later compiler attempt. No installed or media result follows.


## Acceptance boundary

Native media support is an optional source feature. Unit tests and protocol fixtures do not establish installed, multi-device, or target-network acceptance. Private lab execution ledgers are distributed separately. See [the protocol guide](../operator-guides/protocols-and-transports.md) for the public transport boundary.
