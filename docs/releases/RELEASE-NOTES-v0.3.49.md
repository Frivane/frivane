# AEGIS v0.3.49

> **Editorial correction — 11 October 2026:** Unreleased candidate notes, superseded by the [0.3.50 snapshot](../RELEASE-NOTES-0.3.50.md). “Ships here” below describes intended candidate contents, not publication or acceptance. Current scope belongs to [README](../../README.md#readiness).

Thirteen commits since **v0.3.47**, the last release that actually reached
`aegis-release`. Note that **v0.3.48 was never published**: the tag exists, but
no build ever ran for it, so everything it carried ships here for the first
time.

## Headline: QUIC no longer announces itself

AEGIS presented a Chrome ClientHello on its TCP transports while every
QUIC/MASQUE handshake announced **rustls** — a one-bit tell for any DPI that
inspects ClientHellos.

`aegis-quic-boring` closes that: a quinn crypto provider backed by
AWS-LC/BoringSSL, wired into all three MASQUE entry points. Its hello was
verified against a **live Chrome 150**, measured by pointing the browser at a
local UDP socket and decrypting its Initial packets with the RFC 9001 keys — no
packet capture, no root. Two independent captures agree:

```
q13i0310h3_55b375c5d22e_653d80c3fe9d   (IP origin, no SNI)
q13d0311h3_55b375c5d22e_653d80c3fe9d   (hostname origin)
```

…plus identical raw cipher list, supported groups, signature algorithms and
extension set. The measurement corrected three assumptions that would otherwise
have shipped as a near-miss:

- Chrome sends neither `status_request` nor `signed_certificate_timestamp` on
  QUIC, though it does on TCP;
- its QUIC sigalg list ends with `rsa_pkcs1_sha1`;
- it does **not** GREASE its QUIC ClientHello at all. JA4 filters GREASE, so
  this one hid behind a matching JA4 while a byte-level classifier would have
  seen it immediately.

Built into release binaries via the new `chrome-like-quic` feature; a build
without it still connects, with the previous rustls fingerprint.

## New: `aegis-geneva`

Geneva-style evolvable packet-manipulation strategies — a strategy DSL, a
packet-action engine, censor models, and an offline genetic trainer. The crate
is **I/O-free by construction** (no sockets, no files), so it cannot move
traffic; nothing here is wired into the client yet, and that is deliberate.

Honest limit, stated in the crate's own tests: the trainer solves a per-packet
censor but does **not** yet assemble a complete evasion against one that
reassembles the stream exactly like the server.

## Fixes

- **Raspberry Pi / gateway-tproxy** — the installer wrote a rollout profile and
  fwmark the client rejects for `linux_tproxy`, so the transparent listener
  never bound and downstream capture was silently dead. Also
  `route_localnet`/`rp_filter` handling, nft-safe NAT, and an nft-tproxy
  preflight.
- **Release delivery on aarch64** — packaging scripts named artifacts from
  `uname -m` (`arm64` on Apple Silicon) while the manifest builder used
  `std::env::consts::ARCH` (`aarch64`), so delivery died before writing a
  manifest on any aarch64 builder. All build and contract scripts now share one
  normaliser, and a contract enforces it.
- **RPM spec** no longer lists the package config twice.

## CI

CI had been red since 2026-07-08. The cause was a contract asserting a literal
manifest URL that the arch-aware installer stopped emitting; `grep -Fq` fails
silently, so the step died with a bare `exit 1` and nothing to read.

Alongside it, 26 end-to-end tests could not start the client at all on any
machine with a real AEGIS install — their configs pointed at the operator's own
encrypted `~/.cache/aegis/state.json`. Two port races were also fixed, and the
test harness now keeps the client's stderr instead of discarding it, so a dead
client reports its reason rather than an unexplained connection reset.

Workspace: **887 tests passing**.

## Known issues

- A residual e2e flake (`read greeting: Connection reset by peer`) appeared
  roughly once in ten full-workspace runs during this work. It did not
  reproduce in the last 18 consecutive runs, so it is not fixed so much as
  rare — but it now arrives with the client's own stderr attached.
- Two contracts (`test-release-bundle-contract`,
  `test-bootstrap-install-contract`) need a full Linux host: they fail in a
  minimal container for missing `useradd` and for having no interface suitable
  for wide capture. They are unverified since CI stopped running.

## Verification status

Everything above was verified locally — workspace tests, the release delivery
contract end-to-end in an amd64 Linux container, and the live-Chrome JA4 match.
**No CI run has validated this release**: GitHub Actions has ended every run in
`startup_failure` since 2026-07-30, which also explains the missing v0.3.48.
That needs resolving before this ships.
