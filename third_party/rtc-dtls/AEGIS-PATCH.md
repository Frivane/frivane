# rtc-dtls 0.21.0, vendored for the Chrome 157 DTLS ClientHello

Upstream crate checksum `b05fe638f13e60cf3ef8e1608d0e8d36cfb740cce4514e8d6662887eb6c17ff9`.
The published `Cargo.lock` is not carried.

## The delta

* `src/flight/chrome_client_hello.rs` builds the ClientHello captured from
  Chrome for Testing 157.0.8103.38. Record version is DTLS 1.0 (`0xfeff`).
  The handshake version is DTLS 1.2, and `supported_versions` also offers
  DTLS 1.3. The cipher list, extension order, `use_srtp` profiles
  (`0x0001`, `0x0008`, `0x0007`) and signature schemes match that capture.
  The key share is X25519MLKEM768 (group `0x11ec`, 1216 bytes) followed by
  X25519. LiveKit 1.13.9 selects DTLS 1.2, so the key share is transcript
  material only.
  Its `apply_supported_groups` helper uses `is_multiple_of(2)` for the
  unchanged even-length check, as required by Rust 1.97 clippy.
* `src/flight/flight1.rs` and `src/flight/flight3.rs` send that hello. A
  HelloVerifyRequest resend keeps the cookie.
* `src/flight/flight0.rs` reads `supported_groups` when it arrives as an
  opaque extension, and picks the first group this stack can do ECDHE with.
  An opaque group list rejected by `apply_supported_groups`, or a typed
  group list with no local intersection, now stops the flight with fatal
  `insufficient_security` / `ErrNoSupportedEllipticCurves` instead of using
  the default curve (review L4). Its unit test feeds disjoint and unknown
  groups through the wire decoder and `Flight0::parse`; the decoder produces
  the typed representation for extension `0x000a`.
  Its SRTP regression matrix also sends the unmodified Chrome hello through
  that decoder: each of `0x0001`, `0x0008` and `0x0007` can be selected alone,
  multiple common profiles retain client preference, and empty/disjoint local
  lists fail with fatal `insufficient_security` / `ErrServerNoMatchingSrtpProfile`.
  SRTP selection itself needed no production change.
* `src/handshake/handshake_message_hello_verify_request.rs` reads exactly
  `cookie_length` bytes and rejects trailing bytes in the handshake body,
  so flight 3 cannot echo an oversized cookie (review L3).
* `src/handshake/mod.rs` bounds HelloVerifyRequest decoding to the declared
  handshake length and rejects an incomplete body. Bytes after that boundary
  cannot complete a truncated cookie or be mistaken for cookie data.
* `src/handshake/handshake_message_hello_verify_request/handshake_message_hello_verify_request_test.rs`
  covers trailing bytes (including a zero-length cookie), truncation,
  handshake boundaries and valid cookie lengths 0, 1 and 255.
* `src/conn/mod.rs` fragments a handshake so the DTLS record fits in the
  configured MTU (1200). Chrome's first ClientHello fragment is 1175 bytes.
* `src/cipher_suite/mod.rs` can encode the suites Chrome offers and this
  stack does not negotiate. A peer that selects one of those is refused.
* `src/extension/mod.rs` carries unknown extensions as bytes instead of
  aborting, and can emit them. That is required for the groups, versions,
  PSK modes, signature schemes and key share above.
* `src/endpoint.rs` updates test configurations to explicitly enable a common
  SRTP profile on both peers and asserts its selection on both completed
  associations. The old empty server profile list correctly rejected Chrome's
  mandatory `use_srtp` offer; this was stale test configuration, not a selection
  defect. Chrome also does not offer DTLS PSK cipher suites. A test-only
  `PskClientHelloFlight` supplies those suites before serialization/transcript
  caching, including cookie retries, to preserve the mixed PSK/certificate
  server handshake, record exchange and replay-rejection coverage. Certificate
  clients still use the production Chrome hello. No production hello, default
  configuration or no-intersection error policy is changed.

The fixture compared by the unit test is
`aegis-webrtc/fixtures/chrome-157-dtls-clienthello.bin`. Random, the cookie
and the key-share public keys are zero. Everything else is the capture.

## Why

`webrtc-rs` 0.21 has no API for DTLS record version, extension order, DTLS 1.3
suites or the hybrid key share. A socket rewrite would not match the
handshake transcript. The ClientHello has to be built inside this crate.

## Custody

`UPSTREAM.json` records crate `rtc-dtls` 0.21.0 and archive SHA-256
`b05fe638f13e60cf3ef8e1608d0e8d36cfb740cce4514e8d6662887eb6c17ff9`.
That is the SHA-256 of the local `rtc-dtls-0.21.0.crate`, and it matches
the crates.io index cache. One reverse patch is recorded per changed file:

* `AEGIS-PATCH-1.diff` — `Cargo.toml`
* `AEGIS-PATCH-2.diff` — `src/cipher_suite/mod.rs`
* `AEGIS-PATCH-3.diff` — `src/conn/mod.rs`
* `AEGIS-PATCH-4.diff` — `src/extension/mod.rs`
* `AEGIS-PATCH-5.diff` — `src/flight/flight0.rs`
* `AEGIS-PATCH-6.diff` — `src/flight/flight1.rs`
* `AEGIS-PATCH-7.diff` — `src/flight/flight3.rs`
* `AEGIS-PATCH-8.diff` — `src/flight/mod.rs`
* `AEGIS-PATCH-9.diff` — `src/endpoint.rs`
* `AEGIS-PATCH-10.diff` — `src/handshake/handshake_message_hello_verify_request.rs`
* `AEGIS-PATCH-11.diff` — `src/handshake/handshake_message_hello_verify_request/handshake_message_hello_verify_request_test.rs`
* `AEGIS-PATCH-12.diff` — `src/handshake/mod.rs`

`src/flight/chrome_client_hello.rs` is not in the published archive.
`UPSTREAM.json` records it under `local_additions`.

The published `Cargo.lock` stays out of this tree. The vendored manifest is
rewritten, so that lock is not the lock of this package. Every other file
from the crate archive is carried here.

`LICENSE-MIT` and `LICENSE-APACHE` are not in the published `rtc-dtls`
archive. That archive's `Cargo.toml` says `license = "MIT/Apache-2.0"`.
`.cargo_vcs_info.json` records git `c8321cab79ae745aad973d62034ec84d301e893c`.
The workspace-root crate `rtc` 0.21.0 from that same commit is in the local
cargo registry cache and contains these two license files. They are copied
here unchanged. They are local metadata, not members of the `rtc-dtls` crate
archive.
