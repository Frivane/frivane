# Safari family (`aegis-family-safari`)

The "mimicry of other browsers" line, branch `degree/browsers-safari-20261117`
(from `31c75428`). The branch is not merged into the candidate and the layer
until the owner decides.

## What exists

| Part | Where | Status |
|---|---|---|
| Safari 26.3.1 fixtures (macOS 26.3.1) | `aegis-family-safari/fixtures/` | from phase 0 measurements, byte for byte; `PROVENANCE.json` holds the path and sha256 of each source, checked against `SHA256SUMS` of the survey |
| iOS 26.5 simulator fixtures | `aegis-family-safari/fixtures/simulator/` | marked "simulator"; not written into the iOS profile |
| Profile | `aegis-family-safari/profiles/safari-26.3.1.toml` | `qualified = false`; ID `safari-26.3.1-<sha256 TOML>` |
| Rules and plans | `aegis-family-safari/src/` | ported to v1.1 types; source; not built |
| Crate tests | `aegis-family-safari/tests/` | source; not run |
| Offline fixture check | `scripts/qa/safari-fixtures/check.py` | run: PASS |
| AWS-LC patch | `aegis-family-safari/patches/aws-lc-safari-wire-controls.diff` | source; `git apply --check` and `clang++ -fsyntax-only` clean; not built |
| h2 patch | `aegis-family-safari/patches/h2-settings-wire-order.diff` | source with unit tests; `git apply --check` clean; not built |
| Patch specification | `docs/browsers/safari-fork-patches.md` | — |
| Apple native stack | `docs/browsers/safari-native-apple-stack.md`, probe `tools/qa/apple-native-probe/`, fixtures `fixtures/native-probe/` | experiment run: TCP through `nw_connection` matched Safari, QUIC matched except `0xff080808` |

## What was measured and what was not

Measured (macOS 26.3.1): the TCP ClientHello of Safari itself (10 with SNI, 2 by
IP); the same ClientHello from WKWebView (6) and URLSession (11); HTTP/2 of
WKWebView (6 connections) and URLSession (11); QUIC Initial of URLSession (5
runs, decrypted, all GCM tags valid).

`not_captured` (in the TOML and in `fixtures/safari-26.3.1-observation.json`):
the UA of Safari itself on macOS; all iOS values; H2 and QUIC of Safari itself
(instead, WKWebView and URLSession of the same stack); the distribution of
transport parameter rotations (shifts 0, 4, 5 are seen); H3; TLS resumption.
The plan of the measurement campaign is the private receipt "capture-plan-r1" of 17.11.

## Family rules (`SafariRules::validate`, on top of the common schema 2 parsing)

- OS admission (`OsAdmission`): macOS and iOS are `Pending` until qualification,
  Windows, Linux and Android are `Refused`; identity there is `Incoherent`, with no
  fallback to another family.
- Extension order is `ExtensionOrder::StackDefault` (AWS-LC `kExtensions`
  without permutation); `tls::stack_extension_order` derives it from the hello
  fields; GREASE first and last; no session ticket, ECH, ALPS,
  record_size_limit, delegated_credentials; X25519 keys are separate.
- 3DES (`c008`, `c012`, `000a`) is only `CipherSupport::AdvertiseOnly`,
  after all real TLS 1.2 ciphers; QUIC uses only TLS 1.3 ciphers.
- `signature_algorithms_wire` = `signature_algorithms` plus repeats in
  place; GREASE in signatures is the flag `GreasePlan.signature_algorithm`, off.
- At most two key_share entries (the AWS-LC limit); certificate compression is zlib only.
- QUIC: `TpOrder::RotateAmong` over the seven standard parameters,
  `extra_tail = [(0xff080808, 07)]`; 0x01, 0x03, 0x08, max_ack_delay,
  0x20, version_information, GREASE are `Absent`/`None`; Initial
  `{Fixed(8), 0, Fixed(0), 1200, PaddingFrames, InOrder}`.
- H2: SETTINGS `2,4,3,9`, `m,s,p,a`, first stream 1, no PRIORITY flag
  (the RFC 9218 header is in `extra_headers`), CONNECT not measured.
- Identity holds only measured values; anything not captured is
  `IdentityError::NotCaptured { os, field }`.

The plans name the required patches in `required_stack_patches`. Until
the "Osnova" integration team has issued `AEGIS-PATCH-N` numbers, the names carry the prefix
`AEGIS-PATCH-PENDING:` (`aws-lc/safari-wire-controls`,
`h2/settings-wire-order`, `h2/pseudo-header-order`,
`aegis-quic-boring/tp-rotate-tail`); no library declares them,
so the application module refuses before the handshake.

## Port to the v1.1 interface (source; not built)

The crate no longer holds its own types: `profile.rs`, `raw.rs`, `platform.rs`,
`validate.rs` were removed, TOML parsing is the common `parse_profile` from
`aegis-browser-profile` (the same name the Firefox family expects), and the rules are
`impl FamilyRules for SafariRules`. The family branch has no common crate
with v1.1 types, so the crate builds only after integration
by "Osnova"; the question of the wiring order is in the line's rules file.

The common v1.1b interface and the values that stay in the rules:

| Value | Where |
|---|---|
| Allowed TP cycle shifts (0, 4, 5) | TOML `rotate_among = { ids, starts }`, accepted since v1.1a; the rule checks `starts` against `quic::OBSERVED_ROTATION_STARTS` |
| Initial packet number length (1 byte) | `quic::PACKET_NUMBER_LEN`, checked by fixtures |
| macOS Accept, Accept-Encoding, Accept-Language; `priority` values | constants in `identity.rs`, checked by `check.py` against the HPACK of the fixtures |
| supported_versions, psk_ke_modes, ec_point_formats, session id length | AWS-LC stack behavior; checked by `check.py` |
| Cipher names `ECDHE-ECDSA-AES256-SHA`, `ECDHE-ECDSA-AES128-SHA` and the three 3DES | expressed by the common `codepoints.rs`; 3DES are allowed only as `advertise_only` |

## What the integration ("Osnova") adds

The family does not touch the root files. Needed:

1. `Cargo.toml` of the workspace: member `aegis-family-safari`.
2. `Cargo.lock`: package `aegis-family-safari` 0.3.50 with dependencies
   `aegis-browser-profile`, `flate2`; for tests `sha2 0.10.9`.
3. `scripts/security/public-export-rules.json`: class `a` for
   `aegis-family-safari/**` (otherwise the path is "unclassified").
4. `THIRD-PARTY-NOTICES` and the license audit: `flate2`, `miniz_oxide`,
   `adler2`, `crc32fast`, `simd-adler32` ship for the first time; check whether
   feature unification pulls in the `zlib-rs` backend.
5. Port the diffs into `third_party/` following `docs/browsers/safari-fork-patches.md`;
   for h2, recompute the R10 pins.
6. Build and tests: `cargo test -p aegis-family-safari`, clippy of the whole
   workspace with the CI flags, `rustfmt --check`.

## How to check without a build

```sh
python3 -I -B scripts/qa/safari-fixtures/check.py
```

It checks `PROVENANCE.json`, each entry of each fixture against the schema 2 TOML and
the crate constants (extension
order, ciphers, groups, key_share, signatures with the repeat, compression,
versions, H2 with HPACK decoding, QUIC with Initial decryption and
TP rotation), the crate's `AWS_LC_EXTENSION_ORDER` order against the vendored
`kExtensions`, and the simulator entries against the macOS TCP plan. It then applies 25
TOML mutations (permutation, ticket, ECH, GREASE in signatures, 3DES, repeat of
`0805`, key_share, compression, SETTINGS, pseudo-headers, first stream, header
and TP order, tail, parameters, Initial, shared X25519 key, ALPN, UA,
schema) and requires that each one is caught.
