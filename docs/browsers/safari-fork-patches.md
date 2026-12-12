# Safari: what is needed from the AWS-LC and h2 forks

The Safari family (`aegis-family-safari`) is almost entirely built from stock
AWS-LC 0.44: the extension order without permutation is exactly `kExtensions`,
the session ticket, ECH and ALPS are simply not enabled, and the TLS 1.3 and CBC ciphers exist.
The phase 0 survey found three gaps, and a fourth turned up while reading the fixtures.
Here is how each is closed, what changes in the fork, how it is checked and what
it costs. The source of the AWS-LC patch is in
`aegis-family-safari/patches/aws-lc-safari-wire-controls.diff` (it applies to
the current vendored tree: `git apply --check` is clean). The build and the move into
`third_party/` are done by "Osnova" (the integration team); the `AEGIS-PATCH-N` number is assigned at the
move (see "Move into the fork").

## Summary

| Gap | Solution | Fork patch | Risk | Cost |
|---|---|---|---|---|
| 3DES ciphers `c008`, `c012` (absent from AWS-LC) and `000a` | "advertise but do not support": the values are written into the ClientHello after the real TLS 1.2 ciphers, and a server that picks any of them gets a fatal alert | AWS-LC: `AEGIS_SSL_set_advertise_only_ciphers` | a connection to a server that would pick 3DES fails (with real Safari it would succeed); the weak cipher is never used | ~1 day: C++ is ready, Rust application ~30 lines, tests |
| Repeat of `0x0805` in `signature_algorithms` (AWS-LC forbids duplicates) | an exact "wire" list of signatures; signature verification still uses the unique list | AWS-LC: `AEGIS_SSL_set_wire_sigalgs` | none: the repeat allows nothing, the verified set does not change | ~0.5–1 day |
| zlib certificate compression | a real decompressor; ID 1 is registered with the stock `SSL_CTX_add_cert_compression_alg` | not needed | decompression bomb — closed by a bound and an exact length | ~0.5 day + license entries |
| Found while reading the fixtures: the Chrome patch always writes GREASE into `signature_algorithms` over TCP when GREASE is on; Safari has GREASE, but not in signatures | the same wire list: if it is set, the GREASE prefix is not written | part of `set_wire_sigalgs` | none | part of the row above |

Total for the three gaps and the finding: one AWS-LC patch (two files,
`extensions.cc` and `handshake_client.cc`, about 190 lines including
comments; `internal.h` does not change) and one Rust module without a patch. Chrome behavior
does not change byte for byte: the new lists are empty by default, and then the code takes
the old path.

## 1. 3DES: "advertise but do not support"

**What the measurement shows.** Safari, WKWebView and URLSession write three 3DES
ciphers after the 14 real TLS 1.2 ciphers: `c008` (ECDHE-ECDSA-DES-CBC3-SHA), `c012`
(ECDHE-RSA-DES-CBC3-SHA), `000a` (DES-CBC3-SHA). This is part of JA3 and JA4
(`t13d2013h2_…`: 20 ciphers).

**Why it cannot just be enabled.** `c008` and `c012` are not in the AWS-LC cipher
table at all. `000a` is there, but real 3DES must not be enabled: a 64-bit block
(Sweet32), and the family must not be able to negotiate a weak cipher.

**What changes** (`aws-lc/ssl/`):

- `extensions.cc`: the list is stored in the connection's ex_data (`SSL`), the layout of
  structures does not change — the same technique as the Firefox patches.
  `AEGIS_SSL_set_advertise_only_ciphers(ssl, ids, n)`.
  It rejects GREASE, TLS 1.3 ciphers (`0x13xx`), the signaling values `00ff` and `5600`,
  repeats and more than 32 values; `n = 0` clears the list.
- `handshake_client.cc`: `ssl_write_client_cipher_list` writes the list right
  after the real ciphers — only in the branch where TLS 1.2 is offered and it is not the
  inner ECH ClientHello. QUIC (minimum TLS 1.3) and the inner ECH do not
  get it. If a value is also configured as a real cipher, it
  would become negotiable: such a ClientHello is not sent
  (`SSL_R_NO_CIPHER_MATCH`).

**What happens if the server picks 3DES.** No new code is needed: the client already
checks the server's choice in `do_read_server_hello` (`handshake_client.cc`):

- `c008`, `c012` — `SSL_get_cipher_by_value` returns `nullptr`;
- `000a` — the cipher is known, but it is not in `SSL_get_ciphers(ssl)`, because
  the family does not enable it.

In both cases the result is `SSL_R_WRONG_CIPHER_RETURNED`, a fatal alert
`illegal_parameter`, and the handshake aborts before any keys. The TLS 1.3 branch
(`tls13_client.cc`) accepts only `0x13xx` ciphers, and 3DES does not occur there.
A TLS 1.2 session cannot be resumed on 3DES either: the client does not
create such a session.

**How it differs from real Safari.** A server that prefers 3DES over
everything else will negotiate with Safari, and not with us. Such servers are
rare and outdated; DPI on the path does not see a difference in the ClientHello. Our relays
run TLS 1.3 and do not pick 3DES with TLS 1.2.

**How to check** (tests of the application module, the build is with "Osnova"):

1. The TCP ClientHello bytes match the Safari fixtures in the cipher list
   (`aegis-family-safari/tests/tls_fixtures.rs` sets the expectation).
2. A negative handshake test: the test's own TCP server reads the ClientHello
   and answers with a TLS 1.2 ServerHello with cipher `c008`, then `c012`, then `000a`.
   Each time the client ends with `SSL_R_WRONG_CIPHER_RETURNED` and sends alert
   47; it never gets to Finished.
3. The setter rejects GREASE, `0x1301`, `00ff`, a repeat and 33 values.
4. `000a` in both the real list and the "advertise only" list —
   the ClientHello is not sent.
5. The Chrome reference tests (`chrome_outer_tls_tests`, `chrome_family_tests`,
   QUIC hello and real ECH) pass unchanged.

## 2. Repeat of `0x0805` and GREASE in signatures

**What the measurement shows.** The Safari signature list is:
`0403 0804 0401 0503 0805 0805 0501 0806 0601 0201` — `0805`
(rsa_pss_rsae_sha384) twice, no GREASE. The same list is in QUIC.

**Why AWS-LC cannot do this.** The ClientHello is written from the signature
verification list, and `SSL_CTX_set_verify_algorithm_prefs` rejects repeats
(`sigalgs_unique`). In addition, the vendored Chrome patch
(`aegis_add_tcp_sigalg_grease`) adds GREASE to the start of the list over TCP with
any GREASE enabled. Safari has GREASE on (cipher, extensions, group,
version, key_share), so without a fix every Safari ClientHello over TCP would carry
an extra GREASE in the signatures.

**What changes:**

- `extensions.cc`: a list in the connection's ex_data;
  `AEGIS_SSL_set_wire_sigalgs(ssl, ids, n)` (repeats
  are allowed, GREASE is not, up to 32 values). `ext_sigalgs_add_clienthello`: if the
  list is set, it and only it is written, without the GREASE prefix; otherwise the old
  Chrome path.
- Before each ClientHello is written, a check runs: if the repeats are removed, the
  result must be the verification list in the same order. Otherwise
  `SSL_R_INVALID_SIGNATURE_ALGORITHM` and the ClientHello is not sent. This way the
  client never advertises a scheme whose signature it will not verify.

**Why it is safe.** Verification of the server's signature uses
`verify_sigalgs`, which does not change. A repeat in the ClientHello only repeats an already
allowed scheme. Servers on the network accept such a list: Safari and all
Apple applications send it on every connection.

**How to check:**

1. The `signature_algorithms` bytes match the Safari fixtures over TCP and QUIC
   (the crate tests set the `wire_sigalgs` expectation).
2. A list with an extra scheme, a missing scheme or a different order of
   first occurrences — the ClientHello is not sent.
3. GREASE is rejected in the setter.
4. A handshake with our relay server accepts the list with a repeat
   (check on the server side too, which stack parses it).
5. Chrome: an empty list — the old ClientHello byte for byte.

## 3. zlib certificate compression

**No fork patch is needed.** AWS-LC 0.44 registers any algorithm:
`SSL_CTX_add_cert_compression_alg(ctx, 1 /* zlib */, NULL, decompress)` —
the same way brotli is registered for Chrome now.

**"Advertise but do not support" is not possible here.** A server with
zlib compression enabled will send `CompressedCertificate`; without a decompressor the handshake
would abort. So the decompressor is real:
`aegis_family_safari::cert_compression::zlib_decompress(input, len)`:

- the RFC 1950 (zlib) format, as RFC 8879 requires;
- the declared length is from 1 to 16 MiB (the same bound as brotli);
- at most `len + 1` bytes are read, and the result must be exactly `len` bytes:
  a "bomb" is cut off at the declared length;
- a corrupted or truncated stream is an error.

What is left for the application module is an `extern "C"` wrapper modeled on
`brotli_decompress` in `aegis-quic-boring/src/config/cert_compression.rs`:
check the pointers, call `zlib_decompress`, put the result into
`CRYPTO_BUFFER_new`.

**Dependencies.** `flate2` 1.1.10 with the pure-Rust backend `miniz_oxide` 0.9.1
(and `adler2`, `crc32fast`, `simd-adler32`) is already in `Cargo.lock` through
`tools/measure`. They will ship for the first time, so entries are needed in
`THIRD-PARTY-NOTICES` and the B-10 license audit (MIT/Apache-2.0, and for `miniz_oxide`
also Zlib). Check `cargo tree` separately: in `Cargo.lock` `flate2` also has
`zlib-rs`; if any workspace member enables this backend,
feature unification will pull it into the shipped binary as well.

**How to check.** The crate tests (`tests/cert_compression.rs`): a round-trip test,
a wrong length, zero and out-of-range length, a truncated stream, an 8 MiB "bomb"
from 8 KiB. In the application module — a handshake with a test server that
compresses the certificate with zlib.

## 4. h2 and QUIC (not among the three gaps, but needed by the profile)

| What | Where | Cost |
|---|---|---|
| SETTINGS in the order `2, 4, 3, 9`, with ID 9 (`SETTINGS_NO_RFC7540_PRIORITIES`), which h2 0.4.16 does not write | h2 patch `aegis-family-safari/patches/h2-settings-wire-order.diff`: `Builder::aegis_settings_wire_order(Vec<(u16, u32)>)` writes exactly this list; the typed settings remain the truth for h2 itself, and the handshake refuses if the list diverges from them; without the call the frame is the old one (unit tests in the diff: the Chrome path byte for byte, the Apple path byte for byte, five refusals). Applies to both the candidate tree and the Firefox tree; `third_party/h2` is part of R10 — the pins are recomputed by "Osnova" | ~1 day (source is ready) |
| Pseudo-headers `:method :scheme :path :authority` (the fork hard-codes the Chrome order) | h2 patch: the pseudo-header order as a parameter, shared with Firefox | part of the Firefox patch |
| No PRIORITY flag, a `priority` header instead | already so, if `headers_priority` is not called | — |
| Transport parameter order: seven standard ones in a cycle, `0xff080808 = 07` last; do not send `max_idle_timeout`, `max_udp_payload_size`, `initial_max_streams_bidi`, `max_datagram_frame_size`, GREASE | the transport recipe in `aegis-quic-boring` (Rotate mode, trailing opaque parameters, suppression of quinn defaults) | ~1 day |
| Initial: 1200 bytes, DCID 8, SCID 0, numbers from 0, CRYPTO in order | default quinn behavior — check with a test | 0.5 day |

The check is the crate's byte-level tests: `tests/h2_fixtures.rs` (the preamble) and
`tests/quic_fixtures.rs` (the transport parameter body for each captured
ClientHello matches one of the allowed rotations).

## Move into the fork

The accepted procedure for vendored AWS-LC: one `AEGIS-PATCH-N.diff` per file against the
crates.io archive, entries in `UPSTREAM.json` and `AEGIS-PATCH.md`, checked by
`scripts/audit-vendored-dependencies.sh`. So at the move:

1. Apply `aegis-family-safari/patches/aws-lc-safari-wire-controls.diff`.
2. Rebuild the cumulative `AEGIS-PATCH-2.diff` (`extensions.cc`) against the
   archive; `handshake_client.cc` gets a new `AEGIS-PATCH-N.diff` with the
   next free number. The Firefox branch also adds AWS-LC patches —
   the numbers are handed out by "Osnova" in one place. The Safari diff is checked for
   applicability to both the current tree and the tree of the Firefox branch
   (`git apply --check` is clean in both): the common mechanism is the connection's ex_data
   and the `AEGIS_SSL_set_*` setters, with edits in different places of the file.
   The `Modified by AEGIS` header line in `extensions.cc` is to be added at
   integration (both branches change it, so Safari does not touch it).
3. Add a section to `third_party/aws-lc-sys/AEGIS-PATCH.md`, update
   `local_patches` in `UPSTREAM.json`.
4. The marker `AEGIS_aws_lc_sys_safari_wire_patch()` returns
   `aegis-aws-lc-sys-0.44.0-safari-wire-r1`. The Safari application module
   calls it before configuring and refuses if the marker is absent. The Chrome marker
   (`…-chrome157-r2`) does not change, because the Chrome output does not change.
   The new functions are declared in Rust by hand through `extern "C"` without a symbol
   prefix — the same way the Chrome marker is already declared.
5. The syntax of the changed files was checked with `clang++ -std=c++17 -fsyntax-only`
   against the vendored headers (without a Rust build); the build and tests are with "Osnova".
