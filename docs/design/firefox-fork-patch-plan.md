# Firefox: patch plan for the AWS-LC, h2 and quinn forks

Status (18.11): the source of A1–A4 (with fixes for 8 review remarks and
new tests: refusal of a server delegated credential, A3 with real ECH),
H1–H4, Q1–Q3 is in the branch `degree/browsers-firefox-20261117`; nothing has been built
or run from Rust. The fingerprint specification is `firefox-fingerprint-spec.md`. The extension
points are aligned with the Safari family: one point per capability (the table is
in the line's rules file, section "Agreed interface of the fork
extension points").

## 0. Constraints found during planning

1. **The integrity model of vendored copies.**
   `scripts/audit-vendored-dependencies.sh` allows exactly one diff file per
   changed upstream file (`patch_file` is unique, the diff describes one
   file, restores upstream). So a new `AEGIS-PATCH-N.diff`
   is possible only for a file that is not yet changed, or as a new file
   (`local_additions`). If a function touches an already changed file
   (`ssl/internal.h` — PATCH-1, `ssl/extensions.cc` — PATCH-2), its
   cumulative diff is reissued in the same commit, and `AEGIS-PATCH.md`
   describes the function in its own section. A chain of diffs on one file
   is not supported by the audit; changing that is a coordinator decision (REQUEST).
2. **R10.** `scripts/security/run-installer-auto-native-ci-r10.py`
   (`SERVER_CLOSURE_ROOTS`, `SERVER_CLOSURE_FILES`) binds the whole
   `third_party/h2`, the whole `third_party/quinn-proto` (and
   `src/transport_parameters.rs` byte for byte, `reviewed_macro_leaf_changed`),
   the root `Cargo.toml` and `Cargo.lock`. Any h2 and quinn patch and adding the
   family crate to the workspace change the R10 pin. They are **not applied**,
   only designed; a REQUEST is needed. `third_party/aws-lc-sys` is not part of
   R10. Coordinator decision of 17.11: h2 and quinn go as source in the branch,
   each patch inert by default and with a test of the unchanged path;
   do not touch `transport_parameters.rs`; do not edit the R10 pins, the root
   `Cargo.toml`/`Cargo.lock` (they are recomputed by "Osnova" (the integration team) at
   integration). The R10 `--check` on this branch after the h2/quinn patches will
   expectedly go stale.
3. Everything new is only behind an option that is off by default: Chrome 157 and the
   marker `aegis-aws-lc-sys-0.44.0-chrome157-r2` do not change byte for byte.

## 1. What our stack can already do without a patch

| Firefox item | By what |
|---|---|
| TCP and QUIC ciphers in Firefox order, `c00a` for ESR | AWS-LC cipher lists (`c00a` exists in AWS-LC) |
| GREASE off, permutation off | existing flags |
| P-521 in supported_groups | exists in AWS-LC |
| session_ticket, EMS, reneg, ec_point_formats, status_request, SCT, psk_modes | built-in extensions |
| Firefox signature_algorithms (11 values, no repeats, 0203 and 0603 known to AWS-LC) | `SSL_set_verify_algorithm_prefs`; **check with a test** that 0203/0201 are not filtered out of the TLS 1.3 ClientHello. If they are filtered — a "raw list" patch, shared with Safari |
| record_size_limit 16385 | custom extension 0x1c; in the server response callback — `SSL_set_max_send_fragment(min(limit − 1, 16384))`, a limit < 64 is a refusal |
| compress_certificate zlib, brotli, zstd; in QUIC zlib, zstd, brotli | `SSL_CTX_add_cert_compression_alg` in the needed order; zlib decompression — flate2, brotli — as with Chrome, zstd — a decoder is needed (ruzstd, MIT, or zstd with a license audit) |
| H2 SETTINGS 1,2,4,5 | the h2 builder (`header_table_size`, `enable_push`, `initial_window_size`, `max_frame_size`) — **check with a test** that 5:16384 is written when set explicitly |
| connection WINDOW_UPDATE 12517377 | `initial_connection_window_size` |
| SCID 3 bytes | the CID generator in quinn's `EndpointConfig` (upstream API) |
| neqo TP | the `QuicTransport` recipe in aegis-quic-boring (hello rewriting): separate limits, Fixed order, extra parameters 0x0b, 0x0e, 0x11, 0x1d, 0xff02de1a, 0x20=65535 — the work of the plan application modules ("Osnova") |

## 2. New patches

The estimates are working days of one executor with tests, without qualification.

### AWS-LC (`third_party/aws-lc-sys`, outside R10)

| No. | What | Files | Days | Risk |
|---|---|---|---|---|
| A1 | **ECH GREASE parameters**: the AEAD by a random bit (AES-128-GCM / ChaCha20) instead of a choice by processor; a constant payload length instead of 144–240. The parameters on `SSL` through ex_data — a one-file change | `ssl/encrypted_client_hello.cc` → new `AEGIS-PATCH-5.diff` | 0.5–1 | low; **done in the branch** |
| A2 | **Client delegated_credentials**: the built-in extension 0x22 writes a given list of signatures (today the addition is empty, and AWS-LC forbids a custom extension for 0x22) | `ssl/extensions.cc` (cumulative PATCH-2) | 0.5 | low; **done in the branch** (ex_data, no internal.h) |
| A3 | **Explicit extension order**: a template from a list of IDs + a "shuffle everything except a constant tail" mode (QUIC: tail 0039, fe0d); custom extensions (0x1c) take their place in the template; with real ECH the inner compression order is aligned with the outer | `ssl/extensions.cc` (PATCH-2; internal.h was not needed — ex_data) | 2 | medium; **done in the branch** |
| A4 | **Three key_shares and a shared X25519 key**: `key_shares[2]` → 3; shares by the profile list; the X25519MLKEM768 share is built on the same X25519 private key as the separate 001d share (with NSS this holds 26/26); the server may pick any of the three; HRR — one share of the chosen group | `ssl/internal.h` (PATCH-1), `ssl/extensions.cc` (PATCH-2), `ssl/ssl_key_share.cc` (PATCH-6), `ssl/tls13_client.cc` (PATCH-7); `handshake_client.cc` and `handoff.cc` were not needed (the third slot in TLS 1.2 lives until the handshake is freed; handoff is server only, slot 0) | 2.5–3 | medium-high; **done in the branch**: `AEGIS_SSL_set_key_share_groups`, tests `key_shares::*` |
| A5 | **FFDHE "advertise, do not support"** (ESR only; ESR postponed 17.11): 0100/0101 in supported_groups without shares | `ssl/extensions.cc` | 1 | medium; **recommendation — do not do it, do not release ESR** |

Order: A1 → A2 → A3 → A4 (→ A5 by decision).

### h2 (`third_party/h2`, in R10 — not applied)

| No. | What | Files | Days | Risk |
|---|---|---|---|---|
| H1 | Pseudo-header order as a builder parameter (`m,a,s,p` by default; `m,p,a,s` Firefox; `m,s,p,a` Safari) | `src/frame/headers.rs` (cumulative `AEGIS-PATCH.diff`), `src/client.rs`, `src/aegis_request_shape.rs` | 0.5 | low; **done**: `aegis_pseudo_header_order` |
| H2 | Priority per request: weight 41 for navigation, 21 for the rest (today one value per connection) | `src/client.rs`, `src/proto/streams/streams.rs` | 0.5–1 | low; **done**: the request extension `RequestPriority` |
| H3 | The client's first stream is 3 (stream 1 skipped) | `src/client.rs` (the builder's `stream_id` is already passed into `proto::Config`) | 0.5 | low; **done**: `aegis_first_stream_id` |
| H4 | Stream WINDOW_UPDATE +12451840 right after HEADERS, before DATA | `src/proto/streams/streams.rs`, `send.rs` (new `AEGIS-FAMILY-SEND.diff`) | 1 | medium; **done**: the frame is queued in the stream's own queue after HEADERS, the receive window grows by the same amount; with several requests a frame of another stream may come in between |

Order: H1 → H3 → H2 → H4.

#### Caveat H4: a foreign frame between HEADERS and the stream WINDOW_UPDATE (analysis of 18.11)

What Firefox does. According to the Necko source (stream opening: `GenerateOpen`,
then `AdjustInitialWindow`; to be checked against revision 160 in the measurement campaign)
the request HEADERS and the WINDOW_UPDATE of the same stream are assembled into one buffer
of the stream's outgoing frame and go out in a row: `HEADERS(n), WINDOW_UPDATE(n), HEADERS(n+2), WINDOW_UPDATE(n+2)`.
This is what the phase 0 fixtures show (12 requests per version), but there the requests went
one at a time; opening several streams at once was not captured.

What our h2 does. The WINDOW_UPDATE frame is queued in the stream's own queue after
its HEADERS (`send.rs`, `aegis_queue_window_update`). The scheduler
`Prioritize::pop_frame` takes one frame at a time from the stream queue and
returns the stream to the end of the queue. If two streams are in the queue at the time of
writing, the order will be `HEADERS(3), HEADERS(5), WINDOW_UPDATE(3),
WINDOW_UPDATE(5)`. One request at a time (or requests separated by a write to the
socket) give the Firefox order.

Is it visible on the wire. To a passive observer — no: the frames are inside TLS, and
the h2 codec writes all selected frames into one buffer and flushes them in a single
write, so the number and lengths of TLS records are the same with both orders
(the same frames, the same bytes). The difference is seen only by someone who terminates TLS:
the carrier server or the CDN front in front of it, and only with two or more
requests opened before a single flush. The h2 fingerprints used by
fronts (SETTINGS, connection WINDOW_UPDATE, PRIORITY, the pseudo-header order of the
first request) do not include this place, but the server can record the frame order.

Is a fix needed. For the current carriers — no: the carrier's first request is single,
and its frames go in the Firefox order. If a carrier appears that
opens several streams at once through a front, a targeted change to
`prioritize.rs` is needed (a new h2 fork file, a separate diff): after the HEADERS of a stream
that has this WINDOW_UPDATE as its next frame, return the stream to the
head of the queue, not the end, so that the WINDOW_UPDATE goes right after. Only with the
option on; the test: two requests before the first flush, frame order
`HEADERS(3), WU(3), HEADERS(5), WU(5)`; the inertness test by default — the upstream
order. Not done; waits for a decision about such a carrier.

### quinn (`third_party/quinn-proto`, in R10 — not applied)

Done as for Chrome: new files `src/connection/firefox_initial*.rs`
(`local_additions`) and an option in `crypto::ClientConfig`, off by default;
the hooks are in the already changed `connection/mod.rs`, `packet_builder.rs`
(cumulative `AEGIS-CHROME-*.diff`). `transport_parameters.rs` is not
touched.

| No. | What | Days | Risk |
|---|---|---|---|
| Q1 | DCID length by the neqo law `max(8, 5 + (v & (v >> 4)))` | 0.5 | low; **done** (`config/mod.rs`, option `firefox_initial_flight`) |
| Q2 | First packet number `1 + (r0 & 31) + 32·max(0, r1 − 224)`, then +1 | 0.5 | low; **done** (`connection/mod.rs`) |
| Q3 | The neqo Initial layout: one Initial per datagram, no PADDING frames, zeros **after** the packet up to 1252; the CRYPTO cut in the middle of the SNI with the limit `len / ceil(len / limit)`, the right part first; without SNI — in order | 2 | medium-high; **done** (18.11): the writer `firefox_initial_flight.rs` per the planner, hooks in `connection/mod.rs` (`packet_builder.rs` untouched), initial MTU 1252 by a copy of the transport; only the first flight is formed, after that the quinn path |

## 3. "Advertise but do not support": what happens if the server picks it

Requirement: the handshake is refused with an error, without silent degradation. For each
item — a refusal test with a real server.

| Advertised | If the server picked | Expected behavior | How to check |
|---|---|---|---|
| delegated_credentials (A2) | DC in CertificateEntry | AWS-LC parses the CertificateEntry extensions with `ignore_unknown=false` (`tls13_both.cc`, `ssl_parse_extensions`) → alert unsupported_extension, refusal | test: a server with DC → an error, not a connection |
| ffdhe2048/3072 (A5, ESR) | HRR to ffdhe | the group is not among our shares and handlers → illegal_parameter, refusal | HRR test |
| zstd (if without a decoder) | Certificate compressed with zstd | the decompression callback returns an error → refusal. Better to provide a decoder: CDNs pick zstd | test |
| record_size_limit | RSL in EncryptedExtensions | we comply (this is not "do not support"); a limit < 64 → refusal | test |
| version_information with v2 | compatible negotiation to v2 | quinn does not support v2 → a connection error, with no fallback to TCP inside the family | test; decision: keep v2 (as Firefox does) |
| min_ack_delay draft-02 | ACK_FREQUENCY frames | quinn 0.11 does not know the draft-02 type → FRAME_ENCODING_ERROR, close; accept as a refusal or drop the parameter — a decision | test |
| active_connection_id_limit 8 | issues 8 CIDs | the recipe must match quinn's limit, otherwise CONNECTION_ID_LIMIT_ERROR | check the quinn constant |
| TP 0x1d (empty) | — | an unknown parameter is ignored by the server | — |
| ECH GREASE | retry_configs | AWS-LC ignores them per RFC when GREASE | AWS-LC has tests |

With our own server (the "own server" model) it will pick none of these;
the risk is the path through a CDN front.

## 4. Overall estimate

AWS-LC 6.5–8 days (without A5 — 5.5–7), h2 2.5–3, quinn 3, without patches (RSL,
compression with zstd, the TP recipe, plan application) 3–4. Total 15–18 days of code and
4–5 days of qualification on three OSes. A high maintenance risk: NSS and neqo
release every 4 weeks.
