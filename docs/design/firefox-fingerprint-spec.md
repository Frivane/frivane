# Firefox 160 and ESR 153.7 fingerprint: exact specification (phase 0)

Status: source of the branch `degree/browsers-firefox-20261117`, not qualified.
The basis is the phase 0 survey measurements of 16.11.2026 (macOS 26.3.1 arm64,
headless, fresh profile, loopback 127.0.0.1). Fixtures:
`aegis-family-firefox/fixtures/`, built by
`scripts/qa/firefox-fingerprint/extract_fixtures.py` from the raw measurements with
a check against their `SHA256SUMS`; the check is `check_fixtures.py` in the same place.

Observation volume per version: 10 fresh TCP ClientHellos with SNI, 1 by IP,
11 H2 streams (6 with requests), 11 QUIC connections (the first send is two
datagrams; then PTO retransmissions, the server did not answer). 15 repeated
`http/1.1` connections with PSK are an artifact of the h3 test parameter and do not
go into the profile.

Decision of 17.11: only Firefox 160 first; ESR 153.7 is **postponed** (ffdhe
groups without support and the other differences in §5), its fixtures and profile are kept.
Laws with an insufficient number of observations are "not established" until the measurement
campaign; the profiles are `qualified=false`.

Legend: **C** — constant in all observations; **R** — random,
with a law; **S** — the law is taken from the NSS/neqo source (upper branch as of 17.11),
the observations agree with it, but the source version built into Firefox 160/ESR
has not been checked; **N** — not enough observations.

## 1. TLS over TCP

| Field | Firefox 160 | ESR 153.7 | Kind |
|---|---|---|---|
| Record | one, record version 0x0301, legacy_version 0x0303 | same | C |
| Handshake length | 1892 (SNI 23 bytes), 1860 by IP | 1897 / 1865 | C for this name |
| session_id | 32 random bytes | same | R (uniform) |
| Ciphers | 1301 1303 1302 c02b c02f cca9 cca8 c02c c030 c013 c014 009c 009d 002f 0035 | same plus `c00a` after c030 | C |
| GREASE | none anywhere | none | C |
| Extension order | 0000 0017 ff01 000a 000b 0023 0010 0005 0022 0012 0033 002b 000d 002d 001c 001b fe0d (by IP without 0000) | same | C (22/22, and 30/30 for the repeated ones) |
| supported_groups | 11ec 001d 0017 0018 0019 | plus 0100 0101 | C |
| key_share | 11ec (1216), 001d (32), 0017 (65) | same | C |
| X25519 in the hybrid | the last 32 bytes of the 11ec share are **equal** to the 001d share | same | C (26/26 per version; for Chrome 0/22) |
| signature_algorithms | 0403 0503 0603 0804 0805 0806 0401 0501 0601 0203 0201 | same | C |
| ec_point_formats | `0100` | same | C |
| session_ticket | empty | same | C |
| ALPN | h2, http/1.1 | same | C |
| status_request | `0100000000` | same | C |
| delegated_credentials | 0403 0503 0603 0203 | same | C |
| SCT, EMS | empty | same | C |
| supported_versions | 0304 0303 | same | C |
| psk_key_exchange_modes | 01 | same | C |
| record_size_limit | 16385 (`4001`) | same | C |
| compress_certificate | zlib, brotli, zstd (`06 0001 0002 0003`) | same | C |
| ECH GREASE | see §4 | see §4 | R/S |
| padding | none | none | C |

## 2. HTTP/2 (TCP, ALPN h2)

| Field | Value (160 and ESR the same) | Kind |
|---|---|---|
| SETTINGS | 1:65536, 2:0, 4:131072, 5:16384 — ascending | C (22/22) |
| Connection WINDOW_UPDATE | +12517377 (window 12582912) | C |
| Request streams | odd numbers starting from **3**: 3, 5, 7 (stream 1 is not used) | C (12/12 connections with requests) |
| HEADERS | PRIORITY flag, not exclusive, dep 0; weight octet 41 for navigation, 21 for fetch POST and favicon | C |
| Stream WINDOW_UPDATE | +12451840 right after each HEADERS, before DATA | C |
| Pseudo-headers | `:method :path :authority :scheme` | C (checked by the HPACK static indexes) |
| Ordinary GET headers | user-agent, accept, accept-language, accept-encoding, upgrade-insecure-requests, sec-fetch-dest, -mode, -site, -user, priority, te | C (by the tshark parse in the survey) |
| Ordinary POST | user-agent, accept, accept-language, accept-encoding, referer, content-type, content-length, origin, sec-fetch-dest, -mode, -site, priority, te | C |
| HPACK | `:path` as a literal without indexing (`04`), `:authority` with incremental indexing (`41`); values with Huffman | C, but the h2 fork encodes it differently (residual risk) |
| UA (macOS) | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:160.0) Gecko/20100101 Firefox/160.0`; ESR `rv:153.0 … Firefox/153.0` | C |
| accept-language | `en-US,en;q=0.9` — depends on the locale of the measuring machine | N |

The Windows, Linux and Android UAs were not captured — `not_captured`.

## 3. QUIC Initial (neqo)

| Field | Value | Kind |
|---|---|---|
| Packet version | v1 | C |
| DCID | length `max(8, 5 + (v & (v >> 4)))`, v is a random byte: 8 with probability 9/16, maximum 20 | S; 22 observations: 8×14, 9×2, 10×3, 13, 15, 19, 20 |
| SCID | 3 random bytes; equal to `initial_source_connection_id` | C (length) |
| First packet number | `1 + (r0 & 31) + 32·max(0, r1 − 224)`: 1..32 with probability ≈ 7/8, otherwise up to 1024 | S; observations: 2..28 (18), 595, 705, 738, 1005 |
| Number length | 1 byte, 2 bytes for a number ≥ 128 (in our measurements) | C |
| Later numbers | +1 per packet, PTO retransmissions at 0.3, 0.6, 1.2 s… in pairs | C (by schedule; the server was silent) |
| Datagram | 1252 bytes, one Initial per datagram, the rest zeros **after** the packet | C (264/264) |
| CRYPTO layout with SNI | a cut in the middle of the name (`host_off + len/2`); per-packet limit `len / ceil(len / limit)` (≈952); first packet — [right part, trimmed at the front] + [left part], second — the middle | S; 20/20 observations agree |
| Layout without SNI | in order: 0..1210 (a packet without trailing zeros), then the remainder and zeros | C (2/2) |
| Other frames in Initial | none (neither PING nor PADDING frames) | C |
| ClientHello | empty session_id; ciphers 1301 1303 1302; no GREASE | C |
| Extension order | 13 shuffled, the tail is **constant**: 0039, fe0d | R (22 different out of 22); the shuffle law is N |
| Composition | 0000 0005 000a 000d 0010 0017 001b 001c 0022 002b 002d 0033 0039 fe0d ff01 (no 000b, 0012, 0023) | C |
| signature_algorithms | 0403 0503 0603 **0203** 0804 0805 0806 0401 0501 0601 0201 — order differs from TCP | C |
| compress_certificate | zlib, **zstd, brotli** — order differs from TCP | C |
| supported_groups | 11ec 001d 0017 0018 0019 (ESR without ffdhe) | C |
| supported_versions | 0304 | C |
| ALPN | h3 | C |

Transport parameters, the order is constant (11/11 per version), no GREASE parameters:

| ID | Value | Note |
|---|---|---|
| 0x01 max_idle_timeout | 30000 (`80007530`) | |
| 0x04 initial_max_data | 25165824 | |
| 0x05 / 0x06 / 0x07 | 12582912 / 1048576 / 1048576 | separate limits |
| 0x08 / 0x09 | 100 / 100 | |
| 0x0b max_ack_delay | 20 | |
| 0x0e active_connection_id_limit | 8 | |
| 0x0f initial_source_connection_id | 3 bytes = SCID | |
| 0x11 version_information | chosen v1; available GREASE `?a?a?a?a`, v2, v1 (ESR: GREASE, v1) | the GREASE version is random |
| 0x1d | empty, 160 only | purpose not established |
| 0xff02de1a min_ack_delay (draft-02) | 1000 | |
| 0x20 max_datagram_frame_size | 65535 | |

No max_udp_payload_size, disable_active_migration, grease_quic_bit.

## 4. ECH GREASE (TCP and QUIC)

The law according to NSS (`tls13_MaybeGreaseEch`): one HKDF output; byte 0, bit 0 is
the AEAD (1 → AES-128-GCM `0001`, 0 → ChaCha20-Poly1305 `0003`); byte 1 is
config_id; bytes 2..33 are `enc` (32 random bytes, not a computed key);
then the payload. The KDF is always HKDF-SHA256 (`0001`). The payload length is the length of
the real EncodedClientHelloInner after padding (RFC 9849 §6.1.3) + 16.

| Field | Observations | Conclusion |
|---|---|---|
| AEAD | AES 23 of 44 (TCP 160 4/11, ESR 6/11; QUIC 160 7/11, ESR 6/11) | Bernoulli(1/2), S; the data is enough only for "does not contradict" (95 % CI 0.37–0.67) |
| config_id | 44 values, all different | a random byte, S; uniformity cannot be tested on 44 |
| enc | 32 bytes | random, S |
| TCP payload length | 240 (160) / 239 (ESR) — both with SNI and by IP | C for a 23-byte name |
| QUIC payload length | 240 / 239 with SNI, 208 / 207 by IP | C for this name; **depends on the name length and `greaseEchSize`** — N |

Our stack (AWS-LC) now: the AEAD depends on whether the processor has AES, the length is
random from 144/176/208/240. A patch is needed (plan, AWS-LC P-ECH).

## 5. Differences of ESR 153.7 from 160

The cipher `c00a`; the groups ffdhe2048 and ffdhe3072 in TCP (not in QUIC); no v2 in
version_information; no TP 0x1d; the ECH payload is 1 byte shorter; handshake
lengths 1897/1865, QUIC CRYPTO 1898/1834; UA `rv:153.0`; the favicon accept
without `image/jxl`. Everything else, including H2 and the laws of the random values,
is the same.

## 6. What is missing from the measurements (`not_captured`)

H3 SETTINGS and QPACK; HelloRetryRequest; a ClientHello with real ECH; H2 with
resumption; Windows, Linux and Android builds; an installed browser
(field experiments, Normandy); server responses to rare options (DC,
record_size_limit, zstd, v2); `accept-language` other than `en-US`; behavior after the
first server response (ACK, 1-RTT, CID migration).

## 7. Which observations are missing for the laws and what to capture

| Quantity | Now | Needed |
|---|---|---|
| QUIC extension shuffle | 22 | ≥ 900 ClientHellos per version: χ² over 13×13 positions |
| ECH AEAD | 44 | ≥ 400 (±0.05) |
| DCID length | 22 | ≥ 500 per version: comparison with the 13-point law |
| First packet number | 22 | ≥ 500: the share > 32 (≈12 %) and uniformity over 1..32 |
| ECH payload length by name | one name | names of length 1, 23, 64, 100, 101, 200 bytes; TCP and QUIC |
| NSS/neqo version | — | exact revisions from `about:buildconfig`/`application.ini` of 160 and ESR, check the formulas against them |
| H3 | none | the client's SETTINGS and QPACK stream after a server response |
| Server response | none | HRR (group P-384 and ffdhe2048), RSL in EncryptedExtensions, DC in Certificate, zstd compression, compatible version negotiation to v2 — the behavior of real Firefox |
| Other OSes | macOS | Linux (Ubuntu 24.04) and Windows 11, Android Firefox |
