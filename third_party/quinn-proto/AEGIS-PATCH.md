# quinn-proto 0.11.19: datagram limit and opt-in Chrome client Initial candidate

Upstream crate checksum `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`. Downloaded from
`static.crates.io` and checked against the `cksum` of 0.11.19 in the crates.io
sparse index (`index.crates.io/qu/in/quinn-proto`).

## The delta

`TransportParameters::new` used to encode `max_datagram_frame_size` as
`datagram_receive_buffer_size.min(u16::MAX) as u16`. `u16::MAX` is 65535.
Chrome 157's Initial advertises 65536. The parameter is now
`min(buffer, 65536)` as a QUIC varint, through
`advertised_max_datagram_frame_size`. A smaller buffer is still advertised
as itself. Datagrams stay disabled when the buffer is `None`.

The enrolled hello rewrite still writes 65536. Quinn's own parameter is now
the same value when the receive buffer is at least 65536, which is the
default (`STREAM_RWND` is 1_250_000).

## Why

The cast through `u16` cannot represent 65536. There is no setter for the
advertised frame size apart from the receive buffer, and raising the buffer
alone could not pass the cast. The hello rewrite cannot change the value
Quinn stores on the connection.

## History

The patch was first applied to 0.11.18 (archive
`a9746dbde176634f4f2f1faf2404e30a31b2bc1e9cafb5329c95d8177a18c9fc`). The fork
moved to 0.11.19 for RUSTSEC-2026-0523 (MAX_STREAM_DATA opening streams past
the limit) and RUSTSEC-2026-0524 (long Retry token panic or allocation).
Upstream `src/transport_parameters.rs` is byte-identical in 0.11.18 and
0.11.19, so the patched file and `AEGIS-DATAGRAM-FRAME.diff` carried over
unchanged. Before the16 November addition below, every other file was the
0.11.19 upstream file.

## 16 November: fresh-client first-flight source candidate

Independent analysis of a single headed CfT157.0.8103.78 sample found source-
derived gaps in our client: DCID20/1200B/PN0/contiguous CRYPTO/default PTO.
`crypto::{ClientConfig,Session}` now have documented default-false opt-ins;
only AEGIS Chrome-157 client crypto enables them, and Connection additionally
requires client side. Default rustls and server behavior is not selected.

The opt-in chooses random8B DCID,1250B initial/min MTU,100ms internal initial
RTT; client Initial PN1 then2, header/PADDING shape, budgeted head+suffix/middle
CRYPTO partition and CSPRNG split/PING/PADDING permutation. Normal sent-frame
retransmission bookkeeping retains every emitted CRYPTO fragment. Silent-peer
PTO uses one probe+one burned PN and a4s unanswered-only deadline; authenticated
receive cancels that timer. Framing errors drain/refuse rather than emit an
unshaped fallback. Other spaces/default config constants are not changed.

`src/connection/chrome_initial{,_plan,_chaos}.rs` and unit tests are **new AEGIS
implementation**, written from observed behavior and our existing QA invariants.
No Chromium source was copied, vendored or translated. Existing upstream MIT
and Apache2 license/notice texts remain unchanged; new work uses the same project
licensing. No third-party source borrowing/notice exception is introduced.

The opt-in transport copy is built field by field inside
`chrome_initial.rs`; `TransportConfig` stays without `Clone`, so its public
API and every other consumer are unchanged. A unit test requires the frame
order to be permuted across seeds (the wire tests check only counts and
budgets). The number of extra CRYPTO frames is drawn per packet from 2..=10 and
stops early when the padding budget runs out (no connection kill for one
split); the padding is cut into a random number of runs, one per gap at most,
instead of at most four. A 200-flight unit test rejects a split histogram that
piles at 10 and a padding generator that cannot produce five runs. These
ranges are a model: the single capture shows one draw only.
Silent-peer probes rejoin queued retransmit fragments into contiguous ranges
before cutting them again, so a probe carries at most 12 CRYPTO frames instead
of every earlier split (up to 19 were seen before this change). The upstream files keep their original import order; the
`AEGIS-CHROME-*.diff` files contain only functional hunks.

This is not measured full Chrome equivalence; the carrier flag remains false.
See `docs/operations/quic-first-flight.md` and the beta follow-ups for limitations
and required BUILD/wire measurement. No new profile registration occurs.

## Custody

`UPSTREAM.json` records crate `quinn-proto` 0.11.19 and archive SHA-256
`0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`.
`AEGIS-DATAGRAM-FRAME.diff` restores transport_parameters; separate
`AEGIS-CHROME-*.diff` restore each newly modified upstream file. The
`local_additions` inventory records every new AEGIS source file. Reverse patches
and checksums are deterministic against the recorded upstream bytes, not a
claim that native tests or client measurements have run.

## Обновление lock-файла, 03.12.2026

Версия pin-project-lite 0.2.17 отозвана в crates.io. Lock-файл выбирает
0.2.19; исходный хеш upstream сохранён, а отдельная разница записана
в AEGIS-LOCK-PATCH.diff. Исходный код библиотеки не меняется.
