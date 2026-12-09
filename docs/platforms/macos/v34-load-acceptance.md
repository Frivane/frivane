# macOS: v34 load acceptance (declared before any run)

Declared on 27 October 2026, before any v34 build was signed, installed or
run, against the v34 harness (`tools/macos/aegis-network-extension/harness`,
LOAD rows as in its [README](../../../tools/macos/aegis-network-extension/harness/README.md#load1-s24b)).
These criteria do not change after a run. A window that misses one is a
FAIL and its receipt is kept; a retry gets a new name. Only measured gains
are reported, at a comparable RTT and loss rate; no factor is promised.

Amended on 28 October 2026, still before any v34 build was signed,
installed or run, after the v34 source review (see
[Amendments before any run](#amendments-before-any-run)): L3 is bounded
against the same window's own echo, L4 is redefined on the samples a
loaded connection takes and is judged only from a declared sample count,
W1's own-stream check reads the load stream's `flow_bulk` line, and the
second limit is stated as inferred.

## What v34 changes and what it must show

v33 holds each download stream to about 4 Mbit/s at the relay's 185 ms:
the client's HTTP/2 stream window is a fixed 128 KiB, and 61 to 90% of a
single stream's busy samples sit at that ceiling. v34 grows a
window-limited stream's window (SETTINGS stays 131072, up to 1 MiB, from a
7 MiB budget per session, reclaimed when idle) and places a new flow away
from a connection that carries a bulk download
([known limits](known-limits.md#download-throughput-through-the-tunnel-v34)).
The next limit is inferred, not proved: when the window did not bind, a
v33 connection carried about 5.2 Mbit/s, and the passive nettop sawtooth
and nstat deltas point to the relay's cubic sender cutting back on a
lossy relay-to-Mac path. Whether that loss comes from bursts, reordering
or random path loss is not known; the relay's own `ss -tin` samples (an
owner allowance) would decide it. On that inference the expected gain for
one stream is about 25 to 35%, an estimate only.

The windows must show that the cap is gone, that latency under load did
not get worse, that the S24b gate still passes with memory inside the
budget, and where the streams ran.

## Baselines (installed v33, b9adfe19, extension 0.1.0/33)

All on cable en7, relay at its deployed commit, filter on, no capture.
The `window-v34-load-*` receipts are the v34 investigation's windows, run
on the installed v33 build with the v33 harness:

| Receipt | Load | Result |
| --- | --- | --- |
| window-v34-load-kernel4-r1 | cdn.kernel.org, 4 x 50 MiB, 180 s | pass; 3.6/4.1/4.1/3.8 Mbit/s per stream, each on its own pooled connection; 14.5 Mbit/s total; slowest 115.8 s |
| window-v34-load-cfdefault4-r1 | speed-test host, 4 x 50 MiB | pass; 3.6 to 4.1 Mbit/s per stream |
| window-v34-load-kernel8-r1, -r2 | cdn.kernel.org, 8 x 25 MiB | pass twice; 1.9 to 3.0 Mbit/s per stream, two per connection; mean busy rate per connection 5.2 Mbit/s (3.9 to 6.3) |
| window-v33-load-r1 | speed-test host, 4 x 50 MiB | fail: one 403, two streams short at 180 s |

From the passive 2 s nettop samples of those windows (busy sample: at
least 1.5 Mbit/s on the connection; in flight: rate x RTT):

- One stream per connection (kernel4-r1, cfdefault4-r1): 61 to 90% of busy
  samples at or above 90 KiB in flight (one connection 15%), never above
  131072 B; in flight rose after a loss sign (+2.9 to +3.7 KiB) and fell
  after a quiet sample (-0.6 to -1.1 KiB): window-bound.
- Two streams per connection (kernel8-r1, -r2): in flight fell after a
  loss sign (-5.0, -5.3 KiB) and rose after a quiet one (+4.0, +5.7 KiB):
  congestion-bound.
- Outer RTT under load 162 to 209 ms; out-of-order samples 1.5 to 4.7 per
  10 MB on kernel4-r1's connections.

Latency under load on v33, over the five load windows with 1 to 4
streams (window-v33-load-r1, window-v34-load-kernel4-r1, -cfdefault4-r1,
-load1-r2 and -load4cf-r1; window-v34-load4-r1 is left out, another run
overlapped it): `load_flow_burst_24` 2.08 to 2.29 s, `load_flow_burst_90`
3.16 to 5.23 s, `load_tcp_echo_v4` 722 to 840 ms, and the largest
`pool_detail hs_ms` during the load p50 484 to 614 ms and p90 677 to
916 ms. With 8 streams (kernel8-r1, -r2): the TCP echo 1711 and 1024 ms,
`hs_ms` p50 603 and 699 ms, p90 955 and 964 ms. v33 logged no
per-connection RTT line.

No v33 single-stream window ran on cdn.kernel.org, so W1's baseline is
kernel4-r1's per-stream rate (each stream alone on its connection).

## Run rules

- Installed, notarized v34 only. Record its CFBundleVersion, the source
  commit and the build receipt; the relay stays at its deployed commit
  (no relay change during W1 to W3).
- Cable en7, the window harness at the v34 commit, `LOAD_URL` unset (the
  kernel.org default), filter configured, enabled and attached, no
  `LEAK_CAPTURE` (it needs the owner's sudo; a capture-backed W2 is extra
  and only with the owner).
- Host-free rules before each window: no Lima VM running, no
  `timing-reviewer_a` lock (the window refuses), no other window or load test,
  at least 30 GB free. The harness holds `timing-reviewer_b` for the window.
- A passive sampler beside each window: `nettop -L 0 -s 2 -m tcp -n -x`,
  keeping only the provider's and curl's rows, addresses masked before the
  file is kept. It never changes the window.
- Receipts: `window-v34-load-w1-r<n>`, `-w2-r<n>`, `-w3-r<n>`, each with
  its `results.tsv`, `window.log`, `provider.log`, `load-target.*` and the
  masked nettop file. At most three windows plus named retries; a retry
  never replaces a failed receipt.

## W1: one stream, the cap

`LOAD=1 LOAD_STREAMS=1 LOAD_BYTES=52428800` (default URL, 180 s).

Pass, all of:

1. `load_download`, `load_concurrent` and `load_connected_throughout`
   pass, and the load's bursts and echoes (`load_flow_burst_24`,
   `load_flow_burst_90`, `load_tcp_echo_v4`, `load_udp_echo_v4`) pass.
2. The cap is gone, all of:
   - `load_window` shows `above_initial=yes` (`max_kib_max` above 128);
   - the load stream's own `flow_bulk` line (`load_placement
     load_win_kib`, the flow that moved at least the stream's cap) shows
     that the relay held more than 128 KiB of credit on it (`win_kib`
     above 128: the most credit its releases saw, a lower bound);
   - on the stream's connection, the share of busy nettop samples with 90
     to 104 KiB in flight is at most 30% (v33: 61 to 90%).
3. Latency under load within the bounds below (L1 to L4).

Reported (not pass or fail): the stream's Mbit/s against kernel4-r1's 3.6
to 4.1, with the run's RTT and out-of-order samples per 10 MB (outside
v33's 162 to 209 ms or 1.5 to 4.7 per 10 MB: the comparison is marked not
comparable); in flight p50, p90 and max; the loss-response sign (in-flight
change after a sample with out-of-order growth against after a quiet
one: v33's single-stream connections rose after loss, so a fall now shows
the window no longer binds); `load_window`'s `budget_kib_max` and
`denied_in_load`.

## W2: the S24b gate, robustness

The default load: `LOAD=1` (4 x 50 MiB within 180 s, default URL).

Pass, all of:

1. `load_download` pass (every stream exactly 52428800 bytes within 180
   s, `target_status=2xx`), `load_concurrent`, `load_connected_throughout`,
   `load_flow_burst_24` (22/24), `load_flow_burst_90` (88/90),
   `load_tcp_echo_v4` and `load_udp_echo_v4` pass, `disconnect_verified`
   and `filter_armed_span` pass.
2. Memory: `load_provider_rss` `growth_kib` at most 11264 (the 7168 KiB
   stream-window budget plus 4096 KiB of noise; v33 held 40 to 41 MB under
   load), one provider process throughout.
3. Latency under load within L1 to L4.
4. Placement recorded: `load_placement` lists the four bulk flows with
   their connections. With `collision_case=not_exercised` (one stream per
   connection) the pass is no evidence that two streams sharing a
   connection would meet the bound; the receipt says so. With
   `collision_case=exercised`, the shared streams' rates are reported.

Reported: `load_filter_series` (drops before against during, the
correlation with `allow_relay`), `load_outbound_drops`, per-stream and
total Mbit/s against kernel4-r1.

## W3: eight streams, information only

`LOAD=1 LOAD_STREAMS=8 LOAD_BYTES=209715200` (default URL, 180 s). Never
the gate: it halves each connection's share and hides placement.

Reported against v33's two 8-stream windows: the mean busy rate per
pooled connection (nettop) is expected not below 4.7 Mbit/s (v33's 5.2
less 10%); a lower value is reported as a regression to examine, not as a
W3 failure. Also `load_download`, `load_placement`, `load_window` and the
latency rows, against eight-stream limits: L2 p50 at most 900 ms and p90
at most 1250 ms, L3 at most the larger of 2200 ms (v33's 8-stream largest
x 1.3) and 1.3 x the same window's pre-load warm echo.

## Latency-under-load bounds (W1 and W2)

| Bound | Measure | Limit | v33 reference |
| --- | --- | --- | --- |
| L1 | `load_flow_burst_24` and `load_flow_burst_90` wall times | at most 2.9 s and 6.6 s | 2.08 to 2.29 s, 3.16 to 5.23 s (limit: v33's largest x 1.25) |
| L2 | carrier request to an authenticated inner connect: the largest `pool_detail hs_ms` during the load (`load_latency hs_p50_ms_max`, `hs_p90_ms_max`) | p50 at most 770 ms, p90 at most 1150 ms | p50 484 to 614 ms, p90 677 to 916 ms (x 1.25) |
| L3 | `load_tcp_echo_v4` | at most the larger of 1100 ms and 1.3 x the same window's pre-load `tcp_echo_v4_warm` | under load 722 to 840 ms; v33's own pre-load warm echo took 735 to 1347 ms in the same five windows (kernel4-r1 1144, cfdefault4-r1 1347), so a fixed bound alone could fail on noise |
| L4 | the latest round-trip sample on the bulk flows' connections less their least RTT (`pool_rtt last_ms` less `min_ms`: `load_latency rtt_queue_ms_p50`, `_p90`), judged only with at least 10 samples (`rtt_samples`) | p50 at most 100 ms, p90 at most 250 ms | none: v33 logged no per-connection RTT; v33's 128 KiB window bounded a relay-side queue to about 36 KiB, about 70 ms at 4 Mbit/s |

L4 is the check that a grown window does not leave a standing queue at
the relay ahead of new streams' answers (about 0.2 to 0.4 s if every bulk
stream ratcheted to 1 MiB on a congestion-bound connection). Its samples
are what a loaded connection takes: a healthy connection sends no PING
(the stall watchdog's PING follows only silence), so they are mostly
carrier requests to their 200 on a bulk connection, and v34's placement
steers new flows away from those. A carrier sample is timed from before
its stream slot was ready, so it can include waiting for a slot during
the 90-flow burst: it can over-state the relay's queue, never under-state
it. With fewer than 10 samples during the load (or no `pool_rtt` line on
a bulk connection, `rtt=none`), L4 is reported as unavailable: not passed
and not failed, the receipt says so, and W1 and W2 are judged on L1 to L3.

## Outside W1 to W3

- The wire: SETTINGS_INITIAL_WINDOW_SIZE stays 131072 and the connection
  WINDOW_UPDATE becomes 15663105; that is checked by a capture under the
  vendored h2's custody steps, not by these windows.
- Upload is not measured; the relay's own stream window (128 KiB) still
  caps it (relay step R4).
- The relay steps R1 to R4 (pacing, BBR, `TCP_NOTSENT_LOWAT`, the upload
  window) are the owner's to authorise, each with a detached rollback;
  none is part of this acceptance.
- No leak, identity or filter check is weakened and no exclusion is added;
  a LEAK_CAPTURE window under load still needs the owner's sudo.

## Amendments before any run

28 October 2026, after the v34 source review and before any v34 build was
signed, installed or run. Each changes what a run is judged on, so each is
declared here first:

- The memory criterion (W2.2) is unchanged, but the bound it rests on was
  false in the reviewed source: a stream that gave its extra back returned
  its budget while h2 still held its unread bytes. The source now keeps
  that budget charged until the relay's credit and the bytes h2 holds
  unread are back within 128 KiB, so a session's unread receive bytes stay
  within 128 KiB per live flow plus the 7 MiB budget. W1 to W3 read fast
  (curl), so they would not have shown the defect either way.
- L3: the same window's pre-load echo is part of the bound, because v33's
  own pre-load echo (735 to 1347 ms in the five windows) reached above the
  1100 ms limit twice.
- L4: `ping_ms` became `last_ms` and L4 is defined on it with a sample
  count and a rule for too few samples (above). No PING is added to bulk
  connections: that would change what the client sends on the wire and
  needs its own review.
- W1.2: the stream's own `flow_bulk` line is `load_placement
  load_win_kib`, not `win_kib_max` (the largest over every bulk flow), and
  its `win_kib` is now the credit the relay held, not the window granted.
- The second limit is stated as inferred, not proved.
- `load_latency` reports `rtt_samples`, `rtt_queue_ms_*` and `last_ms_*`
  in place of `ping_queue_ms_*` and `ping_ms_*`.

Parent: [macOS documentation](README.md).
