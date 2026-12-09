# macOS: v35 load acceptance (declared before any run)

Declared on 28 October 2026, before any v35 build was signed, installed or
run, against the v35 harness (`tools/macos/aegis-network-extension/harness`).
The declared A/B plan is [v35-ab-plan.json](v35-ab-plan.json), committed
together with this file; this commit's SHA goes into every v35 receipt.
These criteria do not change after a run. A window that misses one is a
FAIL and its receipt is kept; a retry gets a new name and never replaces a
failed receipt. Only measured gains are reported, with their confidence
interval; no factor is promised, and no model figure is part of this
acceptance.

## What v35 changes

- **The stream window (treatment, the product default).** A stream's
  window grows only while its credit-loop delay `q` is at most
  `min(60 ms, RTT/3)` on each of its last 3 measurements. `q` comes from
  Little's law over the credit the stream held (the relay's credit, the
  bytes h2 holds unread and the bytes it released) and the bytes it
  released, less the connection's least round trip. It returns to v33's
  128 KiB when `q` is at least 120 ms on 2 measurements in a row. A grown
  window whose last 4 measurements all had `q` above `min(60 ms, RTT/3)`
  gives back what the latest measurement says it overshot (amended below).
  A step whose window then queues (a return to 128 KiB within 2
  measurements of the step being kept), or a give-back from the 60-120 ms
  zone, holds the stream from growing for 64 round trips. Only one growth
  step runs per connection at a time, and a grown stream yields that turn
  while a stream of its connection still at 128 KiB waits for it (amended
  below). v34's 5/8 constant is gone. Measurements a stream under-used
  (under a quarter of its window per round trip) never enter the history.
- **Placement.** A new flow avoids a bulk connection whose latest `q` from
  a bulk measurement the stream did not under-use stood at 120 ms or more
  within the last 2 s, while another connection has a free slot. This is
  in both arms; the A/B makes no claim about it.
- **The control arm.** `aegis-ne-host --connect PROVIDER_ID OWNER_GENERATION
  RELAY_IP --window-policy fixed` runs one tunnel start with v33's fixed
  128 KiB stream window, in the same build, with the same placement and
  telemetry. Without the flag the start uses the v35 window. Nothing is
  persisted; on-demand and System Settings starts use the v35 window.
- **New lines.** `pool_policy mode:<adaptive|fixed>`, `pool_queue conn:<id>
  q_ms:<n> held_kib:<n> extra_kib:<n>`, `flow_queue conn:<id>
  q_bins:<lo>-<mid>-<hi> grows:<n> resets:<after_step>-<standing>`,
  `pool_take n:<n> queued:<n> conns_queued:<k>-<m>`, and the refusal
  `start_refused window_policy_refused`.
- **New harness pieces.** `WINDOW_POLICY` (empty or `fixed`), the validity
  row `window_policy`, the info rows `load_queue` and `load_takes`, the
  read-only relay socket sampler `relay_ss_loop.sh`, the Mac socket-queue
  sampler `mac_sockq_loop.sh`, their review `relay_ss_review.py`, and the
  paired analysis `ab_review.py`.

## Baselines (installed v34, a9dadf6e, extension 0.1.0/34)

All on cable en7, filter on, no capture, relay at its deployed commit:

- `window-v34-load-w1-r1`: pass. 9.3 Mbit/s in 45.0 s; `max_kib` 838,
  `load_win_kib` 830; L1 1.99/4.58 s; L2 556/726 ms; L3 1032 ms (warm
  973); L4 unavailable (7 samples).
- `window-v34-load-w2-r1`: FAIL. `load_download` ok=3/4 (stream 2 had
  41520741 B at 180 s); burst90 79/90 in 6.07 s; no UDP pong; burst24
  3.18 s; L2 571/2283 ms; L3 3653 ms (warm 1072); L4 292/839 ms on 109
  samples; 8.8 Mbit/s in total (2.8/1.8/2.6/6.9 per stream); RSS +6448 KiB.
- `window-v34-load-w3-r1`: information. 6/8 streams; burst90 65/90; 9.3
  Mbit/s; L2 605/917 ms; L3 3620 ms.
- v33 (b9adfe19), as in the [v34 acceptance](v34-load-acceptance.md):
  kernel4-r1 3.6 to 4.1 Mbit/s per stream and 14.5 in total; kernel8 5.2
  Mbit/s mean busy rate per connection.

Unpaired comparisons with these are reported only. The paired A/B below
is the comparison.

## Run rules

- Installed, notarized v35 only (CFBundleVersion 35). Each receipt records
  the CFBundleVersion, the source commit, the build receipt and this
  file's commit.
- The relay stays at its deployed commit. Relay observation is read-only
  (below). No relay sysctl, qdisc, congestion-control, unit, config or
  binary change; the relay steps R1 to R4 are the owner's.
- The window harness checkout is at the v35 commit and clean. Cable en7 is
  the default route; `LOAD_URL` is unset; the filter is configured,
  enabled and attached. No `LEAK_CAPTURE`, no sudo, no System Settings
  change.
- Host-free before each window: no Lima VM running; no `timing-*` or
  `reserve-reviewer_b` lock except the window's own; the tunnel Disconnected
  (wait at most 40 min, polling every 30 s, else the window is not
  started); at least 30 GB free. `reserve-reviewer_b` is held with start time
  and purpose and removed after; the harness holds `timing-reviewer_b`.
- At least 180 s idle, tunnel Disconnected, before every window.
- `aegis-ne-host --cert-status` shows `state=valid`, and `renew_at` is at
  least 45 min after the window's start (`renew_at` was
  2026-10-28T18:13:32Z at declaration). No window starts later than that.
- Passive samplers that never change the window: masked nettop (`-L 0 -s
  2 -m tcp -n -x`, the provider's and curl's rows), the provider's
  per-thread CPU, the Mac's TCP counters, relay-snap before and after
  (with the relay's `ip tcp_metrics show` and
  `net.ipv4.tcp_no_metrics_save`, read only and masked), the masked relay
  `ss` loop at 1 s, and the masked Mac socket-queue loop at 1 s
  (`netstat -an -p tcp`, Recv-Q and Send-Q of the relay :443 sockets).
- The relay `ss` loop runs inline over one SSH command started while the
  tunnel is Disconnected (no script file is copied to the relay): `umask
  077`, `setsid nohup timeout`, masking inside the pipeline before
  anything is written to its one `/tmp/aegis-ss-<window>.txt` file. It
  refuses to start when an `aegis-ss` file or process is left over. After
  the disconnect the file is fetched, masked again, refused if any full
  IPv4 literal or any IPv6 literal (bracketed or bare) remains, and
  removed; no `aegis-ss` file or process may remain. The relay's `ip
  tcp_metrics show` prints IPv6 bare, its own `source` address included:
  the same masks and refusal apply to it. The relay and Mac socket
  samplers are optional mechanism endpoints: when either is unavailable
  the window and its pair stay valid, and the receipt says so.
- Every receipt shows `window_policy` pass: `adaptive`, except `fixed` on
  the `-c` windows.
- Receipts keep `results.tsv`, `window.log`, `provider.log`,
  `load-stream.*`, `load-target.*.head` and the masked side files.
  Addresses are masked; failed receipts are kept.

## W1: one stream, the cap (treatment arm)

`window-v35-w1-r1`: `LOAD=1 LOAD_STREAMS=1 LOAD_BYTES=52428800`. One
attempt only.

Pass, all of:

1. `load_download`, `load_concurrent`, `load_connected_throughout`,
   `load_flow_burst_24`, `load_flow_burst_90`, `load_tcp_echo_v4` and
   `load_udp_echo_v4` pass, and `window_policy` passes (`adaptive`).
2. The cap is gone: `load_window` shows `above_initial=yes`,
   `load_placement load_win_kib` is above 128, and on the stream's
   connection at most 30% of busy nettop samples have 90 to 104 KiB in
   flight. **Not exercised** when the load stream's `flow_queue` line
   shows `grows:0` and its `lo` bin holds under half of its binned
   measurements: the stream was then not window-bound (its connection's
   congestion window held it), v35 correctly did not grow it, and item 2
   is neither passed nor failed. The growth evidence then comes from the
   A/B: `above_initial=yes` in at least half of the valid T windows
   (`ab_review.py analyze`: `w1_growth_evidence`).
3. L1 to L4 hold.

Reported: Mbit/s against kernel4-r1 (comparable only at an RTT of 162 to
209 ms and 1.5 to 4.7 loss signs per 10 MB) and against
`window-v34-load-w1-r1` (comparable only at 0.6 to 2.4 loss signs per 10
MB and the same RTT range); in flight p50/p90/max and the loss-response
sign; `budget_kib_max` and `denied_in_load`; `load_queue` and the stream's
`flow_queue`.

## W2: the S24b gate in the treatment arm

`window-v35-w2-r1`: `LOAD=1` (4 x 50 MiB within 180 s, default URL, no
`-L`, filter on). **This window is the gate's verdict.**

Pass, all of:

1. `load_download` (every stream exactly 52428800 bytes within 180 s,
   `target_status=2xx`), `load_concurrent`, `load_connected_throughout`,
   `load_flow_burst_24` (22/24), `load_flow_burst_90` (88/90),
   `load_tcp_echo_v4`, `load_udp_echo_v4`, `disconnect_verified`,
   `filter_armed_span` and `window_policy` (`adaptive`) pass.
2. Memory: `load_provider_rss` `growth_kib` at most 11264, one provider
   process throughout.
3. L1 to L4 hold.
4. Placement is recorded. `collision_case=not_exercised` is no evidence
   about streams that share a connection; when the case is exercised, the
   shared streams' rates are reported.

A retry (`window-v35-w2-r2`, at most one) is allowed only when r1 is
**invalid** for one of these declared reasons, none of them the build or
the path: a host-free breach found afterwards, a harness fault before the
connect, an identity renewal during the window, or an operator abort. A
retry is reported beside r1 and never substitutes for a valid r1. A valid
r1 that fails is the W2 verdict: FAIL.

A W2 failure is labelled **path-bound** only when the window's samplers
locate the queue on the path: the relay's `notsent` p50 on a failing
stream's connection is at least 64 KiB while that connection held no
extra credit (the provider log's `pool_queue` lines for the slowest bulk
flow's connection all show `extra_kib:0`), or the Mac's Recv-Q p90 on it
is under 16 KiB together with the relay's `rwnd_limited` under 10% of its
busy time. A `notsent` queue on a connection that held extra credit is
reported as **credit-or-path** (the client's larger credit fills the
relay's send buffer as surely as a lossy path does). Otherwise it is
reported as **unattributed**.

Reported: `load_filter_series`, `load_outbound_drops`, per-stream and
total Mbit/s, `load_queue`, `load_takes`, the relay and Mac socket
samples.

## W3: eight streams, information only (treatment arm)

`window-v35-w3-r1`: `LOAD=1 LOAD_STREAMS=8 LOAD_BYTES=209715200`.

- The mean busy rate per pooled connection (nettop samples above 1 Mbit/s,
  the mean of the per-connection means, as declared for v34) is expected
  to be at least 4.7 Mbit/s. The time-weighted busy rate is reported beside
  it (v33 5.24/4.89, v34 3.96).
- Also reported: `load_download`, `load_placement`, `load_window`,
  `load_queue`, and latency against the 8-stream limits: L2 p50 at most
  900 ms and p90 at most 1250 ms; L3 at most max(2200 ms, 1.3 x the
  window's own warm echo).
- A miss is a regression to examine, not a failure.

## Latency-under-load bounds for W1 and W2 (unchanged from v34)

- L1: `load_flow_burst_24` at most 2.9 s and `load_flow_burst_90` at most
  6.6 s.
- L2: `hs_p50_ms_max` at most 770 ms and `hs_p90_ms_max` at most 1150 ms.
- L3: `load_tcp_echo_v4` at most max(1100 ms, 1.3 x the same window's
  `tcp_echo_v4_warm`).
- L4: `rtt_queue_ms_p50` at most 100 ms and `_p90` at most 250 ms, judged
  only with `rtt_samples` at least 10. With fewer samples L4 is
  unavailable, neither passed nor failed, and the window is judged on L1
  to L3.
- `pool_queue`'s `q_ms` is reported beside L4, never in its place.

## A/B: the v35 window against the fixed window

The question: in one installed build and under the same path conditions,
does the v35 window move more bytes than v33's fixed window without worse
latency?

Arms:

- **C**: `WINDOW_POLICY=fixed`, v33's 128 KiB stream window with v35's
  placement and telemetry.
- **T**: `WINDOW_POLICY` unset, the v35 window and the product default.

Every A/B window is an unchanged S24b instance: the `LOAD=1` defaults (4
streams, 209715200 bytes, 52428800 each, 180 s bound, default URL, no
`-L`, filter on), cable en7.

### Names and order (declared in v35-ab-plan.json)

Windows are named `window-v35-ab<NN>-<c|t>-r<k>`, NN 01 to 16, run in this
order within each pair:

- 01 ct, 02 tc, 03 tc, 04 ct
- 05 tc, 06 ct, 07 ct, 08 tc
- 09 tc, 10 ct, 11 ct, 12 tc
- 13 ct, 14 tc, 15 tc, 16 ct

Sentinel sets (1 single and 4 parallel 25 MiB transfers outside the
tunnel, with the relay `ss` loop at 1 s): `path-probe-v35-s1-r1` before
pair 01, `-s2-r1` after pair 04, `-s3-r1` after 08, `-s4-r1` after 12, and
`-s5-r1` after the last pair.

The series: s1, `window-v35-w2-r1`, `window-v35-w1-r1`, pairs 01 to 04,
s2, 05 to 08, s3, the interim analysis, 09 to 12, s4, 13 to 16, s5,
`window-v35-w3-r1`. When the interim stops the series, s5 and W3 still
run. A permitted W2 retry runs last, after its own sentinel set
`path-probe-v35-w2r2-r1`. The order is enforced by `ab_review.py next`,
from which the window wrapper takes every name, the W2 retry included
(offered only when `window-v35-w2-r1`'s `run.txt` carries one of the
declared reasons below).

### Pair validity

A pair is **invalid** only for these external or procedural causes:

- a host-free breach at a window's start (a Lima VM running, another
  agent's `timing-*` lock, the tunnel not Disconnected), or less than 180
  s idle before a window;
- a harness fault before the connect (the window refused in preflight, or
  never reached its connect);
- the second window started more than 15 minutes after the first one
  started;
- an identity renewal between the two windows, or `renew_at` within 45
  minutes of a window's start;
- a different CFBundleVersion, owner commit or env between the two
  windows, except `WINDOW_POLICY`;
- an operator abort.

Anything that happens after the connect is an observation for its arm,
never a reason to re-run: a provider crash, a session loss, a start
refusal, a harness that did not finish, a stream that delivered less. Such
a window counts as an S24b FAIL for its arm, and its S uses the bytes
actually moved (below).

The series stops, and the build is reported as failed, when the arm label
or the control mechanism cannot be trusted: a `window_policy` failure (no
`pool_policy` line, or a mode other than the arm's); a connected A/B
window without the `window_policy` row, or whose row expected another
arm's mode than the pair's; a start refused for its window-policy option
(`start_refused window_policy_refused`) in either arm; or a control (`-c`)
window that reached its connect and never connected. A treatment window
that never connected is an observation (an S24b FAIL).

An invalid pair is re-run whole, both windows in the same order, as
`-r<k+1>`, right after. At most two re-runs; invalid attempts are kept and
listed; a pair invalid three times is missing. `ab_review.py next` offers
a pair's second window only while it can still start within 15 minutes
of the first one's start after the 180 s idle (now + 180 s - the first
start at most 900 s); otherwise that attempt is invalid (`pair_gap`) and
its re-run comes next.

### Endpoints

- **Primary, throughput:** S = the sum over the 4 streams of
  `bytes_i / elapsed_i` from `load-stream.i`. A stream that delivered
  exactly 52428800 bytes within 180 s uses its own elapsed time (`t1 -
  t0`); any other stream (short, failed or aborted) counts `bytes_i / 180
  s`, the bound. Per pair, `d = ln(S_T / S_C)`.
- **Co-primary, aggregate rate:** A = the bytes of all 4 streams over the
  window's makespan, from the first stream's `t0` to the last stream's
  `t1` when every stream delivered its 52428800 bytes within 180 s (then
  it is `load_throughput`'s `total_mbit_s`), and over 180 s when any
  stream is incomplete. Per pair, `ln(A_T / A_C)`. S credits an early
  finisher at its full rate; A is set by the slowest stream, so an uneven
  allocation that S would reward shows here.
- A window whose S or A is under 1 KiB/s (it moved almost nothing after
  connecting) counts 1 KiB/s, so its pair stays in with a large but finite
  penalty; such windows are listed.
- **Primary, latency:** the `load_flow_burst_90` wall time, as `ln(T/C)`
  per pair, non-inferior with margin 1.25 (the upper bound of its CI at
  most 1.25). A failed burst counts its wall time as reported.
- **Secondary latency rows (regression detection only):**
  `load_tcp_echo_v4` ms, `hs_p90_ms_max` during the load, and
  `rtt_queue_ms` p50 and p90 (only pairs where both windows have
  `rtt_samples` at least 10), each as `ln(T/C)`.
- **S24b** (the W2.1 items and W2.2 memory): pass or fail per window,
  counted per arm.
- **Secondary throughput, reported:** `total_mbit_s` and the slowest
  stream's rate.
- **Mechanism, reported:** relay loss events per segment and `notsent`
  p50/p90 per connection by arm; the Mac Recv-Q per connection by arm;
  `pool_queue` q by arm; the sentinels' 4-flow sum and single-flow rate,
  and the relay's `tcp_metrics` entry for the Mac before each window,
  analysed by the preceding window's arm (by hand from the relay-snap
  files; no tool reads them).

### Noise and power (modelled; amended below)

The confidence interval is `exp(mean +/- t(1 - alpha/2, n - 1) x SD /
sqrt(n))`: alpha 0.01 at the interim (n = 8, t = 3.499) and 0.05 at the
final (n = 16, t = 2.131; t(n - 1) for 12 to 15 pairs).

The operating characteristics below are **modelled, not measured**: they
come from `harness/ab_oc.py` (seed 35, 2000 series per cell), which runs
whole simulated series through `ab_review.py`'s own decision (the interim
once on the first 8 valid pairs, the final on all 16). Its model: each
stream runs at a median 420 kB/s times the arm's true ratio, with
log-normal spreads for the pair's time of day (0.30, shared by its two
windows), the window's path state and each connection (0.15 and 0.40,
"moderate"; 0.25 and 0.60, "wide"); a stream short of 50 MiB at 180 s is
an S24b download failure, and every window also fails S24b with an extra
probability of 0 or 0.3. That gives a paired SD of `d` of 0.36 (moderate)
or 0.57 (wide), of the aggregate's 0.30 or 0.40, and an S24b failure rate
per window of 0.54 to 0.77 (3 of the 5 v33/v34 4-stream receipts failed).
The latency rows' single-window log-SDs are measured from the v33
4-stream receipts for burst90 (0.20) and the TCP echo (0.16); for
`hs_p90_ms_max` (0.12) and the `rtt_queue` rows (0.35) they are
**assumed**, as no v33 receipt has those rows.

| true T/C (per stream) | accepted (GAIN or NON-INFERIOR) | REGRESSION |
|---|---|---|
| 0.85 | at most 0.005 | 0.50 (moderate), 0.29 to 0.31 (wide) |
| 1.00 | 0.10 to 0.12 (moderate), 0.05 to 0.07 (wide) | 0.10 to 0.11 (0.06 to 0.07 without the assumed rows) |
| 1.13 | 0.40 to 0.42 (moderate), 0.18 (wide) | 0.05 to 0.07 |
| 1.30 | 0.72 (moderate), 0.43 to 0.45 (wide) | 0.05 to 0.06 |
| 1.13, latency 1.30x worse in T | 0 | at least 0.996 |

So 16 pairs resolve a true 1.3x gain with probability 0.43 to 0.72 and a
1.13x one with 0.18 to 0.42; below 1.3x the likeliest outcome is NO
RESOLVABLE DIFFERENCE, which is inconclusive. With no true difference a
false REGRESSION has probability 0.06 to 0.11, mostly from the latency
rows' and the two throughput endpoints' regression tests. The S24b sign
test alone (exact, independent failures with probability 0.1 to 0.5 in
both arms) regresses with probability at most 0.0003 at the interim and
0.020 at the final, and blocks GAIN or NON-INFERIOR with at most 0.028 and
0.051. GAIN itself is rare even for a real gain: 0.02 to 0.32 of series
at 1.13x to 1.3x end in GAIN at either look, the rest of the accepted ones
in NON-INFERIOR.

### Looks

No claim before 8 valid pairs. The **interim** is taken exactly once, on
the first 8 valid pairs in declared order (99% CI): GAIN or REGRESSION
there is the verdict and stops the series (s5 and W3 still run);
otherwise the series runs on with no other look until it ends. The
**final** is taken once, when the series ends, over all its valid pairs,
provided there are at least 12 (95% CI, t(n - 1)). The series ends when
every declared pair is valid or missing, or early by the deadline, the
host not becoming free within 40 minutes, or an operator stop, which the
operator records as `series-end.txt` in the receipts directory with
`reason=deadline`, `host_not_free` or `operator_stop`. A series that ends
with 8 to 11 valid pairs keeps the interim's CONTINUE: cut short, and
inconclusive. With an interim at 0.01 and a final at 0.05 the overall
error rate is somewhat above 0.05; the modelled characteristics above
include both looks.

## Decision rule (declared)

At each look, over its valid pairs:

- **GAIN**, all of:
  - the lower bound of `exp(mean d)` is above 1.15 at the interim or above
    1.10 at the final;
  - `d > 0` in at least `ceil(0.75 n)` pairs (6 of 8, 9 of 12, 12 of 16);
  - the aggregate rate's lower bound is at least 0.90;
  - the primary latency row's upper bound is at most 1.25;
  - no secondary latency row shows REGRESSION;
  - the S24b sign test's one-sided p (T worse) is above 0.10.
- **NON-INFERIOR** (final only), all of:
  - the lower bound of `exp(mean d)` is at least 0.90;
  - the aggregate rate's lower bound is at least 0.90;
  - the primary latency row's upper bound is at most 1.25;
  - no secondary latency row shows REGRESSION;
  - the S24b sign test's one-sided p (T worse) is above 0.10.
- **REGRESSION**, any of:
  - the upper bound of `exp(mean d)` is below 1.00;
  - the aggregate rate's upper bound is below 1.00;
  - a latency row (primary or secondary) has its lower bound above 1.00
    and its point estimate above 1.25;
  - the S24b sign test's one-sided p (T worse) is at most the look's
    alpha (0.01 at the interim, 0.05 at the final).
- Otherwise: **CONTINUE** at the interim, and **NO RESOLVABLE
  DIFFERENCE** at the final, reported with the CIs.
- **NO CLAIM** with fewer than 8 valid pairs.

The S24b sign test: of the look's valid pairs, `b` had only T fail S24b
and `c` only C; `p = P(X >= b)` for `X ~ Binomial(b + c, 1/2)` (1 when `b
+ c = 0`). Pairs where both or neither failed carry no evidence either
way. Both counts and p are reported.

The primary latency row missing in more than 2 pairs is unavailable,
which blocks GAIN and NON-INFERIOR. A secondary row missing in more than 2
pairs is reported as unavailable and cannot show REGRESSION. The interim
stops the series on GAIN or REGRESSION. Sentinels stratify the results and
flag drift; they never exclude a pair. The A/B never relaxes the S24b
gate.

## v35's verdict

- **The v35 window is accepted as the default** when W1 passes (or its
  item 2 is not exercised and the A/B's growth evidence holds), W2-r1
  passes, and the A/B ends in GAIN or NON-INFERIOR.
- **NO RESOLVABLE DIFFERENCE, CONTINUE at a cut-off series, or NO CLAIM is
  inconclusive**: the v35 window is not accepted as the default on that
  evidence, and the default is the owner's decision.
- **A W2-r1 that fails is a FAIL** whatever the A/B shows. Its receipt
  reports the path state (sentinels, relay `ss`, Mac socket queues,
  per-connection loss) and the attribution rule above, never a pass.
- **REGRESSION** means the v35 window is not accepted as the default; the
  next default is the owner's decision.
- A GAIN is reported only as the measured ratio with its CI.
- The placement change (P1) is in both arms: no claim is made for it;
  `load_takes` is reported.

## Deadline and resumption

- The identity's `renew_at` bounds the series: no window starts within 45
  minutes of it. A pair never straddles a renewal.
- The series may resume after a renewal under this same plan, once
  `--cert-status` shows `state=valid` with a new `renew_at`. Pairs before
  and after the renewal are reported as two strata beside the pooled
  analysis (`ab_review.py analyze`: `strata`, by `renew_at`); the decision
  rule applies to the pooled valid pairs.
- A series that ends early (deadline, host not free within 40 minutes,
  or a stop; `series-end.txt`) is analysed once at its end: NO CLAIM
  under 8 valid pairs, the interim's verdict at 8 to 11, and the final
  look at 12 to 15 (alpha 0.05, t(n - 1)). s5 and W3 still run when time
  allows.

## Outside this acceptance

- SETTINGS_INITIAL_WINDOW_SIZE stays 131072 and the connection
  WINDOW_UPDATE 15663105; that is checked by a capture under the vendored
  h2's custody steps, not by these windows.
- Upload is not measured (relay step R4).
- The relay steps R1 to R4 are the owner's.
- No leak, identity or filter check is weakened and no exclusion is
  added. A LEAK_CAPTURE window under load still needs the owner's sudo.

## Amendments before any run

Any change made before the first v35 window is declared here first, with
its date. None after.

28 October 2026, during the v35 implementation, before any v35 build was
signed, installed or run. Each makes a statement above exact; none changes
a gate, a bound or the decision rule:

- The 60 to 120 ms zone's give-back. A grown window whose last 4
  measurements all had `q` above `min(60 ms, RTT/3)` gives back what the
  latest measurement says it overshot, not its whole latest step: the
  window is scaled by `(RTT + min(60 ms, RTT/3))` over the measured loop
  time (the credit it held over the bytes it released), at least 16 KiB,
  and the stream holds for 64 round trips. Giving back the whole step left
  a window that could not keep a bottleneck busy (h2 lets the relay's
  credit fall to 2/3 of the window between announcements), 85 to 88% of
  the path's rate in the source tests against 94 and 90% now.
- `window_policy` is `unavailable` (`not_connected`), not failed, for a
  window that never connected: such a window logged no `pool_policy` line
  and is an observation for its arm (an S24b FAIL), not a reason to stop
  the series. A connected window without the line, or with another mode,
  still fails it and stops the series.
- W2's attribution: "a failing stream's connection" is the relay socket
  that moved the fewest bytes during the load among those that moved at
  least 1 MiB (one stream per connection in W2; behind a NAT the relay's
  port need not be the Mac's, so the relay and Mac samples are not matched
  socket by socket). The Mac side of the rule uses every Mac relay
  socket's Recv-Q p90 (`relay_ss_review.py attribute`).
- `pool_take` is written with `pool_state` only when flows were taken
  since its line before or a connection taking streams is queued.

28 October 2026, after the v35 reviews (policy, leak and A/B lenses),
before any v35 build was signed, installed or run. These change the
decision rule, its endpoints and its looks; they were made because the
reviews showed the rule above them could not control its errors:

- **S24b.** The count rules ("T has at least 2 more S24b failures than C"
  is a REGRESSION; GAIN and NON-INFERIOR need T's failures at most C's)
  are replaced by the exact one-sided sign test on the discordant pairs:
  REGRESSION when its p is at most the look's alpha, and GAIN or
  NON-INFERIOR only when it is above 0.10. Under no difference the count
  rule alone was a false REGRESSION in 0.17 to 0.23 of interims and 0.25
  to 0.30 of finals at this path's failure rates, and blocked GAIN in
  about 0.4.
- **Looks.** The interim is taken exactly once, on the first 8 valid
  pairs; `ab_review.py next` had re-run it at every valid pair from the
  8th on (undeclared looks). The final is taken once at the series' end,
  with at least 12 valid pairs (t(n - 1)); before, it needed exactly 16,
  and 8 to 15 fell back to the interim's alpha 0.01, so NON-INFERIOR was
  out of reach whenever one pair went missing. The sign condition is
  `ceil(0.75 n)` pairs. The series' end is recorded in `series-end.txt`.
- **Aggregate rate.** A co-primary endpoint: the bytes of all streams
  over the makespan (180 s when any stream is incomplete), whose lower
  bound must be at least 0.90 for GAIN or NON-INFERIOR and whose upper
  bound below 1.00 is a REGRESSION. S alone credits an early finisher at
  its full rate and missed v34's W2 against v33 (S ratio 0.90 where the
  total rate's was 0.61 and the slowest stream's 0.51).
- **Floor.** A window that moved almost nothing counts 1 KiB/s (before,
  an undeclared 1 byte/s gave a pair `d` of about 14); floored windows are
  listed.
- **Stops.** A connected A/B window without the `window_policy` row, or
  whose row expected another mode than its arm's, a start refused for its
  window-policy option, and a control window that reached its connect and
  never connected stop the series like a `window_policy` failure.
- **Gap and retry.** `next` offers a pair's second window only while it
  can still start after the 180 s idle within the 900 s gap, and offers
  the declared W2 retry after the coda.
- **Plan.** `v35-ab-plan.json` is now `v35-ab-r2`; `check-plan` refuses
  any value that is not the declared one, and `analyze` prints the plan
  file's SHA-256.
- **Noise and power.** Rewritten from a simulation of the declared rule
  (`harness/ab_oc.py`), with the model's inputs marked modelled or
  assumed; the earlier `hs_p90_ms_max` spread came from five evenly spaced
  invented values and is gone.
- **W2 attribution.** A `notsent` queue counts as path-bound only when
  the slowest bulk flow's connection held no extra credit; otherwise it is
  credit-or-path. `relay_ss_review.py attribute` reads the provider log
  for this.
- **Relay samples.** The masks and the local refusal also cover bare IPv6
  literals (`ip tcp_metrics show` prints the relay's own `source`
  address).
- **Window rule and placement (source).** A grown stream yields its
  connection's step token while a stream there still at 128 KiB waits for
  it, so every stream takes its first step before any takes another
  (36e9a961 let the stream just judged step again at once, so streams on
  one connection ramped one after another). A measurement a stream
  under-used never marks its connection queued (its idle credit read as
  delay). Neither changes a gate, a bound or a threshold of W1 to W3.
- **Computed outputs.** W1's fallback growth evidence and the renewal
  strata are computed by `ab_review.py analyze`; the `tcp_metrics` entry
  by preceding arm is computed by hand.

Parent: [macOS documentation](README.md).
