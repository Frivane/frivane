# macOS: v36 load acceptance (declared before any run)

Declared on 28 October 2026, before any v36 window, against the installed
build 35 and the harness at this file's commit
(`tools/macos/aegis-network-extension/harness`). The declared plan is
[v36-ab-plan.json](v36-ab-plan.json) (`v36-ab-r1`), committed together
with this file; `ab_review.py check-plan` accepts exactly it (and v35's
`v35-ab-r2`, unchanged) and refuses any edited value. This commit's SHA goes
into every v36 receipt. These criteria do not change after a run. A window
that misses one is a FAIL and its receipt is kept; a retry gets a new name
and never replaces a failed receipt. Only measured results are reported,
with their confidence intervals.

v36 answers one question: **under the relay condition R1-R3, does the v35
stream window (adaptive) stay the default, or does the default return to
v33's fixed 128 KiB window?** It is not a new build. A v36 build follows only
from the outcome (below).

## What changed since v35

The v35 acceptance ([v35-load-acceptance.md](v35-load-acceptance.md)) ended
with W1-r1 PASS (exactly at its 30% band bound), W2-r1 PASS (S24b 4/4 in
134.2 s, 12.5 Mbit/s) and the A/B at REGRESSION on 16 of 16 valid pairs:
`load_tcp_echo_v4` T/C 1.359 (95% CI 1.045 to 1.768; echo resets 9/16 T
against 4/16 C); throughput S 1.100 (0.603 to 2.005) and the aggregate
0.901 (0.546 to 1.488) unresolved; burst90 non-inferior (upper 1.192);
S24b failed in 16/16 T and 13/16 C windows (sign test 3:0, p 0.125). The
relay's samples located the mechanism: `notsent` p50 8248 B in T against
1140 B in C and 0.00151 against 0.00092 loss events per segment, so the
larger credit filled the relay's send queue on a lossy path whose cubic
sender backed off (single-flow sentinels 0.3 to 3.8 Mbit/s while 4-flow
totals were 26 to 34 Mbit/s).

The new condition is the relay, not the client:

- **Relay condition R1-R3 (test relay, runtime only).** Applied on
  2026-10-28 at 17:50:41Z (run 39add45fed1d4e1d) under the owner's
  standing test-relay approval, with a detached rollback armed before the
  change and two fresh SSH checks after it: `modprobe tcp_bbr`,
  `net.core.default_qdisc=fq`, root qdisc `fq` on the relay's egress
  device, `net.ipv4.tcp_congestion_control=bbr` (R2; R1 is the fq pacing it
  needs) and `net.ipv4.tcp_notsent_lowat=131072` (R3). Before: cubic,
  `fq_codel` default, `pfifo_fast` root, notsent_lowat 4294967295. Nothing
  persistent was written, so a relay reboot restores the old values. The
  relay binary, its unit, config, authority, certificates, invitations and
  UFW did not change; its process, start time and binary hash were the same
  before and after. The relay sets neither `TCP_CONGESTION` nor
  `TCP_NOTSENT_LOWAT` on its sockets, so every relay connection opened after
  17:50:41Z inherits bbr and the 128 KiB mark.
- **Client.** None. The installed app stays CFBundleVersion 35 (source
  ddbca7cc, build receipt
  `v35-20261028T120225Z-ddbca7cc488d.json`); nothing is rebuilt for the
  measurement. The harness checkout moves to this commit: only
  `ab_review.py` and `relay_ss_review.py` changed (below), not the window
  harness.
- **Harness.** `ab_review.py` accepts the v36 plan: the renewal window, the
  W2 gate on both arms with its retry, the relay condition as a validity
  input, the interim that stops only on REGRESSION, the deadline, each
  row's own verdict, the W2 gate per arm and the default-policy rule.
  `relay_ss_review.py` records each socket's congestion control (`cc`).
  v35's behaviour under its own plan is unchanged (its 31 tests pass, and
  its final analysis of the v35 receipts gives the same REGRESSION).

## Run rules

v35's run rules hold (installed build only, cable en7 the default route,
`LOAD_URL` unset, the filter configured, enabled and attached, no
`LEAK_CAPTURE`, no sudo, no System Settings change; masked passive
samplers; receipts kept, addresses masked, failed receipts kept), with
these changes and additions:

- **Owner checkout.** The window harness checkout is clean at this commit.
  Each receipt's `run.txt` records `build=35`, `source=ddbca7cc...`,
  `owner_head=<this commit>` and the build receipt.
- **Host-free.** Before each step: no Lima VM running, no `timing-*` lock
  and no stand reserve lock except the step's own, the tunnel
  Disconnected, at least 30 GB free, at least 180 s idle with the tunnel
  Disconnected. The wrapper waits at most 40 minutes, polling every 30 s;
  a step not started for a busy host is offered again (same name, nothing
  started) after one more such wait. A second consecutive miss ends the
  series (`series-end.txt reason=host_not_free`). A pair whose second
  window cannot start within 15 minutes of its first is invalid
  (`pair_gap`) and re-runs whole, as in v35. The stand reserve lock is held for
  each step with its start time and purpose and removed after; the window
  harness holds the run timing lock.
- **Relay condition (read only).** Before each step, while the tunnel is
  Disconnected, and again after it, the wrapper reads over SSH (BatchMode,
  StrictHostKeyChecking=yes, ControlMaster=no) and writes to `run.txt`
  as `relay_cond=` and `relay_cond_after=`:
  `cc:<tcp_congestion_control>,default_qdisc:<default_qdisc>,root_qdisc:<the
  egress device's root qdisc kind>,notsent_lowat:<tcp_notsent_lowat>`. The
  declared value is `cc:bbr,default_qdisc:fq,root_qdisc:fq,notsent_lowat:131072`.
  A step whose before-read differs is not started; the operator then ends
  the series (`reason=operator_stop`, why `relay_condition`). A window
  whose `relay_cond` differs, or whose `relay_cond_after` was read and
  differs, is invalid (`relay_condition`). The read changes nothing on the
  relay; it never restores or re-applies R1-R3.
- **Mechanism samplers.** The relay `ss` loop at 1 s and relay-snap as in
  v35. The Mac socket-queue sampler gets the relay's bare IPv4 (the v35
  wrapper passed `address:port`, the sampler refused it, and every v35 Mac
  sample is unavailable). Both stay optional mechanism endpoints.
- **Identity.** `aegis-ne-host --cert-status` shows `state=valid` and
  `renew_at` at least 45 minutes after each window's start; a pair never
  straddles a renewal. When the identity is inside that margin and due
  (`renew_at` plus 60 s passed), `ab_review.py next` offers the declared
  renewal window `window-v36-renew-r1` (kind `renewal`): an installed
  window of the harness without `LOAD`, whose Connect lets the provider
  renew before its filter arms. Its receipt is kept; the acceptance reads
  only its `--cert-status` afterwards (`state=valid` and a later
  `renew_at`). A renewal that fails is retried as `-r2` and `-r3` after
  the provider's own backoff (`next_attempt_at`), then `next` refuses
  (`renewal_failed`). At declaration `renew_at` was
  2026-10-28T18:13:32Z (24 h lifetime, renewal at two thirds), so the
  renewal window is the series' first step and the next `renew_at` falls
  after the relay window.
- **Deadline.** The test relay's window ends 2026-10-29T01:30Z. No step
  starts at or after **2026-10-29T01:10:00Z** (`next` refuses
  `deadline`; the wrapper's 900 s window bound and the teardown end before
  01:30Z). A pair's first window starts only while it starts at least 15
  minutes before the deadline; a mid-series sentinel only while it, a pair
  and the closing sentinel fit (now + 30 minutes at most the deadline);
  otherwise the operator ends the series (`reason=deadline`) and the
  closing sentinel runs if it can still start.
- Every step's name, kind, arm and env come from `ab_review.py next
  --plan docs/platforms/macos/v36-ab-plan.json`. A name is never reused.

## The series (declared order)

| # | Step | Kind | Arm |
|---|---|---|---|
| 0 | `window-v36-renew-r1` (`-r2`, `-r3` only after a failed renewal) | renewal | none |
| 1 | `path-probe-v36-s1-r1` | sentinel | none |
| 2 | `window-v36-w2t1-r1` | W2 gate | T |
| 3 | `window-v36-w2c1-r1` | W2 gate | C |
| 4 | `window-v36-w2t2-r1` | W2 gate | T |
| 5 | `window-v36-w2c2-r1` | W2 gate | C |
| - | `window-v36-w2<t\|c><1\|2>-r2`, only for a W2 window invalid for a declared reason | W2 retry | its arm |
| 6 | pairs 01 to 05: 01 tc, 02 ct, 03 ct, 04 tc, 05 ct | A/B | |
| 7 | `path-probe-v36-s2-r1` | sentinel | none |
| 8 | pairs 06 to 10: 06 tc, 07 tc, 08 ct, 09 ct, 10 tc | A/B | |
| 9 | `path-probe-v36-s3-r1` | sentinel | none |
| 10 | pairs 11 to 15: 11 tc, 12 ct, 13 tc, 14 ct, 15 ct | A/B | |
| 11 | `path-probe-v36-s4-r1` | sentinel | none |
| 12 | pairs 16 to 20: 16 tc, 17 ct, 18 tc, 19 tc, 20 ct | A/B | |
| 13 | `path-probe-v36-s5-r1` | sentinel | none |

A/B windows are `window-v36-ab<NN>-<c|t>-r<k>` in the pair's order (`tc`:
T first). The 20 pairs are five blocks of four (tc ct ct tc, ct tc tc ct,
ct tc tc ct, tc ct ct tc, ct tc tc ct): each block is balanced, and each arm
goes first in 10 pairs. The W2 gate's t c t c runs on into pair 01's t c.
An invalid pair re-runs whole as `-r<k+1>` right after (at most two
re-runs; a pair invalid three times is missing). The interim is taken after
the 8th valid pair; when it stops the series, only `path-probe-v36-s5-r1`
follows. Sentinels are 1 single and 4 parallel 25 MiB relay-to-Mac
transfers outside the tunnel, with the relay `ss` loop at 1 s, as in v35.

Steps: 1 renewal, 5 sentinels, 4 W2 windows and 40 A/B windows (50 in all,
plus any declared retry). From v35's measured step times (a window 7.1 to
7.4 minutes with its idle, a sentinel 6.3), the series takes about 5 h 56
min: renewal 5, sentinels 32, W2 29 and pairs 290 minutes. Started at
18:45Z it ends near 00:41Z, leaving about 29 minutes before the deadline for
busy-host waits.

## W2: the S24b gate on both arms

Each W2 window is an unchanged S24b instance (`LOAD=1`: 4 x 50 MiB within
180 s, default URL, no `-L`, filter on, cable en7), in its arm
(`WINDOW_POLICY=` for T, `fixed` for C). A window passes W2 when all of:

1. `load_download` (every stream exactly 52428800 bytes within 180 s,
   `target_status=2xx`), `load_concurrent`, `load_connected_throughout`,
   `load_flow_burst_24` (22/24), `load_flow_burst_90` (88/90),
   `load_tcp_echo_v4`, `load_udp_echo_v4`, `disconnect_verified` and
   `filter_armed_span` pass, and `window_policy` passes with its arm's
   expected mode (`adaptive` in T, `fixed` in C).
2. Memory: `load_provider_rss` `growth_kib` at most 11264, one provider
   process throughout.
3. L1 to L4, v35's bounds: L1 burst24 at most 2.9 s and burst90 at most 6.6
   s; L2 `hs_p50_ms_max` at most 770 ms and `hs_p90_ms_max` at most 1150
   ms; L3 `load_tcp_echo_v4` at most max(1100 ms, 1.3 x the window's
   `tcp_echo_v4_warm`); L4 `rtt_queue_ms` p50 at most 100 ms and p90 at most
   250 ms, judged only with `rtt_samples` at least 10 (else unavailable,
   neither passed nor failed).
4. Placement is recorded (`load_placement`, `load_takes`), not judged.

**An arm's W2 verdict** (`ab_review.py analyze`: `w2_gate`): each W2 window
counts by its first valid attempt; **PASS** when the arm has at least 2
valid W2 windows and every one of them passed; **FAIL** when any valid W2
window of the arm failed; otherwise **INCOMPLETE**. A valid window that
fails is never retried. A W2 window invalid for a declared reason (a
host-free breach, idle short, a harness fault before the connect, an
identity renewal, the renew margin, a build or env mismatch, the relay
condition, an operator abort) is retried once as `-r2`, right after the
prelude. Validity follows the A/B's per-window rules below. A control (C)
W2 window that reached its connect and never connected, or any W2 window
whose `window_policy` row is missing or shows another mode, stops the series
(the arm label or the control mechanism cannot be trusted), as in v35.

This is stricter than v35's gate (one T window): two windows per arm, every
valid one passing. The gate's role for the build is stated with the
outcomes below. A W2 failure keeps v35's attribution rule (path-bound,
credit-or-path or unattributed, `relay_ss_review.py attribute`) as a
report, never as a pass.

## The paired A/B (v35's protocol)

Arms, endpoints, validity, stops and statistics are v35's, unchanged except
where stated:

- **C**: `WINDOW_POLICY=fixed` (v33's 128 KiB window with v35's placement
  and telemetry). **T**: `WINDOW_POLICY` unset (the v35 window, build 35's
  default). Every A/B window is an unchanged S24b instance.
- **Endpoints.** Primary throughput S (the sum of per-stream rates; an
  incomplete stream counts its bytes over 180 s), co-primary aggregate A
  (all bytes over the makespan, 180 s when any stream is incomplete), the
  1 KiB/s floor, primary latency `load_flow_burst_90` wall time, secondary
  latency `load_tcp_echo_v4`, `hs_p90_ms_max`, `rtt_queue_ms` p50 and p90
  (pairs where both windows have at least 10 samples), S24b per window
  (the W2.1 rows and memory), each as `ln(T/C)` per pair.
- **Pair validity.** v35's declared external or procedural reasons, plus
  `relay_condition`. Anything after the connect is an observation for its
  arm, never a reason to re-run.
- **Stops.** v35's: a `window_policy` failure, a connected window without
  the row or with another arm's mode, a start refused for its
  window-policy option, a control window that reached its connect and never
  connected; now also in the W2 gate windows.
- **Looks.** No claim before 8 valid pairs. The interim, once, on the first
  8 valid pairs in declared order (99% CI): **only REGRESSION stops the
  series** (an interim GAIN no longer stops it, because the default-policy
  rule below needs the final look). The final, once, at the series' end
  over all valid pairs, provided there are at least 12 (95% CI, t(n - 1)).
  A series that ends with 8 to 11 valid pairs keeps the interim's verdict
  (cut short).
- **v35's verdict** (GAIN, NON-INFERIOR, REGRESSION, NO RESOLVABLE
  DIFFERENCE, CONTINUE, NO CLAIM, STOPPED) is computed by the same code and
  reported (`result.verdict`). The default is decided by the rule below.

### N, from v35's measured variance

v35's 16 valid pairs give these SDs of `ln(T/C)` per pair (and, in
brackets, of the 12 pairs left without pairs 04, 06, 07 and 12, the four
whose throughput `|d|` exceeded 1, each with one window that collapsed to
1.1 to 2.0 Mbit/s): throughput S 1.127 (0.279), aggregate A 0.941 (0.388),
burst90 0.241 (0.234), TCP echo 0.493 (0.483), `hs_p90` 0.372 (0.304),
`rtt_queue` p50 1.437 (0.790) and p90 0.874 (0.635).

The probabilities below come from resampling v35's pairs (whole pairs, so
the rows keep their correlation; 4000 series per cell, seed 36, the
declared per-row rule at the final look, alpha 0.05). "As measured" keeps
v35's effects; "no difference" centres each row's `ln(T/C)` on zero;
"collapse-free" resamples only the 12 pairs. The S24b row resamples v35's
own discordant pairs (3 T-only, 0 C-only) and is not centred.

| Row, N = 20 | as measured | no difference | collapse-free, as measured | collapse-free, no difference |
|---|---|---|---|---|
| throughput: GAIN or NON-INFERIOR / REGRESSION | 0.16 / 0.00 | 0.09 / 0.01 | 0.99 / 0.00 | 0.40 / 0.03 |
| aggregate: GAIN or NON-INFERIOR / REGRESSION | 0.04 / 0.05 | 0.10 / 0.02 | 0.21 / 0.02 | 0.30 / 0.01 |
| burst90: GAIN or NON-INFERIOR | 0.86 | 0.97 | 0.81 | 0.98 |
| TCP echo: GAIN or NON-INFERIOR / REGRESSION | 0.01 / 0.76 | 0.50 / 0.01 | 0.04 / 0.56 | 0.50 / 0.01 |
| `hs_p90`: GAIN or NON-INFERIOR | 0.62 | 0.79 | 0.94 | 0.96 |
| S24b sign test: REGRESSION | 0.31 | (not centred) | 0.24 | (not centred) |
| default `adaptive` | 0.000 | 0.04 | 0.003 | 0.10 |

For comparison at N = 16 and N = 24: the echo row resolves to REGRESSION
(as measured) with 0.68 and 0.79, and to GAIN or NON-INFERIOR (no
difference) with 0.41 and 0.58; throughput (collapse-free, no difference)
reaches GAIN or NON-INFERIOR with 0.32 and 0.46.

**N = 20 pairs**, the most that fits the relay window with time for
busy-host waits (N = 24 needs about 58 more minutes and ends past the
deadline). At N = 20 the echo row resolves either way (a REGRESSION with
0.76 if v35's echo effect persists under R1-R3, GAIN or NON-INFERIOR with
0.50 if R1-R3 removes it), and throughput resolves when R1-R3 removes the
collapsed windows (0.99 at v35's collapse-free effect). With the collapses
(SD 1.127) no N the window allows resolves throughput: the 95% half-width at
N = 20 is a factor of 1.69, so throughput stays UNRESOLVED and, by the rule
below, the default is fixed. The probabilities are estimates from v35's
16 pairs under the old relay condition; R1-R3 changes the path, and the
measured v36 SDs are reported beside them.

## Decision rule: the default window policy (declared)

Each row gets its own verdict at the deciding look (`ab_review.py
analyze`: `result.rows`, `default_policy`), REGRESSION checked first:

- **Throughput S**: REGRESSION when the upper bound of `exp(mean d)` is
  below 1.00; GAIN when the lower bound is above 1.10 (1.15 at the interim)
  and `d > 0` in at least `ceil(0.75 n)` pairs; NON-INFERIOR when the lower
  bound is at least 0.90; else UNRESOLVED.
- **Aggregate A**: REGRESSION when the upper bound is below 1.00; GAIN when
  the lower bound is above 1.10 (1.15); NON-INFERIOR when it is at least
  0.90; else UNRESOLVED.
- **Latency rows** (burst90, TCP echo, `hs_p90`, `rtt_queue` p50 and p90):
  REGRESSION when the lower bound is above 1.00 and the ratio above 1.25;
  GAIN when the upper bound is below 1.00; NON-INFERIOR when the upper bound
  is at most 1.25; else UNRESOLVED. A row missing in more than 2 pairs is
  UNAVAILABLE.
- **S24b** (the exact one-sided sign test on the discordant pairs):
  REGRESSION when p(T worse) is at most the look's alpha; GAIN when p(C
  worse) is at most it; NON-INFERIOR when p(T worse) is above 0.10; else
  UNRESOLVED.
- **W2** (the gate per arm): GAIN when T PASSes and C FAILs; NON-INFERIOR
  when T PASSes, or both arms FAIL; REGRESSION when T FAILs and C PASSes;
  UNRESOLVED otherwise (an INCOMPLETE arm).

**The default stays `adaptive` only when all of:** the series was not
stopped; the deciding look is the final (at least 12 valid pairs); every
declared row (throughput, aggregate, burst90, TCP echo, `hs_p90`, S24b, W2)
is GAIN or NON-INFERIOR; and neither `rtt_queue` row is a REGRESSION.
**Otherwise the default becomes `fixed`.** This includes an interim
REGRESSION, a series cut short at 8 to 11 valid pairs, NO CLAIM under 8,
any UNRESOLVED or UNAVAILABLE declared row, and a STOPPED series. The
`rtt_queue` rows are regression-only (as in v35): at their SDs (1.437 and
0.874) no N the window allows can show them non-inferior, so requiring it
would decide the default before the run. The rule never relaxes the S24b
gate, a leak, filter or identity check.

`ab_review.py analyze` prints the rows, the gate, `default_policy` with
its reasons, and a last line `verdict=<v35 verdict> n=<pairs> look=<look>
default=<adaptive|fixed>`.

## What a v36 build must contain

### Outcome `fixed` (the default flips)

A v36 build (CFBundleVersion 36), from build 35's source plus only this:

1. **The default.** Every tunnel start without a window-policy option uses
   v33's fixed 128 KiB stream window: `aegis-ne-host --connect` without the
   flag, on-demand starts and System Settings starts. Its `pool_policy`
   line shows `mode:fixed`.
2. **The control flag.** `--window-policy adaptive` starts one tunnel with
   the v35 window (the treatment arm of any later A/B); `--window-policy
   fixed` stays accepted. Any other value is refused before the start
   (`start_refused window_policy_refused`), as now. Nothing is persisted.
3. **Unchanged.** Placement (P1), the v35 window's code, telemetry lines,
   the leak guard, filter, identity and renewal paths, the vendored h2
   (SETTINGS_INITIAL_WINDOW_SIZE 131072, connection WINDOW_UPDATE
   15663105).
4. **Harness.** `WINDOW_POLICY` accepts `adaptive` and `fixed`; empty
   connects the product default, and the `window_policy` row then expects
   `fixed`.
5. **Tests.** Unit tests for the default (no flag gives fixed; `adaptive`
   gives the v35 window; an unknown value is refused), the existing
   window-policy and harness tests, the full NE library under the CPU gate.
6. **After install** (notarized, installed): W2 on the new default, at
   least 2 windows, the same items with `window_policy` expecting `fixed`,
   under the same relay condition, declared in its own acceptance before it
   runs. v36's C-arm W2 windows are evidence for the fixed policy on build
   35, not for the v36 build.
7. **Docs.** `operate.md` and `known-limits.md` (the default and the
   control flag), the B-06 row and the change log.

### Outcome `adaptive` (unchanged)

No v36 build is required for the policy: build 35 stays installed and its
default stays the v35 window, with `--window-policy fixed` as the control.
Any later build keeps both unchanged. The B-06 row records the result as
holding **under R1-R3**: the relay condition becomes a deployment
requirement for the adaptive default. Persisting R1-R3 on any relay is a
separate owner-approved relay change, not part of a client build.

### Both outcomes

- **S24b for the build.** The gate passes for build 35 under R1-R3 only
  when the default arm's W2 verdict is PASS (T for `adaptive`; for `fixed`
  the v36 build's own W2 after install). Both arms failing W2 is an S24b
  FAIL whatever the default; it is reported with the attribution rule, and
  no default change is claimed to fix a path-bound failure.
- The relay condition is part of every v36 result; nothing measured under
  it is reported as holding without it.

## Reported, never decision inputs

- Per pair and per arm: S, A, the slowest stream's rate, `total_mbit_s`,
  the S24b items, the latency rows; floored windows; the strata by
  `renew_at`.
- **Mechanism.** The relay bulk sockets' congestion control (`cc`: every
  bulk socket opened after 17:50:41Z is expected to show `bbr`; any other
  is reported per window), `notsent` p50/p90 by arm (R3 is expected to keep
  it near 128 KiB plus one write), retransmissions, the Mac Recv-Q by arm,
  `pool_queue` q by arm, the relay's `tcp_metrics` entry for the Mac. The
  v35 "loss events" count cwnd cuts of 20% or more, a cubic loss response;
  BBR does not cut its cwnd that way, so v36's loss-event counts are not
  compared with v35's.
- **Sentinels.** The single-flow and 4-flow rates against v35's (0.3 to
  3.8 and 26 to 34 Mbit/s); they stratify and flag drift, never exclude a
  pair.
- Unpaired comparison with v35's arms (a different hour and relay
  condition): reported only.

## Outside this acceptance

- W1 and W3 are not repeated: the question is the default under R1-R3.
- Upload and the relay's upload window (R4) are not measured.
- R1-R3 stay runtime-only on the test relay; restoring them (the armed
  rollback's sequence under a fresh rollback timer) or persisting them is
  not part of this acceptance.
- No leak, identity or filter check is weakened and no exclusion is added.
  A LEAK_CAPTURE window under load still needs the owner's sudo.

## Amendments before any run

Any change made before the first v36 step is declared here first, with its
date. None after, with four exceptions: the last four entries, for the
build-37 W2 gate, the build-37 endurance window and the build-38 endurance
windows `-r1` and `-r2`, come after the v36 series and the v36 smoke, apply
only to windows started after their commits and are committed before them.

- **28 October 2026, 18:16Z, before any v36 step: the renewal window is
  offered in the provider's `due` state.** Once `renew_at` has passed, the
  provider reports `state=due` (or `failed:<class>` after a failed attempt),
  never `valid` (`identity_renewal.rs`, `token`). `ab_review.py next` as
  declared offered the renewal window only on `renew_margin`, which needs
  `state=valid`, so at 18:14:34Z, with the identity due, it refused
  `cert_state` and the declared first step could never be offered. `next`
  now also offers the renewal window when `cert_ok` refuses `cert_state`
  and the last report's state is `due` or `failed:<class>` (still only once
  `renew_at` plus 60 s has passed, with the same attempts and names). Any
  other state (`in_progress`, `pending`, `renewed_pending_ack`, `expired`,
  `parked`, ...) still refuses `cert_state`. No criterion, plan value, row,
  bound or decision rule changes; the plan file is unchanged. The v36 tests
  cover it (10 OK, v35's 31 OK). Every v36 receipt's `owner_head` is the
  amendment's commit.
- **28 October 2026, before any build-37 window: host-free while other
  lanes' Lima VMs run.** This entry comes after the v36 series and the v36
  build smoke and changes nothing about them (no v36 receipt is judged
  again). It applies only to windows started after its commit: the build-37
  W2 gate below. Lima VMs of the review lane or the Linux lane may run for hours, so
  the host-free rule's "no Lima VM running" is replaced by three
  conditions: (1) no `timing-*` lock exists (the window's own
  run timing lock is taken by the harness after this check; while another
  agent's `timing-*` lock exists nothing starts, and the wrapper polls
  every 60 s); (2) the one-minute load average (`sysctl -n vm.loadavg`; this
  Mac has 10 cores, 4 performance and 6 efficiency, and showed about 2.1
  with no window and no VM running) is **below 5.0**, measured at the final
  host-free check after the 180 s idle, just before the start; (3) the
  running Lima VM list is recorded in the receipt (`host-free.txt`, and
  `run.txt` `running_vms=` beside `load1=` and `load_bound=5.0`;
  `load1_at_start=` and `running_vms_at_start=` at the harness launch are
  reported only). The rest of the rule holds: no stand reserve lock
  except the step's own, the tunnel Disconnected, at least 30 GB free,
  cable en7, at least 180 s idle, at most 40 minutes' wait per offer. The
  harness itself still refuses while the review timing lock exists. No criterion,
  row, bound or decision rule changes.
- **28 October 2026, after the build-37 W2 gate, before the build-37
  endurance window: the same host-free rule for that window.** It applies
  only to `window-v37-endurance-r1` (below) and judges nothing already
  run. The three conditions of the entry above replace "no Lima VM
  running" for it too: no `timing-*` lock (polled every 60 s; nothing
  starts while another agent's exists), the one-minute load average below
  **5.0** at the final host-free check after the 180 s idle, and the
  running VM list recorded. The list now also names Colima's VM (Colima
  keeps its Lima VM under its own `LIMA_HOME`, which plain `limactl list`
  does not show; at 21:48Z it ran another lane's containers, and the load
  average was 4.8): `run.txt` `running_vms_all=`,
  `running_vms_all_at_start=` and `running_vms_all_at_end=`, reported only.
  The wait for a free host runs until the window's last start (below)
  instead of 40 minutes. The load during the two hours, and any VM or lock
  that appears after the start, are reported, never reasons. No criterion,
  row or bound changes.
- **29 October 2026, after the build-37 endurance window, before the
  build-38 endurance window: the same host-free rule for that window.** It
  applies only to `window-v38-endurance-r1` (below) and judges nothing
  already run. The entry above holds for it unchanged: no `timing-*` lock
  (polled every 60 s), the one-minute load average below **5.0** at the
  final host-free check after the 180 s idle, the running VM list recorded
  with Colima's, and the wait for a free host until the window's last
  start. No criterion, row or bound changes.
- **29 October 2026, after `window-v38-endurance-r1` stopped incomplete,
  before `window-v38-endurance-r2`: the same host-free rule for it and its
  renewal windows.** It applies only to `window-v38-endurance-r2` and
  `window-v38-renew-r1` to `-r3` (below) and judges nothing already run;
  `-r1` stays an incomplete receipt and is never counted. The build-37
  endurance entry holds for them unchanged: no `timing-*` lock (polled
  every 60 s), the one-minute load average below **5.0** at the final
  host-free check after the 180 s idle, the running VM list recorded with
  Colima's, and the wait for a free host until each window's last start.
  No criterion, row or bound changes.

## Result (28 October 2026): default `fixed`, by the rule's missing-evidence clause

**Outcome: `fixed`.** `ab_review.py analyze` on the v36 plan (`v36-ab-r1`,
sha256 42c8d968...6e62f, unchanged since 3f04065c) over the v36 receipts
ends `verdict=NO_CLAIM n=0 look=none default=fixed`. No W2, A/B or
sentinel window ran, so nothing was measured under R1-R3 and the default
follows from the rule's clause for missing evidence (NO CLAIM under 8,
UNAVAILABLE and UNRESOLVED rows), **not from a measured difference**
between the windows. The v35 A/B's REGRESSION on `load_tcp_echo_v4` (T/C
1.359, under cubic and `fq_codel`) stays the only paired evidence; it was
not re-measured under R1-R3.

### What ran

| Step | UTC | Outcome |
|---|---|---|
| `window-v36-renew-r1` | 18:16:42 to 18:17:29 | renewal failed `connect_timeout` (attempt 1, 3 dials, about 6.3 s) |
| `window-v36-renew-r2` | 18:20:47 to 18:21:28 | renewal failed `connect_timeout` (attempt 2, 1 dial, about 2.0 s) |
| `window-v36-renew-r3` | not run | the series was paused at 18:22:37Z before it started |

Both renewal windows were otherwise clean: connected, pass 30, fail 0,
info 6, info_pass 1, skip 3, unavailable 1 (`no_v6_leak_physical`,
`LEAK_CAPTURE=0`); `disconnect_verified` pass on en7; `filter_armed_span`
pass (armed 0.732 s and 0.277 s before the connect, rearms 0); host-free
(no VM, no lock), idle 4872 s and 183 s; build 35, source ddbca7cc,
`owner_head` 479912c5; `relay_cond` and `relay_cond_after` both
`cc:bbr,default_qdisc:fq,root_qdisc:fq,notsent_lowat:131072`; no unmasked
IPv4 left. Single-arm, unloaded rows on build 35's adaptive default
(`pool_policy mode:adaptive`), reported only: `flow_burst_24` 1.94 and 1.90
s, `flow_burst_90` 4.58 and 4.33 s, `tcp_echo_v4` 2272 and 2860 ms,
`tcp_echo_v4_warm` 1103 and 921 ms. No relay `ss` loop ran, so `bbr` on
the relay's bulk sockets and the `notsent` cap were never observed.

After r2 the identity read `state=failed:connect_timeout`, attempts 2,
`renew_at` 2026-10-28T18:13:32Z (passed), `not_after`
2026-10-29T02:13:32Z. **Cause** (read-only relay reads, masked; the second
is kept as `relay-authority-path-read-r1.txt`): the test authority is
active and listens on the relay's public address port 9445; UFW is active
and its only 9445 rule admits `86.127.x.x` (`aegis-macos-owner37`); the
Mac's egress as the relay sees it is `79.117.x.x` (18:23Z and again
18:42:43Z, `mac_src_in_9445_rules=0`), so the authority's SYNs are dropped.
The v35 receipts already show the relay's `tcp_metrics` for the Mac at
`79.117.x.x` from the first of them (`path-probe-v35-s1-r1`, 12:21Z; the
`86.127.x.x` entry was then 7.8 h old), so the block existed before v36
was declared at 18:09Z; the plan assumed a renewal that could not succeed. This task's
rules forbid UFW changes. The last successful renewal (02:13:30Z,
`window-v33-verify-r2`, 1 dial, 1.9 s) came from the allowed source.

**The series ended** at 18:41:38Z (`series-end.txt`
`reason=operator_stop`; why: renewal blocked, the default decided by the
rule, build 36 to be installed, after which no v36 step can be valid). The
final `analyze` (`analyze-final-r1.txt`) gives `series_end=operator_stop`,
0 valid pairs out of 20 (all pending, none attempted), look none, verdict
NO_CLAIM; W2 gate T INCOMPLETE (0 of 2) and C INCOMPLETE (0 of 2), so W2
UNRESOLVED; throughput, aggregate, `burst90_s`, `tcp_echo_ms`, `hs_p90_ms`
and S24b UNAVAILABLE; both `rtt_queue` rows without data (no REGRESSION);
`default_policy` fixed, why `no_final_look:none`, the six UNAVAILABLE rows
and `w2:UNRESOLVED`. `next` still offers `window-v36-renew-r3` (the prelude
comes before the series-end check); it was not run.

**S24b under R1-R3:** passed in neither arm, failed in neither (both W2
arms INCOMPLETE, the A/B S24b row UNAVAILABLE). The build-level gate for
build 35 under R1-R3 is not met. v35's W2-r1 PASS ran under cubic and
`fq_codel` and does not count here.

### The judges

Three independent judges read the acceptance, the amendment, the plan,
every v36 receipt and manifest, and each recomputed `analyze` read-only
with the committed code (the declared 3f04065c and the amended 479912c5
give byte-identical output). All three: **default `fixed`**; gains none
measured; no regression measured (v35's echo REGRESSION neither confirmed
nor cleared under R1-R3); S24b passed in neither arm (both INCOMPLETE).
They agree that the amendment 479912c5 is a pre-run harness fix (committed
18:16:12Z, first step 18:16:42Z) that changed no criterion, row, bound or
plan value, and that the decision comes from missing evidence. One judge
records the renewal blockage as a blocking failure (2 of 3 declared
attempts failed), not a performance regression. Noted by them: the UFW
cause rested only on the masked operator note (now also on the kept read
above); per-socket `bbr` was never sampled; v35's `RelaySsLoopTests`
remote-clean test is timing-sensitive (one judge: 3 of 3 failures under
`nice -n 10`, passing without; another: one transient failure, then pass;
the file is unchanged since ddbca7cc).

### Consequence

The outcome `fixed` section above applies: a v36 build (CFBundleVersion
36) whose default is v33's fixed 128 KiB window and whose v35 window stays
selectable per start with `--window-policy adaptive` (a QA arm). Its W2
gate (item 6: at least 2 windows on the new default, declared in their own
acceptance before they run) is still to run and needs a renewable identity
first. The identity expires at 2026-10-29T02:13:32Z unless the authority
becomes reachable (a test-relay UFW allowance for the Mac's current egress,
or the Mac back on the allowed source); after that every Connect refuses
`session_identity_expired` until a new import. (Later the same evening the
identity renewed at the first build-36 Connect: see the smoke result
below.)

Receipts: `scratchpad/b06/v36-acc/` (receipts, `series-end.txt`,
`analyze-final-r1.txt`, `next-after-series-end-r1.txt`,
`relay-authority-path-read-r1.txt`, `operator-pause-r1.txt`, manifests
`MANIFEST-v36-r1.sha256` and `-r2`).

## v36 build smoke (declared before it runs)

Declared in the commit that carries build 36's source, before build 36 is
built or any smoke window runs. A smoke shows that the installed build
works on its new default; it is **not** outcome item 6 (the build's W2
gate of at least 2 valid windows, declared in its own acceptance), which
stays open.

- **Build and harness.** CFBundleVersion 36 from this commit, notarized,
  stapled, assessed and installed; the owner checkout clean at this
  commit; every receipt's `run.txt` records `build=36`, `source=` and
  `owner_head=` this commit and the build receipt. No `WINDOW_POLICY`:
  the product default, so `window_policy` expects `fixed`.
- **Windows, in this order, one attempt each:**
  `window-v36-smoke-w2-r1` (`LOAD=1`: the unchanged S24b instance, 4 x 50
  MiB within 180 s, default URL, no `-L`, filter on) and
  `window-v36-smoke-w1-r1` (`LOAD=1 LOAD_STREAMS=1 LOAD_BYTES=52428800`).
  A retry (`-r2`) only for v36's declared invalidity reasons other than
  the identity (a host-free breach, idle short, a harness fault before the
  connect, a build or env mismatch, the relay condition, an operator
  abort); never for a result.
- **Run rules.** v36's: host-free (no Lima VM running, no `timing-*` lock or
  stand reserve lock, the tunnel Disconnected; at most 40 minutes'
  wait), at least 180 s idle, cable en7, at least 30 GB free, no
  `LEAK_CAPTURE`, no sudo; the relay condition read before (a different
  value starts nothing) and after (a different value makes the window
  invalid), expected `cc:bbr,default_qdisc:fq,root_qdisc:fq,notsent_lowat:131072`;
  the same masked samplers; the stand reserve lock and the fleet lock held.
- **The smoke W2 passes** on v36's W2 items 1 to 3 (with `window_policy`
  `fixed`) and memory. **The smoke W1 passes** on v35's W1 items 1 and 3
  with `window_policy` `fixed`; v35's item 2 (the cap gone) is the v35
  window's and does not apply: `load_window` and `load_placement
  load_win_kib` are reported (the fixed window is expected to stay at 128
  KiB).
- **Identity: the renew margin rule is kept.** Before each window the
  wrapper reads `--cert-status` and records `renew_margin=met` only for
  `state=valid` with `renew_at` at least 45 minutes ahead, else
  `renew_margin=unmet:<why>`. A window with `unmet` is invalid as
  acceptance evidence; its rows are smoke observations of build 36 only.
  With the renewal blocked (above), both windows are expected to be
  `unmet`; their Connect, in the due state, makes one renewal attempt
  before the filter arms (expected `connect_timeout`, counted in
  `window_session_summary`), and the certificate still carries the
  tunnel until `not_after`.
- No leak, filter or identity check is weakened; a failing row is
  reported as a failure.

## v36 build smoke: result (28 October 2026)

Build 36 (source acb188e3, run `v36-20261028T190653Z-acb188e3098f`,
notarization 77e01c03-68b5-4420-9909-1dcc53566cad Accepted, stapled ZIP
sha256 2d2b83d8...f7b78, Gatekeeper `source=Notarized Developer ID`)
installed at 19:10Z with the filter enabled: CFBundleVersion 36, extension
0.1.0/36 activated enabled, the filter configured, enabled and attached,
the identity gate open, `cert-status` `no_epoch` until the first session
(as after v35's install). The owner checkout moved to acb188e3. Both
windows waited for a free host (Lima VMs of the Linux lane and a
review timing lock from 19:10Z to 20:15Z).

| | `window-v36-smoke-w2-r1` | `window-v36-smoke-w1-r1` |
|---|---|---|
| UTC | 20:15:58 to 20:18:36 | 20:22:02 to 20:24:33 |
| `window_policy` | pass, `expected=fixed seen=fixed lines=1` | pass, `expected=fixed seen=fixed lines=1` |
| rows | pass 37, **fail 1**, info 17, skip 3, unavailable 1 | pass 38, fail 0, info 17, skip 3, unavailable 1 |
| `load_download` | **fail**: 3 of 4 streams, 157286400 of 209715200 bytes; stream 2 `rc=35` (TLS connect error) with 0 bytes after 1.2 s; the others 52428800 bytes each by 112.7 s | pass: 1 of 1, 52428800 bytes in 107.2 s |
| throughput | 11.2 Mbit/s (3.7, 0.0, 3.8, 4.0) | 3.9 Mbit/s |
| L1 burst24 / burst90 | 2.05 s / 3.14 s (pass) | 1.87 s / 4.03 s (pass) |
| L2 hs p50 / p90 max | 568 / 752 ms (pass) | 536 / 749 ms (pass) |
| L3 TCP echo (warm) | 1138 ms (938; bound 1219) pass | 1298 ms (1256; bound 1633) pass |
| L4 `rtt_queue` p50 / p90 | 20 / 81 ms, 40 samples (pass) | 35 / 88 ms, 11 samples (pass) |
| UDP echo, concurrent, connected throughout | pass | pass |
| memory | growth 4064 KiB, one provider (pid 75197) | growth 720 KiB, same provider |
| `disconnect_verified`, `filter_armed_span` | pass; armed 0.516 s before connect, rearms 0 | pass; armed 0.556 s before connect, rearms 0 |
| `load_window` | `grown_max=0 max_kib_max=128 above_initial=no budget 0/7168` | the same; `load_win_kib=128` |
| renew margin | **unmet** (`no_report`: no epoch before the first session) | met (`renew_at` 2026-10-29T12:16:01Z) |
| relay condition before / after | as declared / as declared | as declared / as declared |

**Verdicts.** The smoke W2 **FAILS** on `load_download` (one stream's TLS
connect to the CDN failed at its start; every other W2 item, memory and
L1 to L4 hold). It is also invalid as acceptance evidence (renew margin
unmet), and by the declared rules it is not retried. The same
failure, one stream `rc=35` with 0 bytes, occurred in 6 of v35's 32 A/B
windows (4 control, 2 treatment), so it is not specific to build 36 or to
either window policy; it is not explained here. The smoke W1 **PASSES**
(items 1 and 3, `window_policy` fixed; item 2 does not apply: the fixed
window stayed at 128 KiB as expected). Outcome item 6 (build 36's W2 gate)
remains open.

**Identity.** The W2 smoke's Connect renewed the certificate
(`identity_renewal state:issued attempt:1 dials:1` at 20:16:01.98Z, 1.7
s, before the filter armed): `state=valid`, `not_after`
2026-10-29T20:16:01Z, `renew_at` 2026-10-29T12:16:01Z. A read-only relay
read at 20:25:19Z (`relay-authority-path-read-r2.txt`, masked) shows a
second UFW rule, `9445/tcp ALLOW 79.117.x.x` (stand rule for mac renewal, port
9445), which admits the Mac's current egress. It was added between
18:42:43Z and 20:16Z by another session, not by this task (whose rules
forbid UFW changes); its rollback is not known here.

**Mechanism (reported only).** The relay `ss` loop ran in both windows
(160 and 154 samples): every relay socket showed `cc=bbr`; the bulk
sockets' `notsent` p50 was 0.4 to 0.9 KiB and p90 25 to 36 KiB (under
R3's 128 KiB mark), `rwnd_limited` 0.

Receipts (masked): `scratchpad/b06/v36-smoke/` (receipts, logs,
`postinstall-v36-r1.txt`, `relay-authority-path-read-r2.txt`,
`MANIFEST-v36-smoke-r1.sha256`).

## Build 37: the `rc=35` cause and its fix (28 October 2026)

**Cause: a defect in the shared packet engine**, found offline in the
unified log (no window ran, the relay was not contacted). An app that
closes an IPv4 connect before the engine's SYN-ACK reaches it (here the
The executor desktop app's happy-eyeballs loser, closed 1 to 4 ms after its
SYN) makes the Mac's kernel answer the late SYN-ACK with a RST. smoltcp
0.12 returns a socket that takes a RST in SYN-RECEIVED to LISTEN with its
tuple cleared, but `promote_tcp_flows` had already made it a relayed flow
with a bridge to the abandoned destination, and a socket in no listener
pool was never promoted again. The socket, usually first in slot order,
took the port's next SYN for any destination, and that connection's bytes
went into the abandoned flow's relay channel. The abandoned destination
answered the foreign ClientHello with a 7-byte alert about one round trip
later: curl `rc=35` with 0 bytes, and no flow refusal logged.

- **The evidence.** The v36 smoke W2's stream 2 got 7 bytes in for 324
  out and closed after 0.192 s (a real open takes three relay round
  trips, at least 0.5 s). v35's `ab06-c`, `ab10-t`, `ab11-c`, `ab14-c` and
  `ab16-c` show the same 7-byte answer (`ab06-c` then the peer's FIN); the
  victim was the first of the four simultaneous SYNs. Over the whole day,
  58 tunnel connections of several apps got exactly 7 bytes back after
  their first flight, each 0.02 to 16 s after a desktop-app IPv4 connect
  closed in SYN_SENT on the tunnel interface; on en7, 0 of 35548.
- **Not this class.** v35's `ab12-t` was a pool stall followed by an
  `hs_bound` flow refusal (RST after 2.52 s, 0 bytes), a relay-path stall
  refused as designed; build 37 does not change it. v34's `load4` case
  cannot be classified (its unified log has aged out).
- **Scope.** Inside the tunnel, one app's bytes could reach another
  connection's destination through the relay (plaintext ones included).
  Nothing left the tunnel; the leak guard, filter and identity paths are
  untouched. Every build up to 36 has the defect.

**The fix** (`shared:` commit 8755aff5, `aegis-client/src/packet_engine/engine.rs`,
also used by the Linux `ip_tunnel` path): each flow records the tuple it
was promoted for; `promote_tcp_flows` first ends every flow whose socket
is back in LISTEN or carries another tuple (dropping the bridge ends its
relay work) and returns the socket to its port's listeners, so a
connection it has accepted since is promoted in the same pass, to its own
destination. **The test** (8aadc3e4,
`packet_engine_burst_tests.rs`): an answered SYN to 203.0.113.7:443 is
reset, then a SYN to 203.0.113.8:443 sends `hello`, 100 ms later or back
to back. Both cases fail without the fix (the bytes reach the .7 flow,
one relay flow opened) and pass with it.

**Checks** (8aadc3e4's tree, `nice -n 10`, `-j 4`, no lock held): the NE
lib suite 878 passed, 0 failed, 5 ignored (build 36: 876); NE clippy
`-D warnings` clean; `cargo fmt --check` and `rustfmt --check` of the
engine clean; `cargo clippy -p aegis-client --lib -D warnings` (macOS)
clean. No harness file changed.

**Build 37** (source 8aadc3e4, run `v37-20261028T211359Z-8aadc3e43a46`,
`dirty=false`; notarization 599a1216-c9a5-4812-b55f-f58f8c6dbbd3
Accepted, 0 issues; stapled ZIP sha256 4188b127...9d2df; Gatekeeper
`source=Notarized Developer ID`) installed at 21:15Z with the filter
enabled, the tunnel Disconnected: CFBundleVersion 37, extension 0.1.0/37
activated enabled, the filter configured, enabled and attached, the
identity gate open, `cert-status` `no_epoch` until the first session (as
after build 36's install), one profile. Build 36's app is kept as
`AEGIS.app.replaced-36-20261028T211512Z` (app-only rollback). The owner
checkout moved to 8aadc3e4. The window policy default is unchanged
(`fixed`).

**Not yet proven.** No window has run on build 37. Outcome item 6 (the
W2 gate on the default, at least 2 valid windows, declared before they
run) is still open, now for build 37. Keeping each stream's masked curl
error and counting tunnel connections answered with exactly 7 bytes in
every window's receipt would show this class directly.

Receipts: `scratchpad/b06/rc35/` (the investigation),
`scratchpad/b06/v37-build/` (test, clippy and post-install logs),
`product-v37-r1.log`, `product-v37-notarize-r1.log`, `install-v37-r1.log`.

## Build 37 W2 gate (declared before it runs)

Declared on 28 October 2026 in this commit, before any build-37 window.
This is outcome `fixed` item 6 (W2 on the new default, at least 2 windows,
declared before they run) for the installed build. Build 37 replaced build
36 before any build-36 gate window ran (the v36 smoke W2 was not a gate
window), so the gate runs on build 37. These criteria do not change after a
window; failed receipts are kept and a name is never reused.

- **Build and harness.** Installed CFBundleVersion 37 from 8aadc3e4 (build
  receipt `v37-20261028T211359Z-8aadc3e43a46.json`), extension 0.1.0/37
  activated and enabled, the filter configured, enabled and attached. The
  owner checkout moves to this commit, clean; this commit differs from
  8aadc3e4 only under `docs/` (the wrapper refuses otherwise). Each
  `run.txt` records `build=37`, `source=8aadc3e4...`, `owner_head=` this
  commit, the build receipt and `extension=0.1.0/37:activated_enabled`.
  No `WINDOW_POLICY`: the product default, so `window_policy` expects
  `fixed`.
- **Run rules.** v36's (above), with the host-free amendment of this date:
  cable en7, at least 30 GB free, at least 180 s idle, no `LEAK_CAPTURE`,
  no sudo, no System Settings change, the default `LOAD_URL`; the relay
  condition read before each step (a value other than the declared one
  starts nothing and ends the run) and after it; the same masked samplers
  (relay `ss` loop, relay snapshots and metrics, nettop, provider CPU, Mac
  socket queue); the stand reserve lock and the fleet lock held for each step.
  The relay reads change nothing on the relay. Last start
  2026-10-29T01:10:00Z (the relay handoff ends 01:30Z).
- **Prelude: `window-v37-prelude-r1`.** After the install the provider has
  no epoch, and `--cert-status` answers `no_epoch` (the post-install
  record), so no identity is readable; [operate](operate.md) says to run
  one ordinary window first. The prelude is an ordinary installed window of
  the harness without `LOAD` (the kind of v36's renewal window). It is not
  a W2 attempt and decides nothing; its rows are reported as observations
  of build 37. When `--cert-status` still has no report after it,
  `window-v37-prelude-r2` runs once; the W2 attempts then run whatever the
  identity shows (a window without a readable identity is invalid, below).
- **W2 attempts: `window-v37-w2-r1`, `-r2`, `-r3`, `-r4`**, in this order,
  each `LOAD=1`: the unchanged S24b instance (4 x 50 MiB within 180 s,
  default URL, no `-L`, filter on). An attempt is a W2 window whose harness
  was launched (its receipt exists); a step refused before that (a busy
  host, a static refusal) is not an attempt and is offered again under the
  same name. Attempts continue until **2 valid W2 windows exist or the 4
  attempts are spent**. A valid window that fails does not stop them and is
  never retried. A relay condition that differs before a step, or any other
  refusal, ends the run.
- **A window passes W2** on v36's W2 items 1 to 3 and memory, unchanged:
  `load_download` (each of the 4 streams exactly 52428800 bytes within 180
  s, `target_status=2xx`), `load_concurrent`, `load_connected_throughout`,
  `load_flow_burst_24`, `load_flow_burst_90`, `load_tcp_echo_v4`,
  `load_udp_echo_v4`, `disconnect_verified` and `filter_armed_span` pass,
  and `window_policy` passes with `expected=fixed`; `load_provider_rss`
  `growth_kib` at most 11264 with one provider process; L1 burst24 at most
  2.9 s and burst90 at most 6.6 s; L2 `hs_p50_ms_max` at most 770 ms and
  `hs_p90_ms_max` at most 1150 ms; L3 `load_tcp_echo_v4` at most max(1100
  ms, 1.3 x `tcp_echo_v4_warm`); L4 `rtt_queue_ms` p50 at most 100 ms and
  p90 at most 250 ms, judged only with at least 10 samples.
- **A window is valid** when all of these hold; only these make it
  invalid:
  1. host-free under the amendment at its final check (`host_free=1`,
     `load1` below 5.0);
  2. at least 180 s idle;
  3. the harness reached its connect (the `connected` row exists);
  4. build and env: `build=37`, the source and owner head above, the
     extension 0.1.0/37 activated and enabled, `kind=w2`, `env=LOAD=1`
     without `WINDOW_POLICY`, and `load_preflight` with 4 streams of
     52428800 bytes, bound 180 s, the default URL and no capture;
  5. **the identity readable before the start and the renew margin met**:
     `--cert-status` before the window reports the identity with
     `state=valid` and `renew_at` at least 45 minutes after the window's
     start (`renew_margin=met`); `unmet:no_report` (no readable identity),
     another state or a closer `renew_at` makes the window invalid;
  6. no identity renewal in the window (`window_session_summary`
     `renewal_attempts=0`);
  7. the relay condition: the before-read exactly the declared value; the
     after-read, when it was read, the same (an unreadable after-read is
     recorded, not a reason).

  Everything after the connect is an observation of build 37, never a
  reason: a stream that fails, a tunnel that never connects, a missing or
  failing `window_policy` row (a W2 failure on the default, not a stop).
- **`rc=35` at the load's start is a failure.** A stream whose TLS connect
  fails (curl `rc=35`, or any other error) with 0 bytes, or any other short
  stream, fails `load_download`, so the window fails W2. It is not
  excluded, not attributed away and not retried; build 37 exists to remove
  its known cause.
- **The gate verdict.** **PASS** when at least 2 W2 windows are valid and
  every valid one passed; **FAIL** when any valid W2 window failed;
  otherwise **INCOMPLETE** (fewer than 2 valid after the 4 attempts, the
  last start passed, or the run ended on a refusal). A PASS is build 37's
  S24b gate under R1-R3 on the default (v36, "Both outcomes") and closes
  outcome item 6; a FAIL or INCOMPLETE leaves it open.
- **Judged by** `v37-w2-gate.py` (scratchpad `b06/v37-w2/`, sha256
  87a1129c...4f6d82), read only: `ab_review.py`'s `window_record`,
  `window_invalid` and `w2_items` at this commit with v36's `w2_bounds` and
  one arm (`WINDOW_POLICY` empty, `fixed` expected), plus checks 4, 5 and 7
  as stated here. Beside it: the wrapper `v37-w2-step.sh` (sha256
  16cb0701...3d6047), the runner `v37-w2-series.sh` (1182ee05...4cb264)
  and the host-free check `host-free-v37.sh` (e7938393...011a3d). The
  wrapper's idle starts from the last window's end (the v36 smoke W1,
  20:24:47Z; no window ran since, and on-demand is off) and restarts
  whenever the tunnel is seen anything but Disconnected.
- **Reported, never inputs.** Per window: the rows above, the per-stream
  rates, `load_window` and `load_placement`, the relay sockets' `cc` and
  `notsent`, the load average and the running VM list, the provider CPU
  and memory, and the identity after the window.

## Build 37 W2 gate: result (28 October 2026): PASS

**Gate PASS: 2 attempts, both valid, both passed** (`v37-w2-gate.py` over
the receipts: `gate attempts=2 valid=2 failed_valid=0 verdict=PASS`). The
owner checkout was clean at 4b53150b (this declaration) for every window;
build 37, source 8aadc3e4, extension 0.1.0/37 activated and enabled; the
wrapper, runner, host-free check and judge match the declared sha256. No
step waited for a busy host: no Lima VM ran and no `timing-*` lock existed
at any check. `-r3` and `-r4` were not needed and did not run. One provider
process (pid 77945) served the prelude and both W2 windows.

| | `window-v37-w2-r1` | `window-v37-w2-r2` |
|---|---|---|
| UTC | 21:31:47 to 21:34:49 | 21:38:02 to 21:41:19 |
| validity | valid: host-free (`load1` 1.62, at start 1.85; no VM), idle 181 s, `renew_margin=met` (`renew_at` 2026-10-29T12:16:01Z), `renewal_attempts=0`, relay condition before and after as declared | valid: host-free (`load1` 2.36, at start 2.07; no VM), idle 182 s, `renew_margin=met` (same `renew_at`), `renewal_attempts=0`, relay condition before and after as declared |
| rows | pass 38, fail 0, info 17, skip 3, unavailable 1 | pass 38, fail 0, info 17, skip 3, unavailable 1 |
| `load_download` | pass: 4 of 4, 209715200 bytes, `elapsed_max` 124.9 s, http 200 x 4, `target_status=2xx` | pass: 4 of 4, 209715200 bytes, `elapsed_max` 141.9 s, http 200 x 4, `target_status=2xx` |
| throughput | 13.4 Mbit/s (3.9, 3.4, 4.3, 3.9) | 11.8 Mbit/s (3.6, 4.1, 3.0, 3.7) |
| `window_policy` | pass, `expected=fixed seen=fixed lines=1` | pass, `expected=fixed seen=fixed lines=1` |
| concurrent, connected throughout, UDP echo | pass (`session_lost=0`, Connected 222) | pass (`session_lost=0`, Connected 253) |
| L1 burst24 / burst90 | 2.04 s / 2.94 s (bounds 2.9 / 6.6) | 1.91 s / 3.13 s |
| L2 hs p50 / p90 max | 561 / 728 ms (770 / 1150) | 539 / 605 ms |
| L3 TCP echo (warm; bound) | 857 ms (912; 1186) | 789 ms (925; 1203) |
| L4 `rtt_queue` p50 / p90 | 47 / 143 ms, 100 samples (100 / 250) | 47 / 152 ms, 96 samples |
| memory | growth 4144 KiB, pid 77945 | growth 464 KiB, pid 77945 |
| `disconnect_verified`, `filter_armed_span` | pass en7; armed 0.141 s before connect, rearms 0 | pass en7; armed 0.606 s before connect, rearms 0 |
| `load_window` / placement | `max_kib_max=128 above_initial=no`; 4 conns, 1 flow each | `max_kib_max=128 above_initial=no`; 4 conns, 5 bulk flows, collision case exercised |
| relay `ss` | 170 samples, every socket `cc=bbr` | 185 samples, every socket `cc=bbr` |

No stream failed its TLS connect or came up short: the `rc=35`
load-start failure did not occur in either window (two windows; this does
not measure its rate). Unmasked IPv4 left in the receipts: 0.

**Prelude** (`window-v37-prelude-r1`, 21:27:40 to 21:28:18Z, reported
only): connected, pass 30, fail 0, info 6, info_pass 1, skip 3,
unavailable 1 (`no_v6_leak_physical`, `LEAK_CAPTURE=0`); `flow_burst_24`
2.12 s, `flow_burst_90` 4.17 s, `tcp_echo_v4` 2177 ms, warm 1106 ms;
`disconnect_verified` pass, `filter_armed_span` armed 0.296 s before the
connect, rearms 0; `renewal_attempts=0`. Before it `--cert-status` had no
report (`unmet:no_report`, as declared); after it `state=valid`, `renew_at`
2026-10-29T12:16:01Z, `not_after` 2026-10-29T20:16:01Z, so `-r2` was not
needed.

**Consequence.** Outcome `fixed` item 6 is met for build 37: its default
(fixed 128 KiB window) passes the W2 gate under R1-R3, which is build 37's
S24b gate under R1-R3 (v36, "Both outcomes"). It says nothing about the
adaptive window and does not hold without R1-R3. Still open from item 7:
the B-06 row and the change log; `operate.md`'s telemetry table row for
`pool_policy` (line 84) still describes `fixed` as needing the flag, which
predates build 36's default.

Receipts (masked): `scratchpad/b06/v37-w2/` (receipts, wait logs,
`series-r1.log`, `gate-final-r1.txt`, `cert/`, the declared scripts,
`MANIFEST-v37-w2-r1.sha256`).

## Build 37 endurance window (declared before it runs)

Declared on 28 October 2026 in this commit, before the window starts. It
is the first installed run of the S24a endurance mode (`ENDURANCE=1`; until
now it had run only against the harness tests' fake commands), on build 37
and the product default. It is one window, not a gate series: a FAIL is
kept and reported, never retried under this name.

- **Window.** `window-v37-endurance-r1`, kind `endurance`, env
  `ENDURANCE=1 ENDURANCE_S=7200 ENDURANCE_PERIOD_S=60` (the shipped
  defaults: 121 cycles, one a minute for two hours), no `WINDOW_POLICY`
  (the `fixed` default), no `LOAD`, no `LEAK_CAPTURE`, no sudo, no System
  Settings change. The harness holds the run timing lock for its whole life,
  refuses while the review timing lock exists, arms its detached tunnel rollback
  (`rollback_s` 7666 with the shipped bounds) and keeps the Mac out of idle
  sleep (`caffeinate -i -w`). The wrapper holds the stand reserve lock for the
  whole window and the fleet lock only while it reads the relay, before and
  after.
- **Build and harness.** As in the W2 gate: installed CFBundleVersion 37
  from 8aadc3e4, extension 0.1.0/37 activated and enabled, the filter
  configured, enabled and attached; the owner checkout clean at this
  commit, which differs from 8aadc3e4 only under `docs/` (the wrapper
  refuses otherwise).
- **Preconditions** (the harness's own preflight, unchanged, plus the
  wrapper's): the identity readable with `state=valid` and `renew_at` at
  least 3 hours after the start (the window bound of about 2 h 15 min plus
  45 minutes), so no renewal falls due inside it; the harness's `not_after`
  at least the run plus 30 minutes ahead and the relay handoff's
  `expires_utc` (2026-10-29T01:30Z) at least the run plus 15 minutes
  ahead. At declaration `renew_at` was 2026-10-29T12:16:01Z and `not_after`
  2026-10-29T20:16:01Z. **Last start 2026-10-28T23:00:00Z**, so the
  wrapper's outer bound (8700 s, above the harness's `window_bound_s` of
  8086 s) and its teardown end before 01:30Z. Host-free per the amendment
  above, at least 180 s idle, cable en7, at least 30 GB free (the harness:
  31 GiB). The relay condition is read before the window (a value other
  than `cc:bbr,default_qdisc:fq,root_qdisc:fq,notsent_lowat:131072` starts
  nothing) and after it, with the count of stand-rule ufw rules and
  the relay unit's state; every relay read is read only.
- **The window passes** when these rows pass, as the harness writes them:
  `endurance_cycles` (at least 99% of the 121 cycles pass all five probes:
  one may fail), `endurance_longest_gap`, `endurance_connected_throughout`,
  `endurance_provider_stable` (one provider pid), `endurance_rss_growth`
  (at most 64 MiB from the cycle at 10 minutes to the last),
  `endurance_real_time`, `disconnect_verified` and `filter_armed_span`;
  `endurance_rebuilds` is not `fail` (every `session_lost` cause in the
  recoverable set and rebuilt before the next cycle's probes, also after the
  last cycle, and no `session_failed`); and **no row of the window is
  `fail`**. `endurance_renewal`, `window_session_summary`,
  `filter_counters_after` and `no_v6_leak_physical` (unavailable without a
  capture) are reported.
- **The window is valid** when: (1) host-free under the amendment at its
  final check; (2) at least 180 s idle; (3) the harness reached its connect
  (the `connected` row exists); (4) `build=37`, the source and owner head
  above, the extension, `kind=endurance`, the env above without
  `WINDOW_POLICY`, and `endurance_preflight` with `duration_s=7200
  period_s=60 cycles=121 clock=default sleep=default`; (5)
  `renew_margin=met` before the start; (6) the relay condition before as
  declared and after, when read, the same. Only these make it invalid;
  everything after the connect is an observation of build 37. Verdict:
  **INVALID** when any is unmet, else **PASS** when every pass item holds,
  else **FAIL**. A window refused before its harness launched (a busy host,
  a static refusal) is no attempt and is offered again under the same name
  until the last start.
- **Reported, never inputs.** Every row; per cycle the five probes, the
  status, `session_phase`, the renewal class, the provider pid, RSS and
  CPU; the session losses and their causes, rebuilds and failures; any
  renewal state; the filter counters before and after (drops by
  direction and interface); the provider CPU and RSS every 10 s; the relay
  snapshot (eth0 counters, unit state and restarts) and TCP metrics before
  and after; the Mac TCP and en7 counters before and after; the load
  average and the VM list at the start and the end; the rollback's log
  (armed, then cancelled by the window, or fired).
- **Judged by** `v37-endurance-judge.py` (scratchpad `b06/v37-endurance/`,
  sha256 509d5006...e2b999), read only. Beside it: the wrapper
  `v37-endurance-step.sh` (0d9f0e55...da1eb1) and the W2 gate's host-free
  check `host-free-v37.sh` (e7938393...011a3d, unchanged). The wrapper's
  idle starts from the last window's end (`window-v37-w2-r2`, 21:41:19Z) and
  restarts whenever the tunnel is seen anything but Disconnected.
- **What it does not show.** No capture runs (`ENDURANCE=1` refuses
  `LEAK_CAPTURE`), so it is no leak proof; one window of two hours under
  R1-R3 is no 24-hour endurance and no rate of any rare event.

## Build 37 endurance window: result (28 October 2026): FAIL (valid)

**`window-v37-endurance-r1`: valid, FAIL** (`v37-endurance-judge.py`:
`endurance valid=1 verdict=FAIL`). It failed on `endurance_cycles` and
`endurance_longest_gap`. The tunnel stayed up for the two hours: every
status sample was `Connected`, there was one provider pid, no session was
lost, no renewal ran, and RSS grew 5.3 MiB. The wrapper, judge and host-free
check matched their declared sha256 after the run. The owner checkout was
clean at 4de8876a (the declaration).

- **Validity.** Host-free at 21:50:22Z: `load1` 3.84 (it was 5.26 at
  21:49:17Z, so the wrapper waited one poll), no `timing-*` lock, no default
  Lima VM, and Colima's VM running (`colima:colima`, another lane's
  containers). Idle was 538 s. `renew_margin=met` (`renew_at`
  2026-10-29T12:16:01Z, `not_after` 2026-10-29T20:16:01Z). Build 37 and env
  as declared, with `endurance_preflight`
  `duration_s=7200 period_s=60 cycles=121 cycle_bound_s=44 probe_bound_s=10
  not_after_margin_s=73533 relay_expires_margin_s=5972 clock=default
  sleep=default`. The relay condition matched the declared value before and
  after. One stand rule and the relay unit active, before and
  after.
- **Timing.** The harness ran from 21:50:27 to 23:51:36Z and the cycles
  from 21:51:02.231 to 23:51:07.924Z (`real_span_s` 7200.1). `rollback_s`
  was 7666 and `window_bound_s` 8086, and the run timing lock line said
  `ends_by=2026-10-29T00:05:14Z`. `load1` was 3.65 at the start and 6.89 at
  the end.
- **Rows.** pass 34, fail 2, info 10, info_pass 1, skip 3 (the IPv6 echo and
  whoami: the handoff has none), unavailable 1 (`no_v6_leak_physical`, no
  capture), plus the `connected` row.
  - `endurance_cycles` **fail**: 85 of 121 passed (70.25%, threshold 99%),
    36 failed, 0 missed.
  - `endurance_longest_gap` **fail**: the longest failing run was 4 cycles
    (102 to 105), and `max_pass_gap_s` was 300 against a limit of 125.
  - `endurance_connected_throughout` pass (Connected 1839 of 1839 samples).
  - `endurance_provider_stable` pass (pid 77945, 121 readings, 0 changes).
  - `endurance_rss_growth` pass: 5392 KiB from cycle 10 (33344 KiB) to
    cycle 120 (38736 KiB). The maximum was 42208 KiB, the minimum 25808 KiB
    and `cpu_max` 25.2%.
  - `endurance_rebuilds` info: `session_lost=0`, `session_rebuilt=0`,
    `session_failed=0`, `final=ok`, no unread logs.
  - `endurance_renewal` info: `none` in all 121 cycles, no log states,
    `session_phase` `ready` in all 121.
  - `endurance_real_time` pass.
  - `disconnect_verified` pass (en7). `filter_armed_span` pass: armed
    0.618 s before the connect, disarmed 0.447 s after the disconnect,
    rearms 0.
  - `window_session_summary`: `session_lost=0 session_rebuilt=0
    reasserting_on=0 renewal_attempts=0 renewal_deferred=0 renewal_held=0`.
  - Every baseline and IPv6 row before the cycles passed. `flow_burst_24`
    took 2.06 s and `flow_burst_90` 4.36 s; `tcp_echo_v4` took 2324 ms and
    `tcp_echo_v4_warm` 1406 ms.
- **The 36 failing cycles.** Whoami and the TCP echo never failed.
  - **The HTTP probe failed in 34 cycles.** Each time `http://example.com/`
    returned `000` within about 5 s, and no other probe failed. From cycle
    1 to 13 it failed on every odd cycle and passed on every even one.
    After that it failed less regularly (17, 19, 21, 27, 29, 37, 39, 47, 57,
    65, 67, 69, 73, 77, 79, 81, 87, 91, 93, 97, 99, 103, 105, 109, 111, 113,
    119), and never in two cycles in a row. The same name passed in the
    baseline row and in every earlier window. From the relay itself,
    `example.com` answered 200 six times over IPv4 and twice over IPv6
    during the run (`relay-obs-example-r1.txt`).
  - **Probable cause, not yet confirmed: the fake-IP mapping expires at
    exactly the DNS TTL it advertises.** The shared engine answers A queries
    with TTL 60 (`aegis-client/src/packet_engine/engine.rs`,
    `build_response_with_sink(..., 60, ...)`). It keeps the mapping for 60 s
    from that answer (`FakeIpMap::new("198.18.0.0/16",
    Duration::from_secs(60))`). `lease_hostname` drops a mapping older than
    that unless a flow holds it. The probe resolves the name once every 60
    s, so the system resolver can still serve its cached answer while the
    engine's mapping has just expired. The connect then finds no mapping,
    `open_relay_bridge` returns an error and the flow ends without a
    provider log line. That fits the strict alternation, and the passes
    when the timing drifts. Neither the provider log nor the harness records
    a missing mapping, so this is unconfirmed. Confirming it needs a
    declared window with a period that is not a divisor of 60 s, or an
    engine counter for missing mappings. Linux reads the same 60 s default
    for both values (`dns_preview_fake_ip_ttl_secs`).
  - **Cycles 102 to 105 (23:33 to 23:36Z) also failed other probes:** the
    UDP echo in 102 and 105, the DNS TXT query in 104 and 105, and HTTP in
    103 and 105. The TCP echo there took 2.7 to 4.0 s; over the whole run
    its median was 1306 ms, p90 1496 ms and maximum 3999 ms. At 23:31:16Z
    the provider logged a carrier stall: `pool_stall` pings, then
    `pool_stall close`, 5 `pool_conn_lost retry`, `pool_strike` up to 5 and
    one `pool_fallback`. The pool then rebuilt with 14 connections and
    about 40 streams. Between 23:31 and 23:35Z flows were refused with
    `pool_wait` (20 in the run), `permit_wait` (3), `hs_inner` (11 in the
    run) and `hs_bound` (5), and 12 with `status_budget` over the run. The
    session was not lost. The relay showed no restart (`active/0`) and no
    eth0 drops before or after. The stall's cause is unknown.
- **Other provider log counts (2 h).** 2705 `status_refused` flow
  refusals. That is about one every 2.7 s, the relay's `target_policy
  policy_denied` for background Mac flows. They also appear before this
  window (130 between 21:20 and 21:50Z) and are not the probes' flows.
  3924 engine flow opens, 572 `flow_open` results and 145 idle reaps.
  `endurance_window` stayed at 128 KiB (`grown_max=0`, `denied_last=0`).
- **Filter counters** (cumulative for the provider, read before and after;
  armed for +7238 s this window). `dropped` rose from 1829 to 23887
  (+22058) and `allowed` from 1058386 to 1888314.
  - Inbound drops: primary en7 +12576, other en +9379.
  - Outbound drops (Mac-sent packets the filter blocked): primary +92 (81
    more `ack_only`, 11 `non_tcp`), other en +11 (`non_tcp`, mDNS).
  - `any_drops` 0 and `open_while_applied=0`.
- **Memory.** The provider's RSS, sampled every 10 s, stayed between about
  26 and 42 MB while connected. In the 10 s after the disconnect it rose to
  157600 KiB (then 154768 and 151024), and by 23:53:19Z it was back to
  19872 KiB. That is consistent with teardown touching compressed or
  swapped pages (the Mac's swap was 5.2 of 6 GB used). RSS therefore
  undercounts the provider's footprint while it runs. `phys_footprint`
  needs root and was not read.
- **Rollback.** Armed (pid 20374) and cancelled by the window
  (`rollback_cancelled`). It did not fire. The harness released
  the run timing lock and the wrapper released the stand reserve lock. The fleet lock
  was held only for the relay reads. Afterwards the tunnel was
  Disconnected, no lock remained, and 0 files had unmasked IPv4.

**Consequence.** S24a's two-hour endurance is not met on build 37. Session
stability, one provider process, RSS, the absence of a renewal and the
filter span passed. The probe success rate failed, mostly on HTTP by name
at a 60 s period. Fixing it means checking the fake-IP TTL cause and giving
the mapping a grace period beyond the advertised TTL (a shared engine
change), then running another declared endurance window.

Receipts (masked): `scratchpad/b06/v37-endurance/` (receipts, the wait log,
`judge-final-r1.txt`, `summary-r1.txt`, `cert/`, the relay observations,
the declared scripts, `MANIFEST-v37-endurance-r1.sha256`).

## Build 37 endurance: offline analysis and the fake-IP fix (29 October 2026)

Read from the endurance receipts and two read-only relay journal reads
(23:29:30 to 23:33:30Z and the kernel log to 23:40Z, under the fleet lock).
No window ran, nothing on the relay changed.

**The 34 HTTP failures are the fake-IP lifetime: confirmed.**

- Only the HTTP probe resolves a name. Whoami (`http://<relay>:8080/`) and
  the TCP and UDP echoes (`<relay>:7`) are numeric, and the TXT query goes
  to 198.19.255.2 and is relayed (only A answers are synthetic).
  `curl http://example.com/` asks the system resolver and connects to a
  198.18/16 address. That is why only HTTP failed.
- Every cycle logs the TCP echo's SYN-ACK once (`engine_flow_open
  class:low`): the probes' start. In 113 cycles whoami's SYN-ACK is the
  `class:web` line 50 to 80 ms before it. When the next logged `class:web`
  line counts exactly one more flow, that is the HTTP probe's SYN-ACK, held
  back while the resolver fetched AAAA through the relay: 1.1 to 2.8 s
  later, in 17 cycles.
- Model (`scratchpad/fakeip/model2.py`): the resolver serves its cached A
  answer for W s after it received it; the engine keeps a mapping 60 s
  after its last answer and checks it when the SYN arrives. For every W from
  70 to 110 s it reproduces 116 of the 117 verdicts outside cycles 102 to
  105, and 103 and 105 as well. All 60 cycles whose resolver asked again
  passed. The other 61 used a cached answer: all 27 passes reached the
  engine 59.45 to 59.97 s after the last answer (cycle 0: 4.5 s), and 33 of
  the 34 failures 60.00 to 65.38 s after it. The sharp edge is the engine's
  `FakeIpMap::new("198.18.0.0/16", Duration::from_secs(60))`.
  Cycle 7 is ambiguous: a background web line hid whoami's, and the one
  flow logged 1.17 s later fits the HTTP probe at 60.65 s.
- The resolver serves an answer past its TTL. Cycle 1 used the preflight
  `http_by_name` answer (21:50:55.6Z) at 21:52:03.2Z, 67.6 s later, so W is
  at least 67.6 s with TTL 60. mDNSResponder extends a unicast TTL by a
  quarter plus 2 s (77 s for 60 s; from its source, not measured here).
- Why nothing was logged: the provider passes the engine's events to
  `NoEvents`. smoltcp sends the SYN-ACK before `promote_tcp_flows` leases
  the mapping; the miss aborts and removes the socket, and the app's next
  segment gets a RST. curl reports `000` within about 5 s and does not fall
  back to IPv6, since its connect succeeded. No relay work starts: around
  the failing probes there were 1.76 refusals per cycle, around passing ones
  1.54 (the background `policy_denied` every 2.6 s).

**Cycles 102 to 105: the pool's 300 s strike and fallback hold after two
connections froze.**

- At 23:31:16.29Z and .31Z the stall watchdog pinged two pooled connections
  whose streams had waited 1.5 s with no byte and no ACK. No pong came, and
  it closed both at 23:31:17.30Z. Eight flows were retried (`pool_conn_lost
  retry`). Five streams lost after their 200, before the relay could have
  read their inner Finished, became strike-ledger entries (`pool_strike` 1
  to 5). Two stall deaths within 60 s set one stream per connection
  (`pool_fallback streams:1`). Streams fell from 57 to 32.
- `STRIKE_WINDOW` and `FALLBACK_HOLD` are 300 s. With two strikes every
  flow waits for a proof ping and opens one handshake at a time. Until
  23:36:17Z new flows took 3 to 5 s (`flow_open ok ms:le5000`,
  `status_budget gt5000`, `pool_proof ping`): the 3 s UDP echo and TXT
  probes failed in 102, 104 and 105. Cycle 106 (23:37:03Z) opened in under
  500 ms. The HTTP failures of 103 and 105 are the fake-IP case (103's SYN
  came 2.8 s after its DNS start).
- The freeze. The relay process stayed live: it answered the Mac's other
  flows on other connections during it (`policy_denied` at 23:31:16.436Z).
  It logged the closed connections' five stream failures only at
  23:31:19.37 to .44Z, 2.1 s after the Mac closed them. The two clocks agree
  within about 0.1 s (75 paired refusals). No eth0 drop, no restart (same
  pid), load 0.6 to 0.8, and no other relay line. On the Mac the leak guard
  dropped no TCP (`drop_tcp_in` 983 throughout) and passed relay packets as
  before (`allow_relay` +1082 in those 10 s). So two 5-tuples froze in both
  directions for about 2.5 to 4.5 s while the path, the relay and the Mac
  carried others.
- **Classification: not shown to be a product defect.** The trigger is
  outside this evidence (the path, or a per-connection stall in the relay).
  The five minutes after it are the declared conservative policy: the
  ledger counts as an unknown relay would, although an R2 relay counts no
  such timeout. What would decide the trigger: 1 s relay `ss -ti` samples of
  the Mac's connections (`relay_ss_loop.sh`, not run in this window),
  showing whether the relay received and acknowledged (loss towards the
  Mac) or saw nothing (loss towards the relay); the pooled sockets'
  `tcp_info` on the Mac (retransmissions, RTO backoff, age of the oldest
  unacknowledged byte), logged with `pool_stall`; a header capture of the
  Mac's 5-tuples on the relay (needs relay sudo, beyond the read-only
  allowance); and a repeat window for the stall rate. Shortening the hold
  for an R2 relay is a policy decision, not part of this fix.

**The fix (`1f79b3b9`, tests `d8c134ed`; shared, not built or installed).**

- *Lifetime and refresh.* An answered address is never taken back on a
  timer. A name keeps its address for as long as it is bound. Every DNS
  answer that carries the address, every lookup or lease of it by a flow,
  and the end of its last lease (the flow and its queued replies) mark it
  used.
- *Bounded pool, LRU recycling.* The pool is 198.18.0.0/16: 65,533
  addresses. 198.19.0.0/16 keeps the tunnel's anchors and is never given
  out. Addresses never given out go first. After that, an address goes to
  another name only if its binding is the least recently used, no flow or
  queued reply holds it, and it has been unused for an hour
  (`FAKE_IP_RECYCLE_IDLE`). Otherwise the A answer is SERVFAIL, never an
  address in use.
- *TTL.* The engine still answers with 60 s (`FAKE_IP_ANSWER_TTL_SECS`).
  The recycle idle must be at least 60 times that, which a compile-time
  assertion holds. An hour leaves the resolver's 77 s and about a minute of
  application caching far behind.
- *IPv6.* No synthetic IPv6 range: AAAA queries are relayed (real answers,
  carried as numeric targets). An IPv4-mapped IPv6 destination of the pool
  is the same binding as its IPv4 address.
- *Engine runs.* Every engine run of a process shares one map, so a
  session rebuild never gives the earlier run's cached answers to other
  names. A new process starts its never-used addresses at a random offset.
- *Misdelivery invariant.* While a flow, a resolver cache entry or an
  application may still use an address, it keeps the one name it was
  answered for. What remains: an application that keeps an address for
  more than an hour without asking again, in a pool filled in that hour; a
  new process can match an earlier process's address only by chance; and
  the Linux preview passes `dns_preview_fake_ip_ttl_secs` (60) as its
  recycle idle, which the Linux lane should raise.
- *Tests.* Seven new tests: five on the map with paused time, and two
  through the real engine with raw packets (a DNS A query, then a connect
  to the answer). All seven fail on `8aadc3e4` with only a
  behaviour-neutral seam (`scratchpad/fakeip/fails-on-8aadc3e4.txt`). The
  engine connect 61 s after the answer gets `reset after the SYN-ACK;
  relayed hosts []`, and a second engine run answers another name with
  198.18.0.2. All pass on `d8c134ed`, as do the five Linux-preview tests
  adapted to the new rules. The aegis-client library and binary passed
  132 and 1014 tests (22 ignored), the extension's library 878 (5
  ignored). Clippy found nothing, and neither did a Linux cross-check of
  aegis-client with `-D warnings`.
- *The end of a hold (`402913b3`, shared).* The last holder's drop takes
  the lease count to zero before the lease's end takes the map lock and
  marks the binding used. Under `1f79b3b9`, an answer for another name
  that took the lock in between saw no holder and the use from before the
  flow. With a full pool and that use older than the idle, it could rebind
  the address the moment its flow ended. Now a binding keeps its lease
  marker until that marker's own end clears it under the lock and marks
  the binding used. Each use reads the clock under the lock, so the use
  order is also the time order. Two tests. The first holds the lock while
  the last lease ends on another thread: on `b4270d2b` it got the address
  back, and on the fix it gets none. The second runs through the engine:
  a /30 pool, a 50 ms idle and an open flow. 200 ms later, a query for
  another name gets SERVFAIL with no answer, and a second connect still
  reaches the held name. Mutants that answer NODATA, or that ignore holds,
  fail it; the no-hold mutant gives the held address to the other name.
  On `402913b3`: aegis-client library 134 and binary 1014 passed (22
  ignored), the extension's library 878 (5 ignored). Clippy with
  `-D warnings` was clean for aegis-client (all targets and features) and
  for the extension (all targets and features); `cargo fmt --check` was
  clean.

**Remaining.** Build 38 from `402913b3` or later, notarized and installed;
a declared endurance window under a new name; the Linux preview's recycle
idle and a port of the three shared commits to the Linux line. The files
they touch are identical at `940c6d89`; the Linux `tun_smoltcp_engine.rs`
splice is separate.

## Build 38 endurance window (declared before it runs)

Declared on 29 October 2026 in this commit, before the window starts. It
repeats the build-37 endurance window on build 38 (`3b2abc28`: the fake-IP
fix `1f79b3b9` and `402913b3`, tests `d8c134ed`) with the same pass rows and
the same validity rules, and the product default. It is one window, not a
gate series: a FAIL is kept and reported, never retried under this name.

- **Window.** `window-v38-endurance-r1`, kind `endurance`, env
  `ENDURANCE=1 ENDURANCE_S=7200 ENDURANCE_PERIOD_S=60` (121 cycles, one a
  minute for two hours), no `WINDOW_POLICY` (the `fixed` default), no
  `LOAD`, no `LEAK_CAPTURE`, no sudo, no System Settings change. The harness
  holds the run timing lock for its whole life, refuses while the review timing lock
  exists, arms its detached tunnel rollback and keeps the Mac out of idle
  sleep. The wrapper holds the stand reserve lock for the whole window and the
  fleet lock only while it reads the relay, before and after.
- **Build and harness.** Installed CFBundleVersion 38 from 3b2abc28 with a
  build receipt whose `notary_status` is `Accepted`, the installed host and
  provider binaries equal to the receipt's signed SHA-256 values, extension
  0.1.0/38 activated and enabled, the filter configured, enabled and
  attached; the owner checkout clean at this commit, which differs from
  3b2abc28 only under `docs/` (the wrapper refuses otherwise). Before it, one
  ordinary window, `window-v38-prelude-r1` (no load, decides nothing), gives
  the new provider an epoch so that `--cert-status` reports the identity
  ([operate](operate.md)); its rows are observations of build 38.
- **Preconditions** (the harness's own preflight, unchanged, plus the
  wrapper's), as for build 37: the identity readable with `state=valid` and
  `renew_at` at least 3 hours after the start; the harness's `not_after` at
  least the run plus 30 minutes ahead; the relay handoff's `expires_utc` at
  least the wrapper's outer bound (8700 s) plus 15 minutes after the start,
  so the relay window covers the window and its teardown. The wrapper now
  checks the renew margin and the relay window **before** the launch and
  starts nothing when either is unmet (no attempt), instead of running an
  INVALID window. At declaration `renew_at` was 2026-10-29T12:16:01Z,
  `not_after` 2026-10-29T20:16:01Z and `expires_utc` 2026-10-30T00:00Z (the
  #43 relay window). **Last start 2026-10-29T21:00:00Z** by the relay
  window, or `renew_at` minus 3 hours when that is earlier (read before the
  host-free wait; with this identity 09:16:01Z). Host-free per the
  amendment above, at least 180 s idle (from the later of the prelude's and
  this window's last end), cable en7, at least 30 GB free. The relay
  condition is read before the window (a value other than
  `cc:bbr,default_qdisc:fq,root_qdisc:fq,notsent_lowat:131072` starts
  nothing) and after it, with the count of stand-rule ufw rules and
  the relay unit's state; every relay read is read only, and nothing is
  written on the relay.
- **The window passes** when these rows pass, as the harness writes them:
  `endurance_cycles` (at least 99% of the 121 cycles pass all five probes:
  one may fail), `endurance_longest_gap`, `endurance_connected_throughout`,
  `endurance_provider_stable` (one provider pid), `endurance_rss_growth`
  (at most 64 MiB from the cycle at 10 minutes to the last),
  `endurance_real_time`, `disconnect_verified` and `filter_armed_span`;
  `endurance_rebuilds` is not `fail`; and **no row of the window is
  `fail`**. `endurance_renewal`, `window_session_summary`,
  `filter_counters_after` and `no_v6_leak_physical` (unavailable without a
  capture) are reported.
- **The window is valid** when: (1) host-free under the amendment at its
  final check; (2) at least 180 s idle; (3) the harness reached its connect
  (the `connected` row exists); (4) `build=38`, the source and owner head
  above, the extension, `installed_binaries=receipt_match`,
  `kind=endurance`, the env above without `WINDOW_POLICY`, and
  `endurance_preflight` with `duration_s=7200 period_s=60 cycles=121
  clock=default sleep=default`; (5) `renew_margin=met` before the start;
  (6) the relay condition before as declared and after, when read, the
  same; (7) the relay window: `expires_utc` at least the outer bound plus
  15 minutes after the start. Only these make it invalid; everything after
  the connect is an observation of build 38. Verdict: **INVALID** when any
  is unmet, else **PASS** when every pass item holds, else **FAIL**. A
  window refused before its harness launched (a busy host, a static
  refusal, an unmet margin) is no attempt and is offered again under the
  same name until the last start.
- **Reported, never inputs.** As for build 37: every row; per cycle the
  five probes, the status, `session_phase`, the renewal class, the provider
  pid, RSS and CPU; the session losses and their causes, rebuilds and
  failures; any renewal state; the filter counters before and after; the
  provider CPU and RSS every 10 s; the relay snapshot and TCP metrics
  before and after; the Mac TCP and en7 counters before and after; the load
  average and the VM list at the start and the end; the rollback's log.
  Also: the HTTP probe's failures with their causes, any carrier stall
  (`pool_stall`, `pool_strike`, `pool_fallback` and the refusals after it),
  and, to tell a stall's direction from the Mac side, the socket queues
  (Recv-Q, Send-Q) of the provider's relay sockets once a second
  (`harness/mac_sockq_loop.sh`, local and passive: 7200 samples, then 1500
  more).
- **Judged by** `v38-endurance-judge.py` (scratchpad `b06/v38-endurance/`,
  sha256 65968c8c...289148), read only: the build-37 judge with build
  38's identity, the binaries check and check (7). Beside it: the wrapper
  `v38-endurance-step.sh` (be560a72...31d105), the host-free check
  `host-free-v37.sh` (e7938393...011a3d, unchanged) and the prelude's
  wrapper `v38-prelude/v38-prelude-step.sh` (49e51d1a...6b9c1d).
- **What it does not show.** No capture runs, so it is no leak proof; one
  window of two hours under R1-R3 is no 24-hour endurance and no rate of
  any rare event. No relay socket sampler runs (it would write a file on
  the relay), so a stall's direction is read from the Mac side only.

## Build 38 endurance window r1: incomplete (29 October 2026), never counted

`window-v38-endurance-r1` started at 05:59:17Z (owner head 5d9dacbe,
`renew_margin=met`, host-free with `load1` 2.78, idle 182 s, en7) after
`window-v38-prelude-r1` (05:55Z). Its driving agent was stopped by a usage
limit at about 07:51Z. The wrapper, the harness, its samplers and its
detached rollback (pid 27971, which ignores signals in its own session)
all ended with it, after cycle 111 of 121. So no `endurance_*` row,
`disconnect_verified` or `filter_armed_span` was written, and the judge
has nothing to judge. **It is INCOMPLETE: not a PASS, not a FAIL, and never
counted.** Its receipt is kept as it was (`scratchpad/b06/v38-endurance/`,
`INCOMPLETE-NOTE-r1.txt`).

- Observations only: cycles 0 to 111 (05:59:53 to 07:50:59Z) all passed,
  the HTTP probe 112 of 112 (build 37: 34 HTTP failures in 121). One
  provider pid (25529), `session_phase` `ready` and renewal `none` in all.
  RSS was 32784 to 44768 KiB, and `cpu_pct` averaged 19.9 (maximum 29.9).
  The provider logged 7 `pool_stall ping` lines and no `pool_stall close`,
  `pool_strike` or `pool_fallback`.
- The tunnel stayed Connected with no rollback until the window operator stopped it at
  08:47Z (`scutil --nc stop`, then Disconnected, filter `mode=open
  armed_token=none`). The stale stand reserve lock and run timing lock
  were removed at 08:49:06Z.
- At 08:25:22Z the USB LAN adapter (en7) detached with a USB transaction
  error. No USB device has been attached since, and the default route is
  Wi-Fi (en0). This was after the harness died and does not explain r1.

## Build 38 endurance window r2 (declared before it runs)

Declared on 29 October 2026 in this commit, before any of its windows
starts. It is the build-38 endurance window again under a new name: the
same build (`3b2abc28`), product default, env, pass rows, validity rules
and reported values as `window-v38-endurance-r1` above, and so as the
build-37 declaration (4de8876a). It is one window, not a gate series: a
FAIL is kept and reported, never retried under this name.

- **Window.** `window-v38-endurance-r2`, kind `endurance`, env
  `ENDURANCE=1 ENDURANCE_S=7200 ENDURANCE_PERIOD_S=60` (121 cycles, one a
  minute for two hours), no `WINDOW_POLICY` (the `fixed` default), no
  `LOAD`, no `LEAK_CAPTURE`, no sudo, no System Settings change. The
  harness holds the run timing lock for its whole life, refuses while
  the review timing lock exists, arms its detached tunnel rollback and keeps the
  Mac out of idle sleep. The wrapper holds the stand reserve lock for the whole
  window and the fleet lock only while it reads the relay, before and
  after.
- **Build and harness.** As for `-r1`: installed CFBundleVersion 38 from
  3b2abc28, the build receipt `Accepted`, the installed host and provider
  binaries equal to its signed SHA-256 values, extension 0.1.0/38 activated
  and enabled, the filter configured, enabled and attached. The owner
  checkout must be clean at **this commit**, which differs from 3b2abc28
  only under `docs/` (the wrapper refuses otherwise).
- **Preconditions** as for `-r1`: the identity readable with `state=valid`
  and `renew_at` at least 3 hours after the start; the harness's
  `not_after` at least the run plus 30 minutes ahead; the relay handoff's
  `expires_utc` (2026-10-30T00:00Z, #43) at least the outer bound (8700 s)
  plus 15 minutes after the start. The wrapper checks both before the
  launch and starts nothing when either is unmet. **Last start
  2026-10-29T21:00:00Z**, or `renew_at` minus 3 hours when that is earlier.
  Host-free per the r2 amendment above, at least 180 s idle (from the
  later of the prelude's end, `-r1`'s teardown at 08:49:06Z and the last
  renewal window's end), cable en7, at least 30 GB free. The relay
  condition is read before the window (a value other than
  `cc:bbr,default_qdisc:fq,root_qdisc:fq,notsent_lowat:131072` starts
  nothing) and after it, with the count of stand-rule ufw rules and
  the relay unit's state; every relay read is read only, and nothing is
  written on the relay.
- **Renewal before it (declared here, decides nothing).** At declaration
  the identity is `state=valid`, `renew_at` 2026-10-29T12:16:01Z and
  `not_after` 20:16:01Z. The 3-hour margin therefore ended at 09:16:01Z,
  and en7 is absent. A window can be valid again only after a renewal.
  Renewal runs at a Connect once the identity is due, as the build-36
  smoke's did (`identity_renewal state:issued` at 20:16:01Z on 28
  October). Up to three ordinary installed windows may run before r2:
  `window-v38-renew-r1`, then `-r2` only after `-r1` ran without a
  renewal, then `-r3` likewise. Each is kind `renewal`, with no
  `LOAD`, `ENDURANCE` or `WINDOW_POLICY` and the same locks, host-free
  rule, idle, en7, free space, relay condition and masking as the
  prelude. Each starts only while the identity is due:
  - `state` is `due` or `failed:<class>`;
  - `renew_at` plus 60 s and any `next_attempt_at` have passed;
  - `not_after` is at least 30 minutes ahead;
  - it starts before **2026-10-29T19:45:00Z**.

  Its rows are observations of build 38. Only the `--cert-status` after it
  is read: `state=valid` with a later `renew_at` means renewed. When no
  renewal succeeds by the last start, r2 does not start, and that is no
  attempt.
- **Launch.** One driver (`v38-r2-driver.sh`) calls the two wrappers and
  nothing else. It waits while en7 is absent. It calls a renewal window
  while the identity is due and r2 once the margin holds, and offers
  again after a refusal (no attempt) until the last start. It ends when r2
  has run. It is started detached (`launch-detached.sh`: a double fork into
  a new session whose parent is launchd), so the end of the launching
  session cannot end a running window, which is how `-r1` ended. Every
  wrapper call has its own log (`step-logs/<name>-tryNN.log`).
- **The window passes** when these rows pass, as the harness writes them:
  `endurance_cycles` (at least 99% of the 121 cycles pass all five probes:
  one may fail), `endurance_longest_gap`, `endurance_connected_throughout`,
  `endurance_provider_stable` (one provider pid), `endurance_rss_growth`
  (at most 64 MiB from the cycle at 10 minutes to the last),
  `endurance_real_time`, `disconnect_verified` and `filter_armed_span`;
  `endurance_rebuilds` is not `fail`; and **no row of the window is
  `fail`**. `endurance_renewal`, `window_session_summary`,
  `filter_counters_after` and `no_v6_leak_physical` (unavailable without a
  capture) are reported.
- **The window is valid** when: (1) host-free under the r2 amendment at
  its final check; (2) at least 180 s idle; (3) the harness reached its
  connect (the `connected` row exists); (4) `build=38`, the source and
  owner head above, the extension, `installed_binaries=receipt_match`,
  `kind=endurance`, the env above without `WINDOW_POLICY`, and
  `endurance_preflight` with `duration_s=7200 period_s=60 cycles=121
  clock=default sleep=default`; (5) `renew_margin=met` before the start;
  (6) the relay condition before as declared and after, when read, the
  same; (7) the relay window: `expires_utc` at least the outer bound plus
  15 minutes after the start. Only these make it invalid; everything after
  the connect is an observation of build 38. Verdict: **INVALID** when any
  is unmet, else **PASS** when every pass item holds, else **FAIL**. A
  window refused before its harness launched (a busy host, en7 absent, a
  static refusal, an unmet margin) is no attempt and is offered again
  under the same name until the last start.
- **Reported, never inputs.** As for `-r1`: every row; per cycle the five
  probes, the status, `session_phase`, the renewal class, the provider
  pid, RSS and CPU; session losses and their causes, rebuilds and
  failures; any renewal state; the filter counters before and after; the
  provider CPU and RSS every 10 s; the relay snapshot and TCP metrics
  before and after; the Mac TCP and en7 counters before and after; the load
  average and the VM list at the start and the end; the rollback's log;
  the HTTP probe's failures with their causes; any carrier stall
  (`pool_stall`, `pool_strike`, `pool_fallback` and the refusals after
  it); the Mac's relay socket queues once a second. Also the renewal
  windows' rows and the identity before and after each.
- **Judged by** `v38-endurance-r2-judge.py` (scratchpad
  `b06/v38-endurance-r2/`, sha256 1ed349f0...46b46f), read only: the `-r1`
  judge with this name. Beside it: the wrapper `v38-endurance-r2-step.sh`
  (cd11910d...7cd4dd), the renewal wrapper `v38-renew-step.sh`
  (2e73547f...59a856), the driver `v38-r2-driver.sh` (1fcf2050...0bbf3f),
  the launcher `launch-detached.sh` (e520d23b...986b30), the summary
  `summarize.py` (f71b849c...497a6f) and the host-free check
  `host-free-v37.sh` (e7938393...011a3d, unchanged).
- **What it does not show.** As for `-r1`: no leak proof, no 24-hour
  endurance, no rate of a rare event, and a stall's direction from the
  Mac side only.

Parent: [macOS documentation](README.md).

## Bounded fixed growth (23 November 2026)

This is a prospective amendment for the bounded fixed candidate, not a
reinterpretation of the historical v36 receipts or the failed v35 echo row.
The default token remains `fixed`, with the existing credit-loop policy now
allowed to grow one busy stream from 128 to at most 256 KiB. Initial SETTINGS
and the initial connection WINDOW_UPDATE stay byte-identical; the 7 MiB
session growth budget stays unchanged. Explicit `adaptive` still selects the
1 MiB ceiling and remains off by default.

For this bounded mode, a default change may be accepted from an isolated
TCP/H2 stand at 180 ms RTT, using the actual product policy and paired
before/after runs. Report throughput, echo latency, maximum stream window,
and budget use; preserve failures and disclose unavailable runs. The
23 November reference stand showed single-stream open-path throughput
0.53 to 1.00 MB/s and echo p50 180 to 180 ms (p90 180 to 182 ms); on the
11 Mbit/s path, 0.50 to 0.89 MB/s and echo p50 180 to 191 ms (p90 191 to
231 ms). Those observations support the smaller candidate, not a new
GAIN/NON-INFERIOR verdict for adaptive or installed macOS acceptance.

The candidate's own tests must show actual growth, a hard 256 KiB ceiling,
unchanged wire control frames, the unchanged memory budget, and failures
under mutations. Its own stand run is conditional on at least 25 GiB free
and a free measurement/build lock. A blocked run is recorded as unexecuted,
not replaced with reference numbers. **The branch must not be merged until
the owner's explicit word**, including when the stand and tests pass.

### Bounded candidate: own stand result (23 November 2026)

The branch's actual policy (`5bda7253`, unchanged by the later test-only fix)
was compared with `afce76b0` in the original winprobe, one 20-second pair per
row, 180 ms RTT, cubic TCP in isolated namespaces. The lock/disk preconditions
were met (37.1 GiB before, 33.0 GiB after). Open path, one stream: 0.528 →
1.000 MB/s, echo p50 180 → 180 ms; four: 2.068 → 3.683 MB/s, p50 180 →
180 ms. Narrow path, one: 0.498 → 0.892 MB/s, echo p50 180 → 191 ms and
p90 192 → 231 ms; four: 1.261 → 1.261 MB/s, p50 323 → 323 ms, with no
growth. Maximum window 256 KiB, maximum extra budget 512 KiB on four streams.
The [extension README](../../../tools/macos/aegis-network-extension/README.md)
records all six rows, including the single random-loss samples. Receipts,
input hashes and both probe binaries are retained privately by role/date.
The first launch failed on the local dispatch lock and is retained too.
This records the bounded candidate's observed tradeoff; it grants neither
an adaptive GAIN/NON-INFERIOR verdict nor installed acceptance. The owner's
explicit merge decision is still required.
