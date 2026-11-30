# Causal arrival envelope and conditional queue bounds

`traffic_privacy::network_calculus_guard` implements integer token-bucket
admission for actual bytes entering a shaped FIFO. The caller records monotonic
nanoseconds and admits bytes before forwarding them. No borrowed tokens,
rounding debt, waiting, rate-changing fallback or synthetic service observation
occurs in the guard. Fractional tokens remain exact as byte-times-nanoseconds.
Refused events do not change timestamps, balances or counters; the enclosing
runtime must terminate rather than forward the refused bytes.

The source is the [Le Boudec–Thiran book](https://leboudec.github.io/netcal/),
[chapter 1, section 1.4 and Figure 1.10](https://leboudec.github.io/netcal/latex/netCalBook.pdf).
For arrival envelope `alpha(t)=b+r*t` and a genuine rate-latency service curve
`beta(t)=R*max(t-T,0)`, with `R>=r`, the backlog bound is `b+r*T`. The FIFO
delay bound is `T+b/R`. Integer results round upward, never downward. The code
rejects `R<r`; it does not return finite bounds for that case.

These are conditional calculations. Every bound and admission explicitly keeps
`guaranteed_service_verified=false`. Actual read-byte admission enforces only
the arrival premise. A nominal fixed frame rate is an upper capacity, not a
verified lower service curve for the OS scheduler, socket, remote peer or
Internet. `validate_local_ceiling(payload_bytes, period_ns)` rejects a configured
R above the nominal local ceiling and T below one discrete frame period. Passing
that necessary check does not prove service. Packetization and scheduling slack
must be accounted for by the caller in any justified T; arbitrary external
service cannot be inferred from a ready signal or an on-time frame sample.

`service_failed()` irrevocably invalidates future admissions and removes the
conditional bounds from subsequent snapshots. Previously retained admissions
certify only their arrival accounting, never queue delay or guaranteed delivery.
Runtime integration must call it on known service failure and refuse the stream;
it must not reuse a historical conditional snapshot as an unconditional receipt.
Fresh guards belong to fresh stream sessions, not a way to reset exhausted
tokens during one live stream.

Public settings are exact integer values: burst in bytes, arrival/service rates
in bytes per second and latency in nanoseconds. Burst is 1–16MiB, rates at most
1GiB/s, service rate strictly positive, and latency at most one hour. A zero
arrival rate allows only the initial finite burst. Each guard has one original
one-hour lifetime, at most one million positive admissions, checked u64 byte
counters, and checked u128 intermediate arithmetic. Time at the exact original
expiry is refused; no operation moves the expiry. Empty EOF events are not
counted as admitted bytes. This code has constant state and no timers, files,
native policy, credentials or network actions.

The root caller wires the opt-in guard into the real constant-cadence read/FIFO
boundary and validates compatible settings before runtime custody. Variable
Gaussian, adaptive and Poisson schedules lack this deterministic service premise
and are refused when combined with this guard. The module by itself does not
establish that a deployed system meets its configured service assumptions or
close any capture, installation, field measurement or beta-exit gate.

## 7 November 2026 — B-3 local observation and residence cap

**Implemented in code:** [`1d09f95c`](https://github.com/example-org/aegis/commit/1d09f95c)
adds `service_observation` only when `arrival_envelope` is enabled. The token
bucket still admits at encoder reads; the bounded witness separately tracks
local duplex acceptance, pre-admission residence, admitted backlog and local
frame write/flush completion. One accepted-byte `max_queue_delay` cap spans
pre- and post-admission waiting; admission cannot restart it. Expiry refuses
before the next data write, including resumed partial writes. Already completed
local writes cannot be retracted. The receipt survives erased `OwnedCarrier`
custody, and `carrier_runtime::service_observation()` exposes a process
aggregate including failed/cancelled streams. Per-stream peak maxima are not
simultaneous process occupancy. Without an envelope, scheduling remains unchanged.

**Executed checks:** `scheduler_stall_exceeding_residence_cap_refuses_before_next_frame`
and `admission_never_restarts_accepted_byte_residence_cap` failed before and
passed after; `aggregate_keeps_failed_prefix_and_per_stream_peaks_without_overflow`
checks aggregate semantics. See [B-3 checks](implementation-and-composition.md#november-calibration)
and the [ten-profile fail-closed matrix](implementation-and-composition.md#november-failclosed).

**Accepted installed results:** none added. **Remaining:** a measured lower
FIFO service curve, installed contention/backlog/delay and external capture.
Local completion is not peer delivery and `guaranteed_service_verified` stays
false. NE support from task 20 is merged after the `f06312f1` base (merge `6deb197e`), local tests only;
see [provider admission](implementation-and-composition.md#november-ne).
