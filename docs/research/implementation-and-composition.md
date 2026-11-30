# Research components and composition

This is the engineering contract for the eleven-work mathematical/physical
catalogue. All production components are Rust. On 2026-10-09 the user made full
implementation and integration of all eleven an additional completion condition.
The original release acceptance requirements remain in force. This document does
not certify that condition as completed: mathematical premises, measured network
behaviour and acceptance of the installed exact release require separate evidence.
The eleven rows map Rust source implementations and named consumers. Source
coverage of eleven works does not establish integration and acceptance of all
eleven in an installed runtime; offline models, standalone operators and live
relay owners have different observable contracts.

| Work | Algorithm and actual caller | Conditions and scope |
| --- | --- | --- |
| BIT-TRAPS | `traffic_privacy::bittraps`: independent weighted service sizes, bounded FIFO, padding and bidirectional authenticated epoch. Typed relay and task-18 held NE consumers exist; `transport-lab bittraps-channel` evaluates the full finite Markov law/service grid. See [provider checks](#november-ne) and [refusal matrix](#november-failclosed). | Finite observable overflow/tail, not a stationary information-rate or continuous global optimum. Independent inner service does not establish independent outer TLS packets. Multi-epoch/directional-EOF lifecycle is not established. |
| Privacy Against Statistical Inference | `rate_distortion::Problem::label_blind`: mean-MI optimization and separate maximum-information/minimax programs consumed by causal `adaptive_channel`. Actual finite-grid `sampler_law`, independent checker and actual-read calibration now exist; see [C-02/C-03 checks](#november-calibration). | Training counts must be representative. Numerical diagnostics are not interval-certified population guarantees. No secret class label is passed to a runtime sampler. NE extension from task 20 is merged (`6deb197e`), local tests only. |
| NetShaper | `netshaper`: integer discrete Gaussian reference sampler, rational public-slot accounting, bounded queue and authenticated bidirectional epoch. Optional process-local bidirectional/retry scope at [A-4](#november-bounds); typed relay and task-18 [held NE caller](#november-ne). | Fixed public epoch; clean EOF requires actual source EOF and no pending tail. Restart is a new scope, not durable composition. Entropy refusal, scheduler stalls, termination and outer packets remain outside a whole-flow DP certificate. |
| Rate-Distortion for Encrypted Traffic | Finite label-conditioned Wasserstein optimizer; `liu_channel` admits complete positive causal support. Open/PolicyAck select explicit target/purpose classes before private identity/dial; `relay_shaping_liu` agrees profile/kernel inside authorized TLS. Actual-read calibration and finite-grid diagnostics at [C-02/C-03](#november-calibration). | Real classes and cross-platform kernels require qualification; no shrink transitions may be trimmed. Inner payload lengths are not outer TLS/H2 packets. NE extension from task 20 is merged (`6deb197e`), local tests only. See [Liu runtime](liu-runtime-channel.md). |
| Minimum Entropy Coupling | Checked finite marginals, sparse greedy coupling and iterative posterior selection; memoryless/conditional `cover_stream`, separate one-shot control. [D-04](#november-bounds) adds cooperative codec steps; [D-05](#november-detectability) adds offline `cover-profile`; task 18 adds a [held NE owner](#november-ne). | Greedy entropy is approximate; a fixed horizon can refuse unresolved records. Computational HKDF masking is not ideal OTP or perfect cover; inner symbols do not camouflage outer TLS. Conditional one-shot CLI D-07 is merged (`a6360f87`) beside conditional relay cover, local tests only. |
| Network Calculus | `network_calculus_guard`: exact scaled token bucket and conditional backlog/delay formula. With `arrival_envelope`, a bounded FIFO witness observes local acceptance, encoder admission and write/flush completion; the original accepted-byte residence cap is enforced. See [B-3 evidence](#november-calibration). | Local service capacity is an upper ceiling, not a measured lower service guarantee. Local completion is not peer delivery. Reported Internet/OS bounds remain conditional and explicitly unverified. |
| Non-Stationary Bandits | `brain::recent_routes::paper_bandit`: D-UCB/SW-UCB equations with global rounds and discounted histories. Native route selection and opt-in endpoint consumers use the estimator through existing eligibility policy. `EndpointId` binds arms, cooldowns and graph admission to the original admitted pool, not effective route position. See [E-01/E-02 evidence](#november-endpoints). | Only inactive, registry-owned endpoint contexts can retire; new identities start fresh and active-cap exhaustion refuses. Local progress is not target application acceptance or whole-flow completion; field regret assumptions remain unverified. |
| Error and Attack Tolerance | Shared bounded graph/attack/component/distance/efficiency models in `research_topology`; `transport-lab topology` and an opt-in declared-connectivity caller. [E-01/E-02](#november-endpoints) repairs that caller's endpoint-to-node identity under route permutation, not the offline attack model. | Synthetic and provided observed graphs are labelled separately; neither authenticates a complete fleet graph or proves actual reachability. Largest-component ties are an explicit policy, not a reachability theorem. |
| Catastrophic Cascade | Checked bijective dependencies and alternating pruning to a fixed point; offline common causes and live pre-rank/pre-attempt cascade after eligibility/cooldown. [E-01/E-02](#november-endpoints) binds exclusions and attempts to original admitted endpoint identities. | Only an already admitted pool can shrink. Exclusion as a failed node is conservative; anchor loss refuses before dialing. This does not prove percolation laws, graph freshness or an observed fleet outage. |
| Low-Probability Detection on AWGN | `research_covert_channels` and `transport-lab awgn` implement finite Gaussian codebooks, noise and ML/likelihood diagnostics. The separate packet H0/H1 chain now accepts frozen direction, duration, burst, IAT, termination and outcome features, not only total bytes; empirical TV/KL/error formulas are unchanged. See [C-05 evidence](#november-detectability). | Finite empirical plugin values are not population guarantees. Missing observed reference support refuses finite KL/Pinsker output; it is not smoothed away. No AWGN physical carrier or Internet square-root throughput theorem is inferred. See [hypothesis diagnostics](binary-hypothesis-error-diagnostics.md). |
| Poisson Packet Channels | Separate owned insertion and UDP timing SDKs with `aegis-measure` operators preserve original bytes/FIFO and decode authenticated control. [B-4](#november-bounds) adds pre-allocation process bytes/work admission. `transport-lab poisson-channel` is offline; exponential frame pacing is a separate relay experiment; its NE extension from task 20 is merged (`6deb197e`), local tests only. | Neither SDK establishes a legitimate Poisson source or M/M/1 service. Timing admission/exporter is v3; the owned service queue is v2. Insertion needs the same fixed encrypted H0 carrier. Physical packetization, RNG/scheduler/refusal/terminal observables remain unverified. Refusal retains its actual prefix, not delivery. See [insertion](poisson-insertion-runtime.md) and [timing control](poisson-runtime-control-channel.md). |

## Installed all-eleven acceptance — 9 November

**X8 routing export continuation (source only):** native normal relay CLI now
admits explicit local `[research.routing]` for bandits, attack tolerance and
cascade. The private bounded/versioned JSONL sink exports actual learner ranks,
original EndpointId/context counters/global rounds/attempts/qualified outcomes,
and live dependency half-cycles/anchor decisions with canonical graph digest.
The sink is disabled by default; enabled open/write/capacity failures are typed
and wake the client supervisor. Distinct measure modules consume these actual
raw bytes, with producer-generated positive **bounded** fixtures. All three
statuses remain `gap`, never full installed PASS: complete lifecycle/dial/listener
custody, independent attack/metrics/correlated recovery adapters and positive
fixed-entropy native wire equivalence are still missing. The acceptance plan
records the exact config, retained-artifact registration and authorized disposable
KVM fault/recovery recipe. No installed observation or release acceptance follows.

W1 at candidate `ef810822` adds the source-checkout plan
`docs/research/installed-eleven-acceptance-plan.md` (not yet a delivered operator
guide):
actual source consumers and client/relay activation, the distinct observable law
for each paper, PASS/REFUSE contracts and unverified physical/Internet premises.
No installed work is accepted and B-07 remains open.

**Implemented in source, not installed:** the full build-side
`aegis-measure installed-eleven` command, typed `EvidenceScope`, per-work JSON
receipts and hash-bound summary, binary/config/journal hash checks, distinct
work/consumer/run binding, two directional diagnostic inputs, explicit sample
floors and packet/symbol separation. Source/model evidence cannot become PASS.
Bounded recurrence/frequency/accounting/residence/equation/decision diagnostics
have fixtures and mutation/refusal controls; none supplies a complete paper-law
or installed-process custody adapter. Those gaps explicitly keep `pass=false`
even when `bounded_law_pass=true`. Receipts now expose paper-specific
`adapter_status=gap` / `adapter_gap`, without promoting diagnostics. AWGN has no
physical installed consumer. **Correction to the original W1 table:** native
client `research_control::run_installed` and server `owned-poisson --policy`
already call the Poisson SDKs. Their terminal JSON does not export source or
departure time series; its success cannot certify a Poisson law. No installed
execution is claimed.
The restricted delivered research binary and package inventories are unchanged.

**E3 source follow-up (executor Y, 9 November):** explicit relay-local
`transport.research_export` now connects native authenticated sessions to private,
bounded, versioned JSONL for adaptive/Liu sampler/read/action and cover codec/
token/record/decode/END observations. Three separate raw-format measure modules
consume that producer format; they do not promote bounded diagnostics to PASS.
The client has no exporter in this follow-up: relay receives cannot replace its
actual encoder read boundary. Held-out adaptive labels/objective uncertainty,
complete Liu class/peer-admission custody, MEC peer equality/failed-prefix
populations and installed custody remain missing. Thus these three rows remain
`gap`, not `adapter_ready`; E3 is partially implemented, not closed. See the
acceptance plan's E3 section for exact opt-in, source tests, refusal boundaries,
unexecuted isolated KVM smoke commands and AWGN owner options. The wire protocol
and ordinary opt-out remain unchanged; no installed execution is claimed.

**Executed in the W1 continuation on mac-builder:** package compilation and all-target
tests, including the new shared library, full CLI and binary subprocess refusal
regression. The initial CLI test aborted twice on libtest's small stack; the
corrected test builds the full clap definition on an owned 16 MiB thread and
checks omission of each required input. Production parsing is unchanged. Four
separate controlled refusal-guard mutations (binary hash, foreign work, source/
model scope, absent observation) each failed its regression, and were restored.
These are mutation RED controls, not historical preimplementation RED or installed
acceptance. The plan records exact commands/jobs and final GREEN/Clippy results.
No owner-Mac cargo, downloads or live relay/KVM operations were used; remote
loopback integration fixtures are not installed-network observations.

**Still incomplete: request item 2. Zero adapters are ready for a KVM paper-law
PASS.** The nine scaffold normalized law formats are not formats emitted by the
native client/relay. NC's actual aggregate API and native Poisson's real terminal
shape have explicit substitution-refusal regressions, not invented positives.
The updated source-checkout plan gives smoke activation/capture commands and
the per-work producer gaps; those smoke commands do not promise law acceptance.

**Before any work PASS:** complete the paper-specific raw export/checker and
installed DEB/process/capture custody adapters listed in the plan; validate real
consumer activation and bidirectional exchange on exact installed bits; collect
preregistered adequate samples, including failures, with physical/source/service
premises explicitly delimited. Positive source/diagnostic fixtures are not
positive installed-acceptance fixtures. Exact-release CI/signing, independent
review, whole-flow/lifecycle/endurance and human acceptance remain separate.

## 7 November 2026 — source, checks and acceptance reconciliation

This update is pinned to release-next `f06312f1`, the base of this documentation
worktree. It reconciles review items **A-1, B-1, C-08 and D-01** without rewriting
the read-only review reports. A source implementation, an executed regression,
an accepted installed observation and an unverified premise are different states.
All eleven directions remain **partially integrated / not release-accepted** in
the installed all-eleven sense. No new build, test or capture was run for this
documentation update. The checks below are recorded historical executions, not
results for the eventual documentation commit.

### Acceptance boundary and finite contract

- **A-1:** BIT-TRAPS and NetShaper are explicit finite experimental epochs, not
  transparent long-lived TCP streams. Padding continues to the public end;
  pending tail or an unread source EOF refuses clean completion. Their existing
  paired target-exchange fixture cancels after payload exchange and does not
  establish successful epoch completion. Task 18 adds an NE source consumer;
  the earlier blanket statement that NE refuses both profiles is superseded,
  not evidence of installed acceptance. See [NE scope](#november-ne).
- **B-1:** NC admission is at the encoder read boundary, not at TUN or application
  write. B-3 separately observes time before admission. Poisson timing uses
  admission/exporter **v3** and owned service-queue **v2**; insertion, timing SDK,
  exponential frame pacing and the offline model remain four distinct callers.
  None is a default/full-wide Poisson channel or a verified lower service curve.
- **C-08:** offline AWGN simulation, empirical packet diagnostics and installed
  observations cannot substitute for one another. There is no physical AWGN
  carrier. C-05 adds observables, not held-out detector acceptance, a population
  error bound or AWGN throughput. A new machine-readable `EvidenceScope` claim
  validator proposed by C-08 is **not** established by this documentation change.
- **D-01:** native/CLI relay, held macOS NE and one-shot `private-control` have
  separate custody and acceptance. Cover retains finite records/session caps,
  complete-record admission and authenticated END; no automatic reconnect or
  secret-dependent horizon extension is authorized. Conditional relay cover
  exists in the base; the conditional `private-control` CLI from D-07 is merged (`a6360f87`).

The documentation part of these four items is reconciled here. Proposed new
Rust scope/guide-contract tests are not claimed implemented or executed by this
edit. The existing delivered-guide link/hash test is described in the historical
ledger below; it is not a semantic or installed-acceptance certificate.

### Implemented in code and recorded checks

The linked commits identify implementations; named tests identify the bounded
claim checked. Merge receipts in `CHANGELOG.md` at `54ba762b`, `c6c25116` and
`f06312f1` distinguish branch checks, merge fixes, failures and unrun platforms.

<a id="november-endpoints"></a>

**E-01/E-02 — endpoint identity.**
[`6de8f3a3`](https://github.com/example-org/aegis/commit/6de8f3a3), merged as
[`214bfcf0`](https://github.com/example-org/aegis/commit/214bfcf0), carries the
original admitted `EndpointId` through route permutations, arms, cooldowns,
dependency admission and attempts. `dependency_mapping_survives_carrier_program_permutation`
failed before and passed after; the endpoint suite recorded 23/23 on the Linux build host.
`bandit_graph_identity_refusal_never_switches_carrier`,
`bandit_graph_ech_refusal_never_dials_backup` and
`bandit_graph_cooldown_only_for_pre_auth_outage` pin terminal/refusal boundaries.
The partial-UDP regression needed the later datagram fix below under
`chrome-like-tls`; its earlier result alone is not sufficient.

<a id="november-bounds"></a>

**B-4/A-4/D-04 — resource, accounting and codec custody.**
[`67e1e75c`](https://github.com/example-org/aegis/commit/67e1e75c), merged as
[`90276d32`](https://github.com/example-org/aegis/commit/90276d32), adds:

- Poisson preparation bytes/work reservation before codebook/schedule allocation,
  retained with real worker/collector custody. `concurrent_preparation_refuses_before_book_allocation`
  failed before and passed after; `aegis-core/tests/poisson_preparation_memory.rs`
  checks allocation ownership. Production admission is 128 MiB estimated buffers
  and 32,000,000 work steps, separate from the 16-actor limit, not a total RSS cap.
- An explicit optional process-wide NetShaper reference privacy scope, reserved
  for both directions before agreement I/O. Failure, Drop and retry do not refund
  it; `failed_epoch_preserves_budget_across_retry` failed before and passed after.
  Absence keeps legacy per-epoch accounting. A restart creates a fresh scope
  identity, not a durable continuation or an operational DP certificate.
- Step-wise iMEC encoding/decoding and async checkpoints on the original cutoff.
  `cancellation_checkpoint_stops_encoding_before_horizon_without_wire_prefix`
  failed before and passed after; `checkpointed_codec_matches_synchronous_tokens_descriptor_and_full_decode`
  checks unchanged tokens/descriptor/full decode. No full record means no wire
  prefix; decode releases no partial record. A bounded synchronous step is not
  force-preemption or a real-time scheduler guarantee.

Branch checks recorded core 1134 and server 467 passes, no failures, strict
all-target Clippy clean (Linux build host, one test thread). Parallel tests subsequently
exhausted the shared Poisson budget; [`3f6a0255`](https://github.com/example-org/aegis/commit/3f6a0255)
isolates saturation testing and widens only the unit-test shared pool. Two
four-thread core runs recorded 1069 passes each; the production limit was not
relaxed. These counts are different source/feature runs, not one cumulative suite.

<a id="november-failclosed"></a>

**A-2/B-2/C-01/D-02 — in-process fail-closed matrix and datagram EOF.**
[`ecc5d3d5`](https://github.com/example-org/aegis/commit/ecc5d3d5), merged as
[`6c29ab5c`](https://github.com/example-org/aegis/commit/6c29ab5c), records 258
scenarios across ten relay profiles: BIT-TRAPS, NetShaper, NC, exponential pacing,
adaptive mean/maximum/minimax, Liu, memoryless and conditional cover. Fixtures
cover certificate/device/expiry/revocation/ECH, agreement mismatch/one-sided
profiles, entropy refusal, FIFO/epoch exhaustion and cover terminal records.
`research_security_refusal_never_switches_carrier`,
`research_full_fifo_and_original_epoch_failure_never_replay` and the server
research/cleanup fixtures check no premature target dial, no security-failure
backup or replay, worker cleanup and DNS SERVFAIL without resolver datagrams.
This is not installed OS capture or standalone Poisson-SDK acceptance.

Only an actual zero-byte read is a clean datagram boundary;
`authenticated_worker_refusal_at_datagram_boundary_is_not_clean_eof` and
`bandit_graph_partial_udp_write_never_replays` passed after the fix.
[`5e758489`](https://github.com/example-org/aegis/commit/5e758489) adds the real
rustls control `tls_end_without_close_notify_is_a_truncation_not_a_clean_boundary`:
missing close_notify is truncation, not successful UDP completion. Merge fixes
[`2157b580`](https://github.com/example-org/aegis/commit/2157b580) (new budget field)
and [`97a066d1`](https://github.com/example-org/aegis/commit/97a066d1) (write until
FIFO refusal reaches source) belong to the evidence lineage, not new mechanisms.
Branch receipt: client with `chrome-like-tls` 1731, core 1161, server 476 passes,
zero failures on the Linux build host. Branch final Clippy was blocked by disk floor; the later
merge receipt records clean core/client/server all-target Clippy on the second macOS host.

<a id="november-calibration"></a>

**B-3/C-03/C-02 — local service, sampler law and actual-read calibration.**
[`1d09f95c`](https://github.com/example-org/aegis/commit/1d09f95c), merged as
[`29004097`](https://github.com/example-org/aegis/commit/29004097), adds:

- NC's opt-in FIFO witness from local duplex acceptance through encoder admission
  to local frame write/flush, including failed/cancelled-stream aggregates through
  `OwnedCarrier`. `scheduler_stall_exceeding_residence_cap_refuses_before_next_frame`
  and `admission_never_restarts_accepted_byte_residence_cap` passed after recorded
  pre-fix failures. `max_queue_delay` is now an enforced original accepted-byte
  cap with an envelope, not a peer-delivery bound; no-envelope scheduling is unchanged.
- `rate_distortion::sampler_law()` exposes actual counts on the `2^53` draw grid,
  recomputed MI/cost and discrepancy from the certified matrix. The independent
  `privacy-sampler-check` checks counts/CDF/support/metrics.
  `mean_and_liu_reports_bind_actual_sampler_law`,
  `exact_quantized_sampler_law_keeps_zero_actions_and_does_not_hide_rare_output`
  and `independent_sampler_checker_rejects_count_metric_and_support_mutations`
  exercise these distinctions. Numerical diagnostics remain non-interval.
- `channel_calibration` observes actual adaptive/Liu read bins, without additional
  reads or changed ready batching. `privacy-channel-calibrate` validates the full
  profile, binary hash, direction, class/purpose/workload, alphabet version and
  disjoint training/evaluation units, then writes a new private artifact.
  `calibration_rejects_wrong_direction_alphabet_and_profile`,
  `actual_adaptive_encoder_counts_reads_not_application_writes_or_wire_sizes`
  and `calibration_counts_actual_liu_ready_batch_reads_and_keeps_kernel_descriptor`
  check that scope. Hash validation does not attest execution or class truth.

Branch receipt: core 1125 and measure 270 passes, zero failures, strict all-target
Clippy clean on the second macOS host. Neither a measured lower service curve nor an installed
calibration population was supplied by those fixtures.

<a id="november-detectability"></a>

**C-05/D-05 — measurement and lab tools only.**
[`6afa3594`](https://github.com/example-org/aegis/commit/6afa3594), merged as
[`713b6002`](https://github.com/example-org/aegis/commit/713b6002), adds frozen
versioned H0/H1 joint/sequence summaries (at most 256 bins), TSV v2 TCP flags
with legacy input support, and declared network/time/flow holdout and paired-unit
checks. Failed/timed-out trials, including empty ones, remain in the denominator.
Tests include `equal_total_bytes_different_timing_do_not_collapse_to_same_feature`,
`joint_features_enforce_declared_network_time_flow_holdout_and_train_only_freeze`
and `failed_empty_trials_remain_in_joint_diagnostic_denominator`.
`transport-lab cover-profile` uses the production codec/descriptor, reports all
attempts/failures, expansion and encode/decode elapsed time, and separates 256
exact reference cases from empirical trials. The retained analyzer fixtures include
`exact_reference_is_separate_from_empirical_attempts_and_descriptor_is_production_profile`
and `conditional_models_use_existing_codec_and_never_promote_zero_information`.
It never declares delivery readiness, real H0 calibration or a population guarantee.
Branch receipt: measure 280, transport-lab 162, winctl 44 passes, zero failures,
strict all-target Clippy clean on the second macOS host. No real H0/H1 capture was collected.

<a id="november-ne"></a>

**Tasks 18/20 — macOS NE source admission, not installed-profile acceptance.**
Task 18, [`32e8847b`](https://github.com/example-org/aegis/commit/32e8847b) and
[`cbc53c80`](https://github.com/example-org/aegis/commit/cbc53c80), merged as
[`6b290318`](https://github.com/example-org/aegis/commit/6b290318), installs one
post-device-TLS `AuthorizedRecordStream` before Open/PolicyAck for memoryless or
conditional cover, BIT-TRAPS or NetShaper, **each separately**. It also shares the
held endpoint learner with CLI ([`8e78d309`](https://github.com/example-org/aegis/commit/8e78d309)).
`provider_cover_profile_reaches_open_and_policy_ack`,
`held_cover_profile_reaches_tcp_udp_dns_and_policy_ack`,
`held_provider_installs_research_shaping_before_open`,
`research_shaping_mismatch_does_not_dial_another_pin` and
`provider_endpoint_bandit_identity_refusal_does_not_dial_backup` exercise caller
and refusal custody. Forwarding is dropped before worker joining; the unshaped
default retains the raw stream. The base still refuses NC, exponential pacing,
adaptive/Liu and bandit-plus-shaping; schedules are never stacked together.

Task 20 at [`62cfa009`](https://github.com/example-org/aegis/commit/62cfa009)
(including `b83b8e37` and `dc8f16bf`) is **merged after `f06312f1`** (merge `6deb197e`): NC,
exponential pacing, adaptive/Liu and bandit beside one admitted schedule.
`provider_endpoint_bandit_with_cover_reaches_authenticated_exchange` is a
local test, not an installed result. The roughly 40 MiB
NE peak-memory note is a branch report, not an accepted product memory bound.

**8 November E-04 follow-up (runtime regressions checked; validation incomplete).** The shared
learner and held-trust NE consumer above are already merged, not newly extracted.
The follow-up binds the opt-in ticket's original establishment cutoff to the
provider's permit/dial, outer carrier and authenticated PolicyAck futures; starting
a new stage cannot renew it. Without a bandit the existing stage budgets remain.
`provider_endpoint_bandit_expired_ticket_never_dials` observes both numeric
listeners, and `provider_endpoint_bandit_graph_admission_precedes_dial` exercises
the real provider graph consumer. The authenticated-exchange regression also
checks that PolicyAck/cancellation adds no application reward. Paused-clock tests
cover the shared cutoff and refusal to poll already-expired transport work.
After the remote PATH and disk repairs, all seven `provider_endpoint_bandit`
checks passed. A fresh controlled RED restored the pre-fix dial/carrier/ACK
calls: `provider_endpoint_bandit_expired_ticket_never_dials` failed at the numeric
listener assertion (0 passed, 1 failed, exit 101). Restoring the deadline wrappers
then passed all seven checks again (7 passed, 0 failed), including that same test.
The historical RED for the already-merged authenticated-exchange consumer was
not reconstructed; its current runtime GREEN is not a parser-roundtrip claim.
The full serial `apple,enrolled-quic` NE library run completed with 1079 passed,
2 failed and 7 ignored. One failure exposed the new `session_endpoint_deadline`
missing from the recovery table; it is now explicitly recoverable (keep settings,
drop packets, rebuild with backoff), and both recovery-table tests pass (2/0).
The other failure, `link_fresh_acks_cost_three_round_trips_where_a_dial_costs_four_or_more`,
also fails alone with and without the E-04 deadline wrappers (about 613/614 ms
on the link); its existing threshold and transport code were not changed.
The serial default-feature `aegis-client` suite completed with 1398 passed,
0 failed and 28 ignored (library 180, binary 1150, integration 68 passed).
Strict client Clippy with `chrome-like-tls,chrome-like-quic` was refused by the
wrapper (exit 3: mac-builder 31 GiB, below its 32 GiB floor). The requested five-minute
sleep and subsequent shell access were denied by the execution environment;
no disk-floor bypass was attempted. Strict Clippy for both crates and a full
post-recovery-table NE rerun remain open, as do the pre-existing latency failure
and installed capture/listener, fail-closed DNS/egress and whole-flow Chrome checks.

<a id="november-quic"></a>

**Tasks 17/19 — progress-bounded QUIC establishment.**
[`0c779ff6`](https://github.com/example-org/aegis/commit/0c779ff6), carried by
[`e9da08f0`](https://github.com/example-org/aegis/commit/e9da08f0) and merged as
[`850f8ee3`](https://github.com/example-org/aegis/commit/850f8ee3), supersedes the
initial unconditional extension at `77a02b89`. Enrolled QUIC and inner device TLS
each start with `connect_timeout`; only relay byte/flight progress extends them,
up to 10 s / 30 s. Silence retains the original per-phase timeout; total setup
can span two phases. `silent_enrolled_dial_fails_at_connect_timeout`,
`silent_inner_handshake_yields_to_the_next_carrier` and
`slow_enrolled_exchange_extends_past_connect_timeout` distinguish these cases.
[`c7513756`](https://github.com/example-org/aegis/commit/c7513756)'s
`quic_initial_carries_the_chrome_transport_parameters` checks the Initial,
not full-flow Chrome parity. [`773ac049`](https://github.com/example-org/aegis/commit/773ac049)
times the NE watchdog from actual relay reset; `e9da08f0` keeps the idle fixture
inside keep-alive. [`665c5014`](https://github.com/example-org/aegis/commit/665c5014)
adds the equal-MTU veth benchmark; live runs remain pending. The loopback bare-TCP
comparison is not a valid equal-MTU throughput result. These transport clocks
do not renew any research agreement, epoch or session budget.

### Executed checks versus accepted installed results

The merge receipt at [`f06312f1`](https://github.com/example-org/aegis/commit/f06312f1)
records the second macOS host NE `apple` **1064 passed, 0 failed, 7 ignored**, core with
`chrome-like-tls` **1056 passed, 7 ignored**, calibration integration **3 passed**,
preparation-memory integration **1 passed**, and clean targeted all-target Clippy
(including NE `apple,enrolled-quic`). It also retains a client idle-gap failure
and an `auto_udp_readiness_runtime_jsonl_e2e` failure, each passing 3/3 separately;
the initial failures are not erased by retries. This batch did **not** execute
Linux Rust, Windows, all-feature Clippy, hosted CI or live veth measurements.

**Accepted installed research results: none added by this update.** The Linux
r24 installed device-role results recorded by the same merge concern capture
and installer lifecycle, not activation/acceptance of these eleven research
profiles. Local TLS/H2/provider fixtures and successful tooling do not transfer
those installed results to research rows. Independent listener attestation,
profile-specific external captures, calibrated physical/source/service premises,
held-out detector performance, native QoS/CPU/RSS distributions, exact signed
release CI/lifecycle/endurance and human acceptance remain open.

### Remaining work and merge queue at this base

The read-only merge queue for this note is a chronological queue, not a list of
already accepted results. EndpointId, bounds, fail-closed, tasks 17/19 and the
calibration/detectability branches above are already ancestors of `f06312f1`;
their old queue entries do not make them pending again. Remaining entries include:

- Task 20 (`62cfa009`): merged and reviewed (`6deb197e`); exact-source checks and
  installed observations remain. It contains task-18 foundations; it does not
  authorize nested record owners.
- C-07/D-07 [`74f0bd69`](https://github.com/example-org/aegis/commit/74f0bd69): merged
  (`a6360f87`) bench binary and conditional `private-control` CLI (tooling/tests
  only). No native workload distributions or installed cover acceptance follow.
- A-6/A-8/B-6 (`7e9686ec`, merge `7a46af60`), E-05/E-06/B-7 (`4c3dffc9`, merge
  `428552ec`) and E-07/E-09 (`ce6af88d`, merge `fa2ebad7`) are merged with local
  tests only. B-6 makes a `clock_drift` policy mandatory for poisson-control
  operator configs.
- Task 21 (A-3, `64351e19`): merged (`587b4367`, 8 November) with local tests
  only. An explicit public epoch plan (version 2) carries one FIFO across
  agreed epochs for BIT-TRAPS and NetShaper with a fresh key per epoch and an
  authenticated directional EOF; without a plan the single-epoch wire and
  descriptor are unchanged. No installed multi-epoch lifecycle is claimed.
- The earlier watchdog and idle-association entries have follow-up source fixes
  above. The veth measurement remains pending; the `rand` dependency/notices check
  was recorded clean at merge, not a measurement or privacy result.

## Local verification ledger — 12 October 2026

Source commit `ad029781cec189e71ecfa431c8a8cb5c537d2e91` adds bounded relay-liveness and Poisson source/terminal regressions and removes unused gradient work from finite-channel line search. The private local receipt at `evidence-archive/testing/2026-10-12/B07-local-wave-r1/receipt.json` names the exact commands, logs and scopes; it is not published with repository documentation. A representative direct-solver benchmark improved, but the old 5-second setting was a deadline, not an observed per-connection CPU time. The source remains unpublished and lacks exact-commit CI and installed-release acceptance.

| Work | Executed local evidence | Still required for full integration and acceptance |
| --- | --- | --- |
| BIT-TRAPS | Agreed directional FIFO/epoch test passed (1). | Native Windows timing, exact installed stream lifecycle and independent outer-traffic observation. |
| Privacy Against Statistical Inference | Finite rate-distortion suite passed (22), including a permanent bitwise value/cancellation regression for the optimized line search. | Calibrated class distribution and exact installed consumer and leakage measurement. |
| NetShaper | Agreed directional epoch test passed (1). | Actual scheduler/queue and whole-flow observations under the installed profile. |
| Rate-Distortion for Encrypted Traffic | Liu passed the finite suite and one relay-consumer request/reply test with application write halves held open. | Real target/purpose class calibration, exact installed client/relay lifecycle and outer packets. |
| Minimum Entropy Coupling | General coupling (20), cover stream (17) and one relay-consumer liveness test with application write halves held open passed. | Cover-source premise, external distribution, exact installed delivery and detectability measurement. |
| Network Calculus | Arrival guard tests passed (10); review found no causal accounting gap. | A measured lower FIFO service curve; configured local capacity remains an upper ceiling only. |
| Non-Stationary Bandits | Endpoint selector (19) and paper estimator (4) passed after a preserved sandbox socket-denial attempt. | Installed outcome accounting and non-stationary field evidence; local reply is not application completion. |
| Error and Attack Tolerance | Topology model (15) and live dependency graph (5) passed. | Authenticated, fresh fleet graph and observed targeted failure/reachability. |
| Catastrophic Cascade | The same scoped topology and dependency checks exercised fixed-point pruning. | Real common-cause dependencies, anchor admission and observed recovery on the exact fleet. |
| Low-Probability Detection on AWGN | Offline AWGN/Poisson model suite passed (31 combined); general H0/H1 diagnostics have a separate measurement caller. | A physical carrier or measured law before any AWGN covert-capacity claim. No Internet AWGN carrier is implemented. |
| Poisson Packet Channels | The combined offline model suite passed; owned application-source/terminal and authorized TLS insertion tests passed (1 each). | Measured legitimate Poisson source/service law, receiver-observed physical departures and installed carrier behaviour. |

The three new adaptive, cover and Liu request/reply tests keep both application write sources open until the reply arrives. They disprove an unconditional local one-sided-silence deadlock in these typed workers; they are in-memory and do not replace installed TLS/H2, capture or the 24-hour run. Routing and physical-model audits found no justified source change beyond the recorded Poisson assertions. The original failed Windows CI and mixed-cache/sandbox attempts remain failed evidence. None of the eleven rows is marked release-accepted by this ledger.

Local source commit `7b7ad22f4` adds an explicitly owned, in-memory server startup aggregate around `ServerTraining::prepare` before listener binding. The ordinary server path passes no observer; the opt-in witness counts completed and refused preparations and accumulates wall time and, on Unix, whole-process CPU during that window. Four local server tests, including a real keyring success/refusal without network, and strict all-feature server library/test Clippy passed. This is not per-connection logging or isolated optimizer CPU. The installed server has no consumer of this snapshot yet, so no installed startup distribution or release threshold is claimed. A previous per-connection DEBUG proposal was rejected for connection-metadata and slow-sink deadline risks.

A subsequent local source change adds the explicit `aegis-server --optimizer-startup-report` consumer. Once configuration has loaded and instrumented server startup begins, it prints one fixed-field aggregate to the local operator stream when the server reaches readiness or exits earlier; configuration-loading failures do not produce this report. Ordinary invocation still disables the witness. A focused binary test checks flag parsing and exact aggregate formatting, but does not exercise either runtime outcome. The first test attempt failed before candidate compilation because the shared target cache mixed Rust compiler builds; the isolated-target retry passed. No server was installed or started by this check, and no startup distribution, threshold, per-connection CPU or privacy bound is inferred.

A separate real-server loopback test now checks the instrumented startup path: the reported TCP address accepts a connection after a completed Liu preparation, while a specific impossible-support refusal occurs before readiness. Its R3 raw log and exit code record 1/1 local PASS after R1/R2 attempts were preserved. The test observes the in-process witness; it does not read the binary flag's operator output, measure a startup distribution, or establish installed behavior. Exact final-source CI and the eleven works' field premises remain open.

A separate disposable real-binary integration regression now exercises that operator flag: an opt-in process reports one aggregate on readiness and drains on SIGTERM; a second opt-in process reports a specific Liu numerical refusal before readiness; an opt-out process suppresses the aggregate. R4 passed 1/1 with targeted strict Clippy and a source/binary-bound receipt; R1–R3 failed attempts are retained. It reads local child output inside the test, not an installed distribution or independent application exchange. The fixture does not retain the child logs after cleanup, measure CPU/wall distributions, or infer outer traffic and complete eleven-work acceptance.

The optional `scripts/collect-optimizer-startup.py` collector accepts one retained
operator log per independent startup, the operator-selected `aegis-server` binary and its
configuration, and independently expected SHA-256 digests for both. For example:

```text
python3 scripts/collect-optimizer-startup.py \
  --binary /installed/aegis-server --binary-sha256 <verified-sha256> \
  --config /installed/server.toml --config-sha256 <verified-sha256> \
  --expected-runs 3 --output /private/receipt-r1.json \
  /private/run-1.log /private/run-2.log /private/run-3.log
```

It requires exactly one complete aggregate and readiness event per run, a positive
and equal number of completed preparations, zero failures and a uniform count
across runs. It refuses a missing/duplicate run, a changed binary/configuration,
an oversized log and an existing output receipt. Output contains only artifact
hashes, ordered raw-log hashes and numerical startup summaries, not original
logs or config paths. The `run_log_sha256` order matches each `per_run` metric.
Its `scope=binary_startup_observation_only` records what the collector verifies;
it does not attest installation.
The operator must separately record the installed package and release identity,
platform, execution conditions and independent process outcome, and retain the
original logs privately. The collector neither launches the binary nor proves
that a supplied path came from an installed package. This remains startup-only
evidence and does not establish external traffic or all-eleven acceptance.

A later exact-source local startup series has a separate private R1 receipt at `evidence-archive/testing/2026-10-13/B07-exact-startup-r1/receipt.md`. The `d3e373371` macOS ARM64 development binary (SHA-256 `baf781b0e2bf9c4f627aac871c969028f50d11233fbf38cafbee32a1090cbe18`) and synthetic loopback config were pinned before ten independent opt-in starts. All ten reported one completed preparation and readiness, drained with exit 0 after their bounded dwells, and one stayed live for 60 seconds. The exact-source collector accepted ordered raw logs and reported prebind wall 384/683.5/1241 microseconds (min/median/max) and whole-process CPU 404/719/931 microseconds. First sandbox bind attempt failed before readiness; a runner revision then added loopback listener preflight and a non-loopback negative control. The original local runner was later tracked in source. R5 hardening is now applied to canonical source with a separate retained receipt; successor Ubuntu CI has not completed. This is a local startup consumer/liveness sample, not installed distribution, application exchange, outer traffic, 24-hour endurance or all-eleven acceptance.

The B-07 R5 strict runner receipt (private evidence path `evidence-archive/testing/2026-10-13/B07-startup-runner-r5/receipt.md`), SHA-256 `6a4dde47d91cd4e7540b30fa2a607d10dc8539faa5b5be15b0df4ac9abc917d3`, preserves R1–R4 false-ready, group-cleanup and exact-log-cap review failures. Applied source now requires an exact structured readiness event, refuses a saturated 2 MiB child log, bounds a loopback fixture, and cleans the owned process group before leader reap. Local collector tests passed 8/8 and inert runner tests 13/13; independent review found no remaining P1/P2 within source-only scope. Proposed Ubuntu CI checks are pending on the successor commit. These tests do not re-run the ten real development-server starts or attest a bound listener, installed package, outer traffic, field premises, full-day endurance or all-eleven composition.

The R2 readiness parser receipt (private evidence path `evidence-archive/testing/2026-10-13/B07-ready-fields-r2/receipt.md`) and review (`evidence-archive/testing/2026-10-13/B07-ready-fields-r2/independent-review.md`) bind a later source correction. R1 failed P2 review because unquoted prose containing the readiness fields was accepted. R2 matches the complete producer-shaped timestamped readiness line and refuses required QUIC when unbound. Its first fixture run failed 6/10 because obsolete trailing prose remained in test lines; corrected local collector checks passed **10/10**, inert runner checks **13/13**, and all ten retained real development-server logs parsed. This establishes only retained-log syntax compatibility. Log emitter identity, bound listeners, installed distribution, outer traffic, independent premises, full-day endurance and all-eleven composition remain unverified; exact successor CI is pending.

## Operator guide map

C-04 now has a [native Liu fixed-model CI evidence gate and cold production-caller
fixtures](liu-runtime-channel.md#c-04--native-fixed-model-gate-and-cold-callers).
The source gate requires Linux, Windows and Darwin exact bits under one
source/run/attempt; it does not supply missing platform executions, installed
Open/PolicyAck, mixed-reader idle compatibility or universal solver portability.

The private Linux research archive carries these guides with their related local
references. They explain the actual interfaces and their prerequisites without
requiring a source checkout:

- BIT-TRAPS: [independent service and FIFO](bittraps-independent-service-stream.md).
- Calmon/Fawaz: [finite optimizer](rate-distortion-finite-channel.md),
  [adaptive runtime](adaptive-channel-runtime.md) and
  [maximum-information/minimax](maximum-information-channel.md).
- NetShaper: [integer sampler and public epoch](netshaper-integer-runtime.md).
- Liu: [explicit-context runtime](liu-runtime-channel.md).
- MEC/iMEC: [coupling](general-coupling.md) and
  [conditional cover stream](cover-stream-runtime.md).
- Network Calculus: [conditional arrival/service guard](network-calculus-guard.md).
- Bandits: [endpoint selection](relay-endpoint-paper-bandit.md),
  [context ownership](native-bandit-context-retirement.md) and
  [H2 progress evidence](h2-progress-observations.md).
- Attack tolerance and cascading failures: [topology models](topology-paper-models.md)
  and [live dependency admission](live-dependency-admission.md).
- AWGN and Poisson models: [physical premises](covert-channel-paper-models.md).
  Actual application-owned Poisson consumers have separate
  [insertion](poisson-insertion-runtime.md) and
  [timing control](poisson-runtime-control-channel.md) guides;
  [exponential frame pacing](poisson-runtime-pacing.md) remains distinct.

These instructions do not activate a schedule or supply a measured traffic
model, credentials or a physical carrier. One-owner admission still applies.

## Source coverage update — 10 October 2026

The source audit found two additional algorithm/consumer gaps: conditional iMEC
cover laws and Calmon/Fawaz maximum-information optimization. Both now have
explicit typed runtime selection and real protected relay consumers; they are
covered separately in [general coupling](general-coupling.md),
[cover streams](cover-stream-runtime.md) and
[maximum-information channels](maximum-information-channel.md). The seven-profile
local device TLS/H2 policy and owned TCP payload tests exercise their composition
alongside mean-MI, NetShaper, BIT-TRAPS and memoryless cover. The default optional
selection remains absent; no stream stacks incompatible owners.
Those seven local composition checks are paired production-caller fixtures,
not seven independent installed-network/OS acceptances. In particular they do
not validate a lower service curve, a Poisson source, outer packet law or the
distribution seen by a remote classifier.

These checks close those bounded source gaps. They do not certify all physical
conclusions of eleven works, an arbitrary conditional language/application model,
stationary infinite-queue results, whole-flow privacy or acceptance of an
installed exact release. Population calibration, physical service/source premises,
required exact-commit CI and original release gates remain separate and open.

## One owner of the live record stream

`authenticated_shaping` admits exactly one owner: constant cadence, exponential
pacing, NetShaper epoch, BIT-TRAPS epoch, causal adaptive channel, general cover
stream, or explicit-context Liu channel. `PrivacyPlan` must describe the same owner. Nested owners, inconsistent
settings, excessive public budgets and unsupported whole-flow-DP requests refuse
before credentials, dialing or native policy creation. Arrival-envelope admission
is currently composed only with constant cadence, where its service assumptions
can be described; it refuses combination with the other schedules.

Relay/H2 agrees the complete typed profile inside authenticated device TLS and
before any Open or PolicyAck request. Both sides contribute fresh entropy inside
that TLS session for keyed epochs/cover; HKDF binds the full profile and direction.
Every new session gets new material. Profile disagreement and late establishment
fail without an unshaped fallback. Original establishment and session clocks are
not reset by training, profile agreement or key derivation. Owned stream Drop
cancels workers, and live server authorization remains raced against the work.

For typed constant-cadence and exponential-pacing sessions, the session cap starts
before the shaping hello/ACK, after device TLS. The worker receives that absolute
cutoff: agreement latency and delayed worker scheduling consume it. An expired
worker refuses before polling the transport. The establishment cutoff remains
separate; standalone opaque framing retains its existing worker lifetime.

Liu has its own strict finite target/purpose context. Admission checks every
positive kernel entry before private identity or a socket can be used. The server
checks the protected Open target before dialing. Both parties bind fresh
contributions to the full context, direction and exact kernel digest inside
authorized TLS. Record sequence, complete-frame integrity, wire bounds and END
are checked before plaintext delivery. Batching copies already completed records
and keeps the earliest queued deadline; it does not retrain, resample, trim the
kernel or extend a public clock. Agreement across platforms must execute the
same numerical kernel; a mismatch refuses. Tests of these production callers use
real paired TLS/H2 and remain distinct from installed VM acceptance. The new
client agreement dispatcher owns its complete future on the heap so its generic
TLS state is not copied into every enclosing startup operation. It preserves the
original agreement body, deadline and stream cancellation on Drop. Compiled
future-size diagnostics are separate from actual Windows process-start acceptance.

Opaque carriers lack this typed agreement. They refuse the new keyed/adaptive
modes rather than silently deriving independent keys or bypassing agreement.
The shared `validate_opaque` admission is also applied by all four opaque client
and server loaders before admission credentials or device identities are read;
WebRTC validates it before loading its runtime's private material. The generic
public device-carrier entry checks it before starting device TLS. Liu cannot
fall through to a constant worker on those paths. Supported gRPC Liu still uses
its specialized context/kernel agreement, and absent settings retain plain bytes.
Default profiles omit all added optional fields, retaining previous wire and
behaviour. A fixed finite epoch is an explicit experimental transport contract,
not a transparent replacement for arbitrary TCP half-close lifecycles.

Managed public device bundles can carry the optional typed fields
`authenticated_shaping`, `privacy_plan`, `recent_routes` and `endpoint_bandit`. Creation and rendering
validate them before private identity/overlay access; rendering copies them into
the installed configuration. The original four-member bundle digest binds their
raw bytes. Online runtime admission compares the complete policies to that
pinned public profile before private overlay access: dropping a policy or
substituting another locally valid policy refuses. Absence preserves old defaults;
explicit null and unknown nested fields refuse. The profile itself does not gain
a separate signature through this extension.

The managed transport policy still admits only the gRPC stream TCP family.
Native Brain therefore has one family arm in this policy. The separate optional
endpoint selector learns within a pinned pool of 2–16 concrete numeric relay
addresses; it never discovers endpoints or loosens transport authorization.
Configuration, ordered pool, public trust/device-certificate chains and target
context bind each learner. Certificate rotation creates fresh state. Pre-auth
outage cooldown precedes ranking; authentication and committed-data failures
remain terminal without replay. See [endpoint selection](relay-endpoint-paper-bandit.md).
This does not establish an adaptive multi-provider fleet availability guarantee.

Native Brain paper learning keeps at most 64 context histories. A valid completed
outcome creates a fresh estimator before retiring the least recently completed
history; ranking visits do not extend its lifetime. Retirement removes that
context's observations, preserves the monotonic completion clock and never stops
a transport. A returning or late completion starts fresh without restoring old
paper estimates. Genuine estimator refusal remains sticky. This is bounded
history management, not the infinite-history regret guarantee of the paper.
See [native context retirement](native-bandit-context-retirement.md).

The optional nested `endpoint_bandit.dependency_policy` is also bound by the raw
public profile and runtime identity. Its two graphs, bijective dependencies,
ordered endpoint mapping and required anchors validate before certificate reads.
The original TCP establishment clock begins before its first graph validation;
validation, identity observation, ranking and every pre-auth retry share that
cutoff. The original eligible subset cannot expand. Current cooldown is applied
again before each attempt, so a failed first endpoint can remove a dependent
backup that was previously ranked. An absent graph creates no graph work;
absent endpoint selection retains the old path without a new timer/state.
See [conditional dependency admission](live-dependency-admission.md).

## Analysis and calibration

The following offline Rust commands accept at most 1 MiB of input and do not open
sockets or discover dependencies:

```text
aegis-transport-lab bittraps-channel <finite-stream-grid.json>
aegis-transport-lab privacy-channel <finite-channel.json>
aegis-transport-lab topology <paired-graphs.json>
aegis-transport-lab awgn <awgn-model.json>
aegis-transport-lab poisson-channel <queue-channel.json>
aegis-transport-lab cover-profile <cover-analysis.json>
```

The service-grid optimizer bounds aggregate enumeration work. Channel training
bounds alphabets, iterations and time. Graphs, codebooks and queues have explicit
caps. Results contain their numerical/model scopes and do not declare beta exit,
installed-runtime acceptance or target-network measurement. Examples from
synthetic models must not be promoted into calibrated deployment profiles.

The normal full `aegis-measure` also provides `privacy-sampler-check` and
`privacy-channel-calibrate`; their input/output flags and actual-law/read-boundary
scope are in the [finite optimizer](rate-distortion-finite-channel.md) and
[adaptive runtime](adaptive-channel-runtime.md) guides. They are not actions in
the restricted seven-action research measure executable at this base.

The one-shot `aegis-measure private-control` endpoint is separate from relay
Open/PolicyAck. It uses a fresh authorized TLS session, descriptor agreement,
bounded operator files and revocation; it cannot nest live shaping. See
[private control custody](private-control-session.md) and the module documents.

The two Poisson SDKs own different sources and are separate from that record
owner. They do not nest under `authenticated_shaping`, borrow third-party cover
flows, activate an installed profile or replace arbitrary full-wide sessions.
Timing preflight rejects any additional shaping owner before device TLS; insertion
uses a strict standalone public profile and descriptor rather than accepting a
nested relay schedule. Each exchange derives fresh authenticated material and
keeps the caller's original deadline. Successful timing receipts require the
actual release thread and receiver collector to finish and be joined; cancellation
requests alone are not such proof. No operator enables those SDKs implicitly.

The private operator kit delivers `aegis-measure` and `aegis-transport-lab`
alongside their source/lock/target identities, binary hashes and exact capability
lists. Linux archive admission checks the complete pair before writing the
manifest. The Windows release workflow binds both unsigned operator binaries to
the original candidate inventory before promotion, then requires the same
publisher, timestamp and signing custody as the client tools. This makes the
research consumers available as explicit operators; it does not activate a
Poisson owner for arbitrary installed traffic. See
[private operator delivery](private-operator-delivery.md).

Insertion forwards completely authenticated original read chunks in FIFO order;
only inserted record bodies expose the bounded control message to the recipient.
The public insertion horizon is not shortened by source EOF, and an early or
false authenticated terminal refuses. Timing keeps one slowing phase and one FIFO
across fixed independent codebook blocks. Every original must be observed before
its unchanged nominal arrival, and actual service must respect that point's
existing lateness allowance, including a last point across a block boundary.
Neither clock reset, seed selection nor resampling can rescue a missed operation.
The public strict timing primitives now execute each command on an owned native
thread, preserving their previous-write gate. They remain a separate contract
from the version-2 overlapping FIFO service queue.

## Completion evidence

Implementations, actual consumers, deterministic regressions and independent
source review establish bounded engineering behaviour. They do not establish all
physical assumptions or conclusions of the papers on the installed Aegis release.
In particular, AWGN is a physical-channel model; label-conditioned rate-distortion
needs representative available classes (explicit target/purpose mappings supply
context without proving calibration); perfect cover needs the stated random-distribution
premises; whole-flow DP includes handshake, scheduling and termination observables.
These distinctions must remain explicit in claims and release receipts.

Geneva, TLS/H2 packetization, target disclosure and local service dependencies
remain separate layers. Brain cannot broaden profile admission. Its baseline
legacy selector source now excludes snapshot hard blocks before epsilon and
exploitation selected orders. The legacy relay ordering leaf preserves that
calibration-backed set, including an empty order when all configured families
are blocked. Its uncalibrated cold/epsilon guards retain their previous scope.
These narrow source repairs require exact-commit regression/CI receipts and do
not establish installed acceptance. The separate recent-route and hybrid-route
selectors apply their own hard-block checks. The detailed scoring reference in
a source checkout is `docs/architecture/27-knowledge-architecture.md`, under
"Hard-block and admission boundary". That reference is outside the private
operator archive; the delivered boundary above does not require that file.
Declared graph analysis does not perform fault injection. The exact release still
requires its own successful CI/build identity, production signing, installed
lifecycle, independent capture and target-network evidence, full-duration run and
human acceptance. No previous release proof transfers onto these source changes.

## Optimizer preparation admission

Runtime adaptive and Liu preparation share a process-local admission owner with
four queued/running blocking jobs and at most 32 waiting callers. Queue waiting
consumes the already captured original optimizer cutoff. Saturation, expiry,
cancellation and numerical refusal return no channel; they do not renew the
budget or select an unshaped fallback. The actual queued/running closure retains
its worker permit even when the awaiting caller is dropped. A running blocking
job stops cooperatively at its existing cancellation/deadline checks; this is
not force-cancellation or an operating-system scheduling guarantee.

This admission policy does not change solver mathematics, iterations, gap,
returned channels, descriptors or HELLO order. Direct offline solver calls are
outside the runtime owner pool. The 4/32 limits have not been calibrated under
native production load and do not establish aggregate CPU/heap, whole-flow
privacy, installed acceptance or beta exit.

## 29 October 2026 — B-07 all-eleven source and acceptance inventory

This is a historical source-only reconciliation at `b79fb387`, superseded for
current source/queue status by the 7 November reconciliation above. The paths below are
actual entrypoints and consumers, not proof that an installed product used
them. The executed counts are the **historical local** results in the
12 October ledger above; this inventory runs no new test. `M` denotes a
missing physical/deployed premise or acceptance measurement, not a missing
Rust module. These eleven directions share one release obligation, but one
record stream has one owner, so mutually exclusive profiles must be measured
as separate admitted compositions rather than stacked together.

| Direction | Product entrypoint and call path; implemented source / missing scope | Existing executed evidence | Open installed/composed acceptance |
| --- | --- | --- | --- |
| BIT-TRAPS | Typed relay profile -> `aegis-core/src/secure_channel/relay_shaping.rs` -> `traffic_privacy/bittraps.rs`; bidirectional authenticated epoch and FIFO exist. M: independent **outer** packet service law. | Directional FIFO/epoch 1/1 local. | Installed client/relay request-reply and external packet capture, including Windows timing and terminal tails. |
| Privacy Against Statistical Inference | Typed relay `adaptive_channel` through `relay_shaping.rs` -> `traffic_privacy/adaptive_channel.rs`, `rate_distortion.rs` and `rate_distortion_maximum.rs`; finite mean-MI, maximum-information and minimax selectors exist. M: representative class frequencies and a population guarantee. | Finite optimizer 22 local plus the existing seven-profile paired relay composition fixtures; not installed. | Calibrated class labels, installed selection/admission and external H0/H1 leakage measurement. |
| NetShaper | Typed relay profile -> `relay_shaping.rs` -> `traffic_privacy/netshaper.rs`; integer sampler, public epoch and bounded queue exist. M: observed scheduler/queue and whole-flow DP law. | Directional epoch 1/1 local. | Installed bidirectional lifecycle, actual service/queue measurements and independent outer capture. |
| Rate-Distortion for Encrypted Traffic | Explicit target/purpose client Open and PolicyAck -> `secure_channel/relay_shaping_liu.rs` -> `traffic_privacy/liu_channel.rs` and `rate_distortion.rs`; authenticated agreement and positive causal support exist. M: calibrated real classes. | Finite Liu suite and one open-write-half relay request/reply local. | Installed client/relay target-class admission, lifecycle and external packet-law measurement. |
| Minimum Entropy Coupling | Typed relay -> `relay_shaping.rs` -> `traffic_privacy/cover_stream.rs` -> `general_coupling.rs`; conditional table and per-record state exist. M: a real cover-source premise and ideal-OTP equivalence. | General coupling 20, cover stream 17 and one open-write-half relay request/reply local. | Installed full-record exchange, external distribution/detectability and cover-source validation. |
| Network Calculus | `carrier_runtime.rs` arrival envelope -> `traffic_privacy/shaper.rs` -> `network_calculus_guard.rs`, before constant worker emission. M: measured **lower** FIFO service curve; configured capacity is only an upper ceiling. | Arrival guard 10 local. | Installed queue/backlog/delay observations under a measured service envelope and external traffic. |
| Non-Stationary Bandits | Native `brain/recent_routes/paper_bandit.rs` and opt-in `aegis-client/src/relay/endpoint_bandit.rs` choose among pinned eligible endpoints; response-qualified observations exist. M: field regret assumptions. | Endpoint selector 19 and paper estimator 4 local; first sandbox socket denial retained. | Installed outcome accounting, independent endpoint/listener attestation, churn and application completion. |
| Error and Attack Tolerance | `aegis-core/src/research_topology.rs` offline model plus `research_topology_live.rs` and endpoint dependency policy; bounded attack/component operators exist. M: authenticated complete fleet graph and observed attack process. | Topology 15 and live graph 5 local. | Attested live graph, targeted failure injection and external reachability/recovery evidence. |
| Catastrophic Cascade | `research_topology.rs` fixed-point dependency pruning -> endpoint-bandit dependency admission before ranking and each attempt. M: real common-cause dependency and fleet percolation premise. | The same topology 15 and live dependency 5 local; not a second independent fleet trial. | Installed anchor-loss refusal, observed cascade/recovery and independent endpoint attestation. |
| Low-Probability Detection on AWGN | `tools/transport-lab/src/research_covert_channels.rs` is offline; real measurement path is `tools/measure/src/privacy_pcap.rs` -> `privacy_study.rs` -> `privacy_frontier/binary.rs` -> `traffic_privacy/binary_hypothesis.rs`. No AWGN physical carrier exists. | Offline AWGN/Poisson combined suite 31 local; separate H0/H1 diagnostic caller exists. | Independently captured external traffic and empirical detection error; a physical carrier is needed before an AWGN throughput claim. |
| Poisson Packet Channels | Authorized application-owned `secure_channel/poisson_insertion.rs` and `poisson_control.rs` -> `tools/measure/src/poisson_insertion.rs` and `poisson_control.rs`; original source/FIFO and authenticated control exist. Offline `transport-lab` and exponential pacing are separate. M: legitimate Poisson source, M/M/1 service and physical packetization. | Combined offline model suite 31; owned source/terminal and TLS insertion one local test each. | Installed owned carrier, receiver-observed departures, external H0/H1 traffic and measured source/service law. |

Cross-row gates remain open: measure a **distribution** of installed
`aegis-server --optimizer-startup-report` runs using the strict
`scripts/collect-optimizer-startup.py` collector bound to exact binary/config
hashes and ordered raw logs; independently attest the actual listener and
client-to-relay exchange; collect external traffic for each admitted profile;
then evaluate the eleven directions as a complete, non-stacked release matrix
against declared premises and thresholds. The R2 exact-line collector replay
and local development-server starts above are not an installed distribution.
The signed exact release, final-commit CI, independent review, audit/grant
gates and full-duration endurance remain separate and required. This inventory
does not close any row or convert offline analysis into field evidence.

## Exact 79b5 delivered-guide CI failure

[General CI attempt 1 in run 38406585333](https://github.com/example-org/aegis/actions/runs/38406585333) on commit `79b5d1b8613ccb6b3140b9cd28f323811a3a562a` passed Rust strict Clippy, then failed `research_operator_delivery::tests::delivered_research_links_resolve_without_checkout_and_all_guides_are_hash_bound` at the first Markdown link in this delivered guide to an ignored B-07 private receipt. An isolated one-link correction exposed the next invalid link; the combined three-link private-evidence wording removed all three ignored-artifact links and passed the exact targeted method 1/1 in an archived source tree. The private CI receipt at `evidence-archive/testing/2026-10-13/CI-79b5-final-r1/receipt.md` retains raw-log hashes. This local correction is pending exact successor hosted CI and does not change B-07 installed startup or all-eleven research acceptance.
