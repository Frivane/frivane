# B-07 E3: measurement-side full finite-law input, version 1

**Review correction, current:** this is a future/test-only format, not an accepted
native export. Production PASI/Liu/MEC full criteria always return
`client_export_missing`, even for signed complete operator JSON. The calculator
has moved to `privacy_criterion_synthetic.rs` behind `cfg(test)` with a distinct
test entry; it cannot authorize `pass` or `release_accepted`. The historical
integration description below is superseded by this restriction. Calculator
limits must be nontrivial: MI below `log2(secrets)`, normalized discrepancy/TV/W1
below 1, half-width no greater than the acceptance limit, and effect size within
the metric's range. A singleton-secret test fixture checks the exact zero MI
identity without a statistical metric or privacy claim.

10 November 2026; base `c1e0b6d9`. **Not installed evidence.** No client,
producer, DEB, deployment or exporter was changed. The existing relay-only raw
exports still refuse with `client_export_missing`. A complete synthetic contract
can now pass PASI, Liu and MEC through `acceptance::full_criterion` and the common
signed-custody gate. All-eleven installed acceptance remains open.

Implementation: `src/installed_eleven/privacy_criterion.rs`, three existing work
modules, common dispatcher and receipt integration. Existing raw diagnostics and
their 64/0.10 thresholds are unchanged; they do not construct full-law evidence.

## Invocation and outer custody

Use the existing `installed-eleven` manifest/journal/observer trust options in
`docs/research/b07-shared-gate-report.md` at repository root. Both journal
`directions` must be **identical**, exactly:

```json
{"privacy_acceptance_file":{"path":"PRIVATE/acceptance.json","sha256":"<64 lowercase hex>"}}
```

The observer signs both direction hashes. The acceptance document pins both peer
files and both calibration files. Every reference is the existing strict
`Artifact = {path, sha256}`; paths are relative to invocation's working directory.
Hashes bind the exact retained file bytes. Unknown/duplicate fields refuse at
every document depth. Acceptance/peer/calibration JSON files are individually
limited to 16 MiB; the complete peer population has a combined 65,536
draw/record/token replay cap. Excess input refuses, never truncates or filters.
Existing raw JSONL's separate 512 MiB file channel is unchanged.

The outer six binary/config/capture/inventory bindings, installed consumer,
process/package identities, independent application-byte observations, frozen
plan, full interval, observer key and signature are still mandatory for PASS.
Peer `binary_sha256`/`config_sha256` must equal those verified bindings. The full
installed configuration is compared with the contract's parsed `PrivacySettings`,
not just an arbitrary sampler description. Sum of all authenticated DATA lengths
must equal the independent directional application-byte counts.

## Exact acceptance document

The following is a type schema, not a passing fixture. All fields shown are
required; `null` is explicit for optional values. Arrays are ordered.

```text
{
  schema: "aegis.privacy-acceptance", version: 1,
  work: <one of the three existing Work slugs>, run_id: <outer run_id>,
  workload: <frozen JSON workload description>,
  reference: {
    profile: <entire core PrivacySettings, with exactly this work's owner>,
    laws: [<FiniteSamplerLaw C→R>, <FiniteSamplerLaw R→C>]
  },
  split: {
    calibration: [<client-binary CalibrationArtifact file>,
                  <relay-binary CalibrationArtifact file>],
    runtime_units: [<unique opaque SHA256 unit identities>]
  },
  trials: [{id: u64, unit_sha256: SHA256, context: <BoundContext|null>}, ...],
  peers: [<client peer Artifact|null>, <relay peer Artifact|null>]
}
```

For MEC: `laws: [null,null]`, `calibration: null`, `context: null`.
For PASI: `context: null`. Missing client produces `client_export_missing`, missing
relay produces `relay_export_missing`; neither can be replaced by relay receives.

`FiniteSamplerLaw` is the existing strict core type, all fields required:
`version, denominator, rows, outputs, secrets, exact_threshold_sampler,
active_rows, counts, optimization_probabilities, input_joint, costs, allowed,
leakage_bits, expected_cost, maximum_row_tv_discrepancy,
rigorous_interval_certificate`. The independent `privacy_sampler_check::check`
recomputes the actual `2^53` counts, support, costs, MI and quantization error.
The full checker additionally derives training joint/cost/support from the
installed profile, checks exact-sampler mode, tests every positive cell and
rejects any Liu positive shrink support (including unquantized optimizer support).

### Hashes frozen before any runtime capture

The existing `VerifiedPlan.document` binds:

| Plan field | Hash input |
| --- | --- |
| `workload_sha256` | `workload` |
| `reference_sha256` | typed `Reference {profile,laws}` |
| `split_sha256` | typed `Split {calibration,runtime_units}` |
| `strata_sha256` | typed ordered `Vec<TrialDesign {id,unit_sha256,context}>` |

Hash algorithm: SHA-256 of compact `serde_json::to_vec` of the indicated typed
value, **not** a pretty-printed or key-sorted substitute. Struct field order is
the order above; nested core types use their Rust Serialize implementations.
An Artifact serializes `path` then `sha256`. `profile_sha256` is SHA-256 of the
serialized complete core `PrivacySettings` (same as calibration's
`profile_sha256` function). Each peer's `sampler_law_sha256[d]` hashes the exact
typed `FiniteSamplerLaw` for that direction. Context agreement hashes the typed
core `BoundContext`. File digests, unlike these typed design hashes, always hash
the original retained bytes. Fixtures in `privacy_criterion_tests.rs` show all
hash construction and a complete signed synthetic receipt end-to-end.

### Separate held-out calibration (PASI and Liu)

Supply two existing core `channel_calibration::CalibrationArtifact` documents,
not CLI report envelopes. Fields:

```text
{version:1, binary_sha256:[u8;32], maximum_evaluation_tv_millionths:u32,
 training:[ReadBinReceipt,...], evaluation:[ReadBinReceipt,...]}

ReadBinReceipt = {
 scope:{direction:"client_to_server"|"server_to_client", class:u8,
        purpose:"tcp"|"udp"|"dns"|"policy_ack", workload_sha256:[u8;32]},
 unit_sha256:[u8;32], profile_sha256:[u8;32], binary_sha256:[u8;32],
 read_alphabet_version:1|2, length_bin_upper:[u16,...], counts:[u64,...],
 source_eof:true, stopped:true
}
```

The existing `validate_for` checker used by `privacy_channel_calibrate` validates
both directional training tables, alphabet, profile, frozen evaluation TV and
split identities. Binary hashes must match the independently observed peer
binary. All workload hashes match the frozen workload. Training/evaluation units
are unique across **both** artifacts and disjoint from all runtime units.
PASI secret labels are calibration `scope.class` only. Adding `secret` or any
label to a runtime draw is a schema error.

Calibration precision counts **independent held-out units, not reads inside a
unit**. Within each unit counts are normalized to a probability vector, then
units have equal weight. Replicating correlated reads cannot improve precision.
Directional evaluation uses the actual sender's artifact: client for C→R, relay
for R→C. Representative truthful labels and independence of calibration units
remain externally qualified experimental assumptions, not facts proved by hashes.
An existing artifact allows at most 256 training+evaluation receipts; an overly
ambitious precision plan therefore refuses rather than calling reads independent.

## Exact future peer export format

Both future exporters must retain **all** trials, including empty failure
prefixes and unfinished trials. No filtering, synthetic labels or operator
`pass` fields are accepted. One peer file is one strict JSON document:

```text
{
 schema:"aegis.privacy-peer-measurement", version:1,
 work:Work, run_id:string, role:"client"|"relay",
 profile_sha256:SHA256, binary_sha256:SHA256, config_sha256:SHA256,
 sampler_law_sha256:[SHA256|null,SHA256|null],
 trials:[{
   id:u64, unit_sha256:SHA256,
   outcome:"complete"|"refused"|"unfinished",
   observed_until_ns:u64, admission:Admission|null,
   directions:[Trace C→R,Trace R→C]
 },...]
}

Trace = {draws:[Draw,...], records:[Record,...]}
Draw = {record:u64, read_bytes:usize, row:usize, action:usize}
Record = {
 record:u64, kind:"data"|"end", stage:"prefix"|"emitted"|"authenticated",
 data_bytes:usize, payload_sha256:SHA256|null,
 tokens:[usize,...], wire_tokens:usize, masked_sha256:SHA256|null
}
```

Trial order/IDs/units must match the frozen registry at **both** peers; outcomes
must agree and then match the independently signed observer population. Time is
relative to the registered trial's monotone origin; `observed_until_ns` covers at
least the complete public horizon even for a refused/unfinished trial. No
cross-host clock synchronization is inferred.

- `Draw` is the sender's actual read/sampler boundary, **not** a received frame.
  Only client C→R and relay R→C have draws. Indices are gapless; read length,
  class row, action and all positive/zero support are checked. Unemitted final
  draws remain in failed populations and in sampler evaluation.
- Record indices start at zero. A complete trial has full emitted DATA followed
  by END at sender and matching authenticated records/END at receiver. DATA is
  nonempty, END has zero data and SHA-256 of empty bytes. Payload hashes compare
  source bytes with the entire authenticated decoded byte string, not a prefix.
- An incomplete record can occur only at the end of a failed/unfinished prefix;
  it cannot carry a payload/full-decode digest. Receiver records/prefixes cannot
  exceed sender emission/computation. Complete trials cannot contain prefixes.
- PASI/Liu: `tokens:[]`, `wire_tokens:0`, `masked_sha256:null`.
- MEC: `draws:[]`. `tokens` are the full observed codec-computation prefix at
  sender, or complete-token receive prefix at receiver. `wire_tokens` is the
  count actually written/received, **not** computation count. Full emission has
  exactly the configured horizon and every full token. Unresolved, failed-write
  and cancelled prefixes are retained separately. Partial-byte wire tails remain
  part of the retained independent full-interval capture, never counted as tokens.
- MEC `masked_sha256` hashes the entire `capacity+18` byte masked codec record,
  not its payload. The checker independently replays every posterior/state and
  decodes that full record from tokens, compares its digest with both peers, and
  separately compares source/authenticated payload digests and DATA/END lengths.
  The producer/observer must collect the latter at the actual authenticated
  decoder boundary. Hash equality is **not independent AEAD verification**;
  neither keys, masks nor plaintext are requested. The common observer seal
  attests this boundary and its source association, as it does process identity.

Payload digests can leak guesses about small messages: all these artifacts must
remain private. Receipts expose neither digests, contexts, paths nor token tapes.

### Liu target-admission custody, input only

```text
Admission = {
 context:BoundContext, peer_context_sha256:SHA256,
 open_ns:u64, admitted_ns:u64, target_dial_ns:u64|null
}
BoundContext =
 {purpose:"traffic", host:string, port:u16, transport:"tcp"|"udp", class:u8}
 | {purpose:"policy_ack", class:u8}
```

Both peers must reproduce the frozen context and agree on its hash. The installed
profile's canonical target mapping/unmatched policy is independently reapplied.
For traffic at relay:
`0 < open_ns <= admitted_ns < target_dial_ns <= observed_until_ns`.
At client `0 < open_ns <= admitted_ns <= observed_until_ns` represents local
context agreement and `target_dial_ns:null`: a client must not invent a relay
dial or transfer its clock. PolicyAck has the exact configured class and **no
target dial at either peer**. The collector
must observe admission/dial, not infer either from a purpose enum or successful
ACK. There must be a separate registered trial per active class; all directional
class/read rows and their full positive support must be sampled. V1 requires one
purpose per frozen composition: mixing TCP/UDP/PolicyAck requires separate runs,
and calibration purpose must match. This avoids pooling their different priors.

## Preregistered metrics and decision

Every applicable metric below must occur exactly once, no extra metric. `d` is
0 or 1, `r` an active reference row, `c` every Liu class, `s` every configured
cover state (even if the workload did not visit it). Method is exactly
`finite_multinomial_hoeffding_union_v1`.

| Metric | Exact sample_unit | N |
| --- | --- | --- |
| `calibration/d{d}` | `heldout_independent_calibration_units_in_direction` | held-out sender units |
| `sampler/d{d}/r{r}` | `runtime_draws_in_direction_row` | all draws in that row, failures included |
| `mean_mi/d{d}` or `maximum_information/d{d}` | `minimum_heldout_units_and_runtime_row_draws` | min(held-out units, each active runtime row N) |
| PASI `cost/d{d}` | `minimum_heldout_units_and_runtime_row_draws` | same minimum |
| Liu `wasserstein/d{d}/c{c}` | `actual_reads_in_direction_class` | all class draws |
| MEC `conditional_codec/d{d}/s{s}` | `codec_steps_in_direction_state` | all computation tokens, including unresolved/failed records |
| MEC `conditional_emitted/d{d}/s{s}` | `emitted_tokens_in_direction_state` | actual emitted full tokens, including failed wire prefixes |

Mean-MI is `H(S)+H(Y)-H(S,Y)`. Maximum/minimax use the **different** objective
`max_y [H(S)-H(S|Y=y)]`, not Sibson maximal leakage or mean-MI. Rare positive
outputs are never trimmed; an unobserved positive output refuses. Entropy
continuity bounds propagate simultaneous calibration/kernel uncertainty.
Maximum-information conditional errors require positive output confidence mass;
otherwise uncertainty is the full secret-entropy range. Minimax checks achieved
worst-output leakage against its frozen limit, not an invented optimality proof.
Both exact finite-grid reference information and held-out/runtime estimates are
checked. PASI costs are independently derived from bins/actions; profile cost
and maximum-information caps cannot be relaxed by the plan.

Liu separately recomputes directional class-conditional W1 from actual input and
action CDFs **and** from the full finite kernel/calibration. Paired expansion
cost, a pooled-class W1 or another adaptive receipt cannot substitute for it.
Its distortion metric's frozen limit cannot exceed the installed profile limit;
the information limit is mandatory and independently preregistered.

For each metric: exact fixed N, coordinate Hoeffding radius
`sqrt(log(2*cells/alpha)/(2*N))`, union error across all registered metrics,
appropriate TV/entropy/CDF propagation, `achieved_half_width <= max_half_width`
and `estimate + half_width <= acceptance_limit`. The sufficient separated-
alternative calculation also requires `width(alpha)+width(1-power) <= effect_size`.
No arbitrary method string, diagnostic floor or optional stopping is accepted.
Guarantees are conditional on independent calibration **units** and the declared
conditional sampler/cover experiment; no independence of packets or Internet
flows follows. Truthful class labels, a representative secret prior, masking and
the real cover-source premises remain qualified external premises from PLAN.

MEC receipts add **separate** `coupling_entropy_report` with average greedy
joint entropy, marginal entropy lower bound, their gap and codec-step count
including failed prefixes. These are model entropies along observed posterior
states, **not** an empirical cover-law test, a minimum-entropy optimality proof,
or ideal-OTP evidence. Cover acceptance uses its separate conditional metrics.

## Verification ledger

- Original dispatcher RED: job `179430633498711`, missing-client assertion failed
  (`full_work_criterion_adapter_missing` instead of `client_export_missing`).
- Controlled dispatcher mutation RED: job `179430713665291`, restored original
  generic refusal only for these three arms; full synthetic positive assertion
  failed (exit 101). The real dispatcher was then restored. This is mutation RED,
  not a claim that all scientific predicates existed before implementation.
- Intermediate synthetic GREEN: jobs `179430676330139`, `179430695746604`,
  `179430707459189`; strengthened unit-based uncertainty GREEN `17943074564910`.
- Intermediate full package test `179430723474858`: exit 0, including binary,
  integration and doc-test targets. Later final checks are recorded below.
- Intermediate strict Clippy found range-loop style warnings; these were fixed.

All Cargo commands use `~/.aegis-lab/bin/remote-cargo --host=mac-builder`, serially,
with `--offline` for dependency-consuming checks. Remote rustfmt stdout is applied
only to changed measure files. No local Cargo, downloads, commit or runtime
instrumentation was performed. Synthetic signatures/packages/captures are
explicitly fabricated **test inputs**, not installed evidence or a KVM run.

Final source verification (each job prefix is
the mac-builder agent job directory for the B-07 E3 side checks):

| Command after wrapper/host | Job | Result |
| --- | --- | --- |
| `fmt --all -- --check` | `179430794089832` | exit 0 |
| `clippy --offline -p aegis-measure --all-targets -- -D warnings` | `179430796095167` | exit 0 |
| `test --offline -p aegis-measure` | `17943079943828` | exit 0; 386 passed, 1 existing ignored, no failures |

The final suite includes nine new E3 tests (numerical objective distinction,
specific missing-client reason, independent-unit accounting, all three PASI
objectives, full positive contracts, signed synthetic PASS/forged signature,
mutated schemas/split/plan, complete/failed/unfinished MEC, multi-class Liu and
target-admission negatives). Unix-only fixture tests reuse the existing native
profile harness; numerical objective tests are platform-independent. No claim of
Windows or installed-kernel execution is made. `git diff --check` passed.
