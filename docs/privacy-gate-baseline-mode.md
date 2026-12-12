# C-06: experimental Chrome baseline gate (owner decision)

Status: **an alternative, off by default**, not a change of release policy.
No real captures were taken in this implementation. The synthetic tests check
the computations and the refusals, not the indistinguishability of the product
on the network.

## Enabling and compatibility

```sh
aegis-measure privacy-release-gate \
  --input-json baseline-evidence.json --binary-file ./release-binary \
  --output-json baseline-decision.json \
  --chrome-baseline-plan-sha256 OWNER_PINNED_SHA256 \
  --chrome-baseline-plan-file plans/chrome-baseline.json \
  --chrome-baseline-repo /path/to/repository \
  --chrome-baseline-commit FULL_COMMIT_OBJECT_ID
```

Only this explicit flag selects `chrome_baseline_v1`. Without the flag, the
previous `{evidence, limits}` format, algorithm and receipt v1 stay: exact
equality of six quantities, the previous FPR/FNR. `privacy-stand assemble`
**was not changed** and keeps producing the old gate. New JSON without the flag
is rejected by the old strict deserializer. This is a separate admission
evaluator, not an automatic migrator of old captures. Admission is recorded as
`decision=admitted_baseline_mode`, printed as a separate line
`admitted_baseline_mode`, and ends the command with exit code **10**, not the
ordinary C-06 success (0). A refusal is code 1. Automation must tell these
modes apart; it must not treat any non-zero code as a baseline admission.

The input of the new mode is `{ "plan": Plan, "plan_sha256": "...", "cells": [Cell] }`.
All structures forbid unknown fields. Missing required fields, invalid JSON
and exceeding 256 MiB are a command error; statistical and binding refusals are
recorded as `decision=refused`, `receipt=null`, with a reason and a non-zero
exit code. The output file is created exclusively as a new file, with Unix mode
0600. In total, no more than 100000 observations are allowed; the legacy limit
of 16 MiB is unchanged.

## What changes

The old gate compares the post-handshake record with **one** Chrome, including
microsecond durations. That is a check of record equality, not of natural
variability. The old detector tells apart two AEGIS branches (none/profile);
small FPR/FNR confirm that these branches are distinguishable, not that they
are similar to Chrome.

For each pre-listed (carrier, workload) pair, the new mode:

1. Requires a separate Chrome calibration of size N, then separate train and
   evaluation sets with both classes: **0 = Chrome, 1 = AEGIS(profile)**.
   `none` is absent from the schema. The source of each record is bound to the
   SHA-256 of Chrome or of the release binary and the profile. The sizes of all
   five populations are declared in advance **exactly**, not only as a lower
   bound: N, train Chrome, train AEGIS, evaluation Chrome, evaluation AEGIS. An
   incomplete pair or an undeclared cell cannot be counted. Every record must
   have a successful outcome=1; a refusal or timeout is not thrown away to get
   an admission, and instead makes the input unusable. Empty packet rows or wire
   bytes do not count as an observation.
2. Only the Chrome calibration sets six inclusive intervals, in the order
   `bursts, direction_prefix, duration_us, max_iat_us,
   selected_wire_frame_bytes, termination`.
   After sorting the N values, we take the indexes
   `floor(q_low*(N-1))`, `ceil(q_high*(N-1))`, where the quantiles are given as
   integer ppm. This is an explicitly defined empirical order statistic, with no
   fitting, interpolation, extension for timing tolerance, or averaging of
   AEGIS.
3. **Every** non-calibration Chrome record must fall into all the intervals:
   this is an independent Chrome-vs-Chrome check. Every AEGIS record must also
   fall into all six intervals. A single value outside an interval is a
   refusal; there is no undeclared share of allowed outliers.
4. The first flight of all records, including calibration, matches the
   previously bound live reference: the existing normalized ClientHelloFamily,
   ALPN, H2 preface, SETTINGS, WINDOW_UPDATE, HEADERS priority
   (weight/exclusive/dependency), and the number of client PINGs. Family
   equality is unchanged: the raw ClientHello SHA is provenance, not a
   requirement to repeat the random/session/key-share/GREASE values.
5. The detector is the existing frozen likelihood-ratio histogram, but its
   training and evaluation now consist exactly of Chrome/AEGIS(profile). The
   plan fixes the feature spec, burst gap, bins, tau=1 and the tie label
   **before any new captures**. The spec must include all six dimensions
   (TotalBytes means wire-frame bytes),
    feature spec v2: at least three ascending boundaries (four bins) on each
    axis, at most 4096 joint bins. Spec v1 and its limit of 256 are unchanged.
    This is a lower bound on resolution, not proof of the strength of the
    chosen features. The detector is trained only on train, its freeze
   must follow the plan, training must end no later than the freeze, and
   evaluation must start strictly after the freeze. Training in the detector
   must exactly match the labeled train records of the input.

`secure-h2`, `web-response` and the workloads `short`, `bulk`, `idle` are
supported, only those listed in the plan. An incomplete H3 first flight is
**not passed off as a match**: `enrolled-quic` and `webrtc-sfu` are explicitly
rejected by the new mode. The current WireObservation schema has no complete
observation of H3 SETTINGS; enabling H3 requires a separate extension of the
schema and the tests. This is a limitation of the alternative, not a change to
the existing QUIC stand and not a ground for excluding QUIC from the declared
release.

## Detector criterion and confidence bound

The **balanced accuracy** allowed by the problem statement is used, not AUC:

```text
a = (TN / n_Chrome + TP / n_AEGIS) / 2
r = sqrt( ln(2*K/alpha) * (1/n_Chrome + 1/n_AEGIS) / 8 )
U = min(1, max(a, 1-a) + r)
admission: U <= 0.5 + delta
```

K is the number of cells in the plan; a weighted Hoeffding bound with a
two-sided correction and a union bound over K. The inverted classifier also
tells the classes apart: accuracy 0 does not pass. Insufficient power or a wide
bound is a refusal, not "no differences found". Independence **between cells**
is not needed for the union bound. The bound assumes independent observation
units **within an estimate**; this is a condition of the experiment design, not
a fact mathematically proven by the JSON validator.

The existing held-out check forbids train/evaluation overlap by session, trial,
flow, capture SHA, network holdout, and time holdout. Calibration is
additionally separated from both groups by the same identifiers. Repeated
trials/flows, contradictory descriptions of one capture, reuse of a capture
between cells, reuse of the pinned reference as a new experiment, and a
mismatch of the wire with the detector stats/label are refusals.

**Accuracy limitation:** even one correctly trained histogram can be a weak
adversary. BA=0.5 does not prove AUC=0.5, the absence of other features, or
population indistinguishability. The owner must approve in advance a
sufficiently strong detector/alphabet on an independent development set; it
must not be changed after looking at evaluation. AUC or an ensemble needs a
separate preregistered mode, not a renaming of this metric.

## Preregistration, hashes and the trust boundary

The Plan fields:

```text
schema = "aegis_chrome_baseline_plan_v1"
declared_unix_ms
binary_sha256, profile_sha256
chrome_trials_per_cell, training_per_class, evaluation_per_class
lower_quantile_ppm, upper_quantile_ppm
accuracy_margin, familywise_alpha
feature_spec, tau, tie_label
cells = [{carrier, workload, reference_sha256, chrome_binary_sha256}, ...]
```

`plan_sha256 = lowercase_hex(SHA256(plan_file_bytes))`, with no serde
re-serialization and no normalization of whitespace or key order. The file
(at most 1 MiB) is given by a path relative to the repository, without `..` and
without an absolute path. `git cat-file` checks that the full object ID
denotes a commit and that `commit:path` contains exactly the same bytes as the
file on disk and the external SHA-256 pin. An uncommitted or modified file, a
blob instead of a commit, and a missing object are refusals. Git replace is
disabled. The committer time (`%ct`, seconds converted to ms) must be strictly
earlier than **every new** calibration/train/evaluation capture, as must
`declared_unix_ms`. This is a date chosen by the commit author: a unit test
sets `1970-01-01T00:00:01Z` and gets an admission. It is not a push receipt and
does not prove that the commit is an ancestor of a protected branch. The
receipt writes `preregistration_time_basis=git_committer_date` and
`preregistration_time_limit` with this caveat next to the unix time. The Plan
embedded in the input must match the typed content of the checked file. The
receipt contains the object ID and the commit time.

Unlike the plan, `reference_sha256` remains the SHA of the serde serialization
of the whole typed ChromeReference, including kind, live flag, capture hash,
profile name and the whole WireObservation, not only the ClientHello. The
reference must be known before the plan and may precede it; all **new**
calibration/train/evaluation captures start strictly after
`declared_unix_ms`. The reference cannot be replaced by declaring the same raw
capture SHA with a different observation. The input pin must match both
`plan_sha256` and the computation.

A Cell contains `{carrier, workload, reference, detector, samples}`. A Sample
contains `{source, split, binary_sha256, profile_sha256, wire, trial}`:

- source: `chrome` or `aegis_profile`;
- split: `baseline`, `train`, `evaluation`; baseline is Chrome only;
- Chrome profile_sha256 = null, AEGIS profile_sha256 = the hash from the plan;
- wire is the existing WireObservation, trial is the existing TrialRecord with
  stats and Unit (identifiers, SHA and capture times); detector is
  FrozenDetector v1.

The order of samples may be anything, but the sequence of train records in it
must match detector.training. A model cannot be slipped in with different
training. The executable release binary is additionally hashed from disk. The
format is checked without new dependencies; nothing is loaded from the network.

**A hash is not a notary of time and not a check of the operator's honesty.**
The owner/coordinator must independently record the plan's hash and Git commit
before the captures (for example, an immutable log or a signed CI artifact) and
pass the pin from that log, not take it from the submitted evidence. Every
change of the plan is a new experiment with new sets, without reusing a seen
estimate. The times and source/wire bindings come from the trusted collector of
the stand; the evaluator checks their consistency but does not re-extract
packets from the pcap and does not certify the log's signatures. Forged
times/sources, fully rewritten consistently, cannot be detected from the JSON
alone. The Git commit time can also be forged: checking the object and its time
is mandatory, but does not replace an external trusted log/collector. This is
not claimed as a solved problem.

The old assembler cannot produce all the needed new populations: 16 Chrome
trials, one representative wire and AEGIS none/profile are not enough. They
must not be converted into a new admission by copying, by renaming none to
Chrome, or by multiplying rows. New preregistered captures and a trusted export
of per-trial wire/metadata are needed. Until then the new mode fails closed and
gives only a synthetic check of the implementation, not a ground to declare
C-06 passed.

## Parameters for the owner's decision

The code allows N >= 30, train/class >= 30, evaluation/class >= 30;
N <= 10000, train/evaluation <= 20000; 0 < delta <= 0.10;
0 < alpha <= 0.05. These are protective bounds of the format, **not**
recommended sufficient sample sizes. All values must be specified; there are no
hidden defaults.

A proposal for the first independent pilot:

| Parameter | Proposal | Reason |
|---|---:|---|
| N Chrome calibration / cell | 2000 | Separate baseline; increase for heavy tails |
| train / class / cell | 1000 | Reduce sparsity of the pre-chosen bins |
| evaluation / class / cell | 2000 | For K=6, alpha=.05: r ≈ .0262 |
| interval | [0, 1000000] ppm = min/max | An explicit empirical spread without fitting the timing |
| delta | .05 | U <= .55 is required; with K=6 about .0238 remains up to the threshold |
| familywise alpha | .05 | A joint conditional bound for all planned cells |
| tau / tie | 1 / 0 | Equal classes; fixed before train |

A narrower quantile interval, for example [1%,99%], under the **all records**
rule would often reject even Chrome. And the min/max of a finite calibration
does not guarantee that the next Chrome stays inside: for an iid continuous
single measurement, the probability that all M new Chrome records fall into the
calibration min/max is `N*(N-1)/((N+M)*(N+M-1))`. With N=2000, M=3000 this is
about .16 per measurement. The proposed pilot is therefore **conservative and
may often fail**; these are not ready release parameters and not a promise that
Chrome will pass. The intervals must not be widened based on its results. Based
on an independent development pilot, the owner must choose in advance a larger
N or approve a separate statistic for an admissible share of outliers with
corrections/power; the current v1 does not allow such a share.

For detector power with equal n/class:
`n >= ln(2*K/alpha)/(4*(delta - expected_advantage)^2)`, if the expected
`max(a,1-a)-.5 < delta`. Example: K=6, alpha=.05, delta=.05, an expected
advantage of .02 requires n >= 1523/class. n, delta, bins or the interval must
not be chosen on the basis of **this same** evaluation. First the external
plan/hash, then collection; on a refusal, a reason and a new pre-approved
experiment.

## Why this is not "weakening for a green result"

Strict equality of times is replaced by a different empirical question, so in
the sense of admission sets the new criterion is **not a strengthening** of the
old one. Calling it unconditionally "no weaker" or proof of safety would be
wrong. The meaning of safety is preserved more honestly: the first flight is
not weakened, admission requires a live pinned Chrome, full independent
populations, Chrome-vs-Chrome validation, an AEGIS-vs-Chrome detector
specifically, and an upper bound on its discriminating power. Low power does
not become a success, and the old gate is not replaced automatically.

The receipt of the new mode deliberately leaves `full_chrome_parity=false`, all
population distances unknown, `statistical_independence_proven=false`,
`whole_flow_privacy_guarantee=false`, `real_network_claim=false`,
`automatic_policy_adoption=false`. It is the result of a limited preregistered
experiment and a specific detector, not proof that the VPN is undetectable.
