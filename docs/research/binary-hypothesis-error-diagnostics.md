# Binary hypothesis error diagnostics

The private measurement path is `privacy-pcap-export` →
`privacy-study-assemble` → `privacy-frontier` → the shared Rust
`traffic_privacy::binary_hypothesis` module. The assembler verifies retained
export and frozen-bin contents, explicit trial flow windows, paired evaluation
units and separation from training declarations before emitting diagnostics.
It does not establish that a declared capture was independent, that its origin
was authentic, or that sampled observations follow a population model.

For separately normalized observed histograms `P0` and `P1`, the module reports
`empirical_plugin_minimum_sum_error = 1 - TV(P0, P1)`. This is the minimum
**unweighted** sum of false-positive and false-negative probabilities for a
test of those two finite observed distributions. It is not the performance of
a trained classifier, a weighted Bayes risk, or an error guarantee on unseen
traffic.

Each finite directional KL, using natural logarithms, also reports
`empirical_pinsker_minimum_sum_error = max(0, 1 - sqrt(KL / 2))`. This diagnostic
uses floating-point arithmetic and is not an interval-certified bound. Missing
observed reference support leaves KL and its Pinsker value unknown; the code
does not add pseudocounts or infer a zero population probability. Fewer than two
observations in either class leave all error diagnostics unknown. That refusal
floor does not imply statistical power.

These formulas implement the general hypothesis-testing apparatus discussed
by [Bash, Goeckel and Towsley](https://arxiv.org/abs/1202.6423). The article's
AWGN channel model and square-root limit do not describe an IP tunnel. The
separate Gaussian experiment remains a finite laboratory model. Neither
consumer invents an AWGN physical channel, independence, a whole-flow privacy
guarantee, automatic adoption of a policy, or beta acceptance.

Regressions use analytical distributions to distinguish the two KL directions,
normalize unequal class counts, retain unknown support and sample states, and
verify that private packet-field ingestion reaches the same diagnostics without
exposing flow addresses or private input paths. Those fixtures are explicitly
synthetic; genuine retained captures remain separately identified inputs.

## 7 November 2026 — C-05 features, not installed covertness

**Implemented in code:** [`6afa3594`](https://github.com/example-org/aegis/commit/6afa3594)
adds frozen feature-spec version 1: total bytes, outgoing-byte fraction,
duration, maximum IAT, burst count, first-four-direction prefix, termination and
declared outcome. Up to eight distinct axes form at most 256 joint bins. TSV v2
exports TCP flags; legacy TSV remains readable with unknown termination where
unavailable. Failed/timed-out and empty trials remain in the denominator.
Provenance binds training and validates declared network/time/flow holdout and
paired evaluation units; it does not authenticate the truth of declarations.
The TV, directional KL and Pinsker formulas above are unchanged.

**Executed checks:** `equal_total_bytes_different_timing_do_not_collapse_to_same_feature`,
`joint_features_enforce_declared_network_time_flow_holdout_and_train_only_freeze`
and `failed_empty_trials_remain_in_joint_diagnostic_denominator`; see
[C-05 recorded runs](implementation-and-composition.md#november-detectability).

**Accepted installed results:** none added. **Remaining:** genuine independent
installed H0/H1 captures, valid training provenance/holdout, a frozen detector's
actual FPR/FNR and predeclared acceptance limits. Neither these empirical
diagnostics nor offline AWGN fulfill that gate. C-08's proposed machine-readable
cross-scope claim validator is not supplied by this documentation update.
