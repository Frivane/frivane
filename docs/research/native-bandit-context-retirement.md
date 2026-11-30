# Native paper-bandit context lifetime

The opt-in native Brain D-UCB/SW-UCB selector retains at most 64 target-context
histories. Completing a 65th distinct target no longer poisons every context until
restart. Before inserting a valid new completion, it constructs and observes a
fresh estimator, then removes the history with the earliest last successful
completion and its matching recent observations. Equal completion instants use
lexical context order. Ranking an unseen context allocates nothing and does not
refresh recency. Invalid inputs cannot cause eviction.

The selector owns these histories under its existing mutable API and runtime
mutex; no transport, authentication lease, stream or external history handle is
retired. An older operation can complete after its history was evicted. That is
one legitimate present-time completion sample for the exact target key in a new
estimator, without restoration of its old trials or scores. Separate baseline
Brain evidence and priors remain as before. A monotonic successful-paper-completion
marker survives observation expiration and retirement. Real estimator refusal
stays sticky; capacity retirement does not clear it or authorize a fallback.

The 64-history boundary therefore resets learning for infrequent targets. It does
not preserve an infinite-history regret theorem across resets. Existing admission,
hard blocks, clock validation, observation window and opt-out behaviour remain.
Public configuration and wire format gain no fields. The separate relay endpoint
selector has its own pinned-profile ownership and retirement contract.

The regression with 100 target keys exercises the actual native Brain API with
synthetic completion outcomes. It is one test, not 100 tests, and does not assert
network delivery, installed acceptance, DPI resistance or beta exit.

## 7 November 2026 — separate endpoint identity update

**Implemented in code:** E-01/E-02 at
[`6de8f3a3`](https://github.com/example-org/aegis/commit/6de8f3a3) repairs the separate
relay endpoint learner's stable admitted identity, not this native context
retirement policy. `dependency_mapping_survives_carrier_program_permutation`
and `bandit_graph_cooldown_only_for_pre_auth_outage` are endpoint regressions;
their recorded 23/23 suite is not new native-regret evidence. Task 18 shares
that endpoint learner with NE; see
[endpoint source/check scope](relay-endpoint-paper-bandit.md#7-november-2026--e-01e-02-stable-admitted-identity).

**Executed checks:** historical native synthetic controls above are unchanged;
no native field run was added. **Accepted installed results:** none added.
**Remaining:** installed outcome accounting, churn/application completion and
the paper's field assumptions. Task 20's bandit-plus-schedule admission (merged, `6deb197e`)
does not change the native 64-context contract or prove a regret bound.
