# aegis-server/src

Relay startup, transport dispatch, target authorization, enrollment authority and policy lifecycle implementation.

## Contract

lib.rs owns ready reporting, task ownership and bounded shutdown; main.rs dispatches separate operator commands. config.rs validates intent, tls.rs prepares credentials, and target_policy.rs validates a resolved target once before dialing. Never report readiness before required ingress and trust state are verified.

## Key files

- [main.rs](main.rs)
- [lib.rs](lib.rs)
- [config.rs](config.rs)
- [tls.rs](tls.rs)
- [target_policy.rs](target_policy.rs)
- [operational_log.rs](operational_log.rs)
- [operational_log_tests.rs](operational_log_tests.rs)
- [devices.rs](devices.rs)
- [enrollment_service.rs](enrollment_service.rs)
- [device_policy.rs](device_policy.rs)

## Directories

| Directory | Responsibility |
| --- | --- |
| [config/](config/README.md) | Source configuration fixtures beneath config.rs. |
| [devices/](devices/README.md) | Offline device issuance/revocation regression tests beneath devices.rs. |
| [phase_witness/](phase_witness/README.md) | Fixed aggregate I/O observations for explicitly owned server diagnostics. |
| [rate_limit/](rate_limit/README.md) | Authentication failure-history fixtures beneath rate_limit.rs. |
| [session/](session/README.md) | Authenticated session handlers for secure streams, UDP, HTTP/2 gRPC, WebSocket, bundles, HTTPS bridge and QUIC/MASQUE. |

## Development and checks

Run from the repository root:

```sh
cargo test --locked -p aegis-server --lib
```

The filter names the enclosing module; feature and OS gates can exclude its tests. Confirm the expected tests are present on the supported target.

For dependency features and launch procedures, see [aegis-server](../README.md).

[Repository overview](../../README.md) · [Parent directory](../README.md)

## Authentication failure history

Failure history retains at most 4,096 network sources: an IPv4 address or an
IPv6 /64. Ban checks, insertion and cleanup reclaim expired windows. When the
history is full, a new failure replaces the oldest source below the ban
threshold, and only then the oldest ban. A source that is not tracked is never
refused. Until 0.3.52 saturation denied unknown identities instead, so one
attacker could lock every new client out. Failure counts saturate rather than
wrap, and trusted-proxy ranges still match full addresses. The operator's own
first hops are never banned or counted (see
[the session guide](session/README.md#the-operators-first-hop)). Setup-timeout
classification requires separate acceptance.

## Operational log privacy

Each runtime derives an immutable policy from `logging.include_sensitive_context`,
which defaults to `false`. Reviewed legacy TCP, gRPC TCP/UDP, QUIC, admission,
target-policy, rate-limit, WebSocket, bundle, startup/process and drain/reap
emitters keep their original severity and static event/category fields while
omitting supplied peer, target, path, alias and error details by default.
`RUST_LOG` selects verbosity and cannot enable the sensitive branch.

Explicit configuration restores diagnostic context in those emitters. Actual
opaque carrier and WebRTC runtimes pass that policy into target handling and
rate limiting; public compatibility wrappers intentionally stay default-private.
Returned errors, token redemption, statuses, readiness and owner deadlines are
unchanged, except that the required-QUIC stop error, which becomes the process
exit report on stderr, names only a static outcome unless the policy opts in.

`process_output` applies the same default to output the per-runtime policy
cannot see. Both server binaries install its panic hook first: each panic on
any thread prints one stderr line with `event_code="process_panicked"`, a
relative source location and a payload class, never the payload; unwinding,
`JoinError`, `catch_unwind` and the exit status are unchanged. The relay's
subscriber keeps its stdout writer, format, `RUST_LOG` filter and `info`
default. A record keeps that format only when its callsite's compile-time
module path is in `aegis_server` and is also its target; a `target:` claiming
`aegis_server::…` from elsewhere does not count. Every other record (first-party
libraries, third-party `tracing`, bridged `log`) prints only level, its static
tracing target or the constant `log_bridge` for a bridged `log` record, and an
event code from an exact reviewed list (any other code prints
`unreviewed_event`); spans from other crates are not recorded. The installed relay run path enables full detail and
panic payloads only when its loaded configuration sets
`logging.include_sensitive_context = true`. Operator CLI stdout and the
closed-code SFU stderr receipts are reviewed output and stay unchanged.
Historical and deployed retention require separate work.

Subscriber/MustNotFormat tests exercise helper dispatchers; a separate regression
drives the real Tokio JoinError branches in task drain and reap. Source-reviewed
runtime wiring and existing wire controls are not captured proof of every live
log path. Run `cargo test --locked -p aegis-server operational_log_tests`,
`cargo test --locked -p aegis-server actual_join_error_emitters`,
`cargo test --locked -p aegis-server process_output` and
`cargo test --locked -p aegis-server --test process_output_policy --test process_output_binary`
from the root.
