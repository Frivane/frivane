# The "apple-native" outer TLS backend (design)

Status: original design and pure logic. The experimental Rust bridge and the
explicit injection of the client transport are described in the
[implementation note](safari-native-bridge.md). The `apple-native` flag
is off by default; automatic profile selection is not enabled.
The design of the TCP backend is kept below; the separate native QUIC API of the implementation
is not qualified as Safari.

The original basis of the design is the experiment with the native Apple stack
(`docs/browsers/safari-native-apple-stack.md` §6): `nw_connection` with ALPN
`h2, http/1.1` gives the Safari ClientHello field for field; QUIC (`nw_quic`) in the original probe does not
(the private `0xff080808` was missing; in the C bridge of 05.12 this tail was observed,
see the implementation note). So the original design is **TCP only**; QUIC
of the Safari profile is not offered until the owner decides (§9).

## 1. Why and where

Today the client's outer TLS connection to the relay is made by our stack: rustls or
Chrome-class AWS-LC (`aegis_client::prepared_outer_tls::OuterConnector`,
the implementation is `aegis_core::chrome_outer_tls`). The "apple-native" backend is a third
variant of the same seam: Network.framework opens TCP and TLS, a decrypted byte stream
goes up, and HTTP/2 and the carrier protocol work over it as
now (our vendored h2 with the SETTINGS patch from this branch).

Where the code lives:

| Part | Where | Why |
|---|---|---|
| Pure logic: state machine, bounded buffers, interface and parameter policy, certificate decision | `aegis-family-safari/src/apple_native/` (this skeleton) | no FFI, testable on the build Mac without a network |
| FFI bridge (`nw_*`, `sec_*`, blocks, dispatch queue) | next to the extension's path monitor (`tools/macos/aegis-network-extension/src/path_watch.rs` already calls `nw_path_monitor_*` through `block2`/`dispatch2`) or in the family crate after dependencies are added | needs `block2 0.6.2`, `dispatch2 0.3.0`, `objc2 0.6.3`; they are not in the root `Cargo.lock` — this is a decision for "Osnova" (the integration team; the request is in the line's file) |
| Backend selection | `OuterConnector` (a new variant `AppleNative`) | owner — "Osnova"/client |

There is no module outside Apple (`cfg(target_vendor = "apple")`), and the family rule
refuses Safari on other OSes (`OsAdmission::Refused`).

## 2. Module boundary

**Receives from the client core** (one connection attempt):

| Input | Source today | Why |
|---|---|---|
| relay address `SocketAddr` (IP literal) | session settings | an endpoint without system DNS (§6) |
| name for SNI and verification | `RelaySettings` | `sec_protocol_options_set_tls_server_name` |
| ALPN: `h2, http/1.1` | `TlsPlan.hello.alpn` of Safari | the only setting that changes the ClientHello; the rest is OS stock |
| certificate verification | the same explicit roots as rustls and AWS-LC (`RootCertStore`), and pins, if there are any | §5 |
| relay interface `RelayInterface {name, index}` | `relay_socket::resolve_relay_interface` / S18 path monitor | §6 |
| session ECH policy | `ech_policy` | the backend cannot provide ECH (§8) |
| limits: connection deadline, buffers | backend constants | §4 |
| cancellation | stream drop / session token | §7 |

**Returns**: `(Box<dyn OuterStream>, Option<Vec<u8>>)` — the byte stream after
TLS (`AsyncRead + AsyncWrite`, like `aegis_web_carrier::OuterStream`) and the
negotiated ALPN, plus `ech_status = NotOffered`. The first bytes our h2
writes are the preamble `PRI * HTTP/2.0…`; the system does not touch them (experiment §6.3).

**What the backend does not do**: it does not choose a profile, does not retry with another
backend, does not touch the trust store and keychain, and does not open QUIC.

## 3. Connection lifecycle

The Network.framework states (`connection.h`, SDK 26.5): `invalid 0`,
`waiting 1`, `preparing 2`, `ready 3`, `failed 4`, `cancelled 5`. Our state machine
(`apple_native::state`):

```
Created ──start──▶ Connecting ──ready+checks──▶ Open ──close/drop──▶ Closing ──cancelled──▶ Closed
   │                   │  waiting: wait until the deadline │                     
   │                   └──failed / deadline / check──▶ Failed(reason) ──cancelled──▶ Closed
   └──drop before start──▶ Closed
```

1. **Created.** The parameters are assembled: `nw_parameters_create_secure_tcp` with a TLS
   block (ALPN, SNI, `sec_protocol_options_set_verify_block`) and a default
   TCP block; then the §6 restrictions. The endpoint is the relay's IP literal.
2. **Connecting.** `nw_connection_set_queue` (its own serial queue per
   connection), handlers for state, path and viability, then
   `nw_connection_start`. Writing upward is forbidden (the state machine refuses).
   `waiting` is not an error right away (no path): we wait until the connection deadline
   (`CONNECT_DEADLINE`, 15 s), then `Failed(Timeout)` and cancel.
3. **ready → Open** only after three checks in the state handler:
   the certificate verify block returned "yes" (otherwise `ready` will not occur);
   the negotiated ALPN (`sec_protocol_metadata_get_negotiated_protocol`) is in
   the list; the current path (`nw_connection_copy_current_path`) goes through the
   required interface (§6). Any check "no" → `Failed` and
   `nw_connection_cancel`.
4. **Open.** Receive and send through the bridge (§4). A path change to another
   interface or `viability = false` for longer than `VIABILITY_GRACE` (5 s) →
   `Failed(PathLost)`. The "better path" handler is ignored: no migration.
5. **Closing/Closed.** Closing the write side is `nw_connection_send` with
   `NW_CONNECTION_FINAL_MESSAGE_CONTEXT`; a stream drop or cancellation is a single
   `nw_connection_cancel` (a repeat is harmless). Buffers are released on
   `cancelled`; callbacks after cancellation change nothing (the state machine drops them).

## 4. The `nw_connection` ↔ tokio callback bridge

Network.framework callbacks run on the connection's dispatch queue; tokio does not
know about it. The bridge is a shared state `Arc<Mutex<Shared>>` (state machine, receive
buffer, send credit, read and write `Waker`s). A callback only changes
the state and wakes a `Waker`; it never blocks and never waits for tokio.
The tokio side is `poll_read`/`poll_write`/`poll_shutdown` over the same
state.

**Receive (backpressure).** At any moment there is at most one
`nw_connection_receive(min 1, max RX_CHUNK)`. The next receive is posted only
if the receive buffer has room for a whole chunk (`RxBuffer::wants_more`).
While the reader has not taken the data, no new receive is posted, the data stays in
the OS stack, the TCP window closes — the sender slows down.

**Send (credit).** `poll_write` accepts no more than the free credit
(`TX_LIMIT` minus the bytes whose `nw_connection_send` completion has not yet arrived);
the data is copied into `dispatch_data`, the credit is returned in the completion
callback, which wakes the write `Waker`. An error in the completion → `Failed`, all
waiters get the error.

**Numbers** (the `apple_native::buffer` constants, per connection):
`RX_CHUNK = 64 KiB`, `RX_LIMIT = 256 KiB`, `TX_LIMIT = 256 KiB` — no more than
512 KiB of our buffers per connection plus the stack's internal buffers.

**Memory limit.** There is no official Apple documentation with numbers. An Apple
developer support engineer (DTS) on the Apple forum gives limits
measured on iOS 16.0: **packet tunnel — 50 MiB**, app proxy — 15 MiB,
DNS proxy — 15 MiB, filter data/control — 50 MiB; the same post says: "these limits
have changed and may change", do not hard-code them, check on different
devices; in October 2025 the same forum: on iOS 26 the limits did not change, and
older devices are much more constrained
(<https://developer.apple.com/forums/thread/73148?page=2>). On macOS, according to
DTS, extensions have no hard limit (in `jetsamproperties` it is −1, the file is not
an API; <https://developer.apple.com/forums/thread/682778>). The conclusion for the
project: the backend budget on iOS is no more than **8 MiB** for all outer
connections (16 connections of 512 KiB) out of the process's 50 MiB, which also holds the
packet engine and the thread pool; the number of simultaneous connections is limited by
the session pool (like `flow_pool`), not by the backend. The actual usage is known only by
measuring in the extension on an iPhone (§10).

## 5. Certificate verification by our own code

`sec_protocol_options_set_verify_block(options, verify_block, queue)`
(Security, `SecProtocolOptions.h`; iOS 12+, macOS 10.14+). The block receives
`sec_protocol_metadata_t`, `sec_trust_t` and `complete(bool)`.

- From `sec_trust_copy_ref` → `SecTrustCopyCertificateChain` (iOS 15+,
  macOS 12+) the DER chain is taken (`SecCertificateCopyData`).
- The decision is made by **the same Rust verifier** as for rustls and AWS-LC:
  WebPKI against the session's explicit roots and the relay name, plus an SPKI pin, if
  one is set. The system trust store and `SecTrustEvaluate*` with system
  anchors are not used: the result does not depend on what the user or
  MDM added to the trusted set.
- `complete` is called exactly once. A panic or error inside the block →
  `complete(false)`. If the block did not call `complete`, the handshake will not reach
  `ready`, and the connection deadline will turn it into `Failed(Timeout)`.
- The pure part (comparison of fingerprints, the rule "no chain — no",
  a single answer) is `apple_native::verify`; WebPKI is the already existing
  client code.

## 6. Excluding the tunnel loop

**A correction to §6.4 of the native stack study.** It says that the
provider's traffic is not wrapped into its tunnel. For our mode this is wrong:
`relay_socket.rs` states directly that with `includeAllNetworks` the provider's full tunnel
also captures its new sockets. So binding to the physical
interface is mandatory, not "just in case".

How it is now (`tools/macos/aegis-network-extension/src/relay_socket.rs`):
the relay interface is determined once before the first connection and before the tunnel's
network settings; each relay socket is bound with `IP_BOUND_IF` /
`IPV6_BOUND_IF` before `connect`; tunnel interfaces (`utun`, `ipsec`, `lo`,
`ppp`, `tun`, `tap`, `gif`, `stf`, `feth`, `awdl`, `llw`) and point-to-point
are forbidden; after binding the index is rechecked; an error is
`relay_interface_unresolved`, with no fallback.

For `nw_connection` it is the same:

| Sockets (now) | `nw_connection` (backend) |
|---|---|
| `RelayInterface` from `resolve_relay_interface` / the S18 monitor | the same `RelayInterface`; `nw_interface_t` is taken from the monitor's current path by a match of name **and** index; if there is none — refusal before `start` |
| `IP_BOUND_IF` before `connect` | `nw_parameters_require_interface(params, iface)` |
| ban on tunnel/p2p by name and flag | the same name rule (`apple_native::policy`) plus `nw_parameters_prohibit_interface_type(other)` and `(loopback)`, `nw_parameters_set_include_peer_to_peer(false)` |
| recheck of the index after binding | after `ready`: the interfaces of `nw_connection_copy_current_path` → exactly the required index, otherwise cancel |
| — | `nw_parameters_set_prefer_no_proxy(true)`: the system proxy (PAC, SOCKS) is not applied |
| — | the endpoint is an IP literal: system DNS is not asked |
| — | `nw_parameters_set_fast_open_enabled(false)`, multipath off |

## 7. Errors and cancellation

| Event | Action | Upward |
|---|---|---|
| no `RelayInterface`, interface forbidden, not found in the path | refusal before `start` | `relay_interface_unresolved` |
| policy requires ECH (option A, §8) | refusal before `start` | `apple_native_ech_unavailable` |
| OS version not measured (option B, §8) | refusal before `start` | `apple_native_os_unmeasured` |
| `waiting` longer than the deadline | `cancel` | `Timeout` |
| `failed(nw_error)` | `cancel` | `Failed(Network(code))` |
| certificate check "no" | the handshake does not complete | `Failed(Certificate)` |
| ALPN outside the list, path not through the interface | `cancel` | `Failed(Alpn)` / `Failed(PathLost)` |
| error in the `send` / `receive` completion | `cancel` | an io error to all waiters |
| stream drop | `cancel` (once) | — |
| callback after `cancelled` | ignored | — |

The session decides on a retry, with the same backend. There is no silent switch to
AWS-LC or rustls: it would change the fingerprint on the path (the line's rule is
"no fallback to Chrome").

## 8. Two possible answers from the owner

**Question 1 — ECH on Apple devices.**

| Answer | What the backend does | What backend selection does |
|---|---|---|
| A: native stack without ECH | never offers ECH; if the session policy requires ECH — refusal before the connection | the Safari profile on Apple → always apple-native |
| B: where ECH is needed — our stack | unchanged (no ECH, `NotOffered`) | selection rule: a path with mandatory ECH → AWS-LC and a non-Safari profile, knowingly; the rest — apple-native |
| C: wait for Apple | unchanged; enabling ECH is a separate change when the API opens | as A |

The backend is the same for all answers; the answer changes only `EchRequirement`
(the input) and the selection rule. The skeleton has `policy::EchRequirement {Forbidden,
Required}` and the refusal `EchUnavailable` for `Required`.

**Question 2 — qualification of the "OS stack" entry.**

| Answer | What the backend does |
|---|---|
| A: an entry without a byte-for-byte reference, a control measurement for every OS version | the OS version goes into the connection's receipt/attestation; allowed on any version |
| B: only measured OS versions | before `start` it checks the OS version against the list of measured versions from the catalog; an unknown one is refused with `apple_native_os_unmeasured` |

The skeleton has `policy::OsVersionGate {AnyVersion, OnlyMeasured(Vec<…>)}`; both
modes are implemented and covered by tests, the choice is catalog data.

## 9. QUIC

Not in this design. `nw_quic` differs from Safari by the private parameter
`0xff080808`; until the owner decides, the backend does not open QUIC, and the Safari profile
is not offered over QUIC (the `quic_plan` plan stays refused because of the
unnumbered patch `aegis-quic-boring/tp-rotate-tail`).

## 10. What the tests check without a network and what only a measurement checks

**Skeleton unit tests** (on the build Mac, without a network and without FFI):

- the state machine: all transitions, a ban on writing before `Open`, a single `cancel`,
  callbacks after cancellation, `waiting` before and after the deadline, checks at `ready`;
- the receive buffer: "next receive" only when there is free space, byte
  order, partial read, end of stream;
- send credit: a write no larger than the credit, credit return, a completion
  error;
- policy: forbidden interface names (the same table as in
  `relay_socket.rs`), a match of name and index, ECH, OS version, ALPN from the
  Safari plan, refusal of a plan that requires stack patches;
- certificate verification: a single answer, an empty chain, a pin match and
  mismatch.

**Only by measurement** (none of this has been run):

- the backend's ClientHello inside a real extension (macOS and iPhone) matches
  the Safari fixtures (`check.py`);
- the loop: with `includeAllNetworks` a capture on the physical interface sees the
  connection, on `utun` it does not; switching Wi-Fi/cellular gives `PathLost`, not
  a move to another interface;
- memory: the extension's usage on an iPhone under load (Instruments,
  `os_proc_available_memory`) against the §4 budget;
- throughput and latency against AWS-LC;
- behavior with a system proxy and with an MDM root among the trusted ones (it must not
  matter).

## 11. Fail-closed: a connection does not bypass the tunnel

Invariants, each one a check in code and a line in the tests:

1. Without a `RelayInterface` no connection is created.
2. `nw_parameters_require_interface` is always set; tunnel and
   p2p interfaces are forbidden both by name and by type.
3. Not a single byte goes up before `Open`; `Open` happens only after the
   certificate is verified by our code, the ALPN and the actual interface of the path.
4. Any error, deadline, path change or cancellation leads to `Failed`/`Closed`;
   from these states there is no transition back, no reconnect inside the
   backend and no fallback to another stack.
5. The system proxy and system DNS do not take part (IP literal,
   `prefer_no_proxy`).
6. The system trust store does not take part; the verify block gives one answer,
   "no" by default.
7. Buffers are bounded; overflow is impossible — when there is no room the backend
   stops receiving instead of growing.

## 12. Scope and order

1. The pure-logic skeleton — done (source, not built).
2. The FFI bridge after the dependency decision — 3–4 days.
3. The `OuterConnector::AppleNative` variant, selection by profile — 1–2 days.
4. A check in the extension on macOS and iPhone (the owner's hands for installation) —
   2–3 days.
