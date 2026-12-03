# Guest runtime adaptation

The [runtime entry](../vm_runtime.rs) caches the client guest assessment and
orders already admitted carriers. [TCP](tcp.rs) applies MSS 1160 before SYN.
On Linux, [Geneva](geneva.rs) passes a caller-owned `RelayPathPolicy` to the
core driver: prepare the unopened socket, then refuse complete generated
batches exceeding MTU 1280 or advertising an inflated outbound SYN MSS.

The core driver retains tuple custody, signed-program execution, route MTU,
worker lifetime and fail-closed emission. A policy error propagates before
any batch emits. Detection and guest-specific constants stay in client code;
core and server have no dependency on `aegis-vm-detect`.

[DNS](dns.rs), [connectivity](connectivity.rs) and [lifecycle](lifecycle.rs)
use the admitted relay and existing restart policy. Guest facts never grant a
new carrier, weaken authentication or establish NAT/UDP reachability.

Run `cargo test --locked -p aegis-client --lib vm_runtime` and the
`vm_guest` integration test on Linux. See the [client guide](../../README.md)
and [source map](../../../docs/PROJECT-MAP.md).
