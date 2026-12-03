# aegis-vm-detect

Bounded Linux guest fact collection and conservative tunnel advice for
[aegis-client](../aegis-client/README.md), desktop status and capture privsep.
It does not belong to the server dependency closure. It reads public machine
facts without opening credentials, probing the network or changing routes.

The [implementation](src/lib.rs) distinguishes observed guest identity from
unknown NAT and UDP reachability. [Fixtures](tests/fixtures.rs),
[Hyper-V](tests/hyperv.rs) and [device-tree](tests/device_tree.rs) regressions
cover synthetic observations. They do not establish installed guest acceptance.

Run `cargo test --locked -p aegis-vm-detect` from the workspace root.
Client path limits are owned by [vm_runtime](../aegis-client/src/vm_runtime/README.md).
