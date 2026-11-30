# aegis-capture-privsep

Linux system-tunnel capture splits responsibility between a privileged owner and an unprivileged worker. The owner creates the TUN device and manages the routes it owns. The worker receives an already-open descriptor over a local Unix socket and processes packets without network-administration capability.

| Boundary | Source |
| --- | --- |
| Which peer and operation can use the helper | [Peer identity](src/peer.rs) · [Policy](src/policy.rs) |
| How the two processes exchange a descriptor | [Handoff](src/handoff.rs) · [Descriptor transfer](src/fdpass.rs) |
| Which route changes the owner can make | [Route plan](src/route_plan.rs) · [Linux implementation](src/linux.rs) |

The [client](../aegis-client/README.md) owns the running service. Keep validation of peer credentials and the handoff generation on the privileged side. Run `cargo test --locked -p aegis-capture-privsep` on a supported Unix build host. The [tests](tests/) cover the local contracts; route installation and recovery also need a Linux kernel test.
