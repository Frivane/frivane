# aegis-core/src/windows_tunnel

Windows aegis-tun device, owned routes, persistent WFP protection and tunnel lifecycle ownership.

## Contract

Native APIs own policy. Shell-driven network changes are outside this boundary. `aegis_tun` opens the aegis-tun control device, creates the adapter, and reads and writes the shared rings from [`aegis_tun_ring`](../aegis_tun_ring.rs). WFP protection persists after process handles close and requires explicit disconnect. It blocks new flows at the ALE layers and every outbound packet outside the tunnel at the transport and IP packet layers, so a connection opened before protection sends nothing afterwards; explicit disconnect and uninstall remove it even when route recovery fails. Route cleanup removes only rows whose live readback proves ownership. Lifecycle receipts support exclusive ownership and crash recovery; the journal model and recovery rules are in [`windows_route_journal`](../windows_route_journal.rs).

The ring ABI, IOCTL codes and software-device identity are in [aegis-tun-ring.md](../../../docs/platforms/windows/aegis-tun-ring.md). This module does not load a userspace driver DLL.

## Key files

- [mod.rs](mod.rs)
- [aegis_tun.rs](aegis_tun.rs)
- [../aegis_tun_ring.rs](../aegis_tun_ring.rs)
- [network.rs](network.rs)
- [firewall.rs](firewall.rs), [firewall/packet.rs](firewall/packet.rs), [firewall/icmp_error.rs](firewall/icmp_error.rs)
- [../windows_tunnel_filter_plan.rs](../windows_tunnel_filter_plan.rs) — portable plan of the WFP layers, permits and blocks
- [lifecycle.rs](lifecycle.rs)
- [../windows_route_journal.rs](../windows_route_journal.rs)
- [../windows_route_owner.rs](../windows_route_owner.rs)

## Development and checks

Run from the repository root:

```sh
cargo test --locked -p aegis-core --lib aegis_tun_ring
cargo test --locked -p aegis-core --lib windows_route_
cargo test --locked -p aegis-core --lib windows_tunnel_filter_plan
```

`aegis_tun_ring`, `windows_route_journal`, `windows_route_owner` and `windows_tunnel_filter_plan` are pure Rust and run off Windows. `windows_tunnel` itself is `cfg(windows)`; a non-Windows test run does not execute its native APIs.

For dependency features and launch procedures, see [aegis-core](../../README.md).

[Repository overview](../../../README.md) · [Parent directory](../README.md)
