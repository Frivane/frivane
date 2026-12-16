# aegis-tun ring ABI

Contract between the Windows aegis-tun kernel driver and userspace. Version 2,
little-endian. This layout is original. It is not a Wintun ring.

The userspace half is `aegis-core/src/aegis_tun_ring.rs`; Windows device setup
is `aegis-core/src/windows_tunnel/aegis_tun.rs`. The kernel half is
`drivers/windows/aegis-tun/src/ring_core.c` (validation, host-tested) and the
driver around it; `drivers/windows/aegis-tun/DESIGN.md` describes the
lifecycle. `scripts/qa/b04/test_aegis_tun_ring_source.py` checks that the Rust
and C constants are equal; the two sides must not diverge.

## Directions

`receive` / `read_recv` is the host stack into the adapter. The kernel
produces the recv ring from `SendNetBufferLists`. The engine tunnels those
packets.

`send` / `write_send` is the engine toward the host. Userspace produces the
send ring. The kernel indicates those packets with
`NdisMIndicateReceiveNetBufferLists`.

## Mapping

| Field | Offset | Owner | Meaning |
|---|---:|---|---|
| magic | 0 | kernel | `0x31474541` (`AEG1` little-endian) |
| abi | 4 | kernel | `2` |
| header_bytes | 8 | kernel | `256` |
| capacity | 12 | kernel | power of two, `0x10000` through `0x1000000`; default `0x200000` |
| mtu | 16 | kernel | `1280` through `1500` |
| state | 20 | both | `1` running, `2` stopped |
| send_head | 24 | user | monotonic byte cursor |
| send_tail | 28 | kernel | monotonic byte cursor |
| recv_head | 32 | kernel | monotonic byte cursor |
| recv_tail | 36 | user | monotonic byte cursor |
| send_dropped | 40 | kernel | records the kernel consumed but could not indicate |
| recv_dropped | 44 | kernel | packets dropped because the recv ring was full |
| send_waiting | 48 | kernel | `1` while the kernel send consumer sleeps |
| recv_waiting | 52 | user | nonzero while userspace sleeps on `recv_event` |
| reserved | 56..256 | — | zero |

Send data starts at 256. Recv data starts at `256 + capacity`. The mapping
is `256 + 2 * capacity` bytes. Cursors are 8-aligned. Distance is
`head.wrapping_sub(tail)`. Distance greater than capacity is corrupt. Empty
is `head == tail`. Full is distance equal to capacity.

A record is `kind:u32` plus `length:u32`. `KIND_DATA` is 1 and `length` is
the payload, `20..=mtu`. The record size is `align8(8 + length)`; the slack
bytes are zero. `KIND_PAD` is 2 and `length` is the whole record, including
the 8-byte prefix. A pad is at least 8 bytes, 8-aligned, ends at `capacity`
and is always followed by a data record at offset 0 in the same publication.
The producer writes one pad at the end of the ring and the next packet at
offset 0.

The producer writes the record, then Release-stores the head. The consumer
Acquire-loads the head before reading bytes, copies the packet, then
Release-stores the tail. A corrupt record does not move either cursor.
`request_stop` Release-stores state `2`. Further writes fail. Queued packets
remain readable. An empty read after stop returns stopped.

### Kernel trust rules

The mapping is writable by user mode, so the kernel:

- never reads back a field it owns (magic, abi, header_bytes, capacity, mtu,
  state, its own cursor, the counters, send_waiting); it keeps private copies
  and only publishes them. Of the user-owned words it reads `send_head`,
  `recv_tail` and `recv_waiting`, each once per operation;
- loads the peer's cursor (`send_head` or `recv_tail`) once per operation and
  each record header word once, into locals that are validated before use;
- copies every send-ring packet once into kernel memory before NDIS or the IP
  version check sees it, and never indicates the shared pages to the stack;
- zeroes the whole mapping when the session is created and writes only packet
  bytes from the host stack, record headers and zero padding into it;
- treats a peer protocol violation (unaligned or out-of-range cursor, unknown
  kind, length outside `20..=mtu`, a record crossing the ring end or the
  head, a bad pad) as fatal for the session: it publishes state `2`, signals
  `peer_lost` and stops consuming. It never spins on a bad record.

A full recv ring drops the packet and increments `recv_dropped`.

### Wakeups

One event per direction, both auto-reset, each guarded by a "waiting" flag
owned by the side that sleeps. The sleeper sets its flag, issues a full
fence, rechecks the producer's head, and sleeps only if the ring is still
empty. The producer publishes its head, issues a full fence, reads the flag,
and signals only if it is set. With a full fence on both sides at least one
of them sees the other's store, so a published record is never left behind a
sleeping consumer. A stale signal costs one spurious wakeup, never a lost one.

| Direction | Event | Sleeper's flag | Producer signals |
|---|---|---|---|
| kernel → user (recv) | `recv_event` | `recv_waiting` (user) | kernel after a batch, if `recv_waiting != 0` |
| user → kernel (send) | `send_event` (doorbell) | `send_waiting` (kernel) | userspace after `write_send`, if `send_waiting != 0` |

- Userspace: `RingSession::arm_recv_wait` (returns `true` if a record or the
  stop state is already visible: do not sleep), wait on `recv_event` and
  `peer_lost`, then `disarm_recv_wait`; `RingSession::send_wakeup_needed`
  after each successful send.
- Kernel: `atr_send_arm_wait`/`atr_send_disarm_wait` around its wait and
  `atr_recv_wakeup_needed` after publishing (`ring_core.c`). The kernel worker
  also polls once a second as a safety net.
- There is no "space available" signal. A send to a full ring returns
  `WouldBlock` at once and the engine drops the packet; nothing waits per
  packet.
- `AegisTun::receive` and `AegisTun::send` never block. The packet engine
  calls `PacketIo::wait_readable` once per idle iteration with a 1 ms bound
  (the old fixed sleep); `AegisTun` implements it with the handshake above
  and returns early when the host queues a packet. Wrappers must forward
  `wait_readable` to get the early wakeup; one that does not keeps the
  plain 1 ms sleep. (`CaptureLeaseGate` forwards it; the Windows
  `WatchedDevice` in `aegis-client/src/windows_tunnel.rs` does not yet.)
- `peer_lost` (manual-reset) is signaled by the kernel when the session ends
  or the ring is faulted.

Userspace maps full to `WouldBlock`, corrupt to `InvalidData`, and stopped
or a signaled peer-lost event to `BrokenPipe`. An empty running ring is
`Ok(None)`. Stopped is not `Interrupted`: the tunnel worker must not rebuild
forever.

Each userspace operation re-reads magic, ABI, header size, capacity and MTU
and rejects a change from the values copied when the mapping was bound.

## Device

Control device: `\\.\AegisTun`.

| IOCTL | Function | Code |
|---|---:|---:|
| create | `0x800` | `0x0022E000` |
| delete | `0x801` | `0x0022E004` |
| exchange | `0x802` | `0x0022E008` |

`ctl_code = (0x22 << 16) | (3 << 14) | (function << 2)`: `FILE_DEVICE_UNKNOWN`,
`METHOD_BUFFERED`, `FILE_READ_DATA | FILE_WRITE_DATA`. The I/O manager refuses
the IOCTLs on a handle opened without read and write data access, in
addition to the device's SY+BA ACL (driver review 2026-11-11 L1).

Create/delete/exchange input is 148 bytes, 4-aligned: `abi_version`, `mtu`,
`capacity` (`0` means the `0x200000` default), `name_units`, `name[64]` as
UTF-16, `name_nul`, `pad`. The kernel accepts it only in canonical form:
exact length, abi `2`, valid MTU and capacity, `1..=64` name units with no
NUL inside, zero after them, and zero `name_nul` and `pad`.

Create output is 24 bytes: `abi`, `mtu`, `capacity`, `pad`, `luid`.
Exchange output is 56 bytes: `abi`, `mtu`, `capacity`, `header_bytes`,
`mapping_bytes`, `pad`, `section` (24), `recv_event` (32), `peer_lost` (40),
`send_event` (48).
Exchange succeeds once per session and must repeat the create name, MTU and
capacity. The driver opens the section and the three events in the calling
process: the section with map read/write access, `recv_event` and
`peer_lost` with `SYNCHRONIZE` only, `send_event` with `SYNCHRONIZE` and
`EVENT_MODIFY_STATE`. These rights guard against mistakes, not against the
caller: the events are unnamed and have no security descriptor, so an
administrator or SYSTEM caller could duplicate a handle with more access.
That is no boundary to defend, since only SY and BA can open the device.
Userspace rejects a zero LUID, a short output, or a handle of 0 or
`0xFFFFFFFFFFFFFFFF`.

Create binds the calling file object to one adapter for the adapter's whole
life. Delete, or the cleanup of that file object when its last handle closes
(including process exit), ends the session and retires the adapter: link
down, no session, never bound again. The device itself is removed by PnP when
the service's SwDevice handle closes (`SWDeviceLifetimeHandle`: closing the
handle makes PnP surprise-remove the device). The client closes it right
after Delete; process exit closes it on a crash. The driver does not call
`NdisMRemoveMiniport`.

The software device uses enumerator `AEGIS`, parent `HTREE\ROOT\0`,
hardware ID `AEGIS\TUN` (multi-sz), and instance ID equal to the stable
adapter GUID. Capability flags are silent install and driver required.
Lifetime is `SWDeviceLifetimeHandle`. Control-device SDDL:
`D:P(A;;GA;;;SY)(A;;GA;;;BA)`. The GUID is RFC 4122 version 5 over the fixed
namespace `a245c757-9f98-4e55-8dc1-c041b7818157` and the UTF-8 adapter name.
For `AEGIS` the GUID is `686fa4ce-d968-5961-926a-aa15901ee2d0`. The driver
derives the same GUID from the create name and binds the adapter whose PnP
instance ID ends in `\AEGIS\<guid>`.

The control device is shared by every aegis-tun adapter, so it can open before
this adapter has started. The driver then answers the create request with "not
found", and userspace repeats it on a fresh handle for up to 5 seconds. Right
after a restart Windows also reports the tunnel addresses as invalid or
deprecated until the adapter is up; userspace waits up to 5 seconds and treats
only a duplicate address as final.

The adapter is identified by the NET_LUID in the create response, which the
driver takes from the adapter it bound by instance ID. Userspace waits up to
5 seconds for `ConvertInterfaceLuidToIndex(luid)` to succeed and never looks
the adapter up by its alias: no documented NDIS miniport interface sets
`ifAlias`, and a leftover adapter with the same alias (an old Wintun
"AEGIS") must not be picked up. Tools that still look adapters up by alias
(`aegis-winctl` operator status) belong to the Windows client work.

## Changes from version 1 (11 November 2026)

Version 1 existed only in userspace source (`3e496102`); no driver
implemented it. Version 2 changes:

1. Wakeups (review finding H4). Version 1 had one manual-reset `data_event`
   that nobody reset, used for both "recv has data" and "send has room", and
   no userspace-to-kernel doorbell. Version 2 has one auto-reset event per
   direction with the waiting-flag handshake above: `recv_event` (the old
   `data_event` slot at offset 32, now recv only) with `recv_waiting` at
   header offset 52, and a new `send_event` (`ExchangeResponse` 48 → 56
   bytes) with `send_waiting` at header offset 48. Sends never wait for room.
2. Userspace accesses the shared mapping only through atomic 32/64-bit loads
   and stores (review L1), and reads each record word once.
3. The kernel trust rules, single-session adapter lifetime and canonical
   request form above are now part of the contract.

## What this does not include

No `wintun.dll`, no WireGuard driver, and no code copied from Wintun. The
historical `drivers/windows/aegis-wfp` callout is not this data path. Leak
blocking stays on the existing user-mode WFP filters.
