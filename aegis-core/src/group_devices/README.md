# aegis-core/src/group_devices

The owner-signed device list of a server group and its server-side checks.

## Contract

The owner key signs a list of device public keys (SHA-256 of the DER
SubjectPublicKeyInfo) with revocation marks and one-time slots for new devices.
Both signatures (Ed25519 and ML-DSA-65) are required. The list carries the group
id, a revision, and a lifetime of 1 to 30 days taken from the group policy. It
holds at most 256 entries in 64 KiB. Servers hold no issuing key.

A server accepts a revision only with a valid owner signature, inside its
lifetime, and not below the stored revision floor. The same revision with
different bytes is refused. An expired list closes the server to devices (fail
closed) but still allows revision exchange with neighbours.

In group mode the inner TLS client certificate is optional and any self-signed
key completes the handshake. Only a key that is in the signed list and marked
revoked receives an explicit refusal (`certificate_revoked`) during the
handshake. An unknown key and a connection without a certificate follow one
path: the server waits for one message, at most the same `wait`, and closes
with `close_notify`. Without a certificate the server does the same parsing
and signature work as with one. The close is then delayed to the next 10 ms
step from the start of the handshake, so a remaining difference in work shows
only at a step boundary.

A slot binds the first key that presents its one-time code. A second,
different key for the same slot, seen locally or reported by a neighbour, burns
the slot for both keys and records a conflict for the owner. Slots live at most
seven days and never past the list.

Servers are listed with role `server`. A neighbour connects with that key over
the ordinary inner TLS and only exchanges revisions, slot bindings and burned
slots; everything it sends is checked by the same rules as owner input.

Wiring into `aegis-server`, dialling neighbours through the carrier, the owner
program and devices with self-signed certificates are later stages; see
[the decision](../../../docs/architecture/server-center-adr.ru.md).

## Key files

- [mod.rs](mod.rs)
- [list.rs](list.rs) and [signed.rs](signed.rs)
- [state.rs](state.rs), [decision.rs](decision.rs) and [store.rs](store.rs)
- [slots.rs](slots.rs)
- [exchange.rs](exchange.rs)
- [tls.rs](tls.rs)
- [settings.rs](settings.rs): the `[transport.inner_tls_group]` section of
  `aegis-server`
- [runtime.rs](runtime.rs): group mode on a live server. It keeps the state on
  disk and takes a new owner revision from `state_dir/incoming/device-list.json`.
  It exchanges revisions with neighbors at startup and on a schedule, and keeps
  open device sessions under a live check.
- [dial.rs](dial.rs): dials a neighbor over the ordinary carrier (outer TLS,
  h2, inner TLS with the server key)
- [server_list.rs](server_list.rs): the owner-signed server list v2
  (`fleet_id` = group id). Neighbors come only from it: every server except
  this one, with CAs from `ca_dir/fleet-ca-<sha256>.pem`. A new list arrives as
  `state_dir/incoming/server-list.json`.
- [promote.rs](promote.rs): the owner's step that moves slot bindings into
  device entries of the next revision
- [install_plan.rs](install_plan.rs): the owner's side of a group install;
  from the servers' public facts it signs the server list v2 and revision 1
  (server entries and slots) and makes the CA files and the first invitations
- [invitation.rs](invitation.rs): the invitation format (`aegis.group-invitation.v1`)
- [owner_pin.rs](owner_pin.rs): a server is pinned to the first owner record it
  started with (`state_dir/owner.sha256`)

The server side of an install is `aegis-server installer-group prepare`
([`aegis-server/src/installer_group.rs`](../../../aegis-server/src/installer_group.rs)).
One run over SSH for N hosts is `aegis-provision group install`
([`aegis-provision/src/group_install.rs`](../../../aegis-provision/src/group_install.rs)).

The device side of a slot invitation is
[`aegis-client/src/group_enrollment.rs`](../../../aegis-client/src/group_enrollment.rs):
it makes the key on the device, writes ordinary `own_fleet` state and claims
the slot.

The server side of the inner TLS is in
[`secure_channel/server_group.rs`](../secure_channel/server_group.rs).

## Stand

`aegis-client/tests/group_stand.rs` starts three `aegis-server` processes on
loopback. The test is ignored by default. Run it by hand:

```sh
cargo build --locked -p aegis-server --bin aegis-server
AEGIS_SERVER_BIN=target/debug/aegis-server \
  cargo test --locked -p aegis-client --test group_stand -- --ignored --nocapture
```

## Development and checks

Run from the repository root:

```sh
cargo test --locked -p aegis-core --all-features --lib group_devices
```

The TLS tests need the `device-enrollment` feature. The timing test prints its
medians.

[Repository overview](../../../README.md) · [Parent directory](../README.md)
