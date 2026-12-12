# OS-07: trusted writer and read-only registry publication

Status: a proposed contract and minimal source for agreement with hardening. Not
a move of the services to a new UID, not native acceptance and not OS-07 GO.

## The single writer

One dedicated non-root UID of the issuing service owns the whole mutable registry
namespace, the writer-lock, and the private pending/issuance/cancellation/history/
receipts. Refresh, invitation, issue/renew, revoke/name and exact recovery go
through this writer, not from a second UID and not through a group-writable
registry. The relay only reads and holds a shared lock on the read-only
descriptor. The root owner control plane may read the pinned writer files, but
does not become a second writer: a mutation must be delegated to the issuer
through an approved local control plane or a fixed CLI with a safe UID switch.
The transport/custody of this delegation is a separate hardening wiring; this
slice adds no unverified root→UID executor.

The new opt-in namespace: `/var/lib/aegis-own-registry/registry.json`. Its parent
belongs to the writer UID and the reader GID, mode02750. Setgid inherits the
reader GID for new staged files; the writer does not need CAP_CHOWN/DAC override.
The ancestors are root-owned, without group/other write; the root metadata
`state.json` stays in the previous root-owned directory and is not given to the
writer UID. The reader group is the primary effective GID of the relay; the mere
presence of a foreign supplementary group is not enough.

## A root pin, not trust in an arbitrary 0640 owner

`/etc/aegis-own/registry-publication.json`: root-owned regular nlink1,
mode0600/0640/0644, bounded4096, without symlinks/aliased ancestry and writable
ancestors. An example (the numbers are allocated by the account installer; do not
copy them as real UIDs):

```json
{"schema":"aegis.own-server.registry-publication.v1","registry":"/var/lib/aegis-own-registry/registry.json","writer_uid":1001,"reader_gid":2001}
```

The UID/GID are nonzero. The descriptor is not stored next to it in a
writer-owned directory, is not read from env, is not created by the writer and
does not give the right to change the namespace. A change of the pin/UID is an
explicit stopped root migration with readback, not live trust discovery.

| Artifact | Owner/mode | Who reads/changes |
| --- | --- | --- |
| registry.json, .floor, .lock | writer:reader0640 | The writer and the relay/root read; only the writer changes |
| .pending, cancellation intent | writer:reader0600 | The writer/root read; the relay does not get the contents |
| issuance journal/receipts/history | writer-private0600 | The wiring of issuer custody remains separate |
| parent | writer:reader02750 | The relay traverses/reads, does not rename/unlink/create |
| root descriptor, install state, package floor | root-owned | Not in the writer-owned namespace |

An unsigned filesystem snapshot does not become trusted because of mode0640:
the root pin, the exact path/role, the writer UID, the reader GID, the
parent/ancestors, the mode, nlink1 and regular/bounds are checked together. If
they do not match, fail closed. For the other paths, the previous root/private
policy stays unchanged. The writer stays a trusted authority: its compromise or
a rollback of all its files at once is not protected by this contract. It already
owns the issuance/CA trust; the isolation limits system rights and does not let a
compromised relay become the writer, and does not promise hardware anti-rollback
against the issuer itself.

## Keep the publication protocol and fail-closed

The snapshot/floor/lock are not copied into an independent "public" namespace:
otherwise a second journal and a stale authorization would appear when a
publication fails. The same single writer holds the previous exclusive lock on
journal→pending→floor→snapshot→receipt; the relay gets only a shared read-only
lock on the same inode. The floor/hash/generation, the barriers, the revocation
tombstones, the watcher staleness/TTL and the replay rules stay as before. The
relay may stat the private barriers through directory search, but not read them.
A read-only FD is not a ban, in the kernel, on flock(EX) on Unix: a malicious
reader can hold a shared/exclusive lock and cause a DoS. The contract forbids it
the writer API/O_RDWR/changing data, and does not promise that such a DoS is
impossible. A stuck exclusive publication closes stale leases; shared-lock
starvation can disrupt a revoke before commit, so a successful revoke ACK must
not be returned. No such lock extends the published policy TTL.

The exact euid of the writer-lock is **kept**: after a root-controlled handover
of ownership to the writer UID, both the writer and the lock have the same UID.
Mode0640 is allowed for such a lock only under the new root pin. Root/readers
cannot call a writer transaction and must not create a root-owned lock on a
routing error. Cancellation stays exact writer-owned0600; root read-only
observation may be allowed only under the same pin, not for "any foreign file".

## Minimal implementation and the remaining wiring

The source is in `registry_publication.rs`: a bounded role/custody reader and
guards for opens/new publications/lock under the fixed opt-in namespace. The pure
UID/GID/mode model is checked without root/chown/user switch; its tests do not
replace installed cross-UID checks. Legacy paths and generic secret readers are
not weakened.

The new policy does not turn itself on: here no descriptor is created, no real
files are chowned, and no services, their users/groups/config/registry path are
changed. Before enabling it, hardening must agree on the root migration, the
registration of the namespace, all issuer receipt/CA/cancellation/history
readers, the owner mutation delegation, the root renewal/CA custody and the
remove/update/rollback inventory. The current root-local rotation job for the
common root layout must refuse on an incompatible UID/layout, and not do chmod or
read keys through a weakened generic policy.

Native matrix: two real non-root UIDs; the reader cannot do a writer transaction/
O_RDWR, rename/unlink, cancellation read or private key read; separately, a
malicious read-only flock gives no false commit/ACK and no bypass of stale/TTL.
The writer publishes each replacement with0640 without capabilities; the private
files stay0600; a wrong root pin/UID/GID/mode/symlink/hardlink/ancestor causes a
refusal; parallel refresh/revoke/recovery and all crash cuts keep the
floor/barrier/lease boundaries. Both services survive a restart without root,
and a revoke closes live traffic within the previous bounded time. R10/notice/
full workspace Clippy — on the assembled tree.
