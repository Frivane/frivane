# Brain: network carrier memory

[English](brain-network-memory.md) · [Русский](brain-network-memory.ru.md)

Inventory snapshot: `9fd48e3a8`, 4 December 2026. The changes below are prepared
in source. Rust tests, build, clippy, the installed client and the external
network were not checked in this work: the build hosts are switched off. Short
format checks and two ratchet checks were run separately; they do not replace a
build.

## What already existed

| Mechanism | Behavior on the original head | Memory between runs |
| --- | --- | --- |
| Main Brain | `brain/selection_methods.rs`: epsilon exploration, a UCB-like score, candidate admission, hard blocks and probe bias. `StrategyKey.network_hint` means the class of the destination address: loopback/private/public. It is not an identifier of the access network. | Destination state is usually in RAM. `[direct] persist_state = true` enables a separate store for direct/auto; relay and forensic do not read it. This is not access-network memory. |
| Transport family order | `aegis-client/src/main.rs`: with `adaptive_transport`, Brain reorders the allowed families. Without calibration and a recent selector, a threshold of eight observations applies; a cold start keeps the configured order. | Follows the Brain state policy above. |
| Recent routes and bandits | `brain/recent_routes` contains SW-UCB/D-UCB. `endpoint_learner` and `relay/endpoint_bandit` rank the original `EndpointId` values and apply cooldown, admission and a single establishment deadline. A reward requires outgoing data and an incoming reply; cancellation creates no reward. | Bounded RAM, profile/destination context, not a persistent history of the access network. |
| Carrier pool | `brain/carrier_failover` and `relay/carrier_failover`: available carriers first, in profile order, then carriers in cooldown as a last reserve. Default backoff is from 5 seconds to 5 minutes. After it expires, one flow tries the preferred carrier; the others use the reserve. | A separate `carrier-memory` file that existed before this work. The number of networks, the size and the number of files are bounded. |
| Failure of an open connection | `SessionFreeze`, `ThroughputCollapse` and reset affect later sessions. HTTP/2 PING measures the outer segment; with authenticated shaping this separate PING is disabled. | The last carrier signal is part of the file. Bytes already sent are not repeated through another carrier. |

Carrier failover already had a salted network hash, an atomic 0600 write and a
persistent salt controlled by the explicit parameter `persistent_network_salt`.
By default the process salt changes after a restart, so a known network is not
recognized after restart. A salt on disk is replaced after 30 days; replacing it
deletes the memory files.

On Linux, the original fingerprint used the interface, the IPv4 gateway of the
default route with the lowest metric, and the gateway MAC from the local ARP
table. An unknown MAC means there is no matching memory until the neighbor is
resolved naturally by ordinary traffic. No extra packet is sent to identify the
network.

On macOS, the NE Network.framework reports the type and name of the physical
interface and the gateways. The gateway MAC is not part of the key: two networks
with the same properties may match. In the original snapshot the NE used the
process salt; the combined branch already connects a persistent salt, as
described in the macOS integration section below. Other platforms of the client
path use `UNKNOWN`. In this work, persistent network recognition is implemented
for Linux, while the format and the controller stay shared. This is not a
completed acceptance on all platforms.

## Decision on the research

The [implementation register](../research/implementation-and-composition.md)
records the owner's decision of 09.10.2026: full implementation and integration
of all eleven works is an additional condition of completion. The existing
acceptance requirements are kept. The
[acceptance plan](../research/installed-eleven-acceptance-plan.md) separates the
mathematical model, the call from the product, and the operation of the exact
installed release. The [endpoint bandit document](../research/relay-endpoint-paper-bandit.md)
describes the real consumer and the limits of its reward.

The private inventory of the eleven methods of 21.11.2026 was also read: the
implementations already exist, ten methods have product consumers, and AWGN
remains a model without a physical channel. Rewriting the algorithms from
scratch is not required. Item 3.4 of the owner's roadmap of 26.11.2026 requires
bringing auto selection with memory to the product. The `artifacts/research`
directory does not exist on the original head; the search was also done in
`docs/research`, `docs/ROADMAP.md` and the owner's private decisions. This work
does not claim acceptance of all eleven research works.

## What changed

The saved `active` value now gives one starting preference for each recognized
network: if that carrier has no open breaker, the first user-traffic plan tries
it first. Service policy confirmations and the refresh flow use this preference,
but do not spend it until the first traffic plan. The other carriers stay in the
list. The following sessions use the previous profile order and the single-flight
recovery probe. A new failure does not let the remembered carrier bypass its
cooldown. Success here means opening a carrier with inner authentication, not
the completion of an application or proof that any site is reachable.

For example, if QUIC is blocked and HTTP/2 works, the first session of the next
run can use HTTP/2 at once. The later recovery probe checks whether QUIC has
recovered. The carriers must already belong to the admitted profile. If the
addresses of the whole pool are blocked, the memory will not create a new
address or channel.

The bandits and their rewards are unchanged. `carrier_failover` and
`endpoint_bandit` remain mutually exclusive settings. Carrier memory does not
replace bandit learning, does not add probes to it and does not widen its
admission. Certificate, ECH, identity and target failures stay terminal under
the current contract.

The Linux fingerprint is extended with a coarse link type from `/sys/class/net`:
Wi-Fi, Ethernet, point-to-point or other. The classification is not an operator
detection: a mobile adapter may also present itself as Ethernet. The type, the
interface name, the binary octets of the gateway and the gateway MAC are hashed
with 32 random bytes of the device salt. The SHA-256 hash is separated by purpose
and by component length; the first 16 bytes go into the file. A new fingerprint
composition starts a separate history. SSID, ASN and an external address check
are not used.

## Contents and retention

The file `<profile hash>.json` contains the format version, the number of
carriers, the calendar time of the write and a bounded list of networks. For
each network it stores the hash, the age, the index of the last opened carrier
and the breaker state of each carrier: level, degradation counter, remaining
cooldown and the last failure type. The indexes make sense only within a
specific admitted pool; changing the profile gives a different history. The file
contains no SSID, gateway, MAC, interface name, ASN, destination addresses, URLs,
certificates, device keys, invitations or user data.

The limits are kept: by default 16 networks per profile, 1–64 allowed; up to
16 KiB per file and up to 32 profile files. To respect the size on export, the
least recently used networks are removed first. The maximum age is 7 days since
the network was last used. Format version 2 accounts for the calendar time
between saving and loading, including the time the client was off. Idle time
also reduces the cooldown. The age before import is stored separately from the
monotonic mark of the current process: import does not subtract idle time from
`Instant`. A restart by itself does not extend the age of other networks. A clock
in the future, an unknown format and corruption make the memory be refused.
Format 1 without calendar time is not migrated and is deleted on read. The
`UNKNOWN` network is no longer saved and is not restored from disk.

On load, expired rows are removed from the published file; empty memory is
deleted. In a running controller, expired networks are removed on the next
access. While the program is off there is no background deletion: old bytes may
remain until the next start or an explicit reset.

On Linux, the directory is taken from the installed state `auto-client/client`
under `/var/lib/aegis-install`, or from the explicitly set
`AEGIS_CARRIER_MEMORY_DIR`. The existing private-directory checks apply. The salt
is stored separately in `network-salt`: the creation time and 32 random bytes,
file mode 0600. The parameter `[relay.carrier_failover] persistent_network_salt = true`
enables network recognition between runs; the setting is tied to the pinned
profile. The profile is changed through the usual admission, without bypassing
its check by a local TOML edit. By default the persistent salt is still off. If
the salt fails, the memory is neither read nor written, and the connection
follows the normal order.

The memory is written to a new randomly named file with `create_new`, mode 0600
and `O_NOFOLLOW`, synchronized, and replaced through rename in the same
directory. A reader sees a whole old file or a whole new one. Reading is limited
in size; on Unix only a regular file of the same user with one hard link and mode
0600 is accepted. This is atomicity of publication, not encryption of the
history.

## Reset and risks

Stop the client in the usual way and run, from its account:

```sh
aegis-client network-memory reset --directory /absolute/path/carrier-memory
```

The command does not start the client and makes no network requests. It replaces
the salt and deletes files of the form 64 lowercase hexadecimal digits plus
`.json`, as well as leftovers of an interrupted write with the exact names
`.<64 hex>.<16 hex>.tmp` and `.network-salt.<16 hex>.tmp`. The temporary names
accept only lowercase hexadecimal digits. Salt rotation clears the same names; a
deletion error makes the rotation fail. Unrelated files and the targets of
symbolic links are kept. The directory must already exist, belong to the current
user and not allow writing for the group or others. The error reports that the
reset was refused. After a successful reset, the next start begins with the
profile order. The stop is needed so that a running process does not restore its
RAM memory on disk; this is not a service-management command.

The file shows the number and repetition of visited networks, and the calendar
mark gives the time of the write. The salted hash reduces the exposure of the
original properties and the link between devices, but does not make the file
anonymous: whoever has access to the memory and the salt can check properties
known to them. That is why access rights, a retention limit, salt rotation and
reset are needed. Reset does not erase backups, system logs or already saved
events with a short network label, and does not guarantee physical erasure of
storage blocks. A change of gateway or interface may create a new history; a
coincidence of properties may merge different networks. The memory affects only
the preference, so an unknown or stale network keeps its fallback ways to
connect.

## Review fixes of 4 December 2026

The calendar age survives a change of the monotonic epoch and a repeated export;
the retention check and the eviction of networks use the saved age together with
the time of the current process. Using a network starts its age over.

Two service confirmations before readiness keep the remembered carrier for the
first traffic plan. After that, the usual single-flight probe is allowed again.
A new failure of the remembered carrier removes the preference and keeps the
cooldown.

Before recording each outcome, Linux re-reads the route, even if the key was
known at once or was already cached. A change of the route, of the available
gateway MAC or of the link type discards the outcome. The disappearance of one
ARP row with an unchanged route keeps the known key. A cancelled probe releases
its reserve without refreshing the age of an old network. A long session does not
create an entry for a new network; the next session observes it.

Reset and rotation also clear the temporary records of memory and salt. The link
itself with a matching name is removed; its target is kept. Directory traversal
and deletion errors are returned to the caller; there is no recursive deletion of
directories.

For each of the four findings, the regression tests are saved in a separate
commit before the fix. RED and GREEN of these commits were not run: both hosts
are switched off. The tests cover the monotonic epoch boundary, two confirmations
and the first traffic plan, a write after a change of a known or cached network,
release of a probe, temporary files, links and cleanup errors.

## Checks and what remains

The tests are saved in separate commits before the code change: starting
selection through the session owner, return of the recovery probe, a new network,
a new failure, idle time, repeated runs, UNKNOWN, link type, permissions and
links, the public reset command. RED and GREEN were not run. The test commit of
the reset command must be checked on the old code, and the final head on a build
host, then the full rust job of CI, including
`cargo clippy --keep-going --workspace --all-targets --all-features -- -D warnings`.
Separately, IPv6-only identification on Linux and a trial of the installed client
with one protocol blocked remain.

## English summary

Linux carrier memory now tries the remembered authenticated carrier once after
restart, then keeps the existing recovery and exploration policy. SW-UCB/D-UCB
learners are unchanged. Only salted local-network hashes, carrier indexes,
breaker signals and bounded timing metadata are stored. No SSID, ASN lookup,
raw gateway, destination or payload is stored. The seven-day TTL includes downtime;
files are bounded, atomically replaced and private on Unix. Persistent salt remains
an explicit profile option. Stop the client and use `network-memory reset
--directory PATH` to forget history. Hashes are linkable local evidence, not
anonymity. Rust execution and installed acceptance remain pending; macOS NE uses provider-owned persistent salt in the integrated candidate.

## Network memory integration in the macOS Network Extension

The provider keeps the network-key salt in its App Group:
`carrier-memory/network-salt`. The user host and the root provider resolve
different App Group containers, so the salt file belongs to the provider. The
host does not pass the salt over XPC and does not receive it in diagnostics.

`carrier_memory::install` first creates or admits a private 0700 directory, then
installs the salt, and only after that enables disk memory. All this happens
before system-extension mode, XPC, identity captures and the path monitor. The
file has mode 0600; the shared Rust reader rejects a symlink, a hardlink, a
foreign owner, wrong permissions and wrong length. The content and the directory
are synchronized before the salt is passed to the monitor. On failure, disk
memory is not installed, the network key uses a random process salt, and the
connection may work in RAM.

The salt format and its rotation are taken from `aegis_client::carrier_session`.
After 30 days, or when the creation date is ahead of the clock, the salt is
replaced at the next start. The shared code deletes only memory files with the
exact name `<64 hex>.json`. Other files are kept. Rotation runs before the
controllers are created, so an old controller cannot write memory during this
operation. The process salt no longer changes after start.

Thus the same physical interface and gateways give the same key after a restart
of the provider, within the salt lifetime. The memory file keeps the carrier
indexes, the breaker levels and the irreversible network key; interface and
gateway addresses are not written there. The persistent salt on macOS means that
network history is kept on disk within the memory limits; this is a change of
behavior compared with the earlier process salt.

Three regressions separately check reopening and permissions, refusal of
substitution, and rotation that keeps an unrelated file. RED of these regressions
was run on the test commit, GREEN on the implementation. An additional test
restores the breaker in a new controller with the reopened salt. A full NE run
and strict clippy must be confirmed by the receipt of the specific delivered
head. The signed installed provider, the native entitlement check and
notarization are not part of this source check.
