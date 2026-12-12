# Own fleet and address rotation

[English](own-fleet-rotation.md) · [Русский](own-fleet-rotation.ru.md)

## Status

The merge of 04.12.2026 is complete for one deferred run. The history has the
main line `c859a5745` → `5005c052d` → `a1504e5e0` → `255d0dcad` and both merges:
`src/two-hop` (`a4a69a855`) and `src/exit-fp` (`6e62e1e33`). The second branch
also brought the earlier fixes of route-state locking, of installation
completion and of the Spanish macOS interface from `9fd48e3a8`.

The first hop and the home exits coexist in one signed `Manifest`. Both model
checks run before signing and on receipt. A first hop may reference only a
direct `Server`, so a home exit cannot be the second node. The meeting point of
a home exit must also be a direct server. The tests of both branches are kept in
separate modules; the common contract checks the joint signature, the ban on
mutual references and the preserved rejection by the direct runtime. The
[chain document](two-hop-chain.md) and the [trusted circle](trusted-circle.md)
now reference each other.

An optional signed `exit_country` was added for a direct server and for a home
exit. It is skipped when absent, so the old bytes do not change. The value is
checked as two uppercase ASCII letters; the operator must set an ISO 3166-1
alpha-2 code, and membership in the current registry is not certified by the
code. A first hop cannot have its own value. `Fleet::exit_country(selected_id,
now)` checks the time and takes the country of the final node; legacy and an
unknown id give no country. The client's `exit_timezone::assess_fleet_exit_timezone`
links this metadata with the pure hint. Reading the system zone and showing it in
the UI are not connected yet.

Only short checks were executed locally: both ratchets after each merge,
`rustfmt --check` of the changed Rust, `git diff --check` and R10. The outdated
R10 pins were updated by the standard `--write` in separate commits. The
thresholds, baseline lists and exceptions of the ratchets were not changed.
Compilation, Rust tests, RED/GREEN, workspace clippy, the full `rust` CI step,
platform and live checks were not executed: the test stands are switched off.
The country test contract is `47d078a0`, the implementation is `5037db06`; these
are separate commits, not a statement of an executed RED or GREEN. For RED after
the stand is switched on, a separate shared clone of the test commit and
`~/.cargo/bin/cargo test --locked -p aegis-core --lib own_fleet::exit_country_tests::`
are enough. It must reject the field that is unknown before the implementation;
the actual rejection and its cause still have to be recorded. After that all
checks run on the common head.

### Single list of the deferred run

The commands below run once on the exact common head, by an ordinary user of the
build host. On the owner's Mac, cargo/rustc and the test suites are not run.
Before each heavy job, the following are needed: a check of the host's free space
(at least 22 GB), `umask 022`, a separate job directory and sequential running
through the mandatory `remote-run` lock. One call is limited to 3000 seconds; if
the stand cannot fit, the queue is split by commands, and the head stays the
same.

```sh
~/.cargo/bin/cargo fmt --all -- --check
~/.cargo/bin/cargo test --locked -p aegis-core --all-targets --all-features -- --test-threads=1
~/.cargo/bin/cargo test --locked -p aegis-client --all-targets --all-features -- --test-threads=1
~/.cargo/bin/cargo test --locked -p aegis-provision --all-targets --all-features -- --test-threads=1
~/.cargo/bin/cargo test --locked -p aegis-server --all-targets --all-features -- --test-threads=1
~/.cargo/bin/cargo clippy --locked --keep-going --workspace --all-targets --all-features -- -D warnings
python3 -I -B scripts/qa/check-runtime-python-ratchet.py
python3 -I -B scripts/qa/check-source-size-ratchet.py
python3 -I -B scripts/qa/auto-native/renew-pins-r10.py --check
bash scripts/qa/test-own-fleet-e2e.sh
```

The full commands of the four crates include the library, the CLI, wire/control,
backup import, both roles, the country and the `exit_timezone` hint, without
skipping by a filter. After that the remaining executable steps of the `rust`
job from the [CI](../../.github/workflows/ci.yml) are left, including the common
workspace test; repeating the already executed commands of the four crates for
the sake of the report is not required. The separate macOS/Android checks from
the earlier plan and the live scenario from the
stand document are also needed.
Linux/root, system services, guests, packages and network actors need a
separately allowed stand; their execution is not claimed here.

On the coordinator machine, each command call is written as follows; `DIRECTORY`,
`JOB_NAME` and `COMMAND` are replaced with exact values, and the receipt is
saved:

```sh
lockf -t 7200 ~/.aegis-lab/locks/remote-run-mac.lock ~/.aegis-lab/bin/remote-run linux-builder DIRECTORY JOB_NAME 3000 -- COMMAND
```

The r2 continuation of 03.12.2026 does not complete the installed product. The
executable CLI uses the common Rust opener; for the held platform entries, an
adapter without file I/O is prepared. The privileged Linux owners do not call the
new interfaces yet. For macOS, the source-level connection is described below;
the installed signed provider has not confirmed it yet. The readiness of the
merged branch for future tests does not mean the readiness of these functions in
the installed product.

| Step r2 | Implemented | What is not complete |
| --- | --- | --- |
| wide/gateway | `own_fleet::network::Inventory` collects the relay and enrollment of all nodes of the verified list; a common fail-closed update order and failure tests. | There is no real `NetworkOwner`, no trusted root import and no link with nft/routes/grants. The old Linux exceptions are unchanged. |
| macOS NE | Private copies of the state in the App Group host and provider, authorized XPC, held generation capture, preparation of all nodes from held PEM, the common opener, menu items RU/EN/ES. | Receipts of NE default/apple and strict clippy of the exact head are needed. An installed signed launch was not performed. The TCP limits and the common held CA are described below. |
| Android | The common opener, held entries and `own_fleet::android::new_socket` that calls protect before the socket is passed to the carrier. | In the separate Android branch, JNI protect and this opener must be connected. The Android shell was not changed here. |
| Templates | An explicit QUIC override of the same address and TLS name is supported; independent addresses/names and private declarations are rejected before keys are read. | Independent CDN/bridge need an extension of the signed schema, described below. |
| E2E | The stand document and steps for installing A/B, the guest firewall, switching to B and getting a new address without enroll. | Not run. The operator prepares the common CA/rights/policy replication separately; two independent installations are incompatible without this step. |

The first slice of 03.12.2026, per the owner's decisions of 26.11 and 28.11:
several servers of one owner help survive the blocking of an address. The pure
logic is implemented in `aegis-core::own_fleet`. The next slice of the same day
connects it to the TCP, UDP and control connections of the executable
`aegis-client`, adds list issuing by the server and the owner commands in
`aegis-provision`. Enabling the whole installed product is not complete yet: the
separate network adapters and the privileged exceptions of the wide modes are not
connected yet. Compilation and the tests of this slice were not executed: the run
hosts are switched off.

## Trust and compatibility

A fleet has a permanent random `fleet_id`, a common device certificate authority
and a separate Ed25519 list signing key. The servers hold their own TLS keys and
copies of the signed list; the list key is held by the owner, and the key of the
device authority is a dedicated authority for issuing/renewal. They are not
distributed to all nodes. This is the target scheme; the current installation
keeps the CA on a single server. Devices pin the `fleet_id`, the public list key
and the SHA-256 of the DER certificate of the device authority at the trusted
installation. A key from a received list does not become trusted. The list allows
addresses and pins the authorities of the outer/inner TLS, but does not replace
the verification of the chain, the name, the certificate validity period, ECH or
the device's authority.

In `aegis-provision/src/invitation_file.rs`, the invitation `aegis_device_invite_v1`
contains exactly `bundle`, `device_id`, `invitation`, `schema`; the four members
of the bundle are `bundle.json`, `device-ca.pem`, `inner-ca.pem`,
`outer-ca.pem`. The installation today creates one server with a common CA;
`profile.rs` issues a v4 profile with the relay/enrollment addresses and the mode
TCP or QUIC → H2. `install_owner_profile.rs` keeps the bytes of the installed
profile on reuse/update. The one-time invitation is bound to the device and to
the digest of all four members.

Adding fields to the old envelope is not allowed: `device_identity_online.rs` and
the macOS `invite_package.rs` require the canonical form and the exact set of
fields. The old import stays the same. For the new API, an already verified
single server is passed to `Fleet::from_legacy`: this is a fleet of one server
with the earlier pins, without a discovery key and without a list validity
period. The certificates and the policy window keep limiting access. This
adapter does not parse the invitation again and gives no authority for unsigned
updates. Moving an old device to discovery requires separately pinning the fleet
key in a trusted way; extracting it from the network is not allowed. After a
signed fleet is accepted, returning to legacy on an error/expiry is forbidden.

## Signed list

`SignedManifest` is compact UTF-8 JSON, with exactly the fields `manifest` and
`signature`. `manifest` has the fields in the following order:

| Field | Meaning |
| --- | --- |
| `schema` | Strictly `aegis_fleet_servers_v1`. |
| `fleet_id` | 32 bytes in lowercase hex, not zero. |
| `revision` | Positive u64, grows monotonically on any change. |
| `issued_at_unix_secs`, `expires_at_unix_secs` | UTC Unix seconds, interval `[issued, expires)`, at most 7 days. |
| `servers` | From 1 to 32 servers in the owner's order of preference. |
| `home_exits` | Optional metadata of the "home exit" role after `servers`; an empty array is skipped. The total of ordinary servers and home exits is at most 32. |

The extension of the [trusted circle](trusted-circle.md) keeps the earlier bytes
and the signature of lists without `home_exits`. An old client rejects a
non-empty extension; a client update plan is needed. Home exits are not part of
the direct selection of `Server`, of the opener or of the network exceptions.
For now this is only types and validation, without an agent and without limit
enforcement.

Each `Server` is serialized in the order of the structure fields: `id`, `relay`,
`enrollment`, `outer_server_name`, `inner_server_name`, `enrollment_server_name`,
`outer_ca_sha256`, `inner_ca_sha256`, `device_ca_sha256`, then the optional
`role` and `exit_country`. `id` is 1–64 ASCII letters/digits/`-`/`_`, a unique
instance name. Addresses are numeric `IP:port` (IPv6 in brackets), the port is
not zero; unspecified, multicast, broadcast and IPv6 scope are not allowed.
Relay addresses are unique. TLS names are lowercase DNS names. Fingerprints are
the SHA-256 of the exact CA DER, 64 lowercase hex, not zero. All
`device_ca_sha256` match the pinned device authority.

The project of the [two-node chain](two-hop-chain.md) adds the optional last
field `role`: `{"kind":"first_hop","next_server_id":"exit-b"}`. Without it, the
earlier bytes and the direct selection are kept. The role and the reference are
part of the signature; B must be a direct node of the same list, and cycles and
dangling references are rejected. This is only the model: the current attempt
loop and the network inventory reject any list with a first hop until the chain
transport is implemented.

Ed25519 signature: `AEGIS-OWN-FLEET-SERVERS-V1\0` (the last byte is NUL), then
the canonical JSON bytes of `manifest`, produced by `Manifest::signing_bytes()`.
`signature` is the 64 signature bytes in lowercase hex. The whole envelope is at
most 64 KiB; unknown/repeated fields, a different order, whitespace, a trailing
newline, an unsupported version and non-canonical addresses are rejected. The
reference order of the transcript is pinned by a separate test. `exit_country`
goes after `role` in `Server` and after `limits` in `HomeExit`; absence is
skipped, and an explicit null, a repeated field and a non-canonical order are
rejected. A non-empty country needs an updated reader; an old client will reject
the unknown field. There are no new dependencies; the signature check is done by
the project's explicit crypto provider.

The client checks the structure, the link with the trusted fleet/CA, the
signature, the validity period and the revision. `Checkpoint` stores the fleet
id, the maximum accepted revision, the SHA-256 of the transcript and the time of
the last acceptance. The same revision is allowed only with the same bytes;
lowering it and a different list under the earlier revision are forbidden. An
error does not change the earlier state. The manifest and the checkpoint must be
saved atomically, privately, without following links. In the executable client
this is done by `aegis-client::own_fleet` under the existing device state lock.
The time is passed by the caller. Rollback is checked relative to the checkpoint
and inside the attempt loop; there is no protection against a rollback of the
whole disk/clock and no reliable time here.

## Retrieval and switching

Any updated server returns the signed envelope through the already authenticated
control channel. For this, the operation `fleet_servers` version 1 was added to
the existing targetless control framing. The server first checks the device and
the current policy by the same path as PolicyAck, then returns a u32 length and
exactly the envelope bytes, at most 64 KiB. The old PolicyAck reply is
unchanged and keeps the 1 KiB limit. This is a smaller change than extending its
format, the ACK versions and all policy consumers. An old server rejects the
unknown operation.

The executable client requests the list at a new session, no more than once a
minute per device within one process. The request uses the same outer TLS and
inner device TLS, with a time limit; it first exhausts the carriers of the
current node, then goes to the next one only on a transport failure before
authentication. A rejected signed document does not replace the earlier list.
There is no background timer: without new sessions, no requests are made. The
received list is verified independently of the server that delivered it. On a
bad update, the earlier valid list stays available until its expiry; an expired
one does not allow new connections and does not turn into legacy. If all known
addresses are unreachable, discovery through them is impossible: a backup
envelope from a message, a letter or a file that the user pastes or opens
himself is needed. The procedure is given below; there is no automatic reading
of mail, messages or cloud.

`Fleet::attempts(now, preferred_id)` starts with the last successful id, then
goes round in the order of the list, trying each server no more than once.
An unknown/deleted preferred id returns the start of the list. Only
`TransportBeforeAuthentication` selects the next server in the current cycle.
A trust error, a refusal by an authenticated node and a drop after
authentication end the cycle. Bytes that were already sent are not repeated.
Before each selection, the validity period and clock rollback are checked; a
failure closes the cycle. Pauses between cycles, jitter, network memory and
telling errors apart remain the duty of the live client.

[Carrier pool](../transports/carrier-pool.md) keeps choosing the transport inside
a server: its profile is pinned by a digest and carries no signature itself. The
fleet is the outer level of server selection, not an addition of foreign
addresses to the old pool. The valid carriers of the current server must be
exhausted first, and only then the next server is tried; certificate/ECH/identity
errors stay terminal at both levels. Matching QUIC/H2 addresses are carriers of
one server, not two servers of the fleet. There is no direct exit bypassing the
tunnel.

## Migration, replacement and the policy window

When an address changes, the owner adds the new address in advance with a new id
and raises the revision, keeps the old one for the time of distribution, then
deletes it with the next revision. The certificate of the new server has the
needed names and a trusted chain; the device key and certificate stay the same.
When a server is replaced, the device permissions/revocations are moved first and
the ACKs are checked, then the address is published; the migration does not mean
copying the CA private key to every node. Mutual trust of independent authorities
and rotation of the list key need a separate signed transition chain; v1 does not
allow them.

The policy window is not equal to the list validity period.
`secure_channel::registry` limits a signed policy to at most one hour
(`MAX_POLICY_TTL_SECS = 3600`), and provision warns about expiry without a
registry refresh timer. Each server must receive fresh generations/revocations
and issue a correct policy ACK. The list does not extend this window and does not
cure an expired policy by switching the server. CA rotation already has a
separate mechanism, `secure_channel::ca_transition`; the address list does not
replace it and does not change the common device CA in v1.

## Observer, threats and limits

The censor sees the IP/port, TCP or UDP, timing, volume and the available outer
TLS features; successive attempts link the addresses of the fleet. The list is
delivered inside an authenticated encrypted channel, but the owner, the provider
and a captured server know the addresses. The signature prevents substitution,
but not hiding or delaying the list. The list key also authorizes new outer/inner
CAs: capturing it allows presenting one's own server as trusted and reading
traffic, even when the common device CA is kept. The list key and the CA need a
separate path for the owner to restore trust. Switching does not remove the
blocking of a whole subnet/ASN, traffic correlation or analysis of the exit; it
is better to place the reserve with different providers.

## What is connected to the executable client

The list is enabled by a separate explicit local import of the owner's trust.
`aegis-client fleet --identity-dir … install --trust-file … --manifest …` does
not change the four bundle files, its digest or the old invitation envelope. A
list received from the network cannot create a trusted key for itself. The
binding of version 1 contains the digest of the installed profile, the fleet id,
the public key and the digest of the device CA. The import compares them with the
already prepared device. This is a separate trusted import channel, not a new
variant of the invitation.

The private directory of the device holds:

- `own-fleet-trust.json`: the pinned binding, created without overwriting;
- `own-fleet-checkpoint.json`: an independent copy of the binding and of the last
  checkpoint with mode 0600, which survives the loss of the list file;
- `own-fleet.json`: the signed envelope, the checkpoint and the last successful id
  in one atomically replaced file, with a 256 KiB limit for the nested JSON;
- optional `fleet-ca-<digest>.pem`: explicitly imported additional CAs.

Reading is limited by size; links to the final files and hardlinks of the state
are rejected. Writing goes under the existing `.lock`, through a private
temporary file, sync, rename and a directory sync. On all OSes supported by the
file store, `install` and `mutate` additionally hold an in-process Mutex keyed by
the canonical path of the directory. It excludes parallel changes by threads and
complements the file lock, which keeps the protection between processes.

The checkpoint is published before the list file. Loss of the list with a kept
binding, corruption, expiry or a clock rollback lead to a refusal without a
legacy fallback. A repeated `install` with the same binding compares the
signature and the time with the independent checkpoint: a lower revision, a
changed document of the same revision and a clock rollback are rejected. The
trusted key cannot be changed by this command. If, after a publication failure,
the independent checkpoint already contains the new generation while the list is
still the old one, reading refuses. The owner keeps the checkpoint and the
binding, removes the incomplete list file and repeats `install` with a document
of the accepted generation or a newer one. When, after a failure of writing the
preference, only the time changed, reading keeps the earlier list and accounts
for the later stored clock.

An existing healthy list without an independent checkpoint is read the old way;
the first successful change creates an independent copy of the checkpoint. If the
list is already lost, and the binding exists but the independent checkpoint does
not, a repeated `install` refuses: the last accepted revision cannot be restored
safely. This also applies to an interruption of the first import before the
checkpoint is written. A rollback of the whole directory stays outside the
protection.

The fleet sits outside the existing TCP/UDP carrier loops and PolicyAck. After
the carriers are exhausted, only typed transport failures before inner
authentication lead to the next server. Inner authentication also closes
repetition inside the carrier loop. The application does not repeat bytes that
were already sent. Recording the successful id begins right after
authentication, not after the stream is closed. A write error gives a warning and
one deferred retry outside the session path; the accepted connection stays open.
A real refusal of the operation after authentication still forbids repeating the
operation on another node.

An error of the update request, including a transport failure, an unknown
operation of an old server or an unavailable file on the node, gives a warning.
Preparation continues from the stored list after re-checking its validity period
and trust. An expired or corrupted stored list does not allow starting a session.
The runtime projection keeps the device key and certificate, the order of the
carriers and the TLS checks; the CAs are checked by the SHA-256 of the single
exact DER certificate. The profile on disk is not rewritten.

The current projection supports direct carriers of one relay address per node,
including a common QUIC/H2 address. Independent CDN/QUIC origins and private
bridge/web templates are explicitly rejected: manifest v1 does not describe
their addresses and keys per node. New CAs must be delivered in a trusted way by
local import together with the first list; the list request itself does not
carry PEM. The practical first fleet uses the common outer/inner CAs and a common
device CA, with separate server keys and certificates. All nodes must also serve
the same enrolled mounts and the scope of the device profile: the projection
keeps the paths of the original bundle, and manifest v1 sets no new paths. Two
independent installations may choose different neutral mounts; agreeing this
parameter is part of the owner's preparation of the fleet.

### Boundary of the r2 template

An explicit `endpoint.masque_server` equal to the main address with an implicit
common QUIC origin is now allowed. Its address and the explicitly set TLS name
are updated together with the selected node. An address that matches by IP/port
but has a different `masque_server_name` is not considered a common origin.
Declarations of bridge/web/media are also rejected in `carrier_program`, even
before the private sidecar is loaded.

An independent CDN has a separate edge address, origin address, TLS authority, CA
and ECH scope. In manifest v1 there is one `relay` per server, one outer name and
one outer CA pin. Substituting a new `relay` into all old endpoints would destroy
the CDN binding, and keeping the old endpoints would pin the earlier address and
bypass the rotation/network exceptions. A separately declared
`fronted_ech_authority` therefore also gets an explicit refusal. This cannot be
fixed by removing the check.

A private bridge additionally binds the authority, the path/enrollment_path and
the admission secret; a web-response binds the descriptor, the allowed ingress
IPs and the key; media binds the broker/media identities and the allowed
addresses. Moving the old secret to a new node does not follow from the signature
of the address list. The next signed schema is needed, with per-node carrier
declarations, locally imported private authorities and an update of all
consumers: provision, client, held adapters, server and the privileged network
owner. The change is not small, so r2 keeps a clear refusal. An old single-server
profile without an installed fleet keeps going through the earlier path; its
carrier behavior is not changed here.

## Storage by the owner and issuing by the server

`aegis-provision fleet --directory …` works in the existing owner key directory.
The command `init --manifest …` creates the separate `fleet-signing.pk8` and
`fleet-signing.pub`, signs the initial list and saves `own-fleet.json`.
`add --server … --expires-at-unix-secs …`, `remove --id … --expires-at-unix-secs …`
and `refresh --expires-at-unix-secs …` check the earlier signature, raise the
revision and re-sign the list. The last server, a duplicate, a foreign device CA,
an unknown id and a revision overflow are rejected. An expired list can be
extended offline with a higher revision; the client has no such allowance.

Changes are serialized by `.own-fleet.lock`, created without overwriting. If the
process crashes, the lock file stays: the owner removes it only after making sure
there are no more of their own operations with this directory. The key is read in
a limited and private way, and its bytes are not printed. `bind --profile-sha256 … --output …`
exports the binding for trusted delivery to a specific device profile. The input
JSON files of the owner CLI must also have private permissions.

The owner delivers only the signed `own-fleet.json` to each node, next to the
file `inner_tls.client_ca`. This is the exact path of issuing by the server; the
private list key is not needed by the nodes. The file belongs to the configuration
owner, has mode 0600 or root/service-group 0640 and does not allow group writes.
There is no automatic distribution and no transfer of the registry, permissions
and revocations between nodes in this slice. The policy and the device CA must be
agreed by the owner before the node is published.

## Fleet fallback envelope (04.12.2026)

### Usage and trust

When all known addresses are blocked or the earlier list has expired, the owner
passes a fresh envelope through a message, a letter or a file in the cloud. The
user copies the whole block or opens the received file himself. Network access to
the old nodes is not needed for the import. The Rust API and the CLI are
implemented; there are no buttons in the applications yet, and Kotlin and Swift
were not changed.

The envelope uses exactly the earlier `SignedManifest` and the earlier fleet
signing key. It does not contain a signing key for pinning new trust. The device
must already have a trusted installed fleet binding, linked to its invitation and
profile. In the current client this is the separate `fleet install` described
above: the old invitation format is not extended. The envelope cannot connect a
legacy device to a fleet for the first time, replace the binding or restore a
lost checkpoint.

### Format

`own_fleet::envelope` adds an ASCII armor with no new dependencies:

```text
-----BEGIN DATA PACKAGE-----
Version: 1
Expires: <UTC Unix seconds>
SHA256: <64 lowercase hex characters>

<lowercase hex of the exact signed JSON, 64 characters per line>
-----END DATA PACKAGE-----
```

The neutral `DATA PACKAGE` boundaries contain no project name or list purpose.
The old named boundaries are not accepted; the envelope must be issued again.
Only the boundaries change: the signature, the signed JSON and the earlier hex
record of the body are kept. There is no additional encoding, masking encryption
or steganography. The content stays open and allows determining the purpose of
the list.

The last body line may be shorter, but contains whole bytes. LF and CRLF are
allowed, the last newline is optional. Other letter text, quoting with `>`,
spaces in the body, unknown headers and several blocks are rejected. The input
limit is 136 KiB (`2 × 64 KiB + 8 KiB`), the decoded JSON limit is the earlier
64 KiB. SHA-256 is computed over the exact bytes of the signed JSON and detects
copying errors; trust comes only from the signature. `Expires` must match the
signed `expires_at_unix_secs`. The outer header does not extend the validity
period.

Inside are the fields of the signed list: the fleet identifier, the revision,
the issue/expiry time, the addresses, the TLS names and CA fingerprints, the node
identifiers, the owner's signature. There are no private keys, invitations,
device identifiers or authorities, PEM or new trusted keys in the envelope. The
revision is the generation of the list, not the generation of the device policy.
If a first-hop role is present, it is also kept under the signature. Exporting
such an envelope is allowed, but the current import through `envelope::prepare`
refuses before a server is chosen and before the state changes: the direct
transport does not execute a chain.

### Issuing and import

The owner first adds the new addresses with the ordinary `fleet add` command and
raises the revision. For an expired list, `fleet refresh` with a new expiry is
needed first. The export only packs the current verified list; it does not sign
it again, does not raise the revision and does not read the private key. The
public key is taken from the already existing `fleet-signing.pub`. The command
creates no new keys.

```sh
aegis-provision fleet --directory /absolute/private/owner issue-envelope --output /absolute/private/fleet-envelope.txt
# Without --output the envelope is printed to stdout.
aegis-provision fleet --directory /absolute/private/owner issue-envelope
```

The file is created without overwriting, with mode 0600; links and an existing
file are rejected. If stdout is saved by a shell redirect, the permissions are
set by the shell: set `umask 077` beforehand. Do not paste the envelope into a
public log or report.

```sh
aegis-client fleet --identity-dir /absolute/device import-envelope --input /absolute/download/fleet-envelope.txt
# Paste the whole block, then end stdin (Ctrl-D in a Unix terminal).
aegis-client fleet --identity-dir /absolute/device import-envelope
# Explicit stdin, for example when passing through a pipe.
aegis-client fleet --identity-dir /absolute/device import-envelope --input -
```

The file and stdin are read with one limit, without silent truncation; the file
must be a regular one, and a final symbolic link is rejected. The core parses the
armor and checks the checksum, the signature, the local trust, the signed
validity period and the checkpoint. Lowering the revision and a different list
under the earlier revision are forbidden. A repeat of the same list is allowed by
the earlier rules, but also checks the validity period and the clock. The old
list may be expired: the freshness restrictions apply to the new list, and the
stored checkpoint keeps forbidding rollback.

`envelope::prepare` returns a verified candidate without side effects.
`State::import_envelope` changes the snapshot only after all checks and resets
the old preferred id. The file-level `own_fleet::import_envelope`, under the
existing device lock and the directory Mutex, first saves the independent
checkpoint, then publishes the list, the checkpoint and the reset preference as
one private atomic file through sync/rename/directory sync. Only after a
successful publication does it return the first selected server of the new cycle.
An interruption between the publications keeps the rollback protection and leads
to a read refusal until the list is restored.
When the list is corrupted, signed by a foreign key, expired or of an old
revision, neither the state nor the binding is changed. The error message
distinguishes format, checksum, signature, trust, time and rollback. The time of
terminal input is taken after the paste is finished.

The import does not open a connection itself. The next connection uses the common
opener again and starts from the first node of the new list. Open streams are not
repeated. TLS, ECH, the policy window and the permissions of the network owner
keep their earlier restrictions; the envelope does not deliver a missing new CA.
In the installed wide/gateway, NE and Android, the restrictions of the previous
sections remain.

### Button and interception risk

In the future, the "Own fleet" section of the connection settings will have a
button "Paste New Addresses…", available without a network too. After all servers
are exhausted, the same button will appear on the error screen next to the
connection retry. The dialog accepts a paste or a file explicitly chosen by the
user. The shell passes the bytes to the Rust API and shows its result; the
cryptography stays in Rust. For NE/Android, the current binding/checkpoint must
first be captured from the held platform store and published atomically together
with the network generation. A direct file import from the provider does not
replace this step. Then a new connection cycle can be started; an automatic import
from the clipboard is not needed.

The armor does not encrypt the list. Whoever intercepts the message, letter, file
or clipboard learns the addresses of all nodes, their TLS names and the link
between them: a censor will be able to block the new addresses. The signature
prevents substitution, but not reading and delay. Pass the envelope over a
protected channel and restrict access to the file in the cloud. A rollback of the
whole disk and an unreliable clock remain the earlier limits of the protection.

### Usage, format and commands (EN)

Use a user-carried envelope when every known fleet address is blocked or the
old list has expired. The owner sends text through a protected message/email
channel or a restricted cloud file; the user explicitly pastes it or opens the
file. Import needs no connection to an old server. Rust API and CLI are prepared;
Kotlin/Swift and application buttons are unchanged.

The neutral `DATA PACKAGE` boundaries contain no project name or purpose.
Old identifying boundaries are rejected; issue a new envelope. Signed JSON,
signature and existing hex body representation stay unchanged. There is no added
encoding, encryption camouflage or steganography; the contents remain readable.

The format above wraps the exact existing `SignedManifest` in lowercase hex
armor, with 64 characters per body line, format version 1, the signed Unix expiry
and SHA-256 of the exact signed JSON. LF/CRLF and an optional final newline are
accepted. Quoted mail, surrounding prose, whitespace, unknown headers and multiple
blocks are rejected. Input is bounded to 136 KiB, decoded JSON to 64 KiB.
Checksum detects copy damage; only the existing pinned fleet-owner signature
provides authenticity. Header expiry must equal the signed expiry.

The envelope contains fleet addresses and connection metadata, revision, validity
and the owner signature. It contains no device credentials, invitations, PEM,
private keys or trust replacement key. Existing fleet trust bound to the admitted
device profile is required. Legacy devices must first receive the separate trusted
binding described above; importing an envelope cannot create trust or recover a
missing checkpoint.

Add new addresses or refresh an expired list with the existing owner commands
first. `aegis-provision fleet --directory /absolute/private/owner issue-envelope`
writes armor to stdout; append `--output /absolute/private/fleet-envelope.txt`
to create a new 0600 file without overwrite. Export checks the existing public
key and list, never reads the signing private key and never changes the revision.
Use `umask 077` before shell redirection.

Run `aegis-client fleet --identity-dir /absolute/device import-envelope --input
/absolute/download/fleet-envelope.txt` as one command to import a file. Omit
`--input`, or use `--input -`, to read/paste from stdin. Complete a terminal paste
with Ctrl-D. File and stdin share one size bound; symlinks and non-regular input
files are rejected. CLI success means publication succeeded, not a network probe.

Core admission checks armor, checksum, signature, pinned trust, validity and the
retained checkpoint. Lower revisions and changed content at the same revision
are rejected; an identical current revision may be re-imported. An expired old
list can be replaced without discarding its checkpoint. Rejection preserves state
and trust. Under the identity lock and a per-directory process mutex, the client
first persists a separate private checkpoint, then atomically publishes the
manifest/checkpoint/reset preference record and returns the selected first server.
A lost manifest cannot reset the retained revision during a repeated install.
An interrupted generation publication fails closed; the retained binding and
checkpoint must be preserved during recovery. The next connection starts a fresh shared opener cycle; established
streams are not replayed. TLS, ECH, CA availability, policy windows and privileged
network-owner limits still apply.

A future “Paste new addresses” button belongs in fleet connection settings and
on the all-servers-unavailable screen, alongside retry. It accepts explicit paste
or file selection and calls Rust. Held platforms must commit their trusted Store
and network generation before activating a candidate. There is no automatic
clipboard, mailbox or cloud reader in this change.

Armor provides no confidentiality. An interceptor learns all fleet addresses,
TLS names and their relationship and may block them. Use a protected delivery
channel and restrict cloud-file access. Disk/clock rollback protection and
platform integration retain the limits described earlier.

### Prepared validation

Two separate pairs of RED→GREEN commits were added: core/snapshot and disk/CLI.
RED and GREEN were not executed: linux-builder and mac-builder are switched off. The short
local formatting checks are not compilation. After linux-builder is switched on, the
exact commands below are needed from the head of this branch, under an ordinary
user:

```sh
~/.cargo/bin/cargo test --locked -p aegis-core --lib own_fleet::
~/.cargo/bin/cargo test --locked -p aegis-client --lib own_fleet::
~/.cargo/bin/cargo test --locked -p aegis-client --bin aegis-client relay::fleet::
~/.cargo/bin/cargo test --locked -p aegis-provision --lib fleet
~/.cargo/bin/cargo test --locked -p aegis-provision --bin aegis-provision fleet_cli::
~/.cargo/bin/cargo clippy --locked --keep-going --workspace --all-targets --all-features -- -D warnings
~/.cargo/bin/cargo test --locked --workspace --all-features --no-fail-fast -- --test-threads=1
python3 -I -B scripts/qa/check-source-size-ratchet.py
python3 -I -B scripts/qa/check-runtime-python-ratchet.py
```

All executable `rust` steps from `.github/workflows/ci.yml` also remain, and the
live scenario: block all old addresses, issue a higher revision, import through
stdin and through a file, connect to the new node, restart the client, repeat the
refusals on substitution/expiry/rollback. Do not run these on the owner's Mac. To
reproduce RED, use separate shared clones of the corresponding test commits; the
branch history is not rewritten. The detailed pairs and the commands for handing
over to an allowed host are in the private task handoff record.

These are prepared tests, not executed results. Build hosts are powered off.
Run the commands above on an allowed host, followed by every executable CI Rust
step and the blocked-old-address live recovery scenario. Existing platform
integration gaps remain outside this fallback-envelope change.

## Executability of direct client updates (04.12.2026)

The direct client rejects the whole list that contains a first-hop role, even if
direct servers remain in it. Skipping the first hop would silently allow choosing
its direct exit and change the connection method set by the owner. As long as the
chain transport is not implemented, keeping the earlier working generation is
more predictable than such a change. For a direct client, the owner issues a list
with direct roles only. The refusal comes with a warning without addresses.

`Fleet::require_direct_topology` is the common check for `Fleet::attempts`, the
network inventory and `State::install`/`State::update`; the envelope import goes
through the same `attempts`. The `fleet update` command and the network update use
`State::update`. The check runs before the fields are changed and before both
files are published. A refusal does not change the list, the preference or the
checkpoint and does not burn the revision.

The prepared tests check both behaviors: the refusal of a mixed list in the
direct cycle and in the import, and the preservation of the working direct
generation after an update refusal in memory, on disk and through the CLI. A
supported document of the same new revision is accepted after the refusal. The
tests were not executed: the build stands are switched off.

## Writing the fleet from asynchronous sessions (04.12.2026)

After inner authentication, the success flag is set before waiting for the write.
The session calls `remember_async`, the update calls `update_async`: reading,
checking, waiting for the mutex and publishing with `sync` are done entirely in
`spawn_blocking`. A retry of a failed preference write uses the same path. A write
error gives a warning and does not cancel the accepted authentication. The wait
can be cancelled by a timer; an already started `spawn_blocking` operation keeps
working under the same lock. The cancellation does not allow repeating the request
through another server after authentication.

Remembering takes the directory lock before reading the current generation and
choosing the node. If the preference already matches, the signature, the time,
the node membership and the file permissions are checked, but both files stay
unwritten. The stored checkpoint time is not raised on such a repeat. When the
node changes, the earlier two publications are kept: the checkpoint before the
state. The explicit update commands still save the accepted checkpoint, even if
the preference did not change.

The file command of the CLI from an asynchronous entry point is also called
entirely through `spawn_blocking`, including the explicit `fleet update`. The
synchronous entry stays for calling code without a runtime and for module checks.

Three checks on a `current_thread` runtime are prepared: two preference writes
after authentication, two network updates and two file commands wait for the busy
directory mutex. The timer must release the lock before the independent watchdog.
A separate check compares the bytes and the inode of both files after a repeated
success of the same node and checks the refusal on expiry and on clock rollback.
These Rust tests have not been executed yet.

## What is not connected yet

The privileged socket and route exceptions of wide/gateway still pin the earlier
bundle addresses. New exceptions must not be issued from the mutable worker state
alone: a separate trusted import into the network-permission owner and a check of
its lifecycle are needed. The macOS Network Extension and Android have separate
opener/identity paths; calls of the new fleet cycle have not been added there yet.
Rotation is therefore not declared ready in the full installed product. For the
direct SOCKS path of the executable client, the connection code is written, but
has not yet passed compilation and live checks.

In r2 the common cycle sits in `aegis-core::own_fleet::opener`, and the CLI
already calls it. `AttemptEvidence` records inner authentication and forbids
moving to another server even when the adapter classifies a late transport error
wrongly. `HeldFleet::updated` creates only a verified candidate: it must not be
published as current without its own Store commit and network generation.
`HeldTransport` gets the beforehand held entries of the corresponding server;
opening the worker directory paths in NE instead of them is not allowed.

The order of `network::replace` is: close and drain the old generation, replace
the routes, replace the firewall, save the generation, check the time, open. An
error after closing does not trigger a "cleanup" that opens the old exit. The rule
table must be replaced by one native transaction, and the kernel block covers the
sequential route changes. The common code does not perform these operations. The
real owner must provide its own lock, unforgeable trust, a monotonic checkpoint,
readback and blocking after a crash/at start.
Before `open` it must revoke the old sockets and not accept grants of another
generation. A single atomic rename of the worker file is not enough for this.

On Linux, the connection points are `scripts/lib/aegis_gateway_control.py::egress_pins`,
the check/render in `aegis_gateway_egress.py`, the root guard and the F20 capture
owner/grant. The new owner code must be Rust; the existing Python allows only a
thin call. In the gateway, the H2 pins include all relay and issuer tuples of the
current fleet, instead of the limit of two bundle tuples; the LAN/management
restrictions are kept. F20 must receive the current literal IPv6 excludes and give
the worker a grant for exactly this generation, and not inherit the old
`--exclude-v6` from the unit. These changes are not made in r2, and the common
trait is not passed off as their implementation.

For macOS, a trusted import of the binding/state under the App Group owner and a
held capture of the CA/state are needed first. Then `BoundRelayPolicy` and the
runtime binding must accept the signed fleet generation together with the
original bundle digest; `PreparedCryptoInputs` prepares all nodes from held PEM,
the provider chooses the server by the common opener, and the filter/runtime/route
leases cover all allowed tuples of the generation. The list should be changed
with the packet bridge closed, with the old services revoked and the checkpoint
kept. A simple call of the file-level `project` from the provider would violate
the held-key model and is not used.

In the separate Android branch, JNI implements `SocketProtector` as a thin call of
`VpnService.protect(fd)` that refuses on false/exception. Each TCP/QUIC, control
and refresh socket is created through `android::new_socket` before connect/send;
further pool sockets are protected too. Protection, trust and authorization give a
terminal refusal; only a transport failure before authentication allows the next
server through the common opener. The key/CA and the list are captured in
`HeldFleet`, and success is saved at inner authentication. On a VpnService
update/stop, the lease is revoked and the old opener is cancelled. JNI/Kotlin were
not changed here.

What remains are the tests of the full import, restart, device revocation, all
addresses unavailable, a real control exchange and list expiry on Linux, macOS and
Android. Not included: transfer of the registry and secrets, rotation of the
discovery key/device CA, P2P, a whitelisted first hop, bypassing all blocked
addresses, migration of open streams, background update and delivery of PEM from
the network.

## Checks of the first slice

The offline tests in `own_fleet/tests.rs` cover the signature and field
substitution, the validity period limits, a foreign fleet/CA,
rollback/equivocation, the canonical format and limits, address rotation,
selection/exhaustion/terminal refusals and a single legacy server. Running them
needs an available build host. The minimal run:
`cargo test --locked -p aegis-core --lib own_fleet::`; then the `rust` steps from
CI, including workspace clippy with all targets/features and `-D warnings`.


## Connection checks of 03.12

The tests and the implementation are separated by commits: state, private
publication, wire framing, issuing by the server, CA projection, the rotation
cycle and the re-signing commands. Separate regressions pin the loss of the list
without returning to legacy and the ban on changing the carrier after
authentication. These are prepared RED→GREEN pairs: the execution of both states
is deferred, and a GREEN result is not claimed. Short formatting and TOML syntax
checks were executed locally; the full ratchet, cargo, gradle and the CI checks
were not run here.

After the build host is switched on, at least the following are needed:

```sh
cargo test --locked -p aegis-core --lib own_fleet::
cargo test --locked -p aegis-core --lib secure_channel::policy_ack
cargo test --locked -p aegis-client --lib own_fleet::
cargo test --locked -p aegis-client --bin aegis-client relay::fleet::
cargo test --locked -p aegis-server --lib own_fleet::
cargo test --locked -p aegis-provision --lib fleet
cargo clippy --keep-going --workspace --all-targets --all-features -- -D warnings
```

Then all executable steps of the `rust` job from `.github/workflows/ci.yml`, the
full source-size/runtime-Python ratchets and the checks of the old invitations
are needed. The privileged and platform checks run only on allowed stands. The
list issuing scenario is now prepared in a separate stand document and in shell
steps; it still has to be executed. The module scenario with a substituted
transport does not replace it.

### r2 checks that must be executed

The test and implementation commits are separated. RED/GREEN denotes a prepared
sequence of changes, not an executed result. A short rustfmt and a shell syntax
check do not replace compilation or these tests:

```sh
cargo test --locked -p aegis-core --lib own_fleet::
cargo test --locked -p aegis-client --lib own_fleet::
cargo test --locked -p aegis-client --bin aegis-client relay::fleet::
bash scripts/qa/test-own-fleet-e2e.sh
cargo test --locked --manifest-path tools/macos/aegis-network-extension/Cargo.toml --features client-engine --lib
cargo clippy --locked --keep-going --workspace --all-targets --all-features -- -D warnings
```

After them, all executable `rust` steps from CI, both unchanged ratchets, the
macOS apple/enrolled-quic build and the checks of the separate Android branch are
needed. Cargo/rustc, the shell suite, the full ratchets, CI and guests were not
run locally here. The next executor must start with these checks on an allowed
host, then finish the real Linux/macOS owners before the live E2E.

## macOS source-level connection of 04.12.2026

The user host and the root provider have different App Group containers. In each,
a private directory `own-fleet` is created with the files `trust.json`,
`state.json` and a separate `success.json` for the preference. The files have
mode 0600, the directory 0700. Writing goes through a new inode, fsync, an atomic
rename and a directory fsync, with a check of the bytes read back. All operations
are done through held descriptors without following symlinks. Foreign paths and
addresses do not get into the diagnostic strings.

The first binding comes only with an explicit local import by the owner. The new
XPC verb `fleet` uses the earlier peer signature pinning, the console-admin check
and a one-time fresh Authorization Services approval. The provider compares the
binding with the digest of the held bundle and the device CA, and checks the
signature, the time, the checkpoint, the roles and the whole template of the
generation before publication. A repeated installation over an existing trust is
forbidden. Loss of the state with a kept trust does not return to legacy. An error
of the initial publication between the trust and the state needs separate
recovery by the owner; there is no automatic trust reset here. Protection against
a full disk rollback stays the same.

An update is allowed only after the network guard is lifted and the exclusive tree
gate is obtained. The held capture additionally holds the shared flock of the
generation until the end of the session. Therefore a list change cannot replace
the entries of a live session, get between its network permissions and keys or
interfere with re-creation while the tunnel settings are still installed. The next
connection creates a new capture. The new list is also checked at each subsequent
identity check, including expiry and clock rollback.

`ProviderFleet` prepares all nodes in advance from the held CA, certificate and
key. `PreparedFleet::open` chooses the server by the common Rust opener. Only a
typed transport failure before inner authentication allows the next node;
certificate, ECH, trust and authorization refusals are terminal. The fact of inner
TLS is recorded before shaping and PolicyAck, and a late error does not allow a
repeat through another server. The preference is published separately before the
packet bridge starts; an error of this write does not cancel the authentication
that took place. Physical sockets are still bound to the interface. The filter
receives all relay tuples of the generation, and the stored manager intent and the
original bundle digest remain part of the binding.

This path accepts direct roles and TCP carriers from the common allowed template.
All nodes must use the already held outer/inner CAs. Separate CAs, independent CDN
endpoints, private bridge/web/media declarations, chains and QUIC are rejected in
the new fleet path before publication. Legacy profiles keep using the earlier
provider path. Automatic change of the enrollment authority, replication of the
device registry and a network background refresh are not added here.

The item "Paste New Addresses…" reads the clipboard only after an explicit press of
"Paste"; next to it there is a file choice. "Update Server List…" accepts a file of
the signed list. For the first import, the owner may pass JSON with two fields,
`binding` and `manifest`: the first holds the separately received binding, the
second the `SignedManifest` object. The menu does not take trust from the backup
envelope. The strings of English, Russian and Spanish are in `menu_l10n::fleet`.

The following are available for an explicit host call:

```sh
Aegis --fleet-install TRUST.json MANIFEST.json
Aegis --fleet-update MANIFEST.json
Aegis --fleet-envelope ENVELOPE.txt
```

The file content is not passed in argv. The provider confirms the digest of the
published state; the host saves its own copy only after comparing with this
readback. If the host sync fails, the provider may already have accepted the list:
this is a separate failure, which allows repeating the same signed document.

The Brain salt was also moved to the App Group; the device and the boundaries are
described in the [network memory document](brain-network-memory.md). Checks are
prepared for private atomic writing, restart, a missing state, substitution,
generation holding, preparation of all roots, a real TLS rotation from a closed
first address and the ban on repeating after inner authentication. Their execution
and clippy relate only to the head named in the receipt; this section by itself
does not confirm the installed product.

### Android: backup envelope and common server selection (04.12.2026)

In the Android branch, the shell opens "Paste New Addresses" from the settings.
The full text of the envelope can be pasted, or a document can be opened through
the system file picker. JNI passes a bounded byte array; the check and the
publication are done by the common Rust client under the Store lock. The envelope
does not create new trust: the fleet binding must be installed separately by the
owner next to the already accepted profile. When there is no binding, the screen
says so. The errors do not reveal the content of the envelope and do not replace
the accepted list.

Android uses the common `relay::fleet` and `aegis-core::own_fleet::opener` for
traffic and PolicyAck. The inner TLS loader keeps the Android Keystore. TCP and
both QUIC paths create sockets through `own_fleet::android::new_socket` with the
active process-wide protect hook before connect/send. A protection failure is
terminal, including the case when it is wrapped in a transport error. After the
import, new attempts read the published list; existing connections keep the
earlier list and are not replayed on another server. The import itself does not
start the VPN. A network reply does not replace the keys and trust.

On the main screen, the status, the full hint and the background-work block are in
one scrollable flow. The long explanation of a certificate refusal is not limited
by the remaining height of the central block.
