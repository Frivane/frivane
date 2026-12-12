# Signed minimum for the inner key exchange

[English](inner-kx-floor.md) · [Русский](inner-kx-floor.ru.md)

The document, the CA check, the durable revision memory and the guard for inner
TLS entrances are extended by [custody and delivery](inner-kx-floor-custody.md).
By default no path is set, so X25519MLKEM768 and X25519 keep working. This work
does not release or install a strict minimum in the running fleet.

The `KxFloor` document lives in `aegis-core::secure_channel::kx_floor`,
available with the `device-enrollment` feature. The JSON contains only the
fields `schema`, `version`, `revision`, `minimum`, `not_before_unix_secs`,
`not_after_unix_secs`, `ca_sha256`, `signature`. The schema is
`aegis_inner_kx_floor_v1`, the version is 1, the revision is a nonzero u64.
Parsing is limited to 4096 bytes. Unknown and repeated fields and data after
the JSON are rejected. Whitespace around the JSON is allowed.

The signature covers `AEGIS-INNER-KX-FLOOR-V1\0`, the version as u8, the
revision as u64, the minimum as u8, the two time bounds as u64 and the 32 bytes
of the CA fingerprint, in exactly this order. Fixed-width numbers use big
endian byte order. The fingerprint is SHA-256 over the original PEM bytes of
the pinned CA, as in `CaTransition`. The signature is written as lowercase hex.
The existing device CA key types Ed25519 and ECDSA P-256 SHA-256 are
supported; the CA certificate selects the algorithm. The CA key match is
checked at signing time.

Minimum `0` allows only X25519MLKEM768 and X25519; minimum `1` allows only
X25519MLKEM768. Other groups, no negotiated group, and unknown minimum values
and versions are rejected. Expiry and errors never turn into minimum `0`.

Without the `kx_floor` field, the constructors create TLS objects with no path
to the minimum. The owner of the object turns it on before use:

- `secure_channel::Client::with_kx_floor_path(path)`;
- `secure_channel::Server::with_kx_floor_path(path)`;
- `enrollment_tls::Client::with_kx_floor_path(path)`;
- `enrollment_tls::Authority::with_kx_floor_path(path, pinned_device_ca_pem)`.

The first three use the same snapshot of CA bytes that was loaded for TLS.
This also applies to clients built from captured PEM and with an external
signer. The CA path is not read again at handshake time. The bootstrap
authority has no store of client CAs, so its owner passes the already pinned
device CA explicitly; peer data is not suitable for this. Enabling the
authority a second time is rejected, so that the CA pin is not lost.

The shared `kx_floor::KxFloorGate` is available for standalone connectors:
`pinned(ca_pem).with_path(path)`, then `check(common_state)` before the first
application read or write. The macOS `EnrollmentAuthority` uses it in the
shared `renewal_tls::Client` for renewal and for the first enrollment of a
host, before reading the challenge and writing the request. The minimum is
checked against the snapshot of `device-ca.pem` from the held set, separately
from the inner TLS roots. The internal opt-in
`from_held_with_floor(..., Some(path))` receives the path from the owner of the
object; the older `from_held` additionally reads an explicitly set pair from
the private identity sidecar. Service settings and delivery staging are
described separately.

On every new completed handshake, the configured file is read through a
separate bounded reader with a custody check. An unreadable, missing, unusual
or invalid file closes the entrance before the stream, lease or CSR Session.
The check does not change the group offer, does not repeat the handshake and
does not turn on TLS resumption.

The `floor.json` path uses separate durable files `floor.json.state` and
`floor.json.state.lock`. An explicit `FloorPaths` pair lets the mark be stored
apart from the replaceable profile directory. The state keeps the accepted
revision, the SHA-256 of the canonical transcript without the signature, the
signed facts, the previous admission for the staging time, the maximum observed
time and the activation observation. A lower revision and a different
transcript of the same revision are rejected after a restart in the same way as
inside the process. The allowed rollback is a newer valid revision with minimum
`0`.

A future valid document is accepted as a high-water mark. Until the first
observation of `now >= not_before`, the previously accepted admission applies
in its own window; without a previous admission the entrance is closed. After
the activation of byte `1` is observed, a smaller `now` does not bring X25519
back. An observed expiry is also not undone by turning the clock back. After a
mistaken jump forward, a long denial is possible; recovery needs a newer valid
revision with a window relative to the stored time.

A newer revision with byte `0` takes effect only after the document is
successfully read and checked in the current call and with its own
`now >= not_before`. The stored maximum time does not activate `0`. The earlier
byte `1` stays in the state even after admission of `0`: when the clock is
earlier than `not_before`, it applies again, including after a restart. A
denial because of an observed expiry is still kept.

A stable lock serializes independent objects and processes. A busy lock closes
the current entrance. The state is checked and committed before the decision is
returned: temporary file, fsync, atomic replace and fsync of the directory on
Unix; the existing protected helper with write-through on Windows. Unix files
belong to the current UID, have closed permissions and a single hard link;
symbolic links are rejected. A read, write or sync error, corrupted state, and
the state disappearing while the lock remains are all a denial. If reading the
document fails, the admission state is not written. The exception is a
restrictive observation of facts that were already checked: a latch of `1` that
has occurred, or the expiry of the current or previous document. This record
keeps the denial after a restart and does not activate `0`.

The owner must keep the state and the lock in a protected permanent directory
across updates and restarts, separate from the replaceable document. Renaming
the path and deleting both files are not a rollback protocol: a new path
creates a new trust scope. Protection against a directory owner who can replace
the durable state itself requires external protected storage and is not claimed
here. A first-read error or a crash during first initialization can leave the
lock without a state; this is a closed denial and needs recovery by the owner.
Shared custody and delivery of the document, and the service configuration
fields and invitations, belong to the next two PQ-02 rows and are not
implemented here.

An old binary with only X25519 loses access to a peer with byte `1`. A new
binary with the path not set still finishes a hybrid session with that peer,
but also keeps accepting classical key exchange. It remains a live downgrade
point until the path is turned on; there is no automatic isolation of such a
node.
