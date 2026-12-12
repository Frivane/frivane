# Custody and delivery of the inner TLS minimum

[English](inner-kx-floor-custody.md) · [Русский](inner-kx-floor-custody.ru.md)

The default minimum stays `0`. Without configuration, the previous admission of
X25519MLKEM768 and X25519 is kept. This implementation does not change the
provider, outer mimicry, DTLS, certificate signatures or the installed fleet
configurations.

## Explicit paths

`secure_channel::kx_floor_paths::FloorPaths` holds `document` and `state`. The
lock is at the `state` path with the suffix `.lock`. The mark and the lock must
stay in a permanent protected directory across updates of the document and the
profile. Deleting them, changing the path or changing the configuration by the
owner is not a rollback protocol.

On a relay the pair is set in `[transport.inner_tls.kx_floor]`, on a device in
`[relay.inner_tls.kx_floor]`:

```toml
[relay.inner_tls.kx_floor]
document = "/etc/aegis/current-profile/inner-kx-floor.json"
state = "/var/lib/aegis-identity/inner-kx-floor.state"
```

The authority accepts the same `[kx_floor]` table at the top level of its
configuration. Its CA comes from `issuer.ca_cert`, not from the device request.
The client and the relay use the snapshot of the inner TLS CA that is already
loaded. Relative paths in the client and relay configuration are resolved
against the configuration file. For the authority, set absolute paths, as for
its other files. An incomplete pair, an empty path, and a document that
coincides with the mark or the lock are rejected. A build without
`device-enrollment` rejects a configured pair instead of quietly turning the
check off.

Owners of standalone connectors can pass the pair through
`with_kx_floor_paths` or `KxFloorGate::configured`. The older
`with_kx_floor_path` keeps API compatibility and puts the mark next to the
document. The CLI redeem and renewal, and the macOS connectors built from the
held set, read a shared optional private `identity/kx-floor-paths.json` with
the fields `document` and `state`. A missing sidecar means the path is not set.
A broken existing sidecar closes the construction of the connector. This
applies to data TLS, renewal and the first enrollment of a host. Runtime
enrollment receives the explicit pair `relay.inner_tls.kx_floor`; without it,
the same sidecar is used. The shared function `kx_floor_local::device_paths`
selects the pair. The public bundle does not contain this local sidecar. The
first redeem by an invite v1 without a pair keeps the previous behavior.

With a configured path, any failure to read, check, lock or commit the mark
closes the handshake before the stream, lease or CSR Session is returned. The
failure does not turn a configured path into one that is not set. The state is
committed before admission. The rules for the clock, the latches and the
allowed rollback from the [document description](inner-kx-floor.md) are kept.

## File boundaries

On Unix, the document belongs to root or to the effective user of the service,
has mode exactly `0600` or `0644`, and a single hard link. The mark and the
lock belong to the writer and have mode exactly `0600`. Checks are made on the
open descriptor. Symbolic links, extra hard links, a foreign owner, an unusual
file type and an invalid mode all give a denial. The trusted directory
hierarchy is also checked. On macOS, the system `/var` and `/tmp` are first
mapped to `/private/var` and `/private/tmp`; links of the application are not
resolved.

Writing the mark uses a new private temporary file in the same directory, a
file sync, an atomic rename and a directory sync. The lock is stable and is not
replaced. Windows uses the existing DACL checks, a denial for reparse handles
and the helper for atomic private writes. This implementation must be checked
on Windows separately; a Unix run does not replace that.

## Delivery and acceptance of the successor

`kx_floor_delivery::Delivery` holds a separate minimum document, the original
digest of the four public members and the existing `ProfileTransition` of the
same CA. The message schema is `aegis_inner_kx_floor_delivery_v1`, the limit is
12 KiB. The transition must sign the exact digest of the successor and match
the previously accepted digest. A browser ID transition is not permitted by
this message.

The successor digest is SHA-256 over the domain
`AEGIS-INNER-KX-FLOOR-PROFILE-V1\0`, the raw 32 bytes of the original digest,
the length of the canonical JSON of the document (u64 big endian) and the JSON
bytes themselves. Without `inner-kx-floor.json`, the loader returns the
previous digest of the four members. The presence of the file requires a
correct signature of the pinned device CA. The JSON bytes of bundle v3/v4/v5
and their schemas do not change.

Delivery only prepares a separate candidate directory. It checks the signed
document and the accepted revision, but does not change the current document,
the mark or the protected profile pin. The directory of the active document is
forbidden as a staging destination. `inner-kx-floor.json`,
`profile-transition.json` and `inner-kx-floor.json.delivery` are written into
the candidate. The owner copies the four public members into the candidate
directory without changing their bytes. Partial staging can leave an unusable
candidate; the active profile is not replaced in that case.

The regular due renewal still checks the authenticated receipt of the
predecessor and reads the full candidate digest again before changing the
protected pin. Until then, the old profile keeps its digest and admission.
After the successor is accepted, the owner selects its file in the TLS
configuration, keeping the previous durable mark path. The first guard of the
new profile commits the accepted revision before admission. Preparing a
candidate does not by itself mean its acceptance, a service switch or raising
the minimum.

The authority and the relay use the existing pinned SSH transport for policy
publication: the same key restrictions, known_hosts, timeout and child process
ownership. The separate fixed command is `aegis-inner-kx-floor-v1`. An
arbitrary SSH command is not accepted. To keep the old policy publication on
the same pinned key, the forced command can be explicitly configured as
`kx-floor export` with the additional `--policy-registry` and the previous
registry path. Then exactly two original SSH commands are allowed: the old
`aegis-device-policy-v1` and the new minimum command. For the old command, the
old exporter is called without reading the minimum configuration. Arguments,
suffixes and any other commands are rejected. Without this option, the exporter
accepts only the minimum command. Installed keys and forced commands are not
rewritten automatically.

Server operator commands:

```text
aegis-server kx-floor publish --config custody.json --delivery publication.json
aegis-server kx-floor export --config custody.json --forced-ssh
aegis-server kx-floor sync --config custody.json --transport-config policy-ssh.json
```

The private `custody.json` contains `paths` with the pair of active paths,
`candidate_directory`, `device_ca`, `base_profile_sha256` and
`current_profile_sha256`. The owner creates the directories in advance. The SSH
configuration keeps the previous schema `aegis_device_policy_ssh_v1` and its
pins. The new commands do not sign the document and do not choose the minimum
value.

The device requests the file with a separate operation `inner_kx_floor` inside
the already authenticated control channel. The relay first passes the TLS guard
and checks the live dynamic lease, then returns only its own configured file. A
static pin without a current policy is not enough. The reply contains the nonce
of the request. No target is opened for this request. The ordinary
`OpenRequest` and `PolicyAck` get no new fields or extra bytes.

```text
aegis-client kx-floor-sync --config client.toml --custody custody.json
```

The command checks that the CA matches the channel and that the active paths
are consistent. It reports `candidate_only` and the candidate digest.
Acceptance of the receipt, switching the paths and restarting the services are
done in the existing order of the profile update. There is no automatic
fallback to a path that is not set. An old relay may refuse the new operation;
the ordinary traffic of a new client with a path not set stays compatible with
it. An old client does not send the new operation and keeps working with a new
relay while the path is not set.

## New devices

The writer of existing invitations keeps issuing canonical v1. The explicit
command `aegis-client kx-floor-invite` creates the schema
`aegis_device_invite_v2` only for a new device. It accepts `--invitation` with
the previous canonical v1, `--floor` with the signed document, and a new
`--output`. A separate `inner-kx-floor.json` is placed next to the output.

V2 keeps the four unchanged public members, the device ID and the one-time
token, and adds the SHA-256 of the canonical minimum file and the digest of the
successor profile. The first redeem checks the CA signature, both digests, the
exact device ID, the canonical JSON and the separate file. Renewal does not
accept an invitation. Old v1 invitations keep passing the previous parser. UIs
that so far read only v1 keep using v1; the new format is available through the
explicit CLI entry. This is not an automatic migration of an already installed
device.
