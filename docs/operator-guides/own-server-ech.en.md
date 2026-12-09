# ECH on your own TCP server

[Русский](own-server-ech.ru.md) · [Español](own-server-ech.es.md).

Server ECH requires explicit configuration and the `server-ech` build feature.
It covers the main `listen` TCP socket: TLS 1.3, ALPN `h2` or `http/1.1`,
followed by the existing session handler, device admission and limits.
UDP/QUIC and separate enrollment/carrier/SFU listeners retain their own TLS
settings and do not gain server ECH through this adapter.

## Prepare two TLS identities

```sh
cargo build --locked --release -p aegis-server -p aegis-provision --features server-ech
```

The server uses the vendored AWS-LC SSL stack for real ECH decryption; GREASE
does not count as acceptance. HPKE uses X25519/HKDF-SHA256. AWS-LC's
`SSL_marshal_ech_config` supplies the advertised cipher suites.

Use two independently trusted certificate chains and separate private keys:

- The inner certificate covers `relay.example`. Set it through the existing
  `cert` and `key` fields. It is sent only after ECH acceptance.
- The public certificate covers `cover.example`. Set it through
  `transport.ech.public_cert` and `transport.ech.public_key`. Its SAN must
  contain only `public_name`; its CN must be absent or equal to `public_name`.
  Keep private names out of the entire public certificate and its chain.
  A shared inner/public leaf is rejected before the handshake starts.

The AWS-LC certificate selection callback checks `SSL_ech_accepted` before
sending Certificate. Connections without ECH or with rejected/stale ECH get
only the public identity. The inner certificate is never a fallback.
Authenticated ECH retry requires the client to trust the public chain and
verify `public_name`. Verify both trust chains before issuing a pin.

Both TLS keys must be unencrypted PKCS#8 PEM, held in private files. On Unix,
HPKE keys use mode `0600`; the directory and its ancestors must belong to the
operator or root and forbid writes by others. Use an existing private directory
accessible to the service account. Key mutations refuse platforms without
Unix permission enforcement. Keep secrets and real names out of reports,
inline command arguments and logs.

## Issue and enable

Run locally on the server as the key file's owner:

```sh
aegis-provision ech issue --key-file /var/lib/aegis/ech/keys.json --public-name cover.example
aegis-provision ech show --key-file /var/lib/aegis/ech/keys.json
```

`issue` validates the DNS name and builds ECHConfigList before writing.
Numeric final components such as `cover.123`, `cover.0x123` and `cover.0x`
are rejected without creating the final file. It writes the complete generation
into a temporary `0600` inode in the destination directory, fsyncs the file,
atomically publishes without replacing any existing path, and fsyncs the
directory. Interrupted writes leave no partial final file. Existing files and
symlinks are never replaced. A crash may leave a private temporary file;
that file is also secret.

The output is only `{"ech_config_list":"<base64 ECHConfigList>"}`. `show`
exports the current public list from the file used by the listener. The
persistent `keys.ech-lock` sidecar serializes writers; do not remove it while
administrative tools are running. `keys.json` and its backups are private.
The `.ech-lock` extension, the `.ech-lock` dotfile and the `.ech-tmp-` prefix
are reserved for locks and temporary files. `issue` and `rotate` reject
these leaf names before filesystem access, ignoring ASCII case. The path
must end in a file name without a trailing separator or `.` component.
Leaf names must use ASCII so filesystem Unicode normalization cannot alias
service names; parent directory names may contain Unicode. Both writers use
one path preparation routine. A directory, symlink, unsafe permissions or a
foreign owner at the destination or lock is rejected before creating service
files. `issue` requires an absent destination; `rotate` requires an operator-owned
regular file with mode `0600` and one hard link. Service files require the same
permissions and link count. The directory is pinned by an open descriptor;
key, lock and temporary-file operations use that descriptor without following
symlinks. Write failures clean up service files created by that operation;
an existing lock is retained. New locks contain a service marker; empty locks
from earlier releases remain compatible.

Add to the server configuration, alongside the existing inner `cert`/`key`:

```toml
[transport.ech]
key_file = "/var/lib/aegis/ech/keys.json"
public_name = "cover.example"
public_cert = "/var/lib/aegis/tls/public.pem"
public_key = "/var/lib/aegis/tls/public.key"
```

Restart normally. Explicit ECH settings in a build without `server-ech` fail
before the main TCP port opens. Missing, invalid or insecurely accessible
keys also fail. Application data reaches the session handler only when
`SSL_ech_accepted == 1`. An outer handshake can authenticate retry configs but
cannot access sessions or devices. Device admission is still a separate,
mandatory setting; ECH itself does not restrict proxy access.

Include the public `ech_config_list` in an issued device profile and its
existing digest. The utility prints a fragment; it does not re-sign profiles,
invitations or bundles. Migrate existing profile digests through the supported
procedure rather than editing them on clients. Explicit local client settings:

```toml
[relay]
server_name = "relay.example"
ech_config_list_base64 = "<base64 ECHConfigList>"
```

A pin makes ECH mandatory. Frivane's Chrome/AWS-LC backend needs
`chrome-like-tls`; Rustls also supports the pin. CA, name, ALPN and inner device
mTLS checks remain enabled. Use H2 and TCP carriers for the TCP pilot; do not
advertise server QUIC ECH.

Optional publication in your own DNS zone:

```text
relay.example. IN HTTPS 1 . alpn="h2" ech=<base64 ECHConfigList>
```

The utility does not change DNS or add automatic discovery. Deliver the initial
explicit pin through a trusted channel. The server IP and outer SNI remain
observable.

## Publication and crash recovery

Concurrent writes to the key directory by another process of the same user
are outside the threat model: that process can already replace the key. Do not
run other writers during `issue`/`rotate`. The key directory must not be writable
by group or others; ownership and directory permission checks remain mandatory.
Symlink and hard-link rejection remains in place.

New keys and locks use one atomic no-replace rename: `renameatx_np(RENAME_EXCL)`
on macOS and `renameat2(RENAME_NOREPLACE)` on Linux. There is no two-link fallback.
Operations use the pinned directory descriptor; unsupported operations fail.
Rotation uses an atomic `RENAME_SWAP` / `RENAME_EXCHANGE`, retaining the previous
inode under the temporary name until both generations are checked.

After the atomic step, `fstatat` checks names without following symlinks.
An inode mismatch stops with an error and no new pin. There is no reverse exchange,
reverse rename or automatic cleanup, including cleanup of a new lock. All remaining
files stay as observed. The error lists names, observed dev/ino and link counts,
identifies new and previous generations, and prints a recovery command for bash.
This observation cannot prevent further same-UID mutation. If the external process
already unlinked or moved a generation outside this directory, the error reports
no observed name; recovery then requires an external copy identified by dev/ino.

Stop all writers, verify the pinned directory path, ownership, mode `0600` and
listed dev/ino, then execute the printed command. It preserves an occupied final
entry in a separate `.ech-recovery-…` directory and moves the located new generation
to the final name with `mv -i --`. No move is needed if the new generation is already
at the destination. Verify the key with
`aegis-provision ech show --key-file /path/keys.json`; for a recovered lock, retry
the original `issue`/`rotate`. Keep the previous generation and quarantine until
recovery is verified. Do not reuse names from another run or remove `.ech-tmp-*`
by wildcard.

A process exit before rename may leave a complete `0600` file under `.ech-tmp-…`.
With writers stopped, identify it by format (use `ech show` for a key; a lock
contains `ECH writer lock v1`), owner and inode. If the final name is absent, use
`mv -i -- /path/.ech-tmp-EXACT_NAME /path/keys.json` (use `keys.ech-lock` for a lock).
If occupied, first preserve the final entry in a separate private directory as
in the printed procedure; do not overwrite it. After a new rename, the final name
already holds the complete single-link file: verify with `ech show`, or retry
`issue` if only the lock was published. After an exchange, the new key is at the
final name and the previous key at the temporary name. Verify the new key with
`ech show` and retain the old file as a secret backup. Normal successful rotation
removes only the verified previous temporary entry; after a crash, its retirement
is a separate operator decision. The usual overlap interval still prevents an
early repeat rotation.

Earlier versions could crash between creating a second hard link and removing
the temporary name. The key or lock then has `nlink > 1`. Preparation scans the
same pinned directory for `.ech-tmp-…` entries with matching dev/ino, without
following symlinks. `ECH interrupted publication` names the exact temporary
aliases. Nothing is deleted automatically. Stop administrative writers; use
`lstat` to verify a regular file, ownership, mode `0600` and matching dev/ino
for each named alias and its final key or lock. Remove only verified temporary
aliases, retain the final name and persistent lock, then retry. Do not remove
all `.ech-tmp-*` entries by a wildcard or remove a persistent lock while tools
are running. Another hard link, a symlink or identical contents do not authorize
removal. If any links remain unexplained, stop for manual inspection. Even when
no alias is found, the error names the final entry and its link count.

## Rotate and reload

```sh
aegis-provision ech rotate --key-file /var/lib/aegis/ech/keys.json --overlap-secs 86400
```

The overlap is 1–604800 seconds. Rotation validates ECHConfigList, atomically
publishes a new `0600` generation and fsyncs the file and directory. The old
key remains available for decryption during overlap; only the current key is
exported and advertised for retry. Generation IDs differ. Another rotation
refuses until overlap expires. Maintain a correct server clock.

Before every handshake a blocking worker reloads the private file. Changes
to active HPKE keys, either TLS certificate or either TLS key create a new
immutable context. No restart is needed for these reloads. A mismatched pair
or a reload error refuses new connections until corrected. Expired keys are
excluded from new contexts. Handshakes in progress keep their snapshots;
established sessions continue. Server tickets and session caching are disabled.

After the old key expires, a client with its pin can receive authenticated
`retry_configs`. Client policy allows one new dial with the original pinned
`public_name` and the same CA validation. A second refusal stops the attempt
and clears cached rotation. This does not migrate names or trust roots.
Expired private bytes may remain in the file until the next rotation; they
are not loaded into new TLS contexts. Operators manage backup retirement.

## Verify

```sh
cargo test --locked -p aegis-ech-server
cargo test --locked -p aegis-client --bin aegis-client --features chrome-like-tls own_server_ech
cargo test --locked -p aegis-provision --features server-ech --test ech_cli
cargo test --locked -p aegis-server --lib --features server-ech outer_tls
```

Synthetic names and local sockets cover real ECH acceptance in both client
backends, the production device mTLS tunnel, overlap and authenticated retry,
wrong CA/name/pin, TLS identity reload, bounded BIO backpressure and reverse
FIN. Key tests cover permissions, symlinks, exports, overlap and repeated issue.
Additional probes check that no-ECH and stale-ECH outer chains omit the inner
name, shared public certificates are refused, RLIMIT_FSIZE write failure leaves
no partial final file, and `cover.123` leaves no final file.

These are TCP laboratory checks. They do not prove field availability through
filtering equipment, installed release acceptance, server QUIC ECH or IP hiding.
