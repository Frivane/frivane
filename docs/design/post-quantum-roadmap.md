# Post-quantum roadmap: inner ML-KEM floor and hybrid signatures

Status: design only. This change adds no product code, no provider edit, and no
dependency bump. Base: `01a675746ca45daec26a86287f86ddc02f54c191` on
`degree/pq-design-20261205` (PQ audit plus the PQ-01 private-broker fix).

The channel inventory and the exceptions that stay out of this work are
`docs/security/pq-channels.md`. PQ-01 is already implemented: the private
signaling broker uses `tls_provider::relay`
(`aegis-client/src/webrtc_broker_tls.rs:1–13`). The public SFU WSS path is a
different connector (`aegis-client/src/webrtc.rs:541–556`) and stays on the
measured browser profile or on ring when the Chrome backend is not compiled.
This document covers the two gaps that inventory still leaves open: a mandatory
ML-KEM minimum on internal TLS (PQ-02), and Ed25519 plus ML-DSA authentication
(PQ-03).

Estimates below count the cited call sites. They are not a measured schedule.

## What the tree does today

Internal device TLS and enrollment TLS share one provider. `tls_provider::inner`
offers ChaCha20-Poly1305, then AES-128-GCM, then the groups
`X25519MLKEM768`, `X25519` (`aegis-core/src/tls_provider.rs:46–66`). A rustls
server selects the first group that both sides support. A client that has the
hybrid group also sends the X25519 share, so a peer without ML-KEM answers
X25519 in one round trip and does not need HelloRetryRequest
(`aegis-core/src/tls_provider.rs:8–14`). Signature verification on that
provider is the classical ring set, implemented with aws-lc-rs
(`aegis-core/src/tls_provider.rs:16–21`, `:77–117`). A unit test requires that
`inner()` and `relay()` advertise no ML-DSA scheme
(`aegis-core/src/tls_provider_tests.rs:71–100`).

With the floor path unset, `secure_channel::Client::connect` and
`Server::accept_with_lease` admit both hybrid and X25519 after rustls finishes.
The gate checks `negotiated_key_exchange_group` before the registry lease or
before the caller is allowed to write
(`aegis-core/src/secure_channel/client_tls.rs:115`, `server_tls.rs:238/253`).
Enrollment TLS uses the same provider and documents that a
finished handshake authenticates the authority only; the invitation and CSR
come later (`aegis-core/src/secure_channel/enrollment_tls.rs:1–4`, `:94–95`,
`:181–182`). The relay then leases the device certificate fingerprint
(`aegis-core/src/secure_channel/registry.rs:510–524`) and only afterwards reads
a policy acknowledgement or an `OpenRequest` and connects a target
(`aegis-server/src/session/secure.rs:249–262`, `:307–311`, `:471–487`).

Two product tests require the classical fallback to succeed and to carry
application bytes:

- device TLS, both directions (`aegis-core/src/secure_channel/tests.rs:683–693`,
  `:744–812`);
- enrollment TLS, both directions, including a write of the bytes `csr`
  (`aegis-core/src/secure_channel/enrollment_tls_tests.rs:256–327`).

That is compatibility with an old or misconfigured trusted peer. It is not a
check that the negotiated group was `X25519MLKEM768`. A damaged hybrid share is
already a fatal parse failure; this design does not turn that failure into a
second, classical attempt. The current-peer hybrid handshake, full handshake
kind, and disabled resumption stay as they are
(`aegis-core/src/secure_channel/pq_audit_tests.rs:19–40`,
`aegis-core/src/secure_channel/client_tls.rs:28–29`, `server_tls.rs:101–103`).

`relay()` is a different list: hybrid, X25519, P-256, P-384
(`aegis-core/src/tls_provider.rs:68–75`). It serves browser-facing outer TLS
and the private broker. PQ-02 does not edit it.

## PQ-02. Signed floor for internal key exchange

### Document

Add one statement, schema `aegis_inner_kx_floor_v1`, domain
`AEGIS-INNER-KX-FLOOR-V1\0`. The signed transcript is the domain, then fixed
width fields: version `1`, a non-zero revision, one minimum byte, `not_before`,
`not_after`, and the raw 32-byte SHA-256 of the device CA certificate. JSON is
the public encoding. The signature field is outside the transcript, as in
`CaTransition` (`aegis-core/src/secure_channel/ca_transition.rs:19`, `:169–181`).

The minimum byte has two values:

| Byte | Admitted groups after the handshake |
|---|---|
| `0` | `X25519MLKEM768` and `X25519` |
| `1` | `X25519MLKEM768` only |

Any other negotiated group, including an absent negotiated group, fails the gate.
An unknown document version or a minimum byte other than `0` or `1` rejects
the document; neither means byte `0`. `inner()` does not offer P-256 or
P-384 today; the gate still names the allowed group so a later provider edit
cannot widen admission by itself.

The signer is the device CA private key, the same key enrollment already uses
to issue device certificates (`aegis-server/src/enrollment_store.rs:605–615`,
`aegis-core/src/secure_channel/enrollment.rs:492–533`). Verification uses the
pinned device CA certificate, through the same provider key load
`CaTransition::sign` already uses (`ca_transition.rs:85–96`). Own-server
installs one P-256 CA and copies those bytes to `outer-ca.pem`, `inner-ca.pem`,
and `device-ca.pem` (`aegis-server/src/own_server_wire.rs:108–124`,
`aegis-provision/installer/install-own-server.py:3173–3178`). Older fixtures
and device keys are Ed25519. The floor accepts the algorithm the CA key
already has: Ed25519 (64 bytes) or ECDSA P-256 SHA-256 (DER, 8..=72 bytes),
with the hex bounds already fixed in `ca_transition.rs:24–28`. A floor signed
by the fleet Ed25519 key is rejected. That key is a list key, and fleet trust
is defined as not a TLS configuration (`aegis-core/src/own_fleet/mod.rs:117–118`).

The device registry is not the store. `DeviceRegistry` is versioned and
generation-checked, and it has no signature field
(`aegis-core/src/secure_channel/registry.rs:88–99`). SSH authenticates a
registry refresh (`aegis-server/src/device_policy.rs:1–2`). Putting the minimum
in that JSON would let the registry writer lower it without the CA key.

### Where it lives

The floor is a separate file. Each of the authority, the relay, and the device
gets an optional path:

- unset path: today's behavior, both groups admitted;
- set path: the file must parse, the CA signature must verify, the CA
  fingerprint must match the pin this process already uses (`client_ca` on the
  relay, `device-ca.pem` on the device, `ca_cert` on the authority), and the
  revision must be at least the last admitted revision.

The revision high-water mark, SHA-256 of the accepted canonical transcript,
and activation observation live in durable state separate from the replaceable
floor file. They survive process restart. A lower revision is refused; the
same revision with a different transcript is refused. A failed update keeps
the accepted state and fails the current handshake. State must be committed
before admission; a state read or write failure also fails closed.

A missing, unreadable, or badly signed file on a set path fails closed for
new handshakes. It does not mean "byte 0". Expiry is the same: an expired
floor is not a return to X25519. `CaTransition` stops applying outside its
window (`ca_transition.rs:122–131`). Copying that rule here would make expiry
a downgrade. The fleet list already refuses to fall through to legacy
admission after a signed list was accepted (`own_fleet/mod.rs:227–228`). The
floor follows that second rule.

`PublicProfile` and the invite package reject unknown fields
(`aegis-client/src/device_bundle_profile.rs:40–42`,
`tools/macos/aegis-network-extension/src/invite_package.rs:7–22`). The floor
is not a new key in `aegis_device_bundle_v3`, `v4`, `v5`, or
`aegis_device_invite_v1`. Those parsers stay able to read old files.

Delivery of a new floor to an already enrolled device uses the authenticated
device channel as its own message, after a handshake that the previous floor
still allows. It is not a field of `SignedManifest` and not a header of the
fleet envelope. A new device receives the floor as an extra file beside a new
invite schema; the v1 invite bytes stay canonical. The profile digest gains
the floor only when the owner publishes a successor profile through the
existing profile-transition statement
(`ca_transition.rs:185–200`). Old profiles keep their digest and their old
admission until that successor is admitted.

### Gate

The check runs on the finished TLS 1.3 handshake, on both peers, before any
application byte is accepted and before any lease, CSR, or target.

Server, inside `accept_with_lease`, after `TlsAcceptor::accept` returns and
before `registry.lease` (`secure_channel/server_tls.rs:238`, `:253`): read
`negotiated_key_exchange_group`. If the group is outside the admitted set,
drop the stream and return. Do not fingerprint, do not lease, do not read an
`OpenRequest` or a policy acknowledgement. Every current caller of
`accept_with_lease` then inherits the gate, including
`aegis-server/src/session/secure.rs:252`, the private-control and Poisson
carriers, and SFU device admission.

Client, inside `secure_channel::Client::connect`, after
`TlsConnector::connect` returns (`client_tls.rs:115`): the same check, before
`Ok`. `write_open` (`mod.rs:559`) is then unreachable for a refused
handshake. Enrollment uses its own `connect` and `accept`
(`enrollment_tls.rs:94`, `:181`). The check is before `Session::new`,
so the session that can carry a CSR is never returned. The enrollment service
parses a CSR only after that session exists
(`aegis-server/src/enrollment_store.rs:463–490`).

The macOS product entry `tools/macos/aegis-network-extension/src/renewal_exchange.rs`
builds its own connector. Both renewal and first host enrollment must run
the same gate after TLS, before reading the challenge or writing a request.
They do not inherit `enrollment_tls::Client::connect` automatically.

The datagram exporter in `session/secure.rs:307–311` sits after the lease, so
a refused handshake never reaches `EXPORTER-aegis-enrolled-udp-v1`
(`aegis-core/src/secure_channel/quic_datagram.rs:21`).

A refused handshake is not retried with the X25519 share removed, and it is
not retried with a different provider. The process keeps both groups in
`inner()` so a later signed rollback can still negotiate X25519. The gate is
what changes, not the ClientHello.

Resumption is off for these stacks (`client_tls.rs:28–29`, `server_tls.rs:101–103`,
`enrollment_tls.rs:65–66`, `:144–146`). If a later change turns it on, the
gate stays on the resumed connection and reads that connection's negotiated
group. A ticket from a handshake admitted under byte `0` must not outlive a
move to byte `1`.

### Migration

1. Ship the parser and the gate with the path unset. Old and new binaries
   still complete X25519 with each other. The two compatibility tests above
   stay green in this configuration.
2. Install the new binary on the authority and the relays first, still with
   the path unset or with a signed floor of byte `0`. They continue to accept
   old devices.
3. Install the new binary on devices, including the macOS network extension
   path that already builds its inner client from `tls_provider::inner`
   (`docs/security/pq-channels.md` row for macOS NE). An updated device still
   sends the X25519 share, so an old relay still answers.
4. The owner signs revision 1 with byte `0` and a window, and distributes
   that file while every peer can still talk. This revision is the recorded
   compatibility statement.
5. After the installed population is known, the owner signs a higher revision
   with byte `1` and a `not_before` in the future. Authority, relays, and
   devices must have that file before `not_before`. At `not_before` both
   sides refuse X25519. A device or relay that never received the file, and
   whose path is still unset, remains on step 1 until the owner sets the
   path. Distinguish two leftovers: an old X25519-only binary cannot finish
   a session with a byte-`1` peer. A new binary with an unset path can finish
   a hybrid session with that peer and still accepts a classical peer. It
   remains a live downgrade point until the owner sets its path.
6. Order that must not be reversed: do not set byte `1` on the authority or
   the relays while devices are still the old binary. An old device offers
   only X25519 (`tests.rs:683–693`) and would lose enrollment and targets
   together.

The transition window is the pair of revisions, not a silent timer inside
`inner()`. Byte `0` names the overlap. Byte `1` names the cut. `not_before`
on byte `1` is the instant the cut starts. `not_after` does not reopen
X25519. Once a process observes `now >= not_before` for an accepted byte-`1`
revision, a one-way latch continues to require the hybrid group even if a
later `now` is smaller. Persist that observation with the revision mark;
replacing the floor file cannot reset it. Before the first observation,
the previously accepted byte `0` remains effective within its own window.
If no previous floor was accepted, the future document fails closed until
activation; a configured path never becomes an unset path.

A higher revision with byte `0` becomes effective only in a call that reads
and verifies the document and whose own `now` is at least `not_before`.
Keep the previous byte `1` across restarts and successful calls admitting
`0`: a later call before that boundary must use `1` again. The saved maximum
time still enforces expiry and the byte-`1` latch; it cannot activate `0`.

### Tests

Keep the current hybrid full-handshake tests. Split the two classical
success tests by configuration:

- path unset, and path set to a verified byte `0` floor: X25519 still
  completes and still carries one application record;
- path set to a verified byte `1` floor, `now` inside the window: the
  product `connect` / `accept_with_lease` / enrollment `connect` / `accept`
  return before a lease and before any application read. A registry watcher
  must show no new lease. The bytes `csr` and an `OpenRequest` must not be
  consumed. The rustls-level duplex may still negotiate X25519; that
  observation belongs in a test that calls rustls directly, and the product
  API must still refuse;
- bad CA, truncated signature, unknown version, revision rollback, and a
  floor whose CA hash does not match the pin: the set path fails closed and
  the previous admitted floor stays in force;
- restart, then replace the file with an older authentic byte `0`: refuse;
  the same revision with different signed facts also refuses;
- cross `not_before`, then turn the clock back: retain the hybrid requirement,
  including after restart; advance past `not_after`: fail closed;
- both macOS renewal and first host enrollment against a classical authority
  with a configured byte `1`: refuse before challenge read or request write;
- old binary versus new unset-path binary: the former fails against a byte-`1`
  peer; the latter completes hybrid and still admits classical peers;
- expired byte `1`: fail closed;
- a higher signed revision with byte `0`: X25519 works again without a new
  binary.

External fixtures stay on their current assertions. No test in this work
edits `aegis-chrome-profile/chrome-stable.toml` or the DTLS ClientHello.

### Rollback

Rollback is a higher revision, signed by the same device CA, with byte `0`.
Deleting the file, turning the clock back, or waiting for `not_after` is not
a rollback. Removing `X25519` from `inner().kx_groups` is not part of PQ-02:
that change cannot be undone without shipping another binary, and it removes
the second share that old peers select without HelloRetryRequest
(`tls_provider.rs:8–14`).

### Left on the current provider

`relay()`, the private broker, the public SFU WSS connector, the Chrome outer
ClientHello, legacy rustls outer TCP and QUIC, SSH, DTLS, and ECH are outside
this floor. SSH still offers classical key exchange after
`mlkem768x25519-sha256` because an owner sshd may not have ML-KEM
(`aegis-provision/src/ssh.rs:27–36`). DTLS still carries a random ML-KEM-sized
share for mimicry and completes ECDHE (`third_party/rtc-dtls/src/flight/chrome_client_hello.rs:67–84`).
The floor does not move into those stacks.

## PQ-03. Ed25519 and ML-DSA, both required

Hybrid key exchange does not authenticate the peer. Internal certificates,
the fleet list, the fleet envelope, invitations, and release stamps are
classical, and each classical check is a single signature.

### Places, as they are

| Place | What is signed today | Bound that rejects an ML-DSA blob |
|---|---|---|
| Device leaf | Ed25519 CSR from `generate_csr`; the issuer may also accept a P-256 key. One certificate (`enrollment.rs:196–204`, `:129–138`, `:492–533`) | `csr_public_key` returns only those two key types (`enrollment_protocol.rs:373–387`). `MAX_CSR_BYTES` is 64 KiB (`:11`) |
| Device possession proof | One signature over a domain chosen by the classical key (`enrollment_protocol.rs:14–15`, `:175–199`, `:331–361`) | Ed25519 is 64 bytes; P-256 DER is 8..=72 |
| Server and CA leaves | OpenSSL P-256 CA and leaf (`own_server_wire.rs:108–124`, `:153–192`) | One SPKI, SHA-256 |
| Fleet list | Ed25519 over `Manifest::signing_bytes`, domain `AEGIS-OWN-FLEET-SERVERS-V1\0`. Trust stores a 32-byte key. The signature hex string must be 128 characters (`own_fleet/mod.rs:33–37`, `:79–104`, `:127–137`, `:337–361`). The owner tool signs with ring (`aegis-provision/src/fleet.rs:29–38`) | `verify_signature` rejects any other length |
| Fleet envelope | ASCII armor, version 1, a copy of the signed expiry, and SHA-256 of the already signed document (`own_fleet/envelope.rs:1–3`, `:47–64`) | The checksum is not a second signature. `MAX_DOCUMENT_BYTES` is 64 KiB (`own_fleet/mod.rs:34`) |
| Invitation file | Canonical JSON, schema `aegis_device_invite_v1`: public bundle, device id, and a 32-byte bearer token (`invite_package.rs:7–22`, `:54–57`; `enrollment.rs:190–194`). The registry stores `token_sha256` (`registry.rs:54–58`) | No signature field. Unknown keys fail the canonical re-encode. Cap 384 KiB |
| Own-server release stamp | ring Ed25519. `signature_hex` length 128, `public_key_hex` length 64, domain `AEGISOWN2-SIGNED-MANIFEST\0` (`aegis-own-server-policy/src/manifest.rs:5–7`, `:59–85`). Pinned 32-byte keys (`aegis-own-server-policy/src/release_keys.rs:7–14`) | Those two lengths |
| Windows package trust | The same publisher model: a detached 64-byte Ed25519 signature (`tools/windows/aegis-winctl/src/package/trust.rs:1–18`, `:39–40`) | `signature.len() != 64` |
| Research topology snapshot | Ed25519, `signature: [u8; 64]`, envelope cap 2048 bytes (`aegis-core/src/research_topology_snapshot.rs:21–25`, `:107–118`) | 2048 cannot hold a 3309-byte signature |

`DeviceSigner` is the external classical key: Ed25519 raw or P-256 `r \|\| s`
(`aegis-client/src/device_signer.rs:1–24`). The comment names iOS Secure
Enclave and Android Keystore. Neither wrapper gains an ML-DSA operation in
this design. The ML-DSA key is a second key with its own file custody. Android
JNI still has no TLS stack (`docs/security/pq-channels.md`); this roadmap does
not invent one.

Enrolled QUIC client authentication loads the same inner certificate and
private key onto the outer handshake
(`aegis-core/src/secure_channel/mod.rs:492–499`,
`aegis-client/src/relay/masque_crypto.rs:170–221`). Replacing that leaf with
an ML-DSA certificate would change the public QUIC CertificateVerify. The
measured QUIC signature list does not contain ML-DSA code points
(`aegis-chrome-profile/chrome-stable.toml:53–54`). The inner leaf therefore
stays Ed25519 or P-256, and the server leaf stays P-256.

### Format

One parameter set is pinned: ML-DSA-65. aws-lc-rs implements 44, 65, and 87
with public-key sizes 1312, 1952, and 2592 bytes and signature sizes 2420,
3309, and 4627 bytes (`aws-lc-rs` 1.18.1 `src/pqdsa.rs:48–67`, locked below).
The protocol accepts only the 65 lengths. A 44 or 87 signature is a hard
failure, including a signature that verifies under another parameter set.
The choice is a protocol pin so a peer cannot negotiate downward. It is not
a default read out of Chrome's TCP advertisement, which lists `0x0904`,
`0x0905`, and `0x0906` in that order for mimicry
(`chrome-stable.toml:23`).

Keys are generated independently. The ML-DSA seed is 32 bytes in the library
(`pqdsa.rs:56–60`) and must be fresh randomness, not the Ed25519 seed and not
a KDF of the device key. Trust stores the 1952-byte public key beside the
existing 32-byte Ed25519 key. It does not reuse `[u8; 32]` or a 64-character
hex pin.

Canonical bytes follow `Manifest::signing_bytes`: a domain prefix, then the
bytes both signatures cover, with the signature fields excluded. Each object
gets its own domain. Reusing `AEGIS-OWN-FLEET-SERVERS-V1\0`,
`AEGIS-ENROLLMENT-ED25519-PROOF-V1\0`, `AEGIS-ENROLLMENT-ECDSA-P256-PROOF-V1\0`,
`AEGISOWN2-SIGNED-MANIFEST\0`, `AEGIS-CA-TRANSITION-V1\0`, or
`aegis.topology-snapshot.v1\0` would let a signature from one object verify
against another. New domains:

| Object | Domain |
|---|---|
| Fleet list, second signature | `AEGIS-FLEET-MLDSA65-V1\0` |
| Release stamp, second signature | `AEGIS-RELEASE-MLDSA65-V1\0` |
| Topology snapshot, second signature | `AEGIS-TOPOLOGY-MLDSA65-V1\0` |
| Enrollment possession, second proof | `AEGIS-ENROLL-MLDSA65-V1\0` |
| CA binding of a classical cert hash to one ML-DSA-65 key | `AEGIS-BIND-MLDSA65-V1\0` |
| Floor transcript, second signature | `AEGIS-INNER-KX-FLOOR-MLDSA65-V1\0` |
| Inner handshake confirmation | `AEGIS-INNER-MLDSA65-PROOF-V1\0` |
| Invite public bundle | `AEGIS-INVITE-MLDSA65-V1\0` |

AND means both verifications succeed for the schema version that requires
them. A missing, truncated, swapped, or cross-domain signature fails. A
rotation that replaces only one of the two keys fails. The classical
algorithm does not change into "Ed25519 or ML-DSA": rustls selects one
scheme for one key (`rustls` 0.23.46 `src/crypto/aws_lc_rs/sign.rs:433–438`,
`:450–491`), and `classic_signature_algorithms` exists so the advertised set
stays the ring set.

The inner confirmation is application data on an already issued device
channel, where both sides have certificates, after the PQ-02 group gate
and before the lease and target connect. The transcript is the new domain, a new exporter
label (not `EXPORTER-aegis-enrolled-udp-v1`), a role byte, the peer
certificate SHA-256, and the format version. The signature is exactly 3309
bytes. The public key is not sent in that message. It comes from a
CA-signed binding (domain above) that ties the classical certificate
fingerprint to one ML-DSA-65 key. The relay may cache the binding in the
registry only after the CA signature checks. An unsigned registry field is
not the pin.

Enrollment TLS uses `with_no_client_auth`: there is no device certificate
fingerprint yet. Its second ML-DSA-65 possession proof stays inside the
enrollment protocol, after the request identifies the device, covering the
same canonical facts as the classical possession proof under its own domain.
It does not require a certificate binding before CSR parsing or issuance.
Once the later floor requires AND, a missing second enrollment proof blocks
issuance; a missing CA binding blocks the next device channel.

`MAX_OPEN_BYTES` is 1024 (`secure_channel/mod.rs:50`). The confirmation
cannot be an `OpenRequest` field. It is a separate read with its own cap:
the fixed header plus 3309 bytes, and one byte more is a refusal. The cap is
not raised by borrowing the 64 KiB CSR limit. The topology envelope cap of
2048 (`research_topology_snapshot.rs:21`) likewise stays the v1 cap. A v2
snapshot has a new constant equal to its fixed fields plus the existing
provenance bound plus exactly 6618 hex characters for the ML-DSA-65
signature. Larger input is refused. Fleet documents stay inside
`MAX_DOCUMENT_BYTES` (64 KiB): the new signature is 6618 hex characters on
top of the current manifest, and a document that does not fit is rejected
rather than given a larger global limit.

Schema versions, not extra fields on the current structs:

- fleet `aegis_fleet_servers_v1` stays a single Ed25519 signature. v2 carries
  both signatures and is what `deny_unknown_fields` on v1 cannot express
  (`own_fleet/mod.rs:77–78`, `:91–93`);
- the envelope gains a version whose checksum still covers the signed
  document bytes. Headers remain copies of signed fields. A mismatch is a
  format error. SHA-256 stays a checksum (`envelope.rs:47–64`);
- release `SignedManifest` gains a sibling schema. `signature_hex` stays
  length 128 for the Ed25519 half. The ML-DSA half is a new field of length
  6618. It is not appended inside `manifest_hex`, which is capped at 8192
  hex characters (`manifest.rs:59–64`);
- invite v1 stays the bearer token plus the four public members. A later
  schema adds an owner ML-DSA-65 signature over the device id and the public
  bundle members only. The token is not covered: it is the single-use secret
  (`enrollment.rs:190–194`), and a signature over it would publish it. The
  registry continues to store `token_sha256`.

The PQ-02 floor itself stays one classical CA signature until a later floor
revision adds an ML-DSA-65 signature over the same floor facts under
`AEGIS-INNER-KX-FLOOR-MLDSA65-V1\0`, never reusing the classical
`AEGIS-INNER-KX-FLOOR-V1\0` domain. Shipping that second signature is part of PQ-03, after
verifiers exist. The first floor revision does not wait on it: a classical
CA compromise can already issue device certificates today.

### Libraries

Locked in the workspace `Cargo.lock`, and read from the matching unpacked
crate sources:

| Crate | Lock | ML-DSA in that source |
|---|---|---|
| `rustls` 0.23.46 | `Cargo.lock:4085–4088`, checksum `48e13bd8…` | `SignatureScheme::ML_DSA_44/65/87` are `0x0904/0x0905/0x0906` (`src/enums.rs:518–520`). The aws-lc provider's `SUPPORTED_SIG_ALGS` includes all three (`src/crypto/aws_lc_rs/mod.rs:159–182`, `:235–237`) and can sign with one `PqdsaKeyKind` (`src/crypto/aws_lc_rs/sign.rs:413–438`). The ring provider's set has no ML-DSA entry (`src/crypto/ring/mod.rs:107–123`) |
| `aws-lc-rs` 1.18.1 | `Cargo.lock:757–763` | Stable `signature::{ML_DSA_44, ML_DSA_65, ML_DSA_87, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING}` (`src/signature.rs:1166–1188`). Sizes in `src/pqdsa.rs:48–67`. The `unstable` feature is an empty flag (`Cargo.toml` of that crate); rustls does not enable it (`rustls` 0.23.46 `Cargo.toml`, `aws-lc-rs` dependency, default features off) |
| `aws-lc-sys` 0.45.0 | `Cargo.lock:779–782` | The C library linked by `aws-lc-rs` / rustls. The workspace patch does not replace it |
| `aws-lc-sys` 0.44.0 | `Cargo.toml:105–108`, `third_party/aws-lc-sys` | Vendored Chrome outer stack. Headers define `NID_MLDSA44/65/87` and `SSL_SIGN_MLDSA44/65/87` (`include/openssl/nid.h:4293–4303`, `include/openssl/ssl.h:1178–1180`). `crypto/fipsmodule/ml_dsa/` is the implementation. This is not the rustls provider |
| `rustls-webpki` 0.103.16 | `Cargo.lock:4123–4125` | `ML_DSA_44/65/87` verification wrappers (`src/aws_lc_rs_algs.rs:58–75`), used when the aws-lc signature set is selected |
| `ring` 0.17.14 | `Cargo.lock:3616–3618` | No ML-DSA in the rustls ring signature set. Fleet and package stamps verify Ed25519 with ring |
| `rcgen` 0.13.2 | `Cargo.lock:3519–3520`; workspace dependency of `aegis-core` | No ML-DSA identifiers in that crate. CSRs stay on `PKCS_ED25519` and `PKCS_ECDSA_P256_SHA256` |

Workspace rustls is built with `aws_lc_rs`, `ring`, `std`, and `tls12`
(`Cargo.toml:46`). `inner()` then replaces `signature_verification_algorithms`
with the ring set, and the unit test fails the build if ML-DSA is advertised
(`tls_provider.rs:62`, `tls_provider_tests.rs:94–100`). PQ-03 does not delete
that replacement. Adding ML-DSA to `classic_signature_algorithms` would make
it an alternative on the certificate, which is the OR this format forbids,
and it would change `supported_schemes()` for every internal handshake.

Product ML-DSA-65 sign and verify call `aws-lc-rs` 1.18.1. They do not call
`SSL_SIGN_MLDSA*` on the vendored 0.44 `SSL_CTX`. That context is the outer
mimicry stack (`aegis-core/src/chrome_outer_tls.rs:299–310`).

### Migration and rollback

1. Land the raw ML-DSA-65 helper and length checks, with no schema change.
   Existing verifiers stay single-signature.
2. Teach verifiers to accept the new schema and the old schema. Producers
   still emit the old schema.
3. Issue dual signatures for releases, then for the fleet list and its
   envelope. During the overlap a verifier accepts v1 (Ed25519 only) and v2
   (both). A v2 document with either signature removed fails v2 and does not
   fall through to v1.
4. Add the enrollment second proof and the CA binding. `sign_csr` still
   emits one classical certificate. A byte-`1` authentication requirement is
   not on yet, so an old device can still enroll.
5. Add the device-channel confirmation, required during overlap only when
   the peer presents a binding. A peer without one follows today's certificate
   check until step 6. Enrollment uses its separate possession proof.
6. The owner then signs a higher PQ-02 floor revision whose transcript also
   carries the ML-DSA-65 signature, and whose body requires the confirmation
   and the dual schemas. `not_before` is the cut. After it, a single
   signature on those objects is refused. Missing enrollment second proof
   blocks issuance; missing binding blocks the next device channel.
7. Rollback of step 6 is a higher floor revision that withdraws the
   requirement, signed by both keys if step 6 required both. The ML-DSA keys
   stay in place so the cut can be restored. Deleting a key is revocation of
   that binding, not a downgrade switch. v1 documents remain verifiable for
   as long as the floor says v1 is enough.

Invite v2 waits until the helper and the owner key pin exist. It is not the
first dual-signed object: a bad invite schema bricks the join path, while a
fleet document can still be carried as v1.

### External TLS and mimicry

The measured profile is the source of the outer ClientHello. TCP groups are
`X25519MLKEM768`, `X25519`, `P-256`, `P-384`, and the TCP signature list
begins `0x0904`, `0x0905`, `0x0906` (`chrome-stable.toml:22–23`). Those three
values are the ML-DSA code points, and the profile parser accepts them as
known advertisement values (`aegis-chrome-profile/src/lib.rs:1084–1120`).
QUIC's signature list has no `0x0904/0x0905/0x0906` (`chrome-stable.toml:53–54`).
DTLS's captured signature list also has none
(`third_party/rtc-dtls/src/flight/chrome_client_hello.rs:31–34`), and its
ML-KEM share is random fill (`:74–84`).

PQ-03 does not add, remove, or reorder those lists, GREASE, opaque
extensions, ECH, ALPN, ciphers, or key-share sizes. The outer stack copies
the profile into AWS-LC (`chrome_outer_tls.rs:1–21`, `:299–310`). Presence of
`0x0904` in the TCP advertisement is mimicry. It is not a server certificate
algorithm and not an inner AND proof. The own-server leaf stays P-256, so
the outer CertificateVerify stays ECDSA. The enrolled QUIC client certificate
stays the classical inner leaf.

## Order, size, risk

Do PQ-02 first. The group gate uses rustls state the tests already read
(`secure_channel/tests.rs:695–698`) and does not need ML-DSA. Do the raw
ML-DSA helper next, still with no schema cutover. Then dual-sign the offline
objects (release stamps, fleet list, envelope), then enrollment, then the
inner confirmation, then the invite schema. The floor revision that requires
the AND proof is the last cut.

| Part | Days | Why that size |
|---|---|---|
| Floor parser, CA verify, durable revision memory | 4–6 | One document, transcript hash, activation latch and restart tests; separate durable state |
| Gate in four shared entry points and two macOS connectors | 5–7 | `Client::connect`, `accept_with_lease`, enrollment `connect` and `accept`, plus renewal and first host enrollment in `renewal_exchange.rs`; tests before challenge and request |
| File custody and the unset-versus-set path rule | 4–6 | Authority, relay, and device each need a path; a set path fails closed |
| Delivery without editing v3/v4/v5 bundles or invite v1 | 5–8 | Authenticated channel message, successor profile digest, new invite schema only for new devices |
| PQ-02 together | about 4 weeks | Overlap of the last two items is limited by profile compatibility |
| ML-DSA-65 helper and exact lengths | 3–5 | aws-lc-rs only. No rustls provider edit |
| Inner confirmation, second key, CA binding | 8–12 | Issued device channel only; fingerprint lookup and mandatory binding after AND. Device file key, relay, authority, NE custody. Enclave and Keystore stay classical. Must not touch `enrolled_quic_client_identity` |
| Fleet v2 and envelope version | 5–8 | Owner tool, trust struct, and the fixtures that sign v1 |
| Enrollment second proof | 8–12 | Device identification then dual possession proof inside enrollment, mandatory issuance check after AND; `DeviceSigner` stays classical, store and issuance binding |
| Release stamp, Windows trust, topology snapshot | 4–6 | Three verifiers, three caps, one new topology cap |
| Invite public-bundle signature | 7–10 | Provision writer (`aegis-provision/src/invitation_file.rs:32–42`), client (`aegis-client/src/device_identity_online.rs:618–621`), desktop (`aegis-desktop/src/invitation.rs:41–43`), macOS and Windows parsers; token unchanged |
| Cross-cutting negative tests and one rollback drill | about 5 | Missing, swapped, and single-key cases on each object |
| PQ-03 after the helper | about 6–8 weeks | The inner confirmation and enrollment dominate |

Risks that follow from the current code:

- Raising byte `1` before devices are updated drops old clients. The only
  X25519 offer they have is the one `classic_inner_provider` models. The
  revision order above is the control.
- Storing the floor in `DeviceRegistry` or in `bundle.json` either skips the
  CA signature or breaks `deny_unknown_fields`. Both are specified above as
  non-stores.
- Putting ML-DSA into `classic_signature_algorithms` changes every internal
  `signature_algorithms` extension and still verifies only one certificate
  signature. The existing test is the tripwire (`tls_provider_tests.rs:94–100`).
- Changing the inner leaf changes enrolled QUIC client authentication on the
  public handshake (`masque_crypto.rs:193–221`) and can disagree with the
  QUIC signature list (`chrome-stable.toml:54`).
- Calling ML-DSA through vendored aws-lc 0.44 signs with a different
  `aws-lc-sys` than rustls uses (`Cargo.toml:105–108`). Verification would
  not be the library the handshake runs.
- Existing length checks (`128` hex, `[u8; 64]`, `[u8; 32]`, envelope 2048,
  open-request 1024) reject a 3309-byte signature by construction. Each new
  field has its own exact length. Global caps stay.
- A topology or package stamp that grows by "raising the limit" without a
  new schema would accept padding. The new caps are sums of the fixed
  ML-DSA-65 size and the fields already bounded.
- `rcgen` 0.13.2 cannot issue an ML-DSA CSR. Routing the second key through
  `csr_public_key` fails it closed for the wrong reason and blocks enrollment.
- Secure Enclave and Keystore signers cannot be assumed to produce ML-DSA.
  Requiring that would stop those devices at `DeviceSigner::sign`.
- Expiry of a byte-`1` floor fails closed on a set path. An unset path on
  a new binary remains a live admission of both groups even after the owner
  believes the cut has happened; hybrid peers do not isolate that node.
- Turning off the X25519 share in the same release as the gate removes the
  rollback that does not need a new binary.
- DTLS group `0x11ec` and the TCP signature code points `0x0904–0x0906` are
  already on the wire as mimicry. Implementing "real ML-DSA" or "real ML-KEM"
  there changes the measured profile. The internal confirmation and the
  internal group gate are the places that become real.
