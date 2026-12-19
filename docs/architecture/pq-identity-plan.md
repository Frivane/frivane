# Hybrid inner transport and group identity

Decision for stage 1, 2026-12-15. Review after publication of 0.3.54.
This change is outside that release.

## Three independent properties

* **Traffic.** A passive recorder can save classical key exchanges now and
  try to recover traffic keys later. The inner TLS 1.3 application channel
  requires X25519MLKEM768, combining ephemeral X25519 and ML-KEM-768.
  This protects new sessions under the hybrid construction's assumptions.
  It cannot repair existing captures, metadata exposure or endpoint compromise.
* **Owner signatures.** Group device lists and v2 server and own-fleet lists
  use Ed25519 plus ML-DSA-65. Dual release manifests have their own authority.
  Legacy formats must be interpreted according to their pinned trust profile.
  Signed lists alone do not prove that the live peer holds a PQ private key.
* **Certificate signatures.** X.509 and TLS CertificateVerify remain classical.
  The group installer generates P-256 CAs and leaves. Other paths support
  Ed25519 CAs too. Group client identities can be self-signed with their
  SPKI authorized by the owner list. A future active adversary able to forge
  classical signatures could impersonate a peer even with hybrid key exchange.

A plaintext group invitation contains a bearer code. Anyone who copies it
may claim the slot first. Encrypting the file addresses disclosure in storage
or transit. It cannot revoke a copied code or authenticate an untrusted sender.

## Transport boundary

Keep the outer Chrome-like ClientHello, signature_algorithms, group ordering,
relay provider, QUIC carriers and third-party TLS unchanged. The ordinary
outer carrier can negotiate X25519. No public extension signals group membership.

The enforcement point is the completed *inner* handshake. Check the actual
negotiated group before returning a stream, processing enrollment, reading
a claim, exchanging neighbor revisions or granting a device lease. The
secure_channel gate covers devices, group acceptance, enrollment and renewal.
Group dialing calls the same check inside H2, including the first slot claim.
The group server passes its own gate to outbound synchronization at startup
and on every periodic refresh. Both directions use the same local CA and
revision state. A joining device has no server policy at its first slot claim.

The WebRTC signaling broker is a private TLS RPC endpoint. Its admission
key precedes inner TLS, so both broker and client require hybrid exchange
on this socket before processing admission or signaling. This also covers
the SFU broker preface. Public SFU WSS and third-party TLS are unchanged.

The provider is shared with some outer callers, so leave its offer intact.
A classical inner handshake can finish on the wire and is then refused.
This boundary protects application records. It does not conceal handshake
identities from future decryption of a rejected classical exchange.

Keep validating configured CA-signed floors and durable revision state.
Minimum zero cannot override the local requirement. Missing or unknown
negotiated groups fail closed. There is no retry or legacy switch.
Upgrade classical-only installations to a hybrid-capable intermediate build
on both ends before deploying enforcement. Inventory enrollment authorities,
network extensions and every neighbor. Test enrollment and renewal before
cutover. An old peer gets a local upgrade diagnostic on the enforcing side.
Use an authenticated offline upgrade if the old control channel is unavailable.

## Identity alternatives

| Option | Benefit | Cost |
| --- | --- | --- |
| Composite X.509 | One certificate binds both keys | Requires coordinated issuer, verifier, TLS scheme and platform support. Unsuitable for the fixed outer fingerprint. |
| Two chains | Independent roots and rotation | Two path builders, matching rules, revocation paths and downgrade policy. TLS alone does not ensure both proofs. |
| Detached binding and proof inside TLS | Reuses pinned group authority and existing TLS implementations | Extra records and round trip, separate provisioning and an explicit application gate. |

Choose the detached binding. Keep classical certificate checks and normal
authorization, including revocation. Require both proofs in the new profile.
A legacy X.509 issuer has no implied PQ half. Use the already pinned group
owner pair as the detached issuing authority. Never derive this trust anchor
from the peer or install a release signing key as a group key.

### Stage 1 prototype

The opt-in aegis-core feature `pq-identity-prototype` exposes
`secure_channel::pq_identity`. Compiling it does not switch product traffic.
Tests run real inner mTLS, then call Identity::connect and Identity::accept
once per fresh connection. Give the exchange ownership of the stream and
retain the authorization lease and establishment deadline. Discard the stream
on any failure. No application request, early data or resumption is allowed.

1. Each endpoint generates an independent ML-DSA-65 pair locally. The owner
   approves the role and both public keys offline. OwnerCenter signs
   role byte (1 device, 2 server), SHA-256 of classical DER SPKI and the
   1952-byte raw ML-DSA key under separate versioned Ed25519 and ML-DSA
   domains. The verifier reconstructs the facts from local policy and the
   actual TLS peer leaf. Both owner signatures must verify.
2. Use 32 bytes from the completed TLS 1.3 exporter with the dedicated label
   `EXPORTER-AEGIS-INNER-IDENTITY-V1` and empty context. See
   [RFC 8446 section 7.5](https://www.rfc-editor.org/rfc/rfc8446#section-7.5)
   and [RFC 9266 section 4](https://www.rfc-editor.org/rfc/rfc9266#section-4).
   The server sends first. Each endpoint signs the direction byte (0 responder,
   1 initiator), exporter and credential using the versioned proof domain.
   Direction separates the two server roles in a fleet connection.
3. Each fixed frame carries the public key, Ed25519 signature (64 bytes),
   owner ML-DSA signature (3309) and live ML-DSA signature (3309). Verify
   the server before disclosing the initiator proof. After verifying the
   initiator the server sends byte 1 inside TLS. A previous connection's
   signature fails against a fresh exporter.

The prototype has no persistent credential store or independent expiry.
It does not cover the initial anonymous slot exchange. Production integration
must precede group dispatch, including neighbor synchronization inside
accept_group. Wrapping a returned device stream alone would miss that path.

## Optional invitation envelope

The Rust API `group_devices::sealed_invitation` keeps the legacy JSON writer
and UI defaults unchanged. Supply a separate random password (16–1024 raw
bytes, no normalization). Transfer it over an authenticated independent
channel. An attacker can test guesses offline. Never reuse the owner backup
password. Generate printable base32 passwords for human transfer. Only open
locally selected files. Never expose the 64 MiB operation to network input.
Run the KDF outside the async executor with bounded concurrency. Keep the
password and decoded slot code in zeroizing buffers and redact diagnostics.

Version 1 uses the ASCII string AEGIS-GROUP-INVITE followed by NUL, byte 1,
a random 16-byte salt and a random 24-byte nonce. Authenticate the entire
header as AAD. Derive a 32-byte key using Argon2id v1.3, 64 MiB, three
passes and four lanes ([RFC 9106 section 4](https://www.rfc-editor.org/rfc/rfc9106#section-4)).
XChaCha20-Poly1305 protects the complete JSON (at most 1 MiB) with a 16-byte
tag. No file-controlled KDF parameters. With a password, reject plaintext
and authentication failure. Without one, accept only legacy JSON. Enrollment
still validates the owner pin, signed list, CA digests, slot and expiry.
Enable a new default only after a coordinator decision.

## Stages 2 and 3

2. Add owner-approved enrollment of both public keys with proof of possession,
   protected per-platform storage, signed validity and revision, key replacement
   and revocation. Provision a verified owner pair out of band where absent.
   Authenticate the server before releasing the slot code. Bind the new key
   into the pending claim. Gate every data, renewal and fleet entry point.
   Test mixed versions, interruption, recovery, deadlines and carrier sizes.
3. Distribute a signed minimum identity profile with durable rollback protection.
   Activate per group only after every member and recovery tool is ready.
   Never infer support from an unauthenticated offer or retry without proof.
   Rotate compromised keys and revoke obsolete bindings. Review residual
   classical handshake exposure and composite support separately. Keep the
   outer fingerprint fixed and measure it again before release.
