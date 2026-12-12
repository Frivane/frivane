# Key exchange across AEGIS channels

Source snapshot: candidate `54c08c9f369a4ba5849a950b8d791708bafb04b4`,
2026-12-05. This document sets the scope of the tests; it does not claim that
all platform applications have been tested. The results of the executed runs
are in the private audit report of 2026-12-05. The PQ-01 fix separately moves
the closed broker hop to the shared hybrid provider.

## Channels and exceptions

| Channel | Configuration and expected group | Guard / exception |
|---|---|---|
| External Chrome TCP: H2, WS, web-response, enrollment carrier | `aegis-core/src/chrome_outer_tls.rs` → `aegis-server/src/tls.rs`: X25519MLKEM768 | `tls::pq_audit_tests`; a real client and the server loader, H2 and HTTP/1.1 |
| External Chrome QUIC: H3, MASQUE, enrolled QUIC | `chrome_enrolled_quic.rs`, `aegis-quic-boring/src/config/groups.rs` → `session/quic.rs`: X25519MLKEM768 | `chrome_enrolled_quic_gets_x25519mlkem768_from_the_relay_through_quinn`; group 0x11ec is read from the ServerHello on UDP |
| Edge and Opera, TCP and QUIC | There are no such shipped profiles in `aegis-chrome-profile/src/lib.rs::EMBEDDED_PROFILES` | Chrome must not be passed off as a measured Edge/Opera. An unknown ID is rejected before I/O; `pq_audit_unshipped_edge_and_opera_are_refused_before_io` |
| External rustls TCP and QUIC, including a build without the Chrome backend | ring, usually X25519; has no ML-KEM | Compatibility exception. `prepared_outer_tls::tests::rustls_outer_client_still_gets_x25519_from_the_relay`; the inner TLS stays hybrid |
| Inner device TLS, TCP/WS/H2/H3/web-response | `secure_channel::Client::{load,from_captured_pem,from_signing_key}` and `Server::load`: TLS 1.3, X25519MLKEM768 | `pq_audit_all_device_constructors_and_datagram_exporters`; both sides are checked, as is the absence of resumption |
| Enrollment and renewal: device → authority | `secure_channel/enrollment_tls.rs`, shared `tls_provider::inner`: X25519MLKEM768 | `enrollment_tls_negotiates_x25519mlkem768_and_keeps_x25519_for_classic_peers` |
| Enrollment forwarding: relay → authority, outer authority TLS | `session/fronted_forward.rs`, `enrollment_service.rs`, `tls_provider::relay` | The existing `hybrid_kx` and authority tests; the inner enrollment TLS passes through the carrier |
| QUIC DATAGRAM | No separate KEM. The additional AEAD gets 64 bytes from the **inner** TLS exporter `EXPORTER-aegis-enrolled-udp-v1` | `held_udp_datagrams_echo_and_drop_with_their_driver` checks the group before the export; `pq_audit_all_device_constructors_and_datagram_exporters` compares the exporter of both sides |
| Reliable UDP lane, H2 after UDP/443 is refused | A stream inside the inner TLS; there is no new independent KEM | `datagram::write/read`, `blocked_udp_443_falls_back_to_h2_without_losing_open_tcp`; changing the carrier does not allow open UDP. An MTU/queue overflow of an already chosen DATAGRAM does not silently switch to STREAM: an explicit error is returned |
| WebRTC DataChannel: ICE/DTLS/SCTP | Carrier: classical ECDHE, X25519; the device TLS X25519MLKEM768 on top of it | `pq_audit_real_webrtc_carries_hybrid_device_tls` runs a real UDP WebRTC, reads group 0x001d from the DTLS ServerKeyExchange on UDP, and checks the inner handshake |
| WebRTC SFU: DTLS/SRTP, VP8 | Classical DTLS. `sfu_media` additionally uses PSK/HKDF/ChaCha20-Poly1305; device TLS remains mandatory | Browser-compatibility exception per [RFC 8827](https://www.rfc-editor.org/rfc/rfc8827.html). Do not count the SDP fingerprint or the media key as an ML-KEM exchange |
| WebRTC/SFU broker signaling, client and macOS NE | Explicit `tls_provider::relay`, TLS 1.3 → our relay: X25519MLKEM768 | **PQ-01 fixed**. `webrtc_local_auth_tests`, `webrtc_broker_tls_tests` and the NE `sfu_broker_tls_tests`: the hybrid is mandatory; the group is read on both sides of a live TLS |
| SFU bootstrap relay → LiveKit WSS; client/NE → SFU WSS | Chrome outer connector, X25519MLKEM768 with a supporting server; X25519 with a classical one | `sfu_bootstrap_tls_offers_x25519mlkem768_and_keeps_x25519`; in the test the LiveKit server is replaced by a TLS fixture, so do not claim a test of the live fleet |
| First-hop | `aegis-server/src/first_hop.rs` is a transparent L4 and has no keys itself | `first_hop_ciphertext_hides_payload_and_modification_breaks_tls` checks the end-to-end hybrid handshake and an integrity violation |
| Home-exit | `aegis-core/src/own_fleet/home_exit.rs` has only signed metadata; there is no agent and no rendezvous transport | Exception for an absent channel: its handshake cannot honestly be performed |
| Android JNI | `aegis-android-jni` is a PoC ABI/JSON, with no TLS/transport engine and no dependency on the client | Exception for an absent channel; do not carry the desktop core result over to the Android VPNService |
| macOS NE: device TLS and renewal | Shared core, captured PEM/external signer; renewal explicitly uses `tls_provider::inner` | The shared constructors are checked by the guard; `identity_renewal_tests::renewal_inner_tls_keeps_the_product_crypto_policy` checks a separate held config. Running the NE needs macOS and the apple feature |
| Provision SSH | `aegis-provision/src/ssh.rs`: `mlkem768x25519-sha256` first; this is not the TLS group 0x11ec | `pq_audit_ssh_hybrid_first_and_classical_server_exception`: a real russh client with the product config ↔ a fixture server; the name comes from `kex_done` |
| ECH HPKE Chrome TCP/QUIC | DHKEM(X25519, HKDF-SHA256), KEM 0x0020, classical | Browser ECH exception. `ech_policy.rs::aws_lc_offers_ech`; live ECH TCP/QUIC tests with an X25519 HPKE server. HPKE "hybrid" means asymmetric plus symmetric encryption, not ML-KEM: [RFC 9180 §7.1](https://www.rfc-editor.org/rfc/rfc9180.html#section-7.1) |
| ECH rustls | The HPKE suite set is defined by `aws_lc_rs::hpke::ALL_SUPPORTED_SUITES`, separately from the ring KX of the outer TLS | Do not attribute ECH KEM properties to the TLS group. Unsupported required ECH is rejected, and GREASE does not encrypt the real name |
| Direct egress to an arbitrary site, decoy/fallback proxy | The TLS of the application/remote site itself, or transparent bytes | Not an "our client ↔ our server" pair. The group of someone else's origin cannot be guaranteed |
| Local SOCKS, IPC/Unix socket, TUN, ICE/STUN/TURN | Local bytes/admission, routing, or PSK; there is no independent hybrid KEM | Protection of the remote payload is provided by the TLS listed, not by the local socket. TURN/ICE do not replace device TLS |
| Fleet/PolicyAck, control/cover/Poisson/arrival/schedule/overflow | Protected control messages and exporters on top of the inner TLS; no separate KEM | `secure_channel/{private_control,poisson_control,poisson_insertion}.rs`; the KX properties are inherited from the fresh device TLS, regardless of the encoding/overflow method |
| Legacy raw/gRPC/WS/MASQUE without enrollment | External backend ring/Chrome as above; the auth token/challenge adds no KEM | The classical backend is a documented exception; without the inner TLS, PQ cannot be promised with an X25519 outer |

## Hybrid failure

`tls_provider::inner` offers `[X25519MLKEM768, X25519]`, and `relay` adds
P-256/P-384. Both sides of the current version must negotiate the hybrid. An
old server can choose X25519 without a HelloRetryRequest, because the client
sends two key shares. An old client is also accepted on X25519. This is
compatibility, not a strict PQ policy: there is no check of the negotiated
group before the payload.

For the outer browser TLS, such an offer of classical groups must be kept
according to the measured profile. For the inner channel this is **PQ-02**: if
the product requirement means "PQ only", a separately versioned minimum in the
signed policy is needed, and then a refusal on a classical group on both sides.
This audit does not change compatibility without an owner decision.

A damaged key share or Finished is not permission to retry without ML-KEM.
`pq_audit_malformed_hybrid_share_is_fatal_without_classical_retry` checks the
fatal refusal of the parser. Required ECH has its own single authenticated
retry; switching to a clear SNI is forbidden by its tests.

In `third_party/rtc-dtls/src/flight/chrome_client_hello.rs::chrome_key_share`
the ML-KEM public key field is filled with random bytes to reproduce the
browser ClientHello. This is not an implementation of ML-KEM. DTLS 1.2
negotiates ECDHE through ServerKeyExchange and does not use this TLS 1.3
key_share. The presence of 0x11ec in a ClientHello dump does not by itself
prove post-quantum protection.

SSH allows Curve25519, NIST ECDH, and DH group14/16 for the owner's server,
which does not yet support ML-KEM. The hybrid priority is checked against a
server that prefers a classical algorithm first. Acquiring someone else's
server gives no ground to claim a hybrid handshake with its sshd without a
measurement.

## Gaps that need a separate decision

**PQ-01 fixed.** The client's ordinary and held broker connectors use
`webrtc_broker_tls`, and the NE uses `sfu_media_owner.rs::connector`. Both
explicitly choose `tls_provider::relay`. The guard requires X25519MLKEM768
with our hybrid server; separate live tests check the ordinary load, the held
PEM, and the NE, observing the group at both ends. The public SFU WSS
ClientHello stays as before. Compatibility of the shared provider with a
classical peer is kept; a strict PQ minimum still belongs to the separate
decision PQ-02.

**PQ-02.** The inner device/enrollment TLS allows a classical peer. An active
intermediary without the certificate keys cannot quietly rewrite the signed TLS
transcript ([RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html)), but this
is not a guarantee of a PQ minimum under a wrong configuration or with an old
peer.

**PQ-03.** Authentication stays classical: device/CA certificates, the fleet
manifest, the envelope. A hybrid KX does not by itself give hybrid signatures.

## Ed25519 + ML-DSA inside and for the fleet

This needs two independent trusted keys, algorithm/format versions, domain
separation, and verification of **both** signatures over the same canonical
bytes. `ML-DSA` is standardized in
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final); the exact parameter set
must be chosen and pinned by the protocol. Simply adding ML-DSA to
`signature_algorithms` means an alternative algorithm, not an AND.

For the inner TLS, one must choose a composite certificate/CertificateVerify
format supported by both TLS libraries, or a separate mandatory proof of
possession of both keys, bound to the transcript/exporter, identity, role and
version. Until this proof, a lease must not be issued and a target must not be
opened. CA/leaf issuance, revocation, rotation, storage of the second key, the
NE signing API, and a new policy forbidding the removal of the one-signature
requirement are needed.

`own_fleet::Manifest` needs a new schema with an Ed25519 and an ML-DSA
signature over the same `signing_bytes`, independent trust anchors, a monotonic
revision/expiry, and a signed trust migration. The `own_fleet::envelope`
envelope is a packaging of an already signed manifest; the SHA256 in it is not
a second signature. New envelope fields/version must be covered by the
signature or strictly checked against the signed manifest. Negative tests are
needed for a missing/damaged/swapped signature, mixing manifests/keys,
version rollback, and rotation of only one key.

In the outer TLS, one must not, on one's own initiative, add ML-DSA/Ed25519
signature schemes, composite certificates, new KEMs/extensions, or change the
order of groups, GREASE, key share sizes, ECH, ALPN and resumption. The public
wire must remain the measured browser profile. Post-quantum authentication
inside the carrier does not require such a change to the outer ClientHello.
